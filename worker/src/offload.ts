import { bytesToBase64 } from "./encoding.js";
import { PortBridgeError, errorToPortDto, type PortErrorDto } from "./errors.js";
import { assertAllowedOutboundUrl } from "./ssrf.js";
import type { RpcEnvelope, StreamingReceivePackPlanDto } from "./types.js";

const DEFAULT_COMPUTE_TIMEOUT_MS = 290_000;
const TEXT_DECODER = new TextDecoder();
const STREAMING_RECEIVE_PACK_ENDPOINT = "/_internal/compute/receive-pack";

const COMPUTE_ENDPOINTS: Record<string, string> = {
  ingestHeavyPack: "/_internal/compute/ingest-pack",
  runCompaction: "/_internal/compute/compact",
  runHeavyRead: "/_internal/compute/read",
  runRemoteSync: "/_internal/compute/remote-sync",
};

function okJson<T>(value: T): string {
  const envelope: RpcEnvelope<T> = { ok: value };
  return JSON.stringify(envelope);
}

function errJson(err: PortErrorDto): string {
  const envelope: RpcEnvelope<never> = { err };
  return JSON.stringify(envelope);
}

export function resolveComputeSecret(env: Env): string | null {
  const secret = env.COMPUTE_OFFLOAD_SECRET?.trim() || env.COMPUTE_OFFLOAD_TOKEN?.trim();
  return secret && secret.length > 0 ? secret : null;
}

export function resolveComputeOffloadUrl(env: Env): string | null {
  const raw = env.COMPUTE_OFFLOAD_URL?.trim();
  return raw && raw.length > 0 ? raw : null;
}

/**
 * Returns `true` when either an external HTTP compute offload backend
 * (`COMPUTE_OFFLOAD_URL`) or a Cloudflare Containers Durable Object binding
 * (`COMPUTE_CONTAINER`) is configured.
 */
export function isComputeOffloadEnabled(env: Env): boolean {
  return resolveComputeOffloadUrl(env) !== null || env.COMPUTE_CONTAINER !== undefined;
}

function extractRepoShardKey(payloadJson: string): string {
  try {
    const parsed = JSON.parse(payloadJson) as { repo_did?: unknown };
    if (typeof parsed.repo_did === "string" && parsed.repo_did.length > 0) {
      return parsed.repo_did;
    }
  } catch {
    // Fall back to default container shard.
  }
  return "default";
}

function extractMaxResponseBytes(payloadJson: string): number | null {
  try {
    const parsed = JSON.parse(payloadJson) as { max_response_bytes?: unknown };
    if (
      typeof parsed.max_response_bytes === "number" &&
      Number.isFinite(parsed.max_response_bytes) &&
      parsed.max_response_bytes >= 0
    ) {
      return Math.floor(parsed.max_response_bytes);
    }
  } catch {
    // Ignore malformed JSON; server validates full payload.
  }
  return null;
}

function mapComputeHttpStatus(status: number, bodyBytes: Uint8Array): PortErrorDto {
  const preview = TEXT_DECODER.decode(bodyBytes).trim().slice(0, 256);
  const message =
    preview.length > 0
      ? `compute endpoint returned HTTP ${status}: ${preview}`
      : `compute endpoint returned HTTP ${status}`;

  if (status === 401 || status === 403) {
    return { code: "unauthorized", message };
  }
  if (status === 404) {
    return { code: "not_found", message };
  }
  if (status === 400 || status === 422) {
    return { code: "invalid_input", message };
  }
  if (status === 409) {
    return { code: "cas_conflict", message };
  }
  if (status === 413) {
    return { code: "quota_exceeded", message };
  }
  if (status === 503 || status === 504) {
    return { code: "unavailable", message };
  }
  return { code: "internal", message };
}

function joinBaseUrlPath(baseUrl: string, suffixPath: string, allowLoopback: boolean): string {
  const url = assertAllowedOutboundUrl(baseUrl, { allowLoopback });
  url.search = "";
  url.hash = "";
  const trimmedBase = url.pathname.replace(/\/+$/, "");
  const cleanSuffix = suffixPath.startsWith("/") ? suffixPath : `/${suffixPath}`;
  url.pathname = `${trimmedBase}${cleanSuffix}`;
  return url.toString();
}

async function readBoundedResponse(
  resp: Response,
  maxBytes: number | null,
): Promise<Uint8Array> {
  if (maxBytes !== null) {
    const declared = resp.headers.get("content-length");
    if (declared !== null) {
      const len = Number(declared);
      if (Number.isFinite(len) && len > maxBytes) {
        await resp.body?.cancel();
        throw PortBridgeError.tooLarge(maxBytes);
      }
    }
  }
  if (!resp.body) {
    return new Uint8Array(0);
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        total += value.byteLength;
        if (maxBytes !== null && total > maxBytes) {
          await reader.cancel();
          throw PortBridgeError.tooLarge(maxBytes);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function dispatchComputeFetch(
  env: Env,
  endpointPath: string,
  payloadJson: string,
  shardKey: string,
): Promise<Response> {
  const secret = resolveComputeSecret(env);
  const headers = new Headers({ "Content-Type": "application/json" });
  if (secret !== null) {
    headers.set("Authorization", `Bearer ${secret}`);
  }

  const externalUrl = resolveComputeOffloadUrl(env);
  if (externalUrl !== null) {
    if (secret === null) {
      throw new PortBridgeError(
        "unauthorized",
        "COMPUTE_OFFLOAD_SECRET must be configured when COMPUTE_OFFLOAD_URL is set",
      );
    }
    const allowLoopback = env.ALLOW_INSECURE_LOOPBACK_FETCH === "true";
    const targetUrl = joinBaseUrlPath(externalUrl, endpointPath, allowLoopback);
    try {
      return await fetch(targetUrl, {
        method: "POST",
        headers,
        body: payloadJson,
        redirect: "manual",
        signal: AbortSignal.timeout(DEFAULT_COMPUTE_TIMEOUT_MS),
      });
    } catch (err) {
      if (err instanceof DOMException && (err.name === "TimeoutError" || err.name === "AbortError")) {
        throw PortBridgeError.timeout(`compute offload request timed out: ${err.message}`);
      }
      throw PortBridgeError.unavailable(
        `compute offload request failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  if (env.COMPUTE_CONTAINER !== undefined) {
    const stub = env.COMPUTE_CONTAINER.getByName(shardKey);
    try {
      return await stub.fetch(
        new Request(`http://container${endpointPath}`, {
          method: "POST",
          headers,
          body: payloadJson,
        }),
      );
    } catch (err) {
      throw PortBridgeError.unavailable(
        `Cloudflare Container compute call failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  throw PortBridgeError.unsupported("compute offload is not configured");
}

/**
 * Unified `HostBridge.computeRpc(method, payloadJson)` router supporting both:
 * - External HTTP compute offload (`COMPUTE_OFFLOAD_URL` + `COMPUTE_OFFLOAD_SECRET` Bearer,
 *   enabling CF Free $0/mo + Google Cloud Run / AWS Lambda / self-hosted `prusik-server`), and
 * - Cloudflare Containers (`COMPUTE_CONTAINER` Durable Object binding, scale-to-zero).
 *
 * Returns a JSON-encoded `RpcEnvelope<T>` matching `crates/prusik-wasm/src/adapters.rs`.
 */
export async function handleComputeRpc(
  env: Env,
  method: string,
  payloadJson: string,
): Promise<string> {
  const endpointPath = COMPUTE_ENDPOINTS[method];
  if (!endpointPath) {
    return errJson({
      code: "unsupported",
      message: `unknown computeRpc method: ${method}`,
    });
  }

  try {
    const shardKey = extractRepoShardKey(payloadJson);
    const resp = await dispatchComputeFetch(env, endpointPath, payloadJson, shardKey);

    if (!resp.ok) {
      const errBytes = new Uint8Array(await resp.arrayBuffer());
      return errJson(mapComputeHttpStatus(resp.status, errBytes));
    }

    if (method === "runHeavyRead") {
      const maxBytes = extractMaxResponseBytes(payloadJson);
      const bytes = await readBoundedResponse(resp, maxBytes);
      return okJson({ body_b64: bytesToBase64(bytes) });
    }

    const bodyText = await resp.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyText);
    } catch (err) {
      return errJson({
        code: "internal",
        message: `invalid compute response JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
    return okJson(parsed);
  } catch (err) {
    return errJson(errorToPortDto(err));
  }
}

export type BoundedOrSpillBody =
  | { kind: "buffered"; bytes: Uint8Array }
  | { kind: "spilled"; stream: ReadableStream<Uint8Array> };

/**
 * Reads up to `maxBytes` from `body`. If the stream ends within `maxBytes`,
 * returns the concatenated `Uint8Array`. As soon as incoming bytes exceed
 * `maxBytes`, stops buffering and returns a `ReadableStream` that replays the
 * buffered prefix followed by the unread remainder of `body` without buffering
 * any further bytes in Worker memory.
 */
export async function readBoundedOrSpillStream(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<BoundedOrSpillBody> {
  if (!body) {
    return { kind: "buffered", bytes: new Uint8Array(0) };
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let spilled = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
        if (total > maxBytes) {
          spilled = true;
          break;
        }
      }
    }
  } catch (err) {
    reader.releaseLock();
    throw err;
  }

  if (!spilled) {
    reader.releaseLock();
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { kind: "buffered", bytes: out };
  }

  let prefixIdx = 0;
  let readerReleased = false;
  const releaseReader = (): void => {
    if (!readerReleased) {
      readerReleased = true;
      reader.releaseLock();
    }
  };

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (prefixIdx < chunks.length) {
        const chunk = chunks[prefixIdx]!;
        chunks[prefixIdx] = new Uint8Array(0);
        prefixIdx++;
        controller.enqueue(chunk);
        return;
      }
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            releaseReader();
            controller.close();
            return;
          }
          if (value && value.byteLength > 0) {
            controller.enqueue(value);
            return;
          }
        }
      } catch (err) {
        releaseReader();
        controller.error(err);
      }
    },
    async cancel(reason) {
      chunks.length = 0;
      if (!readerReleased) {
        try {
          await reader.cancel(reason);
        } finally {
          releaseReader();
        }
      }
    },
  });

  return { kind: "spilled", stream };
}

/**
 * Streams an incoming `git-receive-pack` body to the stateless compute endpoint
 * `POST /_internal/compute/receive-pack` on `COMPUTE_OFFLOAD_URL` (requiring
 * `COMPUTE_OFFLOAD_SECRET` Bearer auth + SSRF guard) or `COMPUTE_CONTAINER`
 * sharded by canonical `plan.repo_did`.
 */
export async function dispatchStreamingReceivePack(
  env: Env,
  plan: StreamingReceivePackPlanDto,
  bodyStream: ReadableStream<Uint8Array> | null,
  contentEncoding: string | null,
): Promise<Response> {
  const secret = resolveComputeSecret(env);
  const headers = new Headers({
    "Content-Type": "application/x-git-receive-pack-request",
    "X-Prusik-Repo-Did": plan.repo_did,
    "X-Prusik-Object-Format": plan.object_format,
    "X-Prusik-Snapshot-Key": plan.snapshot_key,
    "X-Prusik-Limits": JSON.stringify(plan.limits),
  });
  if (secret !== null) {
    headers.set("Authorization", `Bearer ${secret}`);
  }
  const trimmedEncoding = contentEncoding?.trim();
  if (trimmedEncoding && trimmedEncoding.length > 0) {
    headers.set("Content-Encoding", trimmedEncoding);
  }

  const externalUrl = resolveComputeOffloadUrl(env);
  if (externalUrl !== null) {
    if (secret === null) {
      await bodyStream?.cancel().catch(() => {});
      throw new PortBridgeError(
        "unauthorized",
        "COMPUTE_OFFLOAD_SECRET must be configured when COMPUTE_OFFLOAD_URL is set",
      );
    }
    const allowLoopback = env.ALLOW_INSECURE_LOOPBACK_FETCH === "true";
    let targetUrl: string;
    try {
      targetUrl = joinBaseUrlPath(externalUrl, STREAMING_RECEIVE_PACK_ENDPOINT, allowLoopback);
    } catch (err) {
      await bodyStream?.cancel().catch(() => {});
      throw err;
    }
    try {
      return await fetch(targetUrl, {
        method: "POST",
        headers,
        body: bodyStream ?? new Uint8Array(0),
        redirect: "manual",
        signal: AbortSignal.timeout(DEFAULT_COMPUTE_TIMEOUT_MS),
      });
    } catch (err) {
      if (err instanceof DOMException && (err.name === "TimeoutError" || err.name === "AbortError")) {
        throw PortBridgeError.timeout(`compute receive-pack request timed out: ${err.message}`);
      }
      throw PortBridgeError.unavailable(
        `compute receive-pack request failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  if (env.COMPUTE_CONTAINER !== undefined) {
    const stub = env.COMPUTE_CONTAINER.getByName(plan.repo_did);
    try {
      return await stub.fetch(
        new Request(`http://container${STREAMING_RECEIVE_PACK_ENDPOINT}`, {
          method: "POST",
          headers,
          body: bodyStream ?? new Uint8Array(0),
        }),
      );
    } catch (err) {
      throw PortBridgeError.unavailable(
        `Cloudflare Container receive-pack call failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  await bodyStream?.cancel().catch(() => {});
  throw PortBridgeError.unsupported("compute offload is not configured");
}
