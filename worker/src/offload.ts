import { bytesToBase64, concatChunks } from "./encoding.js";
import { PortBridgeError, errJson, okJson } from "./errors.js";
import { assertAllowedOutboundUrl, readBoundedBody } from "./ssrf.js";
import type { ObjectFormatStr } from "./types.js";

const DEFAULT_COMPUTE_TIMEOUT_MS = 290_000;
const TEXT_DECODER = new TextDecoder();
const STREAMING_RECEIVE_PACK_ENDPOINT = "/_internal/compute/receive-pack";

const COMPUTE_ENDPOINTS: Record<string, string> = {
  ingestHeavyPack: "/_internal/compute/ingest-pack",
  runCompaction: "/_internal/compute/compact",
  runHeavyRead: "/_internal/compute/read",
  runRemoteSync: "/_internal/compute/remote-sync",
};

interface PackLimitsDto {
  max_object_bytes: number;
  max_total_inflated_bytes: number;
  max_objects: number;
  max_pack_bytes: number;
  max_delta_depth: number;
}

export interface StreamingReceivePackPlanDto {
  repo_did: string;
  object_format: ObjectFormatStr;
  snapshot_key: string;
  limits: PackLimitsDto;
  max_body_bytes: number;
}

type BoundedOrSpillBody =
  | { kind: "buffered"; bytes: Uint8Array }
  | { kind: "spilled"; stream: ReadableStream<Uint8Array> };

export function resolveComputeSecret(env: Env): string | null {
  const secret = env.COMPUTE_OFFLOAD_SECRET?.trim();
  return secret && secret.length > 0 ? secret : null;
}

function resolveComputeOffloadUrl(env: Env): string | null {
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

function mapComputeHttpStatus(status: number, bodyBytes: Uint8Array): Error {
  const preview = TEXT_DECODER.decode(bodyBytes).trim().slice(0, 256);
  const message =
    preview.length > 0
      ? `compute endpoint returned HTTP ${status}: ${preview}`
      : `compute endpoint returned HTTP ${status}`;

  if (status === 401 || status === 403) {
    return PortBridgeError.unauthorized(message);
  }
  if (status === 404) {
    return PortBridgeError.notFound(message);
  }
  if (status === 400 || status === 422) {
    return PortBridgeError.invalidInput(message);
  }
  if (status === 409) {
    return PortBridgeError.casConflict(message);
  }
  if (status === 413) {
    return new PortBridgeError("quota_exceeded", message);
  }
  if (status === 503 || status === 504) {
    return PortBridgeError.unavailable(message);
  }
  return new Error(message);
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

async function cancelIfStream(
  body: string | ReadableStream<Uint8Array> | Uint8Array,
): Promise<void> {
  if (body instanceof ReadableStream) {
    await body.cancel().catch(() => {});
  }
}

async function postCompute(
  env: Env,
  endpointPath: string,
  shardKey: string,
  headers: Headers,
  body: string | ReadableStream<Uint8Array> | Uint8Array,
): Promise<Response> {
  const secret = resolveComputeSecret(env);
  if (secret !== null) {
    headers.set("Authorization", `Bearer ${secret}`);
  }

  const externalUrl = resolveComputeOffloadUrl(env);
  if (externalUrl !== null) {
    if (secret === null) {
      await cancelIfStream(body);
      throw PortBridgeError.unauthorized(
        "COMPUTE_OFFLOAD_SECRET must be configured when COMPUTE_OFFLOAD_URL is set",
      );
    }
    const allowLoopback = env.ALLOW_INSECURE_LOOPBACK_FETCH === "true";
    let targetUrl: string;
    try {
      targetUrl = joinBaseUrlPath(externalUrl, endpointPath, allowLoopback);
    } catch (err) {
      await cancelIfStream(body);
      throw err;
    }
    try {
      return await fetch(targetUrl, {
        method: "POST",
        headers,
        body,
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
          body,
        }),
      );
    } catch (err) {
      throw PortBridgeError.unavailable(
        `Cloudflare Container compute call failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  await cancelIfStream(body);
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
    return errJson(PortBridgeError.unsupported(`unknown computeRpc method: ${method}`));
  }

  try {
    let parsedPayload: { repo_did?: string; max_response_bytes?: number } = {};
    try {
      parsedPayload = JSON.parse(payloadJson) as {
        repo_did?: string;
        max_response_bytes?: number;
      };
    } catch {
      // Fall back to defaults; compute endpoint validates full payload.
    }
    const shardKey = parsedPayload.repo_did || "default";
    const resp = await postCompute(
      env,
      endpointPath,
      shardKey,
      new Headers({ "Content-Type": "application/json" }),
      payloadJson,
    );

    if (!resp.ok) {
      const errBytes = new Uint8Array(await resp.arrayBuffer());
      return errJson(mapComputeHttpStatus(resp.status, errBytes));
    }

    if (method === "runHeavyRead") {
      const rawMax = parsedPayload.max_response_bytes;
      const maxBytes =
        typeof rawMax === "number" && Number.isFinite(rawMax) && rawMax >= 0
          ? Math.floor(rawMax)
          : null;
      const bytes = await readBoundedBody(resp.headers, resp.body, maxBytes);
      return okJson({ body_b64: bytesToBase64(bytes) });
    }

    const bodyText = await resp.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyText);
    } catch (err) {
      return errJson(
        new Error(
          `invalid compute response JSON: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    }
    return okJson(parsed);
  } catch (err) {
    return errJson(err);
  }
}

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
    return { kind: "buffered", bytes: concatChunks(chunks, total) };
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
  const headers = new Headers({
    "Content-Type": "application/x-git-receive-pack-request",
    "X-Prusik-Repo-Did": plan.repo_did,
    "X-Prusik-Object-Format": plan.object_format,
    "X-Prusik-Snapshot-Key": plan.snapshot_key,
    "X-Prusik-Limits": JSON.stringify(plan.limits),
  });
  const trimmedEncoding = contentEncoding?.trim();
  if (trimmedEncoding && trimmedEncoding.length > 0) {
    headers.set("Content-Encoding", trimmedEncoding);
  }

  return postCompute(
    env,
    STREAMING_RECEIVE_PACK_ENDPOINT,
    plan.repo_did,
    headers,
    bodyStream ?? new Uint8Array(0),
  );
}
