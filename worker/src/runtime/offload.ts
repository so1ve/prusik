import {
  isLoopbackFetchAllowed,
  resolveComputeOffloadUrl,
  resolveComputePoolSize,
  resolveComputeSecret,
} from "../config.js";
import { PortBridgeError, errJson, okJson } from "../lib/errors.js";
import { assertAllowedOutboundUrl } from "../lib/ssrf.js";
import type { ObjectFormatStr } from "../types.js";

const DEFAULT_COMPUTE_TIMEOUT_MS = 290_000;
const TEXT_DECODER = new TextDecoder();
const TEXT_ENCODER = new TextEncoder();
const STREAMING_RECEIVE_PACK_ENDPOINT = "/_internal/compute/receive-pack";

const COMPUTE_ENDPOINTS: Record<string, string> = {
  ingestHeavyPack: "/_internal/compute/ingest-pack",
  runCompaction: "/_internal/compute/compact",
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
}

/**
 * Deterministically hashes `shardKey` into a bounded container pool slot
 * (`compute-pool-0` .. `compute-pool-<poolSize-1>`) so bursts across many
 * distinct repositories reuse warm `ComputeContainer` instances instead of
 * exhausting `maxInstances`.
 */
export function computePoolShardName(shardKey: string, poolSize: number): string {
  const boundedPool = Math.max(1, Math.floor(poolSize));
  const bytes = TEXT_ENCODER.encode(shardKey);
  let hash = 0x811c9dc5;
  for (const byte of bytes) {
    hash ^= byte;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return `compute-pool-${hash % boundedPool}`;
}

function extractComputeErrorDetails(
  status: number,
  bodyBytes: Uint8Array,
): { message: string; limit: number | null } {
  const rawText = TEXT_DECODER.decode(bodyBytes).trim();
  if (rawText.startsWith("{")) {
    try {
      const parsed = JSON.parse(rawText) as {
        error?: unknown;
        message?: unknown;
        limit?: unknown;
      };
      const limit =
        typeof parsed.limit === "number" && Number.isFinite(parsed.limit) && parsed.limit >= 0
          ? Math.floor(parsed.limit)
          : null;
      if (typeof parsed.message === "string" && parsed.message.trim().length > 0) {
        const msg = parsed.message.trim().slice(0, 256);
        const errName =
          typeof parsed.error === "string" && parsed.error.trim().length > 0
            ? parsed.error.trim().slice(0, 64)
            : null;
        return {
          message: errName ? `${errName}: ${msg}` : msg,
          limit,
        };
      }
    } catch {
      // Fall back to raw text preview below.
    }
  }
  const preview = rawText.slice(0, 256);
  return {
    message:
      preview.length > 0
        ? `compute endpoint returned HTTP ${status}: ${preview}`
        : `compute endpoint returned HTTP ${status}`,
    limit: null,
  };
}

export function mapComputeHttpStatus(status: number, bodyBytes: Uint8Array): PortBridgeError {
  const { message, limit } = extractComputeErrorDetails(status, bodyBytes);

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
    return new PortBridgeError("too_large", message, { limit: limit ?? 0 });
  }
  if (status === 507) {
    return new PortBridgeError("quota_exceeded", message);
  }
  if (status === 503 || status === 504) {
    return PortBridgeError.unavailable(message);
  }
  return new PortBridgeError("internal", message);
}

export function computeErrorToHttp(err: PortBridgeError): {
  status: number;
  error: string;
  message: string;
} {
  switch (err.code) {
    case "timeout":
      return { status: 504, error: "UpstreamUnavailable", message: err.message };
    case "unavailable":
    case "unauthorized":
    case "unsupported":
      return { status: 503, error: "UpstreamUnavailable", message: err.message };
    case "too_large":
      return { status: 413, error: "RequestTooLarge", message: err.message };
    case "quota_exceeded":
      return { status: 507, error: "QuotaExceeded", message: err.message };
    case "invalid_input":
      return { status: 400, error: "InvalidRequest", message: err.message };
    default:
      return { status: 502, error: "UpstreamFailure", message: err.message };
  }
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
        "PRUSIK_COMPUTE_SECRET must be configured when PRUSIK_COMPUTE_OFFLOAD_URL is set",
      );
    }
    const allowLoopback = isLoopbackFetchAllowed(env);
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
    if (secret === null) {
      await cancelIfStream(body);
      throw PortBridgeError.unauthorized(
        "PRUSIK_COMPUTE_SECRET must be configured when COMPUTE_CONTAINER is bound",
      );
    }
    let poolShard: string;
    try {
      poolShard = computePoolShardName(shardKey, resolveComputePoolSize(env));
    } catch (err) {
      await cancelIfStream(body);
      throw err;
    }
    const stub = env.COMPUTE_CONTAINER.getByName(poolShard);
    try {
      return await stub.fetch(
        new Request(`http://container${endpointPath}`, {
          method: "POST",
          headers,
          body,
          signal: AbortSignal.timeout(DEFAULT_COMPUTE_TIMEOUT_MS),
        }),
      );
    } catch (err) {
      if (
        err instanceof DOMException &&
        (err.name === "TimeoutError" || err.name === "AbortError")
      ) {
        throw PortBridgeError.timeout(
          `Cloudflare Container compute call timed out: ${err.message}`,
        );
      }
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
 * - External HTTP compute offload (`PRUSIK_COMPUTE_OFFLOAD_URL` + `PRUSIK_COMPUTE_SECRET` Bearer,
 *   enabling CF Free $0/mo + Google Cloud Run / AWS Lambda / self-hosted `prusik compute`), and
 * - Cloudflare Containers (`COMPUTE_CONTAINER` Durable Object binding, scale-to-zero).
 *
 * Returns a JSON-encoded `RpcEnvelope<T>` matching `crates/prusik-wasm/src/adapters/runtime.rs`.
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
    let shardKey = "default";
    try {
      const parsedPayload = JSON.parse(payloadJson) as { repo_did?: string };
      if (parsedPayload.repo_did) {
        shardKey = parsedPayload.repo_did;
      }
    } catch {
      // Fall back to default shard; compute endpoint validates full payload.
    }
    const resp = await postCompute(
      env,
      endpointPath,
      shardKey,
      new Headers({ "Content-Type": "application/json" }),
      payloadJson,
    );

    if (!resp.ok) {
      return errJson(mapComputeHttpStatus(resp.status, await resp.bytes()));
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
 * Streams an incoming `git-receive-pack` body to the stateless compute endpoint
 * `POST /_internal/compute/receive-pack` on `PRUSIK_COMPUTE_OFFLOAD_URL` (requiring
 * `PRUSIK_COMPUTE_SECRET` Bearer auth + SSRF guard) or `COMPUTE_CONTAINER`
 * sharded deterministically across the bounded `compute-pool-<0..poolSize-1>` pool.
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
