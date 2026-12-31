import {
  isLoopbackFetchAllowed,
  resolveComputeOffloadUrl,
  resolveComputePoolSize,
  resolveComputeSecret,
} from "../config.js";
import { PortBridgeError, mapFetchTransportError } from "../lib/errors.js";
import { assertAllowedOutboundUrl } from "../lib/ssrf.js";

const DEFAULT_COMPUTE_TIMEOUT_MS = 290_000;
const TEXT_DECODER = new TextDecoder();
const TEXT_ENCODER = new TextEncoder();

export interface ParsedComputeError {
  error: string | null;
  message: string;
  preview: string;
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

export function parseComputeErrorBody(status: number, rawText: string): ParsedComputeError {
  const trimmed = rawText.trim();
  const snippet = trimmed.slice(0, 256);
  const preview =
    snippet.length > 0
      ? `compute endpoint returned HTTP ${status}: ${snippet}`
      : `compute endpoint returned HTTP ${status}`;

  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as { error?: unknown; message?: unknown };
      const error =
        typeof parsed.error === "string" && parsed.error.trim().length > 0
          ? parsed.error.trim().slice(0, 64)
          : null;
      const message =
        typeof parsed.message === "string" && parsed.message.trim().length > 0
          ? parsed.message.trim().slice(0, 512)
          : null;
      if (message !== null) {
        return { error, message, preview };
      }
    } catch {
      // Non-JSON or malformed error body.
    }
  }

  return { error: null, message: preview, preview };
}

function parseSizeLimitHeader(headers?: Headers): number | null {
  const raw = headers?.get("x-prusik-size-limit")?.trim();
  if (!raw || !/^\d+$/.test(raw)) {
    return null;
  }
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

/**
 * Maps an HTTP error response from a stateless compute endpoint into a
 * `PortBridgeError` for `prusik-wasm`.
 *
 * Internal `401`/`403` compute auth failures map to `unavailable` (matching
 * `503 UpstreamUnavailable` on streaming compute paths) rather than leaking
 * operator secret misconfiguration as a client `403 Forbidden`.
 */
export function mapComputeHttpStatus(
  status: number,
  bodyBytes: Uint8Array,
  headers?: Headers,
): PortBridgeError {
  const parsed = parseComputeErrorBody(status, TEXT_DECODER.decode(bodyBytes));
  const message =
    parsed.error !== null
      ? `${parsed.error}: ${parsed.message.slice(0, 256)}`
      : parsed.message.slice(0, 256);

  if (status === 401 || status === 403 || status === 503 || status === 504) {
    return PortBridgeError.unavailable(message);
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
    return new PortBridgeError("too_large", message, {
      limit: parseSizeLimitHeader(headers) ?? 0,
    });
  }
  if (status === 507) {
    return new PortBridgeError("quota_exceeded", message);
  }
  return new PortBridgeError("internal", message);
}

/**
 * Reads a compute response body to completion, mapping mid-body `AbortSignal`
 * timeouts to `PortBridgeError.timeout` (504) and stream resets to
 * `PortBridgeError.unavailable` (503).
 */
export async function readComputeBody(resp: Response): Promise<Uint8Array> {
  try {
    return await resp.bytes();
  } catch (err) {
    throw mapFetchTransportError(err, "compute response body read");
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

/**
 * Posts directly to a stateless compute endpoint on either external HTTP
 * offload (`PRUSIK_COMPUTE_OFFLOAD_URL` + `PRUSIK_COMPUTE_SECRET`) or the
 * bounded `COMPUTE_CONTAINER` Durable Object pool sharded by `shardKey`.
 */
export async function postCompute(
  env: Env,
  endpointPath: string,
  shardKey: string,
  headers: Headers,
  body: string | ReadableStream<Uint8Array> | Uint8Array,
): Promise<Response> {
  const externalUrl = resolveComputeOffloadUrl(env);
  const containerNamespace = env.COMPUTE_CONTAINER;

  try {
    if (externalUrl === null && containerNamespace === undefined) {
      throw PortBridgeError.unsupported("compute offload is not configured");
    }
    const secret = resolveComputeSecret(env);
    if (secret === null) {
      throw PortBridgeError.unavailable(
        externalUrl !== null
          ? "PRUSIK_COMPUTE_SECRET must be configured when PRUSIK_COMPUTE_OFFLOAD_URL is set"
          : "PRUSIK_COMPUTE_SECRET must be configured when COMPUTE_CONTAINER is bound",
      );
    }
    headers.set("Authorization", `Bearer ${secret}`);

    if (externalUrl !== null) {
      const targetUrl = joinBaseUrlPath(externalUrl, endpointPath, isLoopbackFetchAllowed(env));
      try {
        return await fetch(targetUrl, {
          method: "POST",
          headers,
          body,
          redirect: "manual",
          signal: AbortSignal.timeout(DEFAULT_COMPUTE_TIMEOUT_MS),
        });
      } catch (err) {
        throw mapFetchTransportError(err, "compute offload request");
      }
    }

    const poolShard = computePoolShardName(shardKey, resolveComputePoolSize(env));
    const stub = containerNamespace!.getByName(poolShard);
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
      throw mapFetchTransportError(err, "Cloudflare Container compute call");
    }
  } catch (err) {
    await cancelIfStream(body);
    throw err;
  }
}

/**
 * `HostBridge.computeRpc(endpointPath, shardKey, payloadJson)` transport:
 * returns the raw JSON response string directly on 2xx (zero JS parse/stringify
 * round-trip) and rejects with a typed `PortBridgeError` on failure so
 * `JsHostBridge` decodes it directly into `PortError`.
 */
export async function handleComputeRpc(
  env: Env,
  endpointPath: string,
  shardKey: string,
  payloadJson: string,
): Promise<string> {
  try {
    const resp = await postCompute(
      env,
      endpointPath,
      shardKey,
      new Headers({ "Content-Type": "application/json" }),
      payloadJson,
    );

    const bodyBytes = await readComputeBody(resp);
    if (!resp.ok) {
      const mapped = mapComputeHttpStatus(resp.status, bodyBytes, resp.headers);
      console.error(
        JSON.stringify({
          event: "compute_rpc_http_error",
          endpoint: endpointPath,
          shard: shardKey,
          status: resp.status,
          code: mapped.code,
          error: mapped.message,
        }),
      );
      throw mapped;
    }

    return TEXT_DECODER.decode(bodyBytes);
  } catch (err) {
    if (!(err instanceof PortBridgeError)) {
      console.error(
        JSON.stringify({
          event: "compute_rpc_error",
          endpoint: endpointPath,
          shard: shardKey,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    }
    throw err;
  }
}
