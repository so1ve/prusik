import {
  isLoopbackFetchAllowed,
  resolveComputeOffloadUrl,
  resolveComputePoolSize,
  resolveComputeSecret,
} from "../config.js";
import { PortBridgeError, mapFetchTransportError } from "../lib/errors.js";
import { assertAllowedOutboundUrl } from "../lib/ssrf.js";
import { parseUintHeader } from "../lib/streams.js";

const DEFAULT_COMPUTE_TIMEOUT_MS = 290_000;
const TEXT_DECODER = new TextDecoder();
const TEXT_ENCODER = new TextEncoder();

export interface ParsedComputeError {
  error: string | null;
  message: string;
  preview: string;
}

const COMPUTE_STATUS_CODES: Record<number, PortBridgeError["code"]> = {
  400: "invalid_input",
  401: "unavailable",
  403: "unavailable",
  404: "not_found",
  409: "cas_conflict",
  422: "invalid_input",
  503: "unavailable",
  504: "unavailable",
  507: "quota_exceeded",
};

/** Deterministically hashes `shardKey` into `compute-pool-0` .. `compute-pool-<poolSize-1>`. */
export function computePoolShardName(shardKey: string, poolSize: number): string {
  const boundedPool = Math.max(1, Math.floor(poolSize));
  let hash = 0x811c9dc5;
  for (const byte of TEXT_ENCODER.encode(shardKey)) {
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

      if (message !== null) return { error, message, preview };
    } catch {
      // Non-JSON or malformed error body.
    }
  }

  return { error: null, message: preview, preview };
}

/**
 * Maps an HTTP error response from a stateless compute endpoint into a
 * `PortBridgeError` for `prusik-wasm`. Internal `401`/`403` auth failures map
 * to `unavailable` rather than leaking operator secret misconfiguration.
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

  if (status === 413) {
    return new PortBridgeError("too_large", message, {
      limit: parseUintHeader(headers, "x-prusik-size-limit") ?? 0,
    });
  }

  return new PortBridgeError(COMPUTE_STATUS_CODES[status] ?? "internal", message);
}

/** Reads a compute response body to completion, mapping transport/timeout errors. */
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
  url.pathname = `${trimmedBase}${suffixPath.startsWith("/") ? suffixPath : `/${suffixPath}`}`;

  return url.toString();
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

    const signal = AbortSignal.timeout(DEFAULT_COMPUTE_TIMEOUT_MS);
    const context =
      externalUrl !== null ? "compute offload request" : "Cloudflare Container compute call";

    try {
      if (externalUrl !== null) {
        const targetUrl = joinBaseUrlPath(externalUrl, endpointPath, isLoopbackFetchAllowed(env));
        return await fetch(targetUrl, { method: "POST", headers, body, redirect: "manual", signal });
      }

      const stub = containerNamespace!.getByName(
        computePoolShardName(shardKey, resolveComputePoolSize(env)),
      );

      return await stub.fetch(
        new Request(`http://container${endpointPath}`, { method: "POST", headers, body, signal }),
      );
    } catch (err) {
      throw mapFetchTransportError(err, context);
    }
  } catch (err) {
    if (body instanceof ReadableStream) await body.cancel().catch(() => {});
    throw err;
  }
}

/** `HostBridge.computeRpc(endpointPath, shardKey, payloadJson)` transport. */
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
