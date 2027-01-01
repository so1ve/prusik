import { assertAllowedOutboundUrl as wasmAssertAllowedOutboundUrl } from "../runtime/wasm.js";
import { PortBridgeError, mapFetchTransportError } from "./errors.js";
import { readBoundedBody } from "./streams.js";

export const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
export const MAX_WORKER_RESPONSE_BYTES = 64 * 1024 * 1024;
const DEFAULT_FETCH_TIMEOUT_MS = 30_000;

export function resolveMaxResponseBytes(requested?: number | null): number {
  if (typeof requested !== "number" || !Number.isFinite(requested) || requested < 0) {
    return DEFAULT_MAX_RESPONSE_BYTES;
  }

  return Math.min(MAX_WORKER_RESPONSE_BYTES, Math.floor(requested));
}

interface SsrfGuardOptions {
  /** Allow literal loopback addresses (`127.0.0.0/8`, `::1`, `localhost`) in local dev/test. */
  allowLoopback?: boolean;
}

interface GuardedFetchOptions extends SsrfGuardOptions {
  maxResponseBytes?: number;
  timeoutMs?: number;
}

interface OutboundHttpRequest {
  method: string;
  url: string;
  headers: [string, string][];
  body?: Uint8Array;
}

interface OutboundHttpResponse {
  status: number;
  headers: [string, string][];
  body: Uint8Array;
}

export function assertAllowedOutboundUrl(rawUrl: string, opts: SsrfGuardOptions = {}): URL {
  try {
    wasmAssertAllowedOutboundUrl(rawUrl, opts.allowLoopback === true);
  } catch (err) {
    if (err instanceof Error && "portErrorJson" in err && typeof err.portErrorJson === "string") {
      const dto = JSON.parse(err.portErrorJson) as {
        code: "blocked_host" | "invalid_input";
        message: string;
      };

      throw dto.code === "blocked_host"
        ? new PortBridgeError("blocked_host", `blocked non-public host: ${dto.message}`)
        : new PortBridgeError(dto.code, dto.message);
    }

    throw err;
  }

  return new URL(rawUrl);
}

export async function guardedHttpFetch(
  req: OutboundHttpRequest,
  opts: GuardedFetchOptions = {},
): Promise<OutboundHttpResponse> {
  const url = assertAllowedOutboundUrl(req.url, opts);
  const maxBytes = resolveMaxResponseBytes(opts.maxResponseBytes);
  const upperMethod = req.method.toUpperCase();
  const hasBody =
    req.body !== undefined &&
    req.body.byteLength > 0 &&
    upperMethod !== "GET" &&
    upperMethod !== "HEAD";

  try {
    const resp = await fetch(url.toString(), {
      method: upperMethod,
      headers: new Headers(req.headers),
      body: hasBody ? req.body : undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS),
    });
    const body = await readBoundedBody(resp.headers, resp.body, maxBytes);

    return { status: resp.status, headers: [...resp.headers], body };
  } catch (err) {
    throw mapFetchTransportError(err, "outbound HTTP request");
  }
}
