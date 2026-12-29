import {
  buildKnotConfig,
  isComputeOffloadEnabled,
  requireSigningKeyHex,
} from "./config.js";
import { ComputeContainer } from "./do/compute-container.js";
import { FirehoseDO } from "./do/firehose.js";
import { RegistryDO } from "./do/registry.js";
import { RepoDO } from "./do/repo/index.js";
import { PortBridgeError } from "./lib/errors.js";
import {
  parseContentLength,
  readBoundedBody,
  readBoundedOrSpillStream,
} from "./lib/streams.js";
import { createHostBridge, type HostBridge } from "./runtime/bridge.js";
import { dispatchStreamingReceivePack, extractComputeErrorDetails } from "./runtime/offload.js";
import { handleNotifyQueue, type SpaceNotifyQueueMessage } from "./runtime/queue.js";
import {
  parse_firehose_cursor,
  wasmCommitStreamingReceivePack,
  wasmHandleHttp,
  wasmPrepareStreamingReceivePack,
  type WasmHttpResponse,
} from "./runtime/wasm.js";

export { ComputeContainer, FirehoseDO, RegistryDO, RepoDO };

interface WasmHttpRequest {
  method: string;
  path: string;
  query: string | null;
  headers: [string, string][];
}

interface R2StreamSpec {
  key: string;
  offset?: number;
  length?: number;
}

export const MAX_DEFAULT_BODY_BYTES = 4 * 1024 * 1024;
export const MAX_LARGE_BODY_BYTES = 64 * 1024 * 1024;

function isPublicImmutableCacheControl(headerValue: string | null): boolean {
  if (!headerValue) {
    return false;
  }
  const tokens = headerValue
    .toLowerCase()
    .split(",")
    .map((t) => t.trim());
  const isPublic = tokens.includes("public");
  const isImmutable = tokens.includes("immutable");
  const isPrivateOrNoStore = tokens.includes("private") || tokens.includes("no-store");
  return isPublic && isImmutable && !isPrivateOrNoStore;
}

function isNullBodyStatus(status: number): boolean {
  return status === 101 || status === 204 || status === 205 || status === 304;
}

function edgeCacheOrNull(): Cache | null {
  return typeof caches !== "undefined" ? caches.default : null;
}

function jsonError(status: number, error: string, message: string, hasAuth: boolean): Response {
  const headers = new Headers({ "Access-Control-Allow-Origin": "*" });
  if (hasAuth) {
    headers.set("Cache-Control", "no-store");
  }
  return Response.json({ error, message }, { status, headers });
}

function decodePathSegments(pathname: string): string[] | null {
  const rawSegs = pathname.replace(/^\/+/, "").split("/");
  try {
    return rawSegs.map((seg) => decodeURIComponent(seg));
  } catch {
    return null;
  }
}

export function isReceivePackRoute(pathname: string): boolean {
  const segs = decodePathSegments(pathname);
  if (!segs || (segs.length !== 2 && segs.length !== 3)) {
    return false;
  }
  return (
    (segs.length === 2 && Boolean(segs[0]) && segs[1] === "git-receive-pack") ||
    (segs.length === 3 && Boolean(segs[0]) && Boolean(segs[1]) && segs[2] === "git-receive-pack")
  );
}

/**
 * Returns the pre-route Worker body cap for `(method, pathname)`:
 * - 64 MiB for `git-receive-pack`, `git-upload-pack`, LFS object `PUT`,
 *   `com.atproto.repo.uploadBlob`, and `org.tangled.temp.server.uploadBlob`
 * - 4 MiB for all ordinary XRPC/JSON routes.
 */
export function requestBodyLimitBytes(method: string, pathname: string): number {
  const upper = method.toUpperCase();
  if (
    upper === "POST" &&
    (pathname === "/xrpc/com.atproto.repo.uploadBlob" ||
      pathname === "/xrpc/org.tangled.temp.server.uploadBlob")
  ) {
    return MAX_LARGE_BODY_BYTES;
  }

  const segs = decodePathSegments(pathname);
  if (!segs) {
    return MAX_DEFAULT_BODY_BYTES;
  }

  if (upper === "POST") {
    const last = segs.at(-1);
    if (
      (segs.length === 2 &&
        Boolean(segs[0]) &&
        (last === "git-receive-pack" || last === "git-upload-pack")) ||
      (segs.length === 3 &&
        Boolean(segs[0]) &&
        Boolean(segs[1]) &&
        (last === "git-receive-pack" || last === "git-upload-pack"))
    ) {
      return MAX_LARGE_BODY_BYTES;
    }
  }

  if (upper === "PUT") {
    if (
      (segs.length === 5 &&
        Boolean(segs[0]) &&
        segs[1] === "info" &&
        segs[2] === "lfs" &&
        segs[3] === "objects" &&
        Boolean(segs[4])) ||
      (segs.length === 6 &&
        Boolean(segs[0]) &&
        Boolean(segs[1]) &&
        segs[2] === "info" &&
        segs[3] === "lfs" &&
        segs[4] === "objects" &&
        Boolean(segs[5]))
    ) {
      return MAX_LARGE_BODY_BYTES;
    }
  }

  return MAX_DEFAULT_BODY_BYTES;
}

function buildWasmResponseHeaders(headersJson: string): Headers {
  const respHeaders = new Headers();
  const headerPairs = JSON.parse(headersJson) as [string, string][];
  for (const [name, value] of headerPairs) {
    respHeaders.append(name, value);
  }
  return respHeaders;
}

function buildWasmResponse(outcome: WasmHttpResponse, omitBody = false): Response {
  const respHeaders = buildWasmResponseHeaders(outcome.headersJson);
  const body =
    omitBody || isNullBodyStatus(outcome.status) || outcome.body.byteLength === 0
      ? null
      : outcome.body;
  return new Response(body, {
    status: outcome.status,
    headers: respHeaders,
  });
}

async function handleStreamingReceivePack(
  env: Env,
  wasmReq: WasmHttpRequest,
  bodyStream: ReadableStream<Uint8Array> | null,
  contentEncoding: string | null,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
  hasAuth: boolean,
): Promise<Response> {
  const reqJson = JSON.stringify(wasmReq);

  // 1. Authenticate & check push ACLs via WASM FIRST (zero container wakeup
  //    or R2 writes on 401/403/404/405).
  const prepared = await wasmPrepareStreamingReceivePack(
    reqJson,
    configJson,
    signingKeyHex,
    bridge,
  );
  if (!prepared.ok) {
    await bodyStream?.cancel().catch(() => {});
    return buildWasmResponse(prepared.response);
  }

  const { plan } = prepared;
  try {
    // 2. Stream packfile body directly to stateless `/_internal/compute/receive-pack`.
    let computeResp: Response;
    try {
      computeResp = await dispatchStreamingReceivePack(env, plan, bodyStream, contentEncoding);
    } catch (err) {
      if (err instanceof PortBridgeError) {
        if (err.code === "timeout") {
          return jsonError(504, "UpstreamUnavailable", err.message, hasAuth);
        }
        if (err.code === "unavailable" || err.code === "unauthorized" || err.code === "unsupported") {
          return jsonError(503, "UpstreamUnavailable", err.message, hasAuth);
        }
        return jsonError(502, "UpstreamFailure", err.message, hasAuth);
      }
      throw err;
    }

    if (!computeResp.ok) {
      const errBytes = new Uint8Array(await computeResp.arrayBuffer());
      const { message: upstreamMessage } = extractComputeErrorDetails(computeResp.status, errBytes);
      if (computeResp.status === 413) {
        return jsonError(
          413,
          "RequestTooLarge",
          upstreamMessage || "receive-pack body exceeds limit",
          hasAuth,
        );
      }
      if (computeResp.status === 507) {
        return jsonError(
          507,
          "QuotaExceeded",
          upstreamMessage || "storage quota exceeded",
          hasAuth,
        );
      }
      if (computeResp.status === 400 || computeResp.status === 422) {
        return jsonError(
          400,
          "InvalidRequest",
          upstreamMessage || "invalid receive-pack request",
          hasAuth,
        );
      }
      if (computeResp.status === 503 || computeResp.status === 504) {
        return jsonError(
          503,
          "UpstreamUnavailable",
          upstreamMessage || "compute offload unavailable",
          hasAuth,
        );
      }
      return jsonError(
        502,
        "UpstreamFailure",
        upstreamMessage || `compute offload failed with HTTP ${computeResp.status}`,
        hasAuth,
      );
    }

    const offloadedJson = await computeResp.text();

    // 3. Re-verify ACLs/quota and atomically commit refs/pack/objects/commits +
    //    ATProto pushEvent/Firehose into authoritative RepoDO.
    const commitOutcome = await wasmCommitStreamingReceivePack(
      reqJson,
      offloadedJson,
      configJson,
      signingKeyHex,
      bridge,
    );
    return buildWasmResponse(commitOutcome);
  } finally {
    // Always best-effort delete the staged R2 snapshot regardless of outcome.
    await env.OBJECTS.delete(plan.snapshot_key).catch((err) => {
      console.error(
        JSON.stringify({
          event: "streaming_receive_pack_snapshot_cleanup_failed",
          repo: plan.repo_did,
          snapshot_key: plan.snapshot_key,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    });
  }
}

// ATProto Firehose WebSocket endpoint: validate cursor via WASM and forward
// WebSocket upgrade directly to global FirehoseDO (WebSocket Hibernation).
async function handleSubscribeRepos(
  request: Request,
  url: URL,
  env: Env,
): Promise<Response> {
  const hasAuth = request.headers.has("Authorization");
  try {
    parse_firehose_cursor(url.searchParams.get("cursor"));
  } catch (err) {
    return jsonError(
      400,
      "InvalidRequest",
      err instanceof Error ? err.message : "cursor must be a non-negative integer",
      hasAuth,
    );
  }

  const upgrade = request.headers.get("Upgrade");
  if (!upgrade || upgrade.toLowerCase() !== "websocket") {
    return jsonError(
      400,
      "InvalidRequest",
      "com.atproto.sync.subscribeRepos requires a WebSocket upgrade",
      hasAuth,
    );
  }

  return env.FIREHOSE_DO.getByName("global").fetch(request);
}

// All other HTTP routes delegate strictly to `prusik-wasm` (`prusik-core`).
async function handleRequest(
  request: Request,
  url: URL,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  const method = request.method.toUpperCase();

  if (method === "GET" && url.pathname === "/xrpc/com.atproto.sync.subscribeRepos") {
    return handleSubscribeRepos(request, url, env);
  }

  const hasAuth = request.headers.has("Authorization");
  const hasRange = request.headers.has("Range");
  const hasIfNoneMatch = request.headers.has("If-None-Match");

  const cache = edgeCacheOrNull();
  const cacheEligible = method === "GET" && !hasAuth && !hasRange;
  const cacheKey = cacheEligible ? new Request(request.url, { method: "GET" }) : null;

  if (cache && cacheKey && !hasIfNoneMatch) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      return cached;
    }
  }

  const reqHeaders: [string, string][] = [];
  request.headers.forEach((value, name) => {
    reqHeaders.push([name, value]);
  });

  const configJson = JSON.stringify(buildKnotConfig(env));
  const signingKeyHex = requireSigningKeyHex(env);
  const bridge = createHostBridge(env);

  const wasmReq: WasmHttpRequest = {
    method,
    path: url.pathname,
    query: url.search.length > 1 ? url.search.slice(1) : null,
    headers: reqHeaders,
  };

  let reqBody: Uint8Array;
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    reqBody = new Uint8Array(0);
  } else {
    const bodyLimitBytes = requestBodyLimitBytes(method, url.pathname);
    let buffered: Uint8Array | null = null;
    if (method === "POST" && isComputeOffloadEnabled(env) && isReceivePackRoute(url.pathname)) {
      const declaredLen = parseContentLength(request.headers);
      if (declaredLen !== null && declaredLen > MAX_LARGE_BODY_BYTES) {
        return handleStreamingReceivePack(
          env,
          wasmReq,
          request.body,
          request.headers.get("Content-Encoding"),
          configJson,
          signingKeyHex,
          bridge,
          hasAuth,
        );
      }
      if (declaredLen === null) {
        // Chunked Transfer-Encoding (used by real `git` for packs > 1 MiB):
        // stay on the normal WASM path for bodies within `MAX_LARGE_BODY_BYTES`
        // so small pushes never wake compute; spill seamlessly to streaming
        // compute if the body overflows `MAX_LARGE_BODY_BYTES`.
        const bodyResult = await readBoundedOrSpillStream(request.body, MAX_LARGE_BODY_BYTES);
        if (bodyResult.kind === "spilled") {
          return handleStreamingReceivePack(
            env,
            wasmReq,
            bodyResult.stream,
            request.headers.get("Content-Encoding"),
            configJson,
            signingKeyHex,
            bridge,
            hasAuth,
          );
        }
        buffered = bodyResult.bytes;
      }
    }

    if (buffered !== null) {
      reqBody = buffered;
    } else {
      try {
        reqBody = await readBoundedBody(request.headers, request.body, bodyLimitBytes);
      } catch (err) {
        if (err instanceof PortBridgeError && err.code === "too_large") {
          return jsonError(
            413,
            "RequestTooLarge",
            `request body exceeds limit of ${bodyLimitBytes} bytes`,
            hasAuth,
          );
        }
        throw err;
      }
    }
  }

  const outcome = await wasmHandleHttp(
    JSON.stringify(wasmReq),
    reqBody,
    configJson,
    signingKeyHex,
    bridge,
  );

  let response: Response;
  if (outcome.r2StreamJson && method !== "HEAD" && !isNullBodyStatus(outcome.status)) {
    const respHeaders = buildWasmResponseHeaders(outcome.headersJson);
    const spec = JSON.parse(outcome.r2StreamJson) as R2StreamSpec;
    const obj =
      spec.offset !== undefined && spec.length !== undefined
        ? await env.OBJECTS.get(spec.key, {
            range: { offset: spec.offset, length: spec.length },
          })
        : await env.OBJECTS.get(spec.key);
    if (!obj) {
      return jsonError(404, "NotFound", `object not found: ${spec.key}`, hasAuth);
    }
    response = new Response(obj.body, {
      status: outcome.status,
      headers: respHeaders,
    });
  } else {
    response = buildWasmResponse(outcome, method === "HEAD");
  }

  if (
    cache &&
    cacheKey &&
    response.status === 200 &&
    isPublicImmutableCacheControl(response.headers.get("Cache-Control"))
  ) {
    ctx.waitUntil(cache.put(cacheKey, response.clone()));
  }

  return response;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const startMs = Date.now();
    const url = new URL(request.url);
    const cfRay = request.headers.get("cf-ray");
    try {
      const response = await handleRequest(request, url, env, ctx);
      console.log(
        JSON.stringify({
          event: "http_request",
          method: request.method,
          path: url.pathname,
          status: response.status,
          duration_ms: Date.now() - startMs,
          cf_ray: cfRay,
        }),
      );
      return response;
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "http_request_error",
          method: request.method,
          path: url.pathname,
          duration_ms: Date.now() - startMs,
          cf_ray: cfRay,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
      return Response.json(
        { error: "InternalError", message: "internal server error" },
        {
          status: 500,
          headers: { "Access-Control-Allow-Origin": "*" },
        },
      );
    }
  },
  queue(
    batch: MessageBatch<SpaceNotifyQueueMessage>,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    return handleNotifyQueue(batch, env, ctx);
  },
} satisfies ExportedHandler<Env, SpaceNotifyQueueMessage>;
