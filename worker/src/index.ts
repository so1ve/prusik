import {
  DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
  buildKnotConfigJson,
  isComputeOffloadEnabled,
  requireSigningKeyHex,
  resolveComputeOffloadThresholdBytes,
} from "./config.js";
import { ComputeContainer } from "./do/compute-container.js";
import { FirehoseDO } from "./do/firehose.js";
import { RegistryDO } from "./do/registry.js";
import { RepoDO } from "./do/repo/index.js";
import { PortBridgeError } from "./lib/errors.js";
import {
  createGitPackSidebandTransform,
  parseContentLength,
  readBoundedBody,
  readBoundedOrSpillStream,
  type GitPackStreamSpec,
} from "./lib/streams.js";
import { createHostBridge, type HostBridge } from "./runtime/bridge.js";
import {
  buildWasmResponse,
  buildWasmResponseHeaders,
  handleComputeStreamResponse,
  handleStreamingReceivePack,
  isNullBodyStatus,
  jsonError,
  type WasmHttpRequest,
} from "./runtime/http-streaming.js";
import { handleNotifyQueue, type NotifyQueueMessage } from "./runtime/queue.js";
import { handleHttp, parseFirehoseCursor, type WasmHttpResponse } from "./runtime/wasm.js";

export { ComputeContainer, FirehoseDO, RegistryDO, RepoDO };

interface R2StreamSpec {
  key: string;
  offset?: number;
  length?: number;
}

interface RouteBodyPolicy {
  limitBytes: number;
  isReceivePack: boolean;
}

type ResolvedRequestBody =
  | { kind: "body"; bytes: Uint8Array }
  | { kind: "response"; response: Response };

export const MAX_DEFAULT_BODY_BYTES = 4 * 1024 * 1024;
export const MAX_LARGE_BODY_BYTES = 64 * 1024 * 1024;
const EDGE_CACHE_MAX_STREAM_BYTES = 16 * 1024 * 1024;

export function isPublicCacheableCacheControl(headerValue: string | null): boolean {
  if (!headerValue) {
    return false;
  }
  const directives = headerValue
    .toLowerCase()
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t.length > 0);

  let isPublic = false;
  let hasPositiveMaxAgeOrImmutable = false;

  for (const directive of directives) {
    const eqIdx = directive.indexOf("=");
    const name = eqIdx === -1 ? directive : directive.slice(0, eqIdx).trim();
    const rawValue = eqIdx === -1 ? null : directive.slice(eqIdx + 1).trim();

    if (name === "private" || name === "no-store" || name === "no-cache") {
      return false;
    }
    if (name === "public") {
      isPublic = true;
    } else if (name === "immutable") {
      hasPositiveMaxAgeOrImmutable = true;
    } else if (name === "max-age" && rawValue !== null) {
      const unquoted =
        rawValue.length >= 2 && rawValue.startsWith('"') && rawValue.endsWith('"')
          ? rawValue.slice(1, -1)
          : rawValue;
      if (/^\d+$/.test(unquoted) && Number(unquoted) > 0) {
        hasPositiveMaxAgeOrImmutable = true;
      }
    }
  }

  return isPublic && hasPositiveMaxAgeOrImmutable;
}

function edgeCacheOrNull(): Cache | null {
  return typeof caches !== "undefined" ? caches.default : null;
}

function decodePathSegments(pathname: string): string[] | null {
  const rawSegs = pathname.replace(/^\/+/, "").split("/");
  try {
    return rawSegs.map((seg) => decodeURIComponent(seg));
  } catch {
    return null;
  }
}

/**
 * Pre-WASM single-pass route classifier executed in the Worker shell before
 * reading `request.body` so large or chunked `git-receive-pack` uploads can
 * stream directly to compute offload without buffering in JS/WASM memory:
 * - 64 MiB for `git-receive-pack`, `git-upload-pack`, LFS object `PUT`,
 *   `com.atproto.repo.uploadBlob`, and `org.tangled.temp.server.uploadBlob`
 * - 4 MiB for all ordinary XRPC/JSON routes.
 */
export function classifyRequestBodyRoute(method: string, pathname: string): RouteBodyPolicy {
  const upper = method.toUpperCase();
  if (
    upper === "POST" &&
    (pathname === "/xrpc/com.atproto.repo.uploadBlob" ||
      pathname === "/xrpc/org.tangled.temp.server.uploadBlob")
  ) {
    return { limitBytes: MAX_LARGE_BODY_BYTES, isReceivePack: false };
  }

  const segs = decodePathSegments(pathname);
  if (!segs) {
    return { limitBytes: MAX_DEFAULT_BODY_BYTES, isReceivePack: false };
  }

  if (upper === "POST" && (segs.length === 2 || segs.length === 3)) {
    const hasRepoPrefix = segs.slice(0, -1).every(Boolean);
    const action = segs.at(-1);
    if (hasRepoPrefix && action === "git-receive-pack") {
      return { limitBytes: MAX_LARGE_BODY_BYTES, isReceivePack: true };
    }
    if (hasRepoPrefix && action === "git-upload-pack") {
      return { limitBytes: MAX_LARGE_BODY_BYTES, isReceivePack: false };
    }
  }

  if (upper === "PUT" && (segs.length === 5 || segs.length === 6)) {
    const repoSegCount = segs.length - 4;
    if (
      segs.slice(0, repoSegCount).every(Boolean) &&
      segs[repoSegCount] === "info" &&
      segs[repoSegCount + 1] === "lfs" &&
      segs[repoSegCount + 2] === "objects" &&
      Boolean(segs[repoSegCount + 3])
    ) {
      return { limitBytes: MAX_LARGE_BODY_BYTES, isReceivePack: false };
    }
  }

  return { limitBytes: MAX_DEFAULT_BODY_BYTES, isReceivePack: false };
}

// ATProto Firehose WebSocket endpoint: validate cursor via WASM and forward
// WebSocket upgrade directly to global FirehoseDO (WebSocket Hibernation).
async function handleSubscribeRepos(request: Request, url: URL, env: Env): Promise<Response> {
  const hasAuth = request.headers.has("Authorization");
  try {
    parseFirehoseCursor(url.searchParams.get("cursor"));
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

async function resolveRequestBody(
  request: Request,
  method: string,
  pathname: string,
  env: Env,
  wasmReq: WasmHttpRequest,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
  hasAuth: boolean,
): Promise<ResolvedRequestBody> {
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return { kind: "body", bytes: new Uint8Array(0) };
  }

  const { limitBytes, isReceivePack } = classifyRequestBodyRoute(method, pathname);
  if (isReceivePack && isComputeOffloadEnabled(env)) {
    const receivePackBufferLimitBytes = Math.min(
      DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
      resolveComputeOffloadThresholdBytes(env),
    );
    const contentEncoding = request.headers.get("Content-Encoding");
    const declaredLen = parseContentLength(request.headers);
    if (
      contentEncoding?.trim().toLowerCase() === "gzip" ||
      (declaredLen !== null && declaredLen > receivePackBufferLimitBytes)
    ) {
      return {
        kind: "response",
        response: await handleStreamingReceivePack(
          env,
          wasmReq,
          request.body,
          contentEncoding,
          configJson,
          signingKeyHex,
          bridge,
          hasAuth,
        ),
      };
    }

    const bodyResult = await readBoundedOrSpillStream(request.body, receivePackBufferLimitBytes);
    if (bodyResult.kind === "spilled") {
      return {
        kind: "response",
        response: await handleStreamingReceivePack(
          env,
          wasmReq,
          bodyResult.stream,
          contentEncoding,
          configJson,
          signingKeyHex,
          bridge,
          hasAuth,
        ),
      };
    }
    return { kind: "body", bytes: bodyResult.bytes };
  }

  try {
    return {
      kind: "body",
      bytes: await readBoundedBody(request.headers, request.body, limitBytes),
    };
  } catch (err) {
    if (err instanceof PortBridgeError && err.code === "too_large") {
      return {
        kind: "response",
        response: jsonError(
          413,
          "RequestTooLarge",
          `request body exceeds limit of ${limitBytes} bytes`,
          hasAuth,
        ),
      };
    }
    throw err;
  }
}

async function materializeWasmResponse(
  env: Env,
  outcome: WasmHttpResponse,
  method: string,
  hasAuth: boolean,
): Promise<Response> {
  if (outcome.computeStreamJson) {
    return handleComputeStreamResponse(env, outcome, method, hasAuth);
  }
  if (outcome.gitPackStreamJson && method !== "HEAD" && !isNullBodyStatus(outcome.status)) {
    const respHeaders = buildWasmResponseHeaders(outcome.headersJson);
    const spec = JSON.parse(outcome.gitPackStreamJson) as GitPackStreamSpec;
    const obj = await env.OBJECTS.get(spec.key);
    if (!obj) {
      return jsonError(404, "NotFound", `object not found: ${spec.key}`, hasAuth);
    }
    return new Response(obj.body.pipeThrough(createGitPackSidebandTransform(spec)), {
      status: outcome.status,
      headers: respHeaders,
    });
  }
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
    return new Response(obj.body, {
      status: outcome.status,
      headers: respHeaders,
    });
  }
  return buildWasmResponse(outcome, method === "HEAD");
}

function maybeCacheResponse(
  cache: Cache | null,
  cacheKey: Request | null,
  response: Response,
  outcome: WasmHttpResponse,
  pathname: string,
  ctx: ExecutionContext,
): void {
  const isStreamingPassthrough = Boolean(outcome.computeStreamJson || outcome.r2StreamJson);
  const contentLength = parseContentLength(response.headers);
  const withinCacheStreamLimit =
    !isStreamingPassthrough ||
    (contentLength !== null && contentLength <= EDGE_CACHE_MAX_STREAM_BYTES);

  if (
    cache &&
    cacheKey &&
    response.status === 200 &&
    withinCacheStreamLimit &&
    isPublicCacheableCacheControl(response.headers.get("Cache-Control"))
  ) {
    ctx.waitUntil(
      cache.put(cacheKey, response.clone()).catch((err) => {
        console.error(
          JSON.stringify({
            event: "edge_cache_put_failed",
            path: pathname,
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      }),
    );
  }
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
  const cache = edgeCacheOrNull();
  const cacheEligible = method === "GET" && !hasAuth && !request.headers.has("Range");
  const cacheKey = cacheEligible ? new Request(request.url, { method: "GET" }) : null;

  if (
    cache &&
    cacheKey &&
    !request.headers.has("If-None-Match") &&
    !request.headers.has("If-Match")
  ) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      return cached;
    }
  }

  const configJson = buildKnotConfigJson(env);
  const signingKeyHex = requireSigningKeyHex(env);
  const bridge = createHostBridge(env);
  const wasmReq: WasmHttpRequest = {
    method,
    path: url.pathname,
    query: url.search.length > 1 ? url.search.slice(1) : null,
    headers: [...request.headers],
  };

  const resolved = await resolveRequestBody(
    request,
    method,
    url.pathname,
    env,
    wasmReq,
    configJson,
    signingKeyHex,
    bridge,
    hasAuth,
  );
  if (resolved.kind === "response") {
    return resolved.response;
  }

  const outcome = await handleHttp(
    JSON.stringify(wasmReq),
    resolved.bytes,
    configJson,
    signingKeyHex,
    bridge,
  );
  const response = await materializeWasmResponse(env, outcome, method, hasAuth);
  maybeCacheResponse(cache, cacheKey, response, outcome, url.pathname, ctx);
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
    batch: MessageBatch<NotifyQueueMessage>,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    return handleNotifyQueue(batch, env, ctx);
  },
} satisfies ExportedHandler<Env, NotifyQueueMessage>;
