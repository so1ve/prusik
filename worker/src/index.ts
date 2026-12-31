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
import { createHostBridge } from "./runtime/bridge.js";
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

type TransferRouteKind =
  | "info-refs"
  | "upload-pack"
  | "receive-pack"
  | "upload-archive"
  | "lfs-batch"
  | "lfs-verify"
  | "lfs-object";

type ResolvedRequestBody =
  | { kind: "body"; bytes: Uint8Array }
  | {
      kind: "stream-receive-pack";
      stream: ReadableStream<Uint8Array> | null;
      contentEncoding: string | null;
    }
  | { kind: "too-large"; limitBytes: number };

export const MAX_DEFAULT_BODY_BYTES = 4 * 1024 * 1024;
export const MAX_LARGE_BODY_BYTES = 64 * 1024 * 1024;
const EDGE_CACHE_MAX_STREAM_BYTES = 16 * 1024 * 1024;

export function isPublicCacheableCacheControl(headerValue: string | null): boolean {
  if (!headerValue) {
    return false;
  }

  let isPublic = false;
  let hasPositiveMaxAgeOrImmutable = false;

  for (const part of headerValue.toLowerCase().split(",")) {
    const directive = part.trim();
    if (!directive) continue;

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
      const match = /^"?(\d+)"?$/.exec(rawValue);
      if (match && Number(match[1]) > 0) {
        hasPositiveMaxAgeOrImmutable = true;
      }
    }
  }

  return isPublic && hasPositiveMaxAgeOrImmutable;
}

function decodePathSegments(pathname: string): string[] | null {
  try {
    return pathname
      .replace(/^\/+/, "")
      .split("/")
      .map((seg) => decodeURIComponent(seg));
  } catch {
    return null;
  }
}

function classifyTransferSuffix(suffix: readonly string[]): TransferRouteKind | null {
  if (suffix.length === 1) {
    if (suffix[0] === "git-upload-pack") return "upload-pack";
    if (suffix[0] === "git-receive-pack") return "receive-pack";
    if (suffix[0] === "git-upload-archive") return "upload-archive";
    return null;
  }
  if (suffix.length === 2 && suffix[0] === "info" && suffix[1] === "refs") {
    return "info-refs";
  }
  if (
    suffix.length === 4 &&
    suffix[0] === "info" &&
    suffix[1] === "lfs" &&
    suffix[2] === "objects" &&
    Boolean(suffix[3])
  ) {
    if (suffix[3] === "batch") return "lfs-batch";
    if (suffix[3] === "verify") return "lfs-verify";
    return "lfs-object";
  }
  return null;
}

/**
 * Mirrors `crates/prusik-core/src/transport/transfer/mod.rs::parse_git_lfs_route`
 * for both `/{did}/...` and `/{owner}/{name}/...` transfer paths.
 */
function parseTransferRouteKind(pathname: string): TransferRouteKind | null {
  const segs = decodePathSegments(pathname);
  if (!segs) return null;

  if (segs.length >= 2 && Boolean(segs[0])) {
    const kind = classifyTransferSuffix(segs.slice(1));
    if (kind) return kind;
  }
  if (segs.length >= 3 && Boolean(segs[0]) && Boolean(segs[1])) {
    return classifyTransferSuffix(segs.slice(2));
  }
  return null;
}

export function isGitOrLfsTransferPath(pathname: string): boolean {
  return parseTransferRouteKind(pathname) !== null;
}

/**
 * Returns `true` for routes owned strictly by the Rust/WASM knot backend
 * (XRPC, ATProto discovery, internal SSH gateway, invite redirects, Git Smart
 * HTTP, and Git LFS).
 */
export function isBackendRoute(pathname: string): boolean {
  if (
    pathname.startsWith("/_internal/") ||
    pathname === "/xrpc" ||
    pathname.startsWith("/xrpc/") ||
    pathname.startsWith("/.well-known/")
  ) {
    return true;
  }
  if (pathname.startsWith("/invite/")) {
    const code = pathname.slice("/invite/".length);
    if (code.length > 0 && !code.includes("/")) {
      return true;
    }
  }
  return isGitOrLfsTransferPath(pathname);
}

/**
 * Returns `true` when the client explicitly accepts HTML (`text/html` or
 * `application/xhtml+xml` with non-zero quality), distinguishing interactive
 * browsers from `curl` (`Accept: *\/\*`), Git, and XRPC clients.
 */
export function acceptsHtml(request: Request): boolean {
  const accept = request.headers.get("Accept");
  if (!accept) {
    return false;
  }
  return accept
    .toLowerCase()
    .split(",")
    .some((part) => {
      const [rawType, ...params] = part.trim().split(";");
      const mediaType = rawType?.trim();
      if (mediaType !== "text/html" && mediaType !== "application/xhtml+xml") {
        return false;
      }
      for (const param of params) {
        const [k, v] = param.split("=").map((s) => s.trim());
        if (k === "q" && Number(v) === 0) {
          return false;
        }
      }
      return true;
    });
}

function withVaryAccept(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.append("Vary", "Accept");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function tryServeFrontend(
  request: Request,
  url: URL,
  env: Env,
): Promise<Response | null> {
  const assets = (env as Partial<Env>).ASSETS;
  if (!assets) {
    return null;
  }

  const method = request.method.toUpperCase();
  if ((method !== "GET" && method !== "HEAD") || isBackendRoute(url.pathname)) {
    return null;
  }

  // Exact static assets (e.g. /_app/*, /_icons/*, /favicon.*) before SPA fallback.
  if (url.pathname !== "/") {
    const assetResp = await assets.fetch(request);
    if (assetResp.status !== 404) {
      return assetResp;
    }
  }

  // Non-HTML requests (e.g. `curl /`) fall through to Rust/WASM.
  if (!acceptsHtml(request)) {
    return null;
  }

  const indexResp = await assets.fetch(
    new Request(new URL("/index.html", url), { method, headers: request.headers }),
  );
  if (indexResp.status === 404) {
    return null;
  }

  return url.pathname === "/" ? withVaryAccept(indexResp) : indexResp;
}

/**
 * Pre-WASM single-pass route classifier executed in the Worker shell before
 * reading `request.body` so large or chunked `git-receive-pack` uploads can
 * stream directly to compute offload without buffering in JS/WASM memory.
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

  const transfer = parseTransferRouteKind(pathname);
  if (upper === "POST" && transfer === "receive-pack") {
    return { limitBytes: MAX_LARGE_BODY_BYTES, isReceivePack: true };
  }
  if (
    (upper === "POST" && transfer === "upload-pack") ||
    (upper === "PUT" && transfer === "lfs-object")
  ) {
    return { limitBytes: MAX_LARGE_BODY_BYTES, isReceivePack: false };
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
): Promise<ResolvedRequestBody> {
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return { kind: "body", bytes: new Uint8Array(0) };
  }

  const { limitBytes, isReceivePack } = classifyRequestBodyRoute(method, pathname);
  if (isReceivePack && isComputeOffloadEnabled(env)) {
    const bufferLimit = Math.min(
      DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
      resolveComputeOffloadThresholdBytes(env),
    );
    const contentEncoding = request.headers.get("Content-Encoding");
    const declaredLen = parseContentLength(request.headers);
    if (
      contentEncoding?.trim().toLowerCase() === "gzip" ||
      (declaredLen !== null && declaredLen > bufferLimit)
    ) {
      return { kind: "stream-receive-pack", stream: request.body, contentEncoding };
    }

    const bodyResult = await readBoundedOrSpillStream(request.body, bufferLimit);
    if (bodyResult.kind === "spilled") {
      return { kind: "stream-receive-pack", stream: bodyResult.stream, contentEncoding };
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
      return { kind: "too-large", limitBytes };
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

  if (
    method !== "HEAD" &&
    !isNullBodyStatus(outcome.status) &&
    (outcome.gitPackStreamJson || outcome.r2StreamJson)
  ) {
    const headers = buildWasmResponseHeaders(outcome.headersJson);
    if (outcome.gitPackStreamJson) {
      const spec = JSON.parse(outcome.gitPackStreamJson) as GitPackStreamSpec;
      const obj = await env.OBJECTS.get(spec.key);
      if (!obj) {
        return jsonError(404, "NotFound", `object not found: ${spec.key}`, hasAuth);
      }
      return new Response(obj.body.pipeThrough(createGitPackSidebandTransform(spec)), {
        status: outcome.status,
        headers,
      });
    }

    const spec = JSON.parse(outcome.r2StreamJson!) as R2StreamSpec;
    const obj =
      spec.offset !== undefined && spec.length !== undefined
        ? await env.OBJECTS.get(spec.key, {
            range: { offset: spec.offset, length: spec.length },
          })
        : await env.OBJECTS.get(spec.key);
    if (!obj) {
      return jsonError(404, "NotFound", `object not found: ${spec.key}`, hasAuth);
    }
    return new Response(obj.body, { status: outcome.status, headers });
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
  if (!cache || !cacheKey || response.status !== 200) {
    return;
  }
  const isStreamingPassthrough = Boolean(outcome.computeStreamJson || outcome.r2StreamJson);
  const contentLength = parseContentLength(response.headers);
  if (
    isStreamingPassthrough &&
    (contentLength === null || contentLength > EDGE_CACHE_MAX_STREAM_BYTES)
  ) {
    return;
  }
  if (!isPublicCacheableCacheControl(response.headers.get("Cache-Control"))) {
    return;
  }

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

// All other HTTP routes delegate strictly to `prusik-wasm` (`prusik-core`).
async function handleRequest(
  request: Request,
  url: URL,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  const frontendResp = await tryServeFrontend(request, url, env);
  if (frontendResp) {
    return frontendResp;
  }

  const method = request.method.toUpperCase();
  if (method === "GET" && url.pathname === "/xrpc/com.atproto.sync.subscribeRepos") {
    return handleSubscribeRepos(request, url, env);
  }

  const hasAuth = request.headers.has("Authorization");
  const cache = typeof caches !== "undefined" ? caches.default : null;
  const cacheKey =
    cache && method === "GET" && !hasAuth && !request.headers.has("Range")
      ? new Request(request.url, { method: "GET" })
      : null;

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

  const resolved = await resolveRequestBody(request, method, url.pathname, env);
  if (resolved.kind === "too-large") {
    return jsonError(
      413,
      "RequestTooLarge",
      `request body exceeds limit of ${resolved.limitBytes} bytes`,
      hasAuth,
    );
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

  if (resolved.kind === "stream-receive-pack") {
    return handleStreamingReceivePack(
      env,
      wasmReq,
      resolved.stream,
      resolved.contentEncoding,
      configJson,
      signingKeyHex,
      bridge,
      hasAuth,
    );
  }

  const outcome = await handleHttp(
    JSON.stringify(wasmReq),
    resolved.bytes,
    configJson,
    signingKeyHex,
    bridge,
  );
  let response = await materializeWasmResponse(env, outcome, method, hasAuth);
  if (
    url.pathname === "/" &&
    (method === "GET" || method === "HEAD") &&
    (env as Partial<Env>).ASSETS
  ) {
    response = withVaryAccept(response);
  }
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
      return jsonError(
        500,
        "InternalError",
        "internal server error",
        request.headers.has("Authorization"),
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
