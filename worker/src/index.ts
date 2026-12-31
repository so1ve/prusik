import {
  DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
  buildKnotConfig,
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
  computeErrorToHttp,
  dispatchComputeStream,
  dispatchStreamingReceivePack,
  mapComputeHttpStatus,
  readComputeBody,
  type ComputeStreamSpecDto,
} from "./runtime/offload.js";
import { handleNotifyQueue, type NotifyQueueMessage } from "./runtime/queue.js";
import {
  commitStreamingReceivePack,
  handleHttp,
  parseFirehoseCursor,
  prepareStreamingReceivePack,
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

interface RouteBodyPolicy {
  limitBytes: number;
  isReceivePack: boolean;
}

export const MAX_DEFAULT_BODY_BYTES = 4 * 1024 * 1024;
export const MAX_LARGE_BODY_BYTES = 64 * 1024 * 1024;
const EDGE_CACHE_MAX_STREAM_BYTES = 16 * 1024 * 1024;
const TEXT_DECODER = new TextDecoder();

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

function buildWasmResponseHeaders(headersJson: string): Headers {
  return new Headers(JSON.parse(headersJson) as [string, string][]);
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

const COMPUTE_STREAM_PASSTHROUGH_HEADERS = [
  "content-type",
  "etag",
  "last-modified",
  "content-disposition",
  "content-range",
  "accept-ranges",
  "content-length",
  "link",
  "cache-control",
] as const;

function mergeComputeStreamHeaders(outerHeadersJson: string, computeHeaders: Headers): Headers {
  const merged = buildWasmResponseHeaders(outerHeadersJson);
  const outerCacheControl = merged.get("cache-control")?.toLowerCase() ?? "";
  const preserveNoStore = outerCacheControl.includes("no-store");
  const hasOuterDisposition = merged.has("content-disposition");

  for (const name of COMPUTE_STREAM_PASSTHROUGH_HEADERS) {
    const value = computeHeaders.get(name);
    if (value === null) {
      continue;
    }
    if (name === "cache-control" && preserveNoStore) {
      continue;
    }
    if (name === "content-disposition" && hasOuterDisposition) {
      continue;
    }
    merged.set(name, value);
  }
  return merged;
}

async function handleComputeStreamResponse(
  env: Env,
  outcome: WasmHttpResponse,
  method: string,
  hasAuth: boolean,
): Promise<Response> {
  const spec = JSON.parse(outcome.computeStreamJson!) as ComputeStreamSpecDto;
  try {
    let computeResp: Response;
    try {
      computeResp = await dispatchComputeStream(env, spec);
      if (
        !computeResp.ok &&
        computeResp.status !== 304 &&
        computeResp.status !== 412 &&
        computeResp.status !== 416
      ) {
        throw mapComputeHttpStatus(
          computeResp.status,
          await readComputeBody(computeResp),
          computeResp.headers,
        );
      }
    } catch (err) {
      if (err instanceof PortBridgeError) {
        const mapped = computeErrorToHttp(err);
        return jsonError(mapped.status, mapped.error, mapped.message, hasAuth);
      }
      throw err;
    }

    const mergedHeaders = mergeComputeStreamHeaders(outcome.headersJson, computeResp.headers);
    const omitBody =
      method === "HEAD" || isNullBodyStatus(computeResp.status) || computeResp.status === 412;
    if (omitBody) {
      await computeResp.body?.cancel().catch(() => {});
    }
    return new Response(omitBody ? null : computeResp.body, {
      status: computeResp.status,
      headers: mergedHeaders,
    });
  } finally {
    await env.OBJECTS.delete(spec.snapshot_key).catch((err) => {
      console.error(
        JSON.stringify({
          event: "compute_stream_snapshot_cleanup_failed",
          repo: spec.repo_did,
          snapshot_key: spec.snapshot_key,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    });
  }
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
  const prepared = await prepareStreamingReceivePack(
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
    let offloadedJson: string;
    try {
      const computeResp = await dispatchStreamingReceivePack(
        env,
        plan,
        bodyStream,
        contentEncoding,
      );
      const bodyBytes = await readComputeBody(computeResp);
      if (!computeResp.ok) {
        throw mapComputeHttpStatus(computeResp.status, bodyBytes, computeResp.headers);
      }
      offloadedJson = TEXT_DECODER.decode(bodyBytes);
    } catch (err) {
      if (err instanceof PortBridgeError) {
        const mapped = computeErrorToHttp(err);
        return jsonError(mapped.status, mapped.error, mapped.message, hasAuth);
      }
      throw err;
    }

    // 3. Re-verify ACLs/quota and atomically commit refs/pack/objects/commits +
    //    ATProto pushEvent/Firehose into authoritative RepoDO.
    const commitOutcome = await commitStreamingReceivePack(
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
  const hasIfMatch = request.headers.has("If-Match");

  const cache = edgeCacheOrNull();
  const cacheEligible = method === "GET" && !hasAuth && !hasRange;
  const cacheKey = cacheEligible ? new Request(request.url, { method: "GET" }) : null;

  if (cache && cacheKey && !hasIfNoneMatch && !hasIfMatch) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      return cached;
    }
  }

  const configJson = JSON.stringify(buildKnotConfig(env));
  const signingKeyHex = requireSigningKeyHex(env);
  const bridge = createHostBridge(env);

  const wasmReq: WasmHttpRequest = {
    method,
    path: url.pathname,
    query: url.search.length > 1 ? url.search.slice(1) : null,
    headers: [...request.headers],
  };

  let reqBody: Uint8Array;
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    reqBody = new Uint8Array(0);
  } else {
    const { limitBytes, isReceivePack } = classifyRequestBodyRoute(method, url.pathname);
    let buffered: Uint8Array | null = null;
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
        return handleStreamingReceivePack(
          env,
          wasmReq,
          request.body,
          contentEncoding,
          configJson,
          signingKeyHex,
          bridge,
          hasAuth,
        );
      }
      const bodyResult = await readBoundedOrSpillStream(request.body, receivePackBufferLimitBytes);
      if (bodyResult.kind === "spilled") {
        return handleStreamingReceivePack(
          env,
          wasmReq,
          bodyResult.stream,
          contentEncoding,
          configJson,
          signingKeyHex,
          bridge,
          hasAuth,
        );
      }
      buffered = bodyResult.bytes;
    }

    if (buffered !== null) {
      reqBody = buffered;
    } else {
      try {
        reqBody = await readBoundedBody(request.headers, request.body, limitBytes);
      } catch (err) {
        if (err instanceof PortBridgeError && err.code === "too_large") {
          return jsonError(
            413,
            "RequestTooLarge",
            `request body exceeds limit of ${limitBytes} bytes`,
            hasAuth,
          );
        }
        throw err;
      }
    }
  }

  const outcome = await handleHttp(
    JSON.stringify(wasmReq),
    reqBody,
    configJson,
    signingKeyHex,
    bridge,
  );

  let response: Response;
  if (outcome.computeStreamJson) {
    response = await handleComputeStreamResponse(env, outcome, method, hasAuth);
  } else if (outcome.gitPackStreamJson && method !== "HEAD" && !isNullBodyStatus(outcome.status)) {
    const respHeaders = buildWasmResponseHeaders(outcome.headersJson);
    const spec = JSON.parse(outcome.gitPackStreamJson) as GitPackStreamSpec;
    const obj = await env.OBJECTS.get(spec.key);
    if (!obj) {
      return jsonError(404, "NotFound", `object not found: ${spec.key}`, hasAuth);
    }
    response = new Response(obj.body.pipeThrough(createGitPackSidebandTransform(spec.framing)), {
      status: outcome.status,
      headers: respHeaders,
    });
  } else if (outcome.r2StreamJson && method !== "HEAD" && !isNullBodyStatus(outcome.status)) {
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
            path: url.pathname,
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      }),
    );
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
    batch: MessageBatch<NotifyQueueMessage>,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    return handleNotifyQueue(batch, env, ctx);
  },
} satisfies ExportedHandler<Env, NotifyQueueMessage>;
