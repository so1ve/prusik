import { createHostBridge } from "./bridge.js";
import { ComputeContainer } from "./compute-container.js";
import { buildKnotConfig, requireSigningKeyHex } from "./config.js";
import { PortBridgeError } from "./errors.js";
import { FirehoseDO } from "./firehose-do.js";
import {
  dispatchStreamingReceivePack,
  isComputeOffloadEnabled,
  readBoundedOrSpillStream,
} from "./offload.js";
import { handleNotifyQueue, type NotifyWriteQueueMessage } from "./queue.js";
import { RepoDO } from "./repo-do.js";
import type { HostBridge, R2StreamSpec, WasmHttpRequest } from "./types.js";
import {
  wasmCommitStreamingReceivePack,
  wasmHandleHttp,
  wasmParseFirehoseCursor,
  wasmPrepareStreamingReceivePack,
  type WasmHttpResponse,
} from "./wasm-runtime.js";

export { ComputeContainer, FirehoseDO, RepoDO };

const MAX_REQUEST_BODY_BYTES = 64 * 1024 * 1024;
const TEXT_DECODER = new TextDecoder();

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

function isReceivePackRoute(pathname: string): boolean {
  const segs = pathname.replace(/^\/+/, "").split("/");
  return (
    (segs.length === 2 && Boolean(segs[0]) && segs[1] === "git-receive-pack") ||
    (segs.length === 3 && Boolean(segs[0]) && Boolean(segs[1]) && segs[2] === "git-receive-pack")
  );
}

function parseContentLength(req: Request): number | null {
  const raw = req.headers.get("Content-Length");
  if (raw === null) {
    return null;
  }
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

async function readBoundedRequestBody(
  req: Request,
  maxBytes: number,
): Promise<Uint8Array | null> {
  const declaredLen = parseContentLength(req);
  if (declaredLen !== null && declaredLen > maxBytes) {
    await req.body?.cancel();
    return null;
  }
  if (!req.body) {
    return new Uint8Array(0);
  }
  const reader = req.body.getReader();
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
        if (total > maxBytes) {
          await reader.cancel();
          return null;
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
          return jsonError(504, "GatewayTimeout", err.message, hasAuth);
        }
        if (err.code === "unavailable" || err.code === "unauthorized" || err.code === "unsupported") {
          return jsonError(503, "Unavailable", err.message, hasAuth);
        }
        return jsonError(502, "BadGateway", err.message, hasAuth);
      }
      throw err;
    }

    if (!computeResp.ok) {
      const errBytes = new Uint8Array(await computeResp.arrayBuffer());
      const preview = TEXT_DECODER.decode(errBytes).trim().slice(0, 256);
      if (computeResp.status === 413) {
        return jsonError(
          413,
          "RequestTooLarge",
          preview || "receive-pack body exceeds limit",
          hasAuth,
        );
      }
      if (computeResp.status === 400 || computeResp.status === 422) {
        return jsonError(
          400,
          "InvalidRequest",
          preview || "invalid receive-pack request",
          hasAuth,
        );
      }
      if (computeResp.status === 503 || computeResp.status === 504) {
        return jsonError(503, "Unavailable", preview || "compute offload unavailable", hasAuth);
      }
      return jsonError(
        502,
        "ComputeOffloadError",
        preview || `compute offload failed with HTTP ${computeResp.status}`,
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
  const rawCursor = url.searchParams.get("cursor") ?? undefined;
  try {
    wasmParseFirehoseCursor(rawCursor);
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
  } else if (method === "POST" && isComputeOffloadEnabled(env) && isReceivePackRoute(url.pathname)) {
    const declaredLen = parseContentLength(request);
    if (declaredLen !== null && declaredLen > MAX_REQUEST_BODY_BYTES) {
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
      // stay on the normal WASM path for bodies within `MAX_REQUEST_BODY_BYTES`
      // so small pushes never wake compute; spill seamlessly to streaming
      // compute if the body overflows `MAX_REQUEST_BODY_BYTES`.
      const bodyResult = await readBoundedOrSpillStream(request.body, MAX_REQUEST_BODY_BYTES);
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
      reqBody = bodyResult.bytes;
    } else {
      const bounded = await readBoundedRequestBody(request, MAX_REQUEST_BODY_BYTES);
      if (bounded === null) {
        return jsonError(
          413,
          "RequestTooLarge",
          `request body exceeds limit of ${MAX_REQUEST_BODY_BYTES} bytes`,
          hasAuth,
        );
      }
      reqBody = bounded;
    }
  } else {
    const bounded = await readBoundedRequestBody(request, MAX_REQUEST_BODY_BYTES);
    if (bounded === null) {
      return jsonError(
        413,
        "RequestTooLarge",
        `request body exceeds limit of ${MAX_REQUEST_BODY_BYTES} bytes`,
        hasAuth,
      );
    }
    reqBody = bounded;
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
      return Response.json(
        { error: "NotFound", message: `object not found: ${spec.key}` },
        { status: 404, headers: { "Access-Control-Allow-Origin": "*" } },
      );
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
    try {
      const response = await handleRequest(request, url, env, ctx);
      console.log(
        JSON.stringify({
          event: "http_request",
          method: request.method,
          path: url.pathname,
          status: response.status,
          duration_ms: Date.now() - startMs,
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
          error: err instanceof Error ? err.message : String(err),
        }),
      );
      return Response.json(
        { error: "InternalServerError", message: "internal server error" },
        {
          status: 500,
          headers: { "Access-Control-Allow-Origin": "*" },
        },
      );
    }
  },
  queue(
    batch: MessageBatch<NotifyWriteQueueMessage>,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    return handleNotifyQueue(batch, env, ctx);
  },
} satisfies ExportedHandler<Env, NotifyWriteQueueMessage>;
