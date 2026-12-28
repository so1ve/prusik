import { Hono } from "hono";
import { createHostBridge } from "./bridge.js";
import { ComputeContainer } from "./compute-container.js";
import { buildKnotConfig, requireSigningKeyHex } from "./config.js";
import { FirehoseDO } from "./firehose-do.js";
import { forwardStreamingReceivePack, isComputeOffloadEnabled } from "./offload.js";
import { handleNotifyQueue, type NotifyWriteQueueMessage } from "./queue.js";
import { RepoDO } from "./repo-do.js";
import type { R2StreamSpec, WasmHttpRequest } from "./types.js";
import { wasmHandleHttp, wasmParseFirehoseCursor } from "./wasm-runtime.js";

export { ComputeContainer, FirehoseDO, RepoDO };

const app = new Hono<{ Bindings: Env }>();

const MAX_REQUEST_BODY_BYTES = 64 * 1024 * 1024;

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

function safeDecodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function parseReceivePackRoute(pathname: string): { prefix: string; shardKey: string } | null {
  const segs = pathname.replace(/^\/+/, "").split("/");
  if (segs.length === 2 && segs[0] && segs[1] === "git-receive-pack") {
    return { prefix: `/${segs[0]}`, shardKey: safeDecodeSegment(segs[0]) };
  }
  if (segs.length === 3 && segs[0] && segs[1] && segs[2] === "git-receive-pack") {
    return {
      prefix: `/${segs[0]}/${segs[1]}`,
      shardKey: `${safeDecodeSegment(segs[0])}/${safeDecodeSegment(segs[1])}`,
    };
  }
  return null;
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

// Structured JSON request observability logging.
app.use("*", async (c, next) => {
  const startMs = Date.now();
  const url = new URL(c.req.url);
  try {
    await next();
    console.log(
      JSON.stringify({
        event: "http_request",
        method: c.req.method,
        path: url.pathname,
        status: c.res.status,
        duration_ms: Date.now() - startMs,
      }),
    );
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "http_request_error",
        method: c.req.method,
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
});

// ATProto Firehose WebSocket endpoint: validate cursor via WASM and forward
// WebSocket upgrade directly to global FirehoseDO (WebSocket Hibernation).
app.get("/xrpc/com.atproto.sync.subscribeRepos", async (c) => {
  const rawCursor = c.req.query("cursor");
  try {
    wasmParseFirehoseCursor(rawCursor);
  } catch (err) {
    const hadAuth = c.req.raw.headers.has("Authorization");
    const headers = new Headers({ "Access-Control-Allow-Origin": "*" });
    if (hadAuth) {
      headers.set("Cache-Control", "no-store");
    }
    return Response.json(
      {
        error: "InvalidRequest",
        message: err instanceof Error ? err.message : "cursor must be a non-negative integer",
      },
      { status: 400, headers },
    );
  }

  const upgrade = c.req.raw.headers.get("Upgrade");
  if (!upgrade || upgrade.toLowerCase() !== "websocket") {
    const hadAuth = c.req.raw.headers.has("Authorization");
    const headers = new Headers({ "Access-Control-Allow-Origin": "*" });
    if (hadAuth) {
      headers.set("Cache-Control", "no-store");
    }
    return Response.json(
      {
        error: "InvalidRequest",
        message: "com.atproto.sync.subscribeRepos requires a WebSocket upgrade",
      },
      { status: 400, headers },
    );
  }

  const firehose = c.env.FIREHOSE_DO.getByName("global");
  return firehose.fetch(c.req.raw);
});

// All HTTP routes delegate strictly to `prusik-wasm` (`prusik-core`).
app.all("*", async (c) => {
  const req = c.req.raw;
  const method = req.method.toUpperCase();
  const hasAuth = req.headers.has("Authorization");
  const hasRange = req.headers.has("Range");
  const hasIfNoneMatch = req.headers.has("If-None-Match");

  const cache = edgeCacheOrNull();
  const cacheEligible = method === "GET" && !hasAuth && !hasRange;
  const cacheKey = cacheEligible ? new Request(req.url, { method: "GET" }) : null;

  if (cache && cacheKey && !hasIfNoneMatch) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      return cached;
    }
  }

  const url = new URL(req.url);
  const reqHeaders: [string, string][] = [];
  req.headers.forEach((value, name) => {
    reqHeaders.push([name, value]);
  });

  const configJson = JSON.stringify(buildKnotConfig(c.env));
  const signingKeyHex = requireSigningKeyHex(c.env);
  const bridge = createHostBridge(c.env);

  // Giant `git-receive-pack` bodies exceeding Worker isolate RAM cap: verify
  // push authorization via WASM (`info/refs?service=git-receive-pack`, zero
  // duplicated auth in TS) and stream the body directly to the configured
  // compute offload backend (`COMPUTE_OFFLOAD_URL` or `COMPUTE_CONTAINER`).
  if (method === "POST" && isComputeOffloadEnabled(c.env)) {
    const receivePack = parseReceivePackRoute(url.pathname);
    const declaredLen = parseContentLength(req);
    if (receivePack !== null && declaredLen !== null && declaredLen > MAX_REQUEST_BODY_BYTES) {
      const authProbeReq: WasmHttpRequest = {
        method: "GET",
        path: `${receivePack.prefix}/info/refs`,
        query: "service=git-receive-pack",
        headers: reqHeaders,
      };
      const authOutcome = await wasmHandleHttp(
        JSON.stringify(authProbeReq),
        new Uint8Array(0),
        configJson,
        signingKeyHex,
        bridge,
      );
      if (authOutcome.status !== 200) {
        await req.body?.cancel();
        const authHeaders = buildWasmResponseHeaders(authOutcome.headersJson);
        const body =
          isNullBodyStatus(authOutcome.status) || authOutcome.body.byteLength === 0
            ? null
            : authOutcome.body;
        return new Response(body, { status: authOutcome.status, headers: authHeaders });
      }
      return forwardStreamingReceivePack(c.env, req, receivePack.shardKey);
    }
  }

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
    const bounded = await readBoundedRequestBody(req, MAX_REQUEST_BODY_BYTES);
    if (bounded === null) {
      const headers = new Headers({ "Access-Control-Allow-Origin": "*" });
      if (hasAuth) {
        headers.set("Cache-Control", "no-store");
      }
      return Response.json(
        {
          error: "RequestTooLarge",
          message: `request body exceeds limit of ${MAX_REQUEST_BODY_BYTES} bytes`,
        },
        { status: 413, headers },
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

  const respHeaders = buildWasmResponseHeaders(outcome.headersJson);

  let response: Response;
  if (outcome.r2StreamJson && method !== "HEAD" && !isNullBodyStatus(outcome.status)) {
    const spec = JSON.parse(outcome.r2StreamJson) as R2StreamSpec;
    const obj =
      spec.offset !== undefined && spec.length !== undefined
        ? await c.env.OBJECTS.get(spec.key, {
            range: { offset: spec.offset, length: spec.length },
          })
        : await c.env.OBJECTS.get(spec.key);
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
    const body =
      method === "HEAD" || isNullBodyStatus(outcome.status) || outcome.body.byteLength === 0
        ? null
        : outcome.body;
    response = new Response(body, {
      status: outcome.status,
      headers: respHeaders,
    });
  }

  if (
    cache &&
    cacheKey &&
    response.status === 200 &&
    isPublicImmutableCacheControl(response.headers.get("Cache-Control"))
  ) {
    c.executionCtx.waitUntil(cache.put(cacheKey, response.clone()));
  }

  return response;
});

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> | Response {
    return app.fetch(request, env, ctx);
  },
  queue(
    batch: MessageBatch<NotifyWriteQueueMessage>,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    return handleNotifyQueue(batch, env, ctx);
  },
} satisfies ExportedHandler<Env, NotifyWriteQueueMessage>;
