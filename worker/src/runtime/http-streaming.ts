import { PortBridgeError } from "../lib/errors.js";
import { parseComputeErrorBody, postCompute, readComputeBody } from "./offload.js";
import {
  commitStreamingReceivePack,
  prepareStreamingReceivePack,
  type HostBridge,
  type WasmHttpResponse,
} from "./wasm.js";

const TEXT_DECODER = new TextDecoder();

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

export interface WasmHttpRequest {
  method: string;
  path: string;
  query: string | null;
  headers: [string, string][];
}

export function isNullBodyStatus(status: number): boolean {
  return status === 101 || status === 204 || status === 205 || status === 304;
}

export function jsonError(
  status: number,
  error: string,
  message: string,
  hasAuth: boolean,
): Response {
  const headers = new Headers({ "Access-Control-Allow-Origin": "*" });
  if (hasAuth) headers.set("Cache-Control", "no-store");

  return Response.json({ error, message }, { status, headers });
}

export function buildWasmResponse(outcome: WasmHttpResponse, omitBody = false): Response {
  const body =
    omitBody || isNullBodyStatus(outcome.status) || outcome.body.byteLength === 0
      ? null
      : outcome.body;

  return new Response(body, { status: outcome.status, headers: new Headers(outcome.headers) });
}

function mergeComputeStreamHeaders(
  outerHeaders: [string, string][],
  computeHeaders: Headers,
): Headers {
  const merged = new Headers(outerHeaders);
  const preserveNoStore = (merged.get("cache-control")?.toLowerCase() ?? "").includes("no-store");
  const hasOuterDisposition = merged.has("content-disposition");

  for (const name of COMPUTE_STREAM_PASSTHROUGH_HEADERS) {
    const value = computeHeaders.get(name);
    if (value === null) continue;
    if (name === "cache-control" && preserveNoStore) continue;
    if (name === "content-disposition" && hasOuterDisposition) continue;
    merged.set(name, value);
  }

  return merged;
}

async function forwardComputeErrorResponse(
  computeResp: Response,
  hasAuth: boolean,
): Promise<Response> {
  const status = computeResp.status;
  const parsed = parseComputeErrorBody(status, TEXT_DECODER.decode(await readComputeBody(computeResp)));

  if (status === 401 || status === 403 || status === 503 || status === 504) {
    return jsonError(status === 504 ? 504 : 503, "UpstreamUnavailable", parsed.preview, hasAuth);
  }

  if (status >= 400 && status < 500 && parsed.error !== null) {
    return jsonError(status, parsed.error, parsed.message, hasAuth);
  }

  return jsonError(502, "UpstreamFailure", parsed.preview, hasAuth);
}

function computeTransportErrorResponse(err: PortBridgeError, hasAuth: boolean): Response {
  if (err.code === "timeout") {
    return jsonError(504, "UpstreamUnavailable", err.message, hasAuth);
  }

  if (err.code === "unavailable" || err.code === "unauthorized" || err.code === "unsupported") {
    return jsonError(503, "UpstreamUnavailable", err.message, hasAuth);
  }

  return jsonError(502, "UpstreamFailure", err.message, hasAuth);
}

async function withStagedSnapshot<T>(
  bucket: Pick<R2Bucket, "delete">,
  cleanupEvent: string,
  repoDid: string,
  snapshotKey: string,
  hasAuth: boolean,
  run: () => Promise<Response>,
): Promise<Response> {
  try {
    return await run();
  } catch (err) {
    if (err instanceof PortBridgeError) {
      return computeTransportErrorResponse(err, hasAuth);
    }

    throw err;
  } finally {
    await bucket.delete(snapshotKey).catch((err) => {
      console.error(
        JSON.stringify({
          event: cleanupEvent,
          repo: repoDid,
          snapshot_key: snapshotKey,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    });
  }
}

export async function handleComputeStreamResponse(
  env: Env,
  outcome: WasmHttpResponse,
  method: string,
  hasAuth: boolean,
): Promise<Response> {
  const spec = outcome.computeStream!;

  return withStagedSnapshot(
    env.OBJECTS,
    "compute_stream_snapshot_cleanup_failed",
    spec.repoDid,
    spec.snapshotKey,
    hasAuth,
    async () => {
      const computeResp = await postCompute(
        env,
        spec.endpoint,
        spec.repoDid,
        new Headers(spec.headers),
        spec.body,
      );

      if (
        !computeResp.ok &&
        computeResp.status !== 304 &&
        computeResp.status !== 412 &&
        computeResp.status !== 416
      ) {
        return forwardComputeErrorResponse(computeResp, hasAuth);
      }

      const mergedHeaders = mergeComputeStreamHeaders(outcome.headers, computeResp.headers);
      const omitBody =
        method === "HEAD" || isNullBodyStatus(computeResp.status) || computeResp.status === 412;
      if (omitBody) await computeResp.body?.cancel().catch(() => {});

      return new Response(omitBody ? null : computeResp.body, {
        status: computeResp.status,
        headers: mergedHeaders,
      });
    },
  );
}

export async function handleStreamingReceivePack(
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
  const prepared = await prepareStreamingReceivePack(reqJson, configJson, signingKeyHex, bridge);
  if (!prepared.ok) {
    await bodyStream?.cancel().catch(() => {});
    return buildWasmResponse(prepared.response);
  }

  const { plan } = prepared;

  return withStagedSnapshot(
    env.OBJECTS,
    "streaming_receive_pack_snapshot_cleanup_failed",
    plan.repoDid,
    plan.snapshotKey,
    hasAuth,
    async () => {
      const headers = new Headers(plan.headers);
      const trimmedEncoding = contentEncoding?.trim();
      if (trimmedEncoding) headers.set("Content-Encoding", trimmedEncoding);

      const computeResp = await postCompute(
        env,
        plan.endpoint,
        plan.repoDid,
        headers,
        bodyStream ?? new Uint8Array(0),
      );
      if (!computeResp.ok) return forwardComputeErrorResponse(computeResp, hasAuth);

      const offloadedJson = TEXT_DECODER.decode(await readComputeBody(computeResp));
      const commitOutcome = await commitStreamingReceivePack(
        reqJson,
        offloadedJson,
        configJson,
        signingKeyHex,
        bridge,
      );

      return buildWasmResponse(commitOutcome);
    },
  );
}
