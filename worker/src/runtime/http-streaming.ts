import { PortBridgeError } from "../lib/errors.js";
import type { HostBridge } from "./bridge.js";
import {
  dispatchComputeStream,
  dispatchStreamingReceivePack,
  readComputeBody,
  type ComputeStreamSpecDto,
} from "./offload.js";
import {
  commitStreamingReceivePack,
  prepareStreamingReceivePack,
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
  if (hasAuth) {
    headers.set("Cache-Control", "no-store");
  }
  return Response.json({ error, message }, { status, headers });
}

export function buildWasmResponseHeaders(headersJson: string): Headers {
  return new Headers(JSON.parse(headersJson) as [string, string][]);
}

export function buildWasmResponse(outcome: WasmHttpResponse, omitBody = false): Response {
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

function parseWireErrorJson(rawText: string): { error: string; message: string } | null {
  if (!rawText.startsWith("{")) {
    return null;
  }
  try {
    const parsed = JSON.parse(rawText) as { error?: unknown; message?: unknown };
    if (
      typeof parsed.error === "string" &&
      parsed.error.trim().length > 0 &&
      typeof parsed.message === "string" &&
      parsed.message.trim().length > 0
    ) {
      return {
        error: parsed.error.trim().slice(0, 64),
        message: parsed.message.trim().slice(0, 512),
      };
    }
  } catch {
    // Non-JSON or malformed error body.
  }
  return null;
}

function previewComputeError(status: number, rawText: string): string {
  const preview = rawText.slice(0, 256);
  return preview.length > 0
    ? `compute endpoint returned HTTP ${status}: ${preview}`
    : `compute endpoint returned HTTP ${status}`;
}

/**
 * Converts a non-OK streaming compute `Response` into the client-facing HTTP
 * response:
 * - `401`/`403` internal compute auth failures -> `503 UpstreamUnavailable`
 * - Other `4xx` responses carrying canonical `WireError` JSON pass through directly
 * - `503`/`504` -> `503`/`504 UpstreamUnavailable`
 * - Other `5xx` or non-JSON error responses -> `502 UpstreamFailure`
 */
async function forwardComputeErrorResponse(
  computeResp: Response,
  hasAuth: boolean,
): Promise<Response> {
  const status = computeResp.status;
  const rawText = TEXT_DECODER.decode(await readComputeBody(computeResp)).trim();

  if (status === 401 || status === 403) {
    return jsonError(503, "UpstreamUnavailable", previewComputeError(status, rawText), hasAuth);
  }
  if (status >= 400 && status < 500) {
    const wire = parseWireErrorJson(rawText);
    if (wire !== null) {
      return jsonError(status, wire.error, wire.message, hasAuth);
    }
    return jsonError(502, "UpstreamFailure", previewComputeError(status, rawText), hasAuth);
  }
  if (status === 503 || status === 504) {
    return jsonError(status, "UpstreamUnavailable", previewComputeError(status, rawText), hasAuth);
  }
  return jsonError(502, "UpstreamFailure", previewComputeError(status, rawText), hasAuth);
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

async function deleteSnapshotBestEffort(
  bucket: Pick<R2Bucket, "delete">,
  event: string,
  repoDid: string,
  snapshotKey: string,
): Promise<void> {
  await bucket.delete(snapshotKey).catch((err) => {
    console.error(
      JSON.stringify({
        event,
        repo: repoDid,
        snapshot_key: snapshotKey,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
  });
}

export async function handleComputeStreamResponse(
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
        return await forwardComputeErrorResponse(computeResp, hasAuth);
      }
    } catch (err) {
      if (err instanceof PortBridgeError) {
        return computeTransportErrorResponse(err, hasAuth);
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
    await deleteSnapshotBestEffort(
      env.OBJECTS,
      "compute_stream_snapshot_cleanup_failed",
      spec.repo_did,
      spec.snapshot_key,
    );
  }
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

  // 1. Authenticate & check push ACLs via WASM FIRST (zero container wakeup
  //    or R2 writes on 401/403/404/405).
  const prepared = await prepareStreamingReceivePack(reqJson, configJson, signingKeyHex, bridge);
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
      if (!computeResp.ok) {
        return await forwardComputeErrorResponse(computeResp, hasAuth);
      }
      offloadedJson = TEXT_DECODER.decode(await readComputeBody(computeResp));
    } catch (err) {
      if (err instanceof PortBridgeError) {
        return computeTransportErrorResponse(err, hasAuth);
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
    await deleteSnapshotBestEffort(
      env.OBJECTS,
      "streaming_receive_pack_snapshot_cleanup_failed",
      plan.repo_did,
      plan.snapshot_key,
    );
  }
}
