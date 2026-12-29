import type {
  CompactionSummaryDto,
  HostBridge,
  StreamingReceivePackPlanDto,
} from "./types.js";
import {
  build_car,
  commit_streaming_receive_pack,
  flush_repo_outbox,
  handle_http,
  initSync,
  make_error_frame,
  make_info_frame,
  parse_firehose_cursor,
  prepare_streaming_receive_pack,
  run_repo_compaction,
  stamp_firehose_frame,
} from "./wasm-pkg/prusik_wasm.js";
import wasmModule from "./wasm-pkg/prusik_wasm_bg.wasm";

// Statically instantiate the bundled WebAssembly module once per isolate.
// Never uses `fetch()` to load `.wasm` at runtime.
initSync({ module: wasmModule });

export interface WasmHttpResponse {
  status: number;
  headersJson: string;
  body: Uint8Array;
  r2StreamJson?: string;
}

export type WasmPrepareStreamingResult =
  | { ok: true; plan: StreamingReceivePackPlanDto }
  | { ok: false; response: WasmHttpResponse };

export async function wasmHandleHttp(
  reqJson: string,
  reqBody: Uint8Array,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<WasmHttpResponse> {
  return (await handle_http(
    reqJson,
    reqBody,
    configJson,
    signingKeyHex,
    bridge,
  )) as WasmHttpResponse;
}

export async function wasmFlushRepoOutbox(
  repoDid: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<number> {
  return (await flush_repo_outbox(repoDid, configJson, signingKeyHex, bridge)) as number;
}

export async function wasmRunRepoCompaction(
  repoDid: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<CompactionSummaryDto> {
  const json = (await run_repo_compaction(
    repoDid,
    configJson,
    signingKeyHex,
    bridge,
  )) as string;
  return JSON.parse(json) as CompactionSummaryDto;
}

export async function wasmPrepareStreamingReceivePack(
  reqJson: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<WasmPrepareStreamingResult> {
  const raw = (await prepare_streaming_receive_pack(
    reqJson,
    configJson,
    signingKeyHex,
    bridge,
  )) as
    | { ok: true; planJson: string }
    | { ok: false; response: WasmHttpResponse };
  if (raw.ok) {
    return {
      ok: true,
      plan: JSON.parse(raw.planJson) as StreamingReceivePackPlanDto,
    };
  }
  return {
    ok: false,
    response: raw.response,
  };
}

export async function wasmCommitStreamingReceivePack(
  reqJson: string,
  offloadedJson: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<WasmHttpResponse> {
  return (await commit_streaming_receive_pack(
    reqJson,
    offloadedJson,
    configJson,
    signingKeyHex,
    bridge,
  )) as WasmHttpResponse;
}

export function wasmBuildCar(
  commitCid: string,
  commitBytes: Uint8Array,
  recordsJson: string,
  pathFilter?: string,
): Uint8Array {
  return build_car(commitCid, commitBytes, recordsJson, pathFilter ?? null);
}

export function wasmStampFirehoseFrame(frameBytes: Uint8Array, seq: bigint): Uint8Array {
  return stamp_firehose_frame(frameBytes, seq);
}

export function wasmMakeInfoFrame(name: string, message: string): Uint8Array {
  return make_info_frame(name, message);
}

export function wasmMakeErrorFrame(error: string, message: string): Uint8Array {
  return make_error_frame(error, message);
}

export function wasmParseFirehoseCursor(raw?: string): bigint | undefined {
  return parse_firehose_cursor(raw ?? null);
}
