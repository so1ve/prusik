import type { CompactionSummaryDto, HostBridge } from "./types.js";
import {
  build_car,
  flush_repo_outbox,
  handle_http,
  initSync,
  make_error_frame,
  make_info_frame,
  parse_firehose_cursor,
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
