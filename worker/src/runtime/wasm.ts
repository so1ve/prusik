import {
  commit_streaming_receive_pack,
  handle_http,
  initSync,
  prepare_streaming_receive_pack,
  run_lfs_gc,
  run_repo_compaction,
  sign_service_jwt,
} from "../wasm-pkg/prusik_wasm.js";
import wasmModule from "../wasm-pkg/prusik_wasm_bg.wasm";
import type { HostBridge } from "./bridge.js";
import type { StreamingReceivePackPlanDto } from "./offload.js";

// Statically instantiate the bundled WebAssembly module once per isolate.
// Never uses `fetch()` to load `.wasm` at runtime.
initSync({ module: wasmModule });

export {
  build_car,
  make_error_frame,
  make_info_frame,
  parse_firehose_cursor,
  stamp_firehose_frame,
} from "../wasm-pkg/prusik_wasm.js";

export interface WasmHttpResponse {
  status: number;
  headersJson: string;
  body: Uint8Array;
  r2StreamJson?: string;
}

export interface CompactionSummaryDto {
  new_pack_id?: string | null;
  packs_merged: number;
  packs_retired: number;
  objects_kept: number;
  objects_pruned: number;
  bytes_written: number;
  bytes_reclaimed: number;
  swap_tx?: unknown;
}

export interface LfsSweepOutcomeDto {
  deleted: number;
  next_due_at?: number | null;
}

type WasmPrepareStreamingResult =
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

export async function wasmRunRepoCompaction(
  repoDid: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<CompactionSummaryDto> {
  const json = await run_repo_compaction(repoDid, configJson, signingKeyHex, bridge);
  return JSON.parse(json) as CompactionSummaryDto;
}

export async function wasmRunLfsGc(
  repoDid: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<LfsSweepOutcomeDto> {
  const json = await run_lfs_gc(repoDid, configJson, signingKeyHex, bridge);
  return JSON.parse(json) as LfsSweepOutcomeDto;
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

export function wasmSignServiceJwt(
  hostname: string,
  signingKeyHex: string,
  audience: string,
  lxm: string,
): string {
  return sign_service_jwt(hostname, signingKeyHex, audience, lxm);
}
