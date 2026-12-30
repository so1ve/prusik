import {
  commit_streaming_receive_pack,
  handle_http,
  initSync,
  prepare_streaming_receive_pack,
  run_lfs_gc,
  run_repo_compaction,
  run_unverified_lfs_sweep,
} from "../wasm-pkg/prusik_wasm.js";
import wasmModule from "../wasm-pkg/prusik_wasm_bg.wasm";
import type { HostBridge } from "./bridge.js";
import type { StreamingReceivePackPlanDto } from "./offload.js";

// Statically instantiate the bundled WebAssembly module once per isolate.
// Never uses `fetch()` to load `.wasm` at runtime.
initSync({ module: wasmModule });

export {
  build_car as buildCar,
  make_error_frame as makeErrorFrame,
  make_info_frame as makeInfoFrame,
  parse_firehose_cursor as parseFirehoseCursor,
  sign_service_jwt as signServiceJwt,
  stamp_firehose_frame as stampFirehoseFrame,
} from "../wasm-pkg/prusik_wasm.js";

export interface WasmHttpResponse {
  status: number;
  headersJson: string;
  body: Uint8Array;
  r2StreamJson?: string;
  computeStreamJson?: string;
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

export const handleHttp = handle_http as (
  reqJson: string,
  reqBody: Uint8Array,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
) => Promise<WasmHttpResponse>;

export const commitStreamingReceivePack = commit_streaming_receive_pack as (
  reqJson: string,
  offloadedJson: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
) => Promise<WasmHttpResponse>;

export async function runRepoCompaction(
  repoDid: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<CompactionSummaryDto> {
  return JSON.parse(
    await run_repo_compaction(repoDid, configJson, signingKeyHex, bridge),
  ) as CompactionSummaryDto;
}

export async function runLfsGc(
  repoDid: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<LfsSweepOutcomeDto> {
  return JSON.parse(
    await run_lfs_gc(repoDid, configJson, signingKeyHex, bridge),
  ) as LfsSweepOutcomeDto;
}

export async function runUnverifiedLfsSweep(
  repoDid: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<LfsSweepOutcomeDto> {
  return JSON.parse(
    await run_unverified_lfs_sweep(repoDid, configJson, signingKeyHex, bridge),
  ) as LfsSweepOutcomeDto;
}

export async function prepareStreamingReceivePack(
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

  return raw.ok
    ? { ok: true, plan: JSON.parse(raw.planJson) as StreamingReceivePackPlanDto }
    : { ok: false, response: raw.response };
}
