import {
  commit_streaming_receive_pack,
  do_firehose_bounds,
  do_firehose_deliver,
  do_firehose_plan_replay,
  do_firehose_replay_batch,
  do_firehose_rpc,
  do_migrate_firehose,
  do_migrate_registry,
  do_migrate_repo,
  do_registry_rpc,
  do_repo_alarm_rpc,
  do_repo_clear_staged,
  do_repo_preflight_push,
  do_repo_rpc,
  handle_http,
  initSync,
  prepare_streaming_receive_pack,
  run_lfs_gc,
  run_repo_compaction,
  run_unverified_lfs_sweep,
} from "../wasm-pkg/prusik_wasm.js";
import wasmModule from "../wasm-pkg/prusik_wasm_bg.wasm";
import type { SqlHost } from "../do/sql-host.js";
import type { HostBridge } from "./bridge.js";
import type { StreamingReceivePackPlanDto } from "./offload.js";

// Statically instantiate the bundled WebAssembly module once per isolate.
// Never uses `fetch()` to load `.wasm` at runtime.
initSync({ module: wasmModule });

export {
  parse_firehose_cursor as parseFirehoseCursor,
  sign_service_jwt as signServiceJwt,
} from "../wasm-pkg/prusik_wasm.js";

export interface WasmHttpResponse {
  status: number;
  headersJson: string;
  body: Uint8Array;
  r2StreamJson?: string;
  computeStreamJson?: string;
  gitPackStreamJson?: string;
}

export interface RepoRpcOutcome {
  envelopeJson: string;
  scheduleNextAlarm: boolean;
  clearAlarms: boolean;
  scheduleUnreferencedLfsDelaySecs?: number;
  scheduleUnverifiedLfs: boolean;
  failedImportJson?: string;
}

export interface FirehoseDeliverOutcome {
  seq: number;
  isNew: boolean;
  frameBytes: Uint8Array;
}

export interface FirehoseRpcOutcome {
  envelopeJson: string;
  broadcastSeq?: number;
  broadcastFrame?: Uint8Array;
}

export type FirehoseReplayPlan =
  | { kind: "live"; latestSeq: number }
  | { kind: "future_cursor"; latestSeq: number; errorFrame: Uint8Array }
  | { kind: "replay"; afterSeq: number; infoFrame?: Uint8Array; truncated: boolean };

export interface FirehoseReplayFrame {
  seq: number;
  frameBytes: Uint8Array;
}

interface CompactionSummaryDto {
  new_pack_id?: string | null;
  packs_retired: number;
  objects_kept: number;
  objects_pruned: number;
  bytes_written: number;
  bytes_reclaimed: number;
}

interface LfsSweepOutcomeDto {
  deleted: number;
  next_due_at?: number | null;
}

type WasmPrepareStreamingResult =
  | { ok: true; plan: StreamingReceivePackPlanDto }
  | { ok: false; response: WasmHttpResponse };

export const doMigrateRepo = do_migrate_repo as (sqlHost: SqlHost, nowSecs: number) => void;

export const doMigrateRegistry = do_migrate_registry as (sqlHost: SqlHost, nowSecs: number) => void;

export const doMigrateFirehose = do_migrate_firehose as (sqlHost: SqlHost, nowSecs: number) => void;

export const doRepoRpc = do_repo_rpc as (
  sqlHost: SqlHost,
  method: string,
  payloadJson: string,
  nowSecs: number,
  nowMicros: number,
  stageId?: string | null,
) => RepoRpcOutcome;

export const doRepoPreflightPush = do_repo_preflight_push as (
  sqlHost: SqlHost,
  payloadJson: string,
) => string;

export const doRepoClearStaged = do_repo_clear_staged as (
  sqlHost: SqlHost,
  stageId: string,
) => void;

export const doRepoAlarmRpc = do_repo_alarm_rpc as (
  sqlHost: SqlHost,
  method: string,
  payloadJson: string,
  nowSecs: number,
) => string;

export const doRegistryRpc = do_registry_rpc as (
  sqlHost: SqlHost,
  method: string,
  payloadJson: string,
  nowSecs: number,
  nowMicros: number,
) => string;

export const doFirehoseDeliver = do_firehose_deliver as (
  sqlHost: SqlHost,
  repoDid: string,
  rev: string,
  frameBytes: Uint8Array,
  nowSecs: number,
) => FirehoseDeliverOutcome;

export const doFirehoseRpc = do_firehose_rpc as (
  sqlHost: SqlHost,
  method: string,
  payloadJson: string,
  nowSecs: number,
) => FirehoseRpcOutcome;

export const doFirehosePlanReplay = do_firehose_plan_replay as (
  sqlHost: SqlHost,
  cursor?: number | null,
) => FirehoseReplayPlan;

export const doFirehoseReplayBatch = do_firehose_replay_batch as (
  sqlHost: SqlHost,
  afterSeq: number,
  limit: number,
) => FirehoseReplayFrame[];

export const doFirehoseBounds = do_firehose_bounds as (sqlHost: SqlHost) => string;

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
