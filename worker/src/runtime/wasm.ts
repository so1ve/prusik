import {
  commit_streaming_receive_pack,
  do_firehose_deliver,
  do_firehose_plan_replay,
  do_firehose_replay_batch,
  do_firehose_rpc,
  do_migrate_firehose,
  do_migrate_registry,
  do_migrate_repo,
  do_registry_rpc,
  do_repo_cleanup_staged_index,
  do_repo_ingest_staged_chunk,
  do_repo_preflight_push,
  do_repo_rpc,
  do_repo_snapshot_commits_page,
  do_repo_snapshot_header,
  do_repo_snapshot_objects_page,
  handle_http,
  initSync,
  parse_firehose_cursor,
  parse_knot_settings_env,
  prepare_streaming_receive_pack,
  run_repo_maintenance_tick,
  sign_service_jwt,
  type FirehoseDeliverOutcome,
  type FirehoseReplayFrame,
  type FirehoseReplayPlan,
  type FirehoseRpcOutcome,
  type HostBridge,
  type RepoRpcOutcome,
  type SnapshotPage,
  type WasmHttpResponse,
} from "../wasm-pkg/prusik_wasm.js";
import wasmModule from "../wasm-pkg/prusik_wasm_bg.wasm";
import type { StreamingReceivePackPlanDto } from "./offload.js";

// Statically instantiate the bundled WebAssembly module once per isolate.
// Never uses `fetch()` to load `.wasm` at runtime.
initSync({ module: wasmModule });

export type {
  FirehoseDeliverOutcome,
  FirehoseReplayFrame,
  FirehoseReplayPlan,
  FirehoseRpcOutcome,
  RepoRpcOutcome,
  SnapshotPage,
  WasmHttpResponse,
};

export interface MaintenanceTickOutcomeDto {
  outbox_flushed: number;
  compaction_ran: boolean;
  retired_packs_deleted: number;
  lfs_unverified_deleted: number;
  lfs_unreferenced_deleted: number;
  next_due_at: number | null;
}

type WasmPrepareStreamingResult =
  | { ok: true; plan: StreamingReceivePackPlanDto }
  | { ok: false; response: WasmHttpResponse };

export {
  commit_streaming_receive_pack as commitStreamingReceivePack,
  do_firehose_deliver as doFirehoseDeliver,
  do_firehose_plan_replay as doFirehosePlanReplay,
  do_firehose_replay_batch as doFirehoseReplayBatch,
  do_firehose_rpc as doFirehoseRpc,
  do_migrate_firehose as doMigrateFirehose,
  do_migrate_registry as doMigrateRegistry,
  do_migrate_repo as doMigrateRepo,
  do_registry_rpc as doRegistryRpc,
  do_repo_cleanup_staged_index as doRepoCleanupStagedIndex,
  do_repo_ingest_staged_chunk as doRepoIngestStagedChunk,
  do_repo_preflight_push as doRepoPreflightPush,
  do_repo_rpc as doRepoRpc,
  do_repo_snapshot_commits_page as doRepoSnapshotCommitsPage,
  do_repo_snapshot_header as doRepoSnapshotHeader,
  do_repo_snapshot_objects_page as doRepoSnapshotObjectsPage,
  handle_http as handleHttp,
  parse_firehose_cursor as parseFirehoseCursor,
  parse_knot_settings_env as parseKnotSettingsEnv,
  sign_service_jwt as signServiceJwt,
};

export async function runRepoMaintenanceTick(
  repoDid: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<MaintenanceTickOutcomeDto> {
  return JSON.parse(
    await run_repo_maintenance_tick(repoDid, configJson, signingKeyHex, bridge),
  ) as MaintenanceTickOutcomeDto;
}

export async function prepareStreamingReceivePack(
  reqJson: string,
  configJson: string,
  signingKeyHex: string,
  bridge: HostBridge,
): Promise<WasmPrepareStreamingResult> {
  const raw = await prepare_streaming_receive_pack(reqJson, configJson, signingKeyHex, bridge);

  return raw.ok
    ? { ok: true, plan: JSON.parse(raw.planJson) as StreamingReceivePackPlanDto }
    : { ok: false, response: raw.response };
}
