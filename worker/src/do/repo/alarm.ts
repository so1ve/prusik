import { buildKnotConfigJson, resolveSigningKeyHex } from "../../config.js";
import { createHostBridge } from "../../runtime/bridge.js";
import { doRepoDid, runRepoMaintenanceTick, type SqlHost } from "../../runtime/wasm.js";
import { createSqlHost } from "../sql-host.js";

const ALARM_RETRY_DELAY_MS = 60_000;

function clampAlarmMs(targetSecs: number): number {
  return Math.max(Date.now() + 1_000, targetSecs * 1000);
}

/**
 * Schedules a Durable Object alarm for `targetSecs` if no alarm is set or
 * `targetSecs` is earlier than the currently scheduled alarm.
 */
export async function scheduleAlarmIfEarlier(
  storage: DurableObjectStorage,
  targetSecs: number,
): Promise<void> {
  const targetMs = clampAlarmMs(targetSecs);
  const existing = await storage.getAlarm();
  if (existing === null || targetMs < existing) {
    await storage.setAlarm(targetMs);
  }
}

async function syncAlarmExact(
  storage: DurableObjectStorage,
  nextDueAtSecs: number | null,
): Promise<void> {
  if (nextDueAtSecs === null) {
    const existing = await storage.getAlarm();
    if (existing !== null) {
      await storage.deleteAlarm();
    }
    return;
  }
  await storage.setAlarm(clampAlarmMs(nextDueAtSecs));
}

/**
 * Drives all per-repository background maintenance (public outbox retry flush,
 * LSM compaction, expired retired packfile GC, unverified/unreferenced LFS
 * sweeps, and pull-mirror syncs) through `prusik_core::run_repo_maintenance_tick`
 * and synchronizes the Durable Object alarm to its authoritative `next_due_at`.
 */
export async function runRepoAlarm(
  storage: DurableObjectStorage,
  env: Env,
  localRpc: (method: string, payloadJson: string) => Promise<string>,
  sqlHost: SqlHost = createSqlHost(storage),
): Promise<void> {
  const repoDid = doRepoDid(sqlHost);
  if (!repoDid) {
    await syncAlarmExact(storage, null);
    return;
  }

  const signingKeyHex = resolveSigningKeyHex(env);
  if (!signingKeyHex) {
    console.error(
      JSON.stringify({
        event: "repo_do_alarm_missing_signing_key",
        repo: repoDid,
        reason: "PRUSIK_SIGNING_KEY_HEX secret is not configured",
      }),
    );
    await storage.setAlarm(Date.now() + ALARM_RETRY_DELAY_MS);
    return;
  }

  try {
    const configJson = buildKnotConfigJson(env);
    const bridge = createHostBridge(env, {
      localRepo: { repoDid, rpc: localRpc },
    });
    const outcome = await runRepoMaintenanceTick(repoDid, configJson, signingKeyHex, bridge);
    if (
      outcome.outbox_flushed > 0 ||
      outcome.compaction_ran ||
      outcome.retired_packs_deleted > 0 ||
      outcome.lfs_unverified_deleted > 0 ||
      outcome.lfs_unreferenced_deleted > 0 ||
      outcome.mirror_synced
    ) {
      console.log(
        JSON.stringify({
          event: "repo_do_maintenance_tick_completed",
          repo: repoDid,
          ...outcome,
        }),
      );
    }
    await syncAlarmExact(storage, outcome.next_due_at ?? null);
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "repo_do_maintenance_tick_failed",
        repo: repoDid,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    await storage.setAlarm(Date.now() + ALARM_RETRY_DELAY_MS);
  }
}
