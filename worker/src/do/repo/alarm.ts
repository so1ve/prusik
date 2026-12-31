import { buildKnotConfig } from "../../config.js";
import { createHostBridge } from "../../runtime/bridge.js";
import {
  doRepoAlarmRpc,
  doRepoRpc,
  runLfsGc,
  runRepoCompaction,
  runUnverifiedLfsSweep,
} from "../../runtime/wasm.js";
import type { HostedRepoDto } from "../../types.js";
import {
  createSqlHost,
  nowUnixMicros,
  nowUnixSecs,
  unwrapRpcEnvelope,
  type SqlHost,
} from "../sql-host.js";

const COMPACTION_BASE_BACKOFF_SECS = 30;
const MAX_COMPACTION_BACKOFF_SECS = 3600;
const RETIRED_PACK_RETRY_BACKOFF_SECS = 60;
const OUTBOX_ALARM_BATCH = 64;
const RETIRED_PACK_ALARM_BATCH = 128;
const LFS_SWEEP_RETRY_BACKOFF_SECS = 60;

export const COMPACTION_RETRY_KEY = "_compaction_retry_attempts";
export const LFS_UNVERIFIED_DUE_KEY = "lfs_unverified_due_at";
export const LFS_UNREFERENCED_DUE_KEY = "lfs_unreferenced_due_at";
const UNVERIFIED_LFS_INITIAL_DELAY_SECS = 3600 + 900;
const UNREFERENCED_LFS_GRACE_SECS = 24 * 3600;

interface PendingOutboxEntry {
  rev: string;
  frame_b64: string;
  attempts: number;
}

interface OutboxFailureInfo {
  attempts: number;
  next_retry_at_secs: number;
}

interface PackAlarmMeta {
  pack_id: string;
  inline_bytes?: string | null;
  state: unknown;
}

function alarmRpc<T>(
  sqlHost: SqlHost,
  method: string,
  payload: unknown = {},
  nowSecs = nowUnixSecs(),
): T {
  return unwrapRpcEnvelope<T>(doRepoAlarmRpc(sqlHost, method, JSON.stringify(payload), nowSecs));
}

async function scheduleLfsDue(
  storage: DurableObjectStorage,
  key: string,
  dueAt: number,
): Promise<void> {
  const existing = await storage.get<number>(key);
  if (existing === undefined || dueAt < existing) {
    await storage.put(key, dueAt);
  }
}

export async function scheduleUnreferencedLfsGc(
  storage: DurableObjectStorage,
  delaySecs = UNREFERENCED_LFS_GRACE_SECS,
): Promise<void> {
  await scheduleLfsDue(storage, LFS_UNREFERENCED_DUE_KEY, nowUnixSecs() + delaySecs);
}

export async function scheduleUnverifiedLfsSweep(storage: DurableObjectStorage): Promise<void> {
  await scheduleLfsDue(
    storage,
    LFS_UNVERIFIED_DUE_KEY,
    nowUnixSecs() + UNVERIFIED_LFS_INITIAL_DELAY_SECS,
  );
}

export async function clearRepoAlarms(storage: DurableObjectStorage): Promise<void> {
  await storage.delete([COMPACTION_RETRY_KEY, LFS_UNVERIFIED_DUE_KEY, LFS_UNREFERENCED_DUE_KEY]);
  await storage.deleteAlarm();
}

async function updateLfsDueAfterSweep(
  storage: DurableObjectStorage,
  key: string,
  nowSecs: number,
  nextDueAt: number | null,
): Promise<void> {
  const current = await storage.get<number>(key);
  let target = nextDueAt;
  if (current !== undefined && current > nowSecs) {
    target = target === null ? current : Math.min(current, target);
  }
  if (target !== null) {
    await storage.put(key, target);
  } else if (current !== undefined) {
    await storage.delete(key);
  }
}

async function scheduleCompactionRetry(
  storage: DurableObjectStorage,
  sqlHost: SqlHost,
  nowSecs: number,
  repoDid: string,
  reason: string,
): Promise<void> {
  const prevAttempts = (await storage.get<number>(COMPACTION_RETRY_KEY)) ?? 0;
  const nextAttempts = prevAttempts + 1;
  const backoffSecs = Math.min(
    MAX_COMPACTION_BACKOFF_SECS,
    COMPACTION_BASE_BACKOFF_SECS * (1 << Math.min(nextAttempts - 1, 8)),
  );
  const nextRetryAt = nowSecs + backoffSecs;
  await storage.put(COMPACTION_RETRY_KEY, nextAttempts);
  unwrapRpcEnvelope<null>(
    doRepoRpc(
      sqlHost,
      "scheduleCompaction",
      JSON.stringify({ delay_secs: backoffSecs }),
      nowSecs,
      nowUnixMicros(),
      null,
    ).envelopeJson,
  );
  console.error(
    JSON.stringify({
      event: "repo_do_compaction_retry_scheduled",
      repo: repoDid,
      attempts: nextAttempts,
      next_retry_at: nextRetryAt,
      reason,
    }),
  );
}

export async function scheduleNextAlarm(
  storage: DurableObjectStorage,
  sqlHost: SqlHost = createSqlHost(storage),
): Promise<void> {
  const sqlNextAt = alarmRpc<number | null>(sqlHost, "nextAlarmAtSecs");
  const lfsDue = await storage.get<number>([LFS_UNVERIFIED_DUE_KEY, LFS_UNREFERENCED_DUE_KEY]);
  const lfsUnverifiedDueAt = lfsDue.get(LFS_UNVERIFIED_DUE_KEY);
  const lfsUnreferencedDueAt = lfsDue.get(LFS_UNREFERENCED_DUE_KEY);

  const candidates: number[] = [];
  if (typeof sqlNextAt === "number") {
    candidates.push(sqlNextAt);
  }
  if (typeof lfsUnverifiedDueAt === "number") {
    candidates.push(lfsUnverifiedDueAt);
  }
  if (typeof lfsUnreferencedDueAt === "number") {
    candidates.push(lfsUnreferencedDueAt);
  }

  if (candidates.length === 0) {
    const existing = await storage.getAlarm();
    if (existing !== null) {
      await storage.deleteAlarm();
    }
    return;
  }
  const earliestSecs = Math.min(...candidates);
  const targetMs = Math.max(Date.now() + 1_000, earliestSecs * 1000);
  const existing = await storage.getAlarm();
  if (existing === null || targetMs < existing) {
    await storage.setAlarm(targetMs);
  }
}

async function runWasmLfsSweep(
  storage: DurableObjectStorage,
  env: Env,
  meta: HostedRepoDto,
  localRpc: (method: string, payloadJson: string) => Promise<string>,
  dueKey: string,
  nowSecs: number,
  kind: "unverified" | "unreferenced",
): Promise<void> {
  const logPrefix = kind === "unverified" ? "repo_do_unverified_lfs_gc" : "repo_do_lfs_gc";
  const signingKeyHex = env.PRUSIK_SIGNING_KEY_HEX?.trim();
  if (!signingKeyHex) {
    const retryAt = nowSecs + LFS_SWEEP_RETRY_BACKOFF_SECS;
    await updateLfsDueAfterSweep(storage, dueKey, nowSecs, retryAt);
    console.error(
      JSON.stringify({
        event: `${logPrefix}_retry_scheduled`,
        repo: meta.did,
        next_retry_at: retryAt,
        reason: "PRUSIK_SIGNING_KEY_HEX secret is not configured",
      }),
    );
    return;
  }

  try {
    const configJson = JSON.stringify(buildKnotConfig(env));
    const bridge = createHostBridge(env, {
      localRepo: { repoDid: meta.did, rpc: localRpc },
    });
    const outcome =
      kind === "unverified"
        ? await runUnverifiedLfsSweep(meta.did, configJson, signingKeyHex, bridge)
        : await runLfsGc(meta.did, configJson, signingKeyHex, bridge);
    await updateLfsDueAfterSweep(storage, dueKey, nowSecs, outcome.next_due_at ?? null);
    if (outcome.deleted > 0) {
      console.log(
        JSON.stringify({
          event: `${logPrefix}_completed`,
          repo: meta.did,
          deleted: outcome.deleted,
          next_due_at: outcome.next_due_at ?? null,
        }),
      );
    }
  } catch (err) {
    const retryAt = nowSecs + LFS_SWEEP_RETRY_BACKOFF_SECS;
    await updateLfsDueAfterSweep(storage, dueKey, nowSecs, retryAt);
    console.error(
      JSON.stringify({
        event: `${logPrefix}_failed`,
        repo: meta.did,
        next_retry_at: retryAt,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
  }
}

export async function runRepoAlarm(
  storage: DurableObjectStorage,
  env: Env,
  meta: HostedRepoDto,
  localRpc: (method: string, payloadJson: string) => Promise<string>,
  sqlHost: SqlHost = createSqlHost(storage),
): Promise<void> {
  const nowSecs = nowUnixSecs();

  // 1. Retry undelivered PUBLIC outbox frames to FIREHOSE_DO with exponential backoff.
  const pendingOutbox = alarmRpc<PendingOutboxEntry[]>(
    sqlHost,
    "pendingOutbox",
    { limit: OUTBOX_ALARM_BATCH },
    nowSecs,
  );
  if (pendingOutbox.length > 0) {
    const firehose = env.FIREHOSE_DO.getByName("global");
    for (const entry of pendingOutbox) {
      try {
        await firehose.deliverPublicFrame(
          meta.did,
          entry.rev,
          Uint8Array.fromBase64(entry.frame_b64),
        );
        alarmRpc<null>(sqlHost, "markOutboxDelivered", { rev: entry.rev }, nowSecs);
      } catch (err) {
        const failure = alarmRpc<OutboxFailureInfo | null>(
          sqlHost,
          "recordOutboxFailure",
          { rev: entry.rev },
          nowSecs,
        );
        console.error(
          JSON.stringify({
            event: "repo_do_outbox_retry_failed",
            repo: meta.did,
            rev: entry.rev,
            attempts: failure?.attempts ?? entry.attempts + 1,
            next_retry_at: failure?.next_retry_at_secs ?? nowSecs,
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      }
    }
  }

  // 2. Run due LSM packfile compaction via WASM (or offload.ts when configured).
  if (alarmRpc<boolean>(sqlHost, "takeDueCompaction", {}, nowSecs)) {
    const packs = unwrapRpcEnvelope<PackAlarmMeta[]>(
      doRepoRpc(sqlHost, "listPackHeaders", "{}", nowSecs, nowUnixMicros(), null).envelopeJson,
    );
    const hasActivePacks = packs.some((p) => p.state === "Active");
    if (!hasActivePacks) {
      await storage.delete(COMPACTION_RETRY_KEY);
    } else {
      const signingKeyHex = env.PRUSIK_SIGNING_KEY_HEX?.trim();
      if (!signingKeyHex) {
        await scheduleCompactionRetry(
          storage,
          sqlHost,
          nowSecs,
          meta.did,
          "PRUSIK_SIGNING_KEY_HEX secret is not configured",
        );
      } else {
        try {
          const configJson = JSON.stringify(buildKnotConfig(env));
          const bridge = createHostBridge(env, {
            localRepo: { repoDid: meta.did, rpc: localRpc },
          });
          const summary = await runRepoCompaction(meta.did, configJson, signingKeyHex, bridge);
          await storage.delete(COMPACTION_RETRY_KEY);
          console.log(
            JSON.stringify({
              event: "repo_do_compaction_completed",
              repo: meta.did,
              new_pack_id: summary.new_pack_id ?? null,
              packs_retired: summary.packs_retired,
              objects_kept: summary.objects_kept,
              objects_pruned: summary.objects_pruned,
              bytes_written: summary.bytes_written,
              bytes_reclaimed: summary.bytes_reclaimed,
            }),
          );
        } catch (err) {
          await scheduleCompactionRetry(
            storage,
            sqlHost,
            nowSecs,
            meta.did,
            err instanceof Error ? err.message : String(err),
          );
        }
      }
    }
  }

  // 3. Delete retired packs past `retiring_at <= nowSecs` from R2 and SQLite.
  const retiredPacks = alarmRpc<PackAlarmMeta[]>(
    sqlHost,
    "expiredRetiringPacks",
    { limit: RETIRED_PACK_ALARM_BATCH },
    nowSecs,
  );
  if (retiredPacks.length > 0) {
    const packIds = retiredPacks.map((p) => p.pack_id);
    const remoteKeys = retiredPacks
      .filter((p) => p.inline_bytes === undefined || p.inline_bytes === null)
      .map((p) => `packs/${meta.did}/${p.pack_id}.pack`);
    try {
      if (remoteKeys.length > 0) {
        await env.OBJECTS.delete(remoteKeys);
      }
      alarmRpc<number>(sqlHost, "deleteRetiredPacks", { pack_ids: packIds }, nowSecs);
    } catch (err) {
      const retryAt = nowSecs + RETIRED_PACK_RETRY_BACKOFF_SECS;
      alarmRpc<number>(
        sqlHost,
        "deferRetiringPacks",
        { pack_ids: packIds, next_retiring_at_secs: retryAt },
        nowSecs,
      );
      console.error(
        JSON.stringify({
          event: "repo_do_pack_gc_failed",
          repo: meta.did,
          pack_count: retiredPacks.length,
          retry_at: retryAt,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  }

  // 3b. Sweep abandoned unverified R2 LFS blobs when due.
  const lfsUnverifiedDueAt = await storage.get<number>(LFS_UNVERIFIED_DUE_KEY);
  if (lfsUnverifiedDueAt !== undefined && lfsUnverifiedDueAt <= nowSecs) {
    await runWasmLfsSweep(
      storage,
      env,
      meta,
      localRpc,
      LFS_UNVERIFIED_DUE_KEY,
      nowSecs,
      "unverified",
    );
  }

  // 3c. Garbage-collect verified unreferenced LFS objects when due.
  const lfsUnreferencedDueAt = await storage.get<number>(LFS_UNREFERENCED_DUE_KEY);
  if (lfsUnreferencedDueAt !== undefined && lfsUnreferencedDueAt <= nowSecs) {
    await runWasmLfsSweep(
      storage,
      env,
      meta,
      localRpc,
      LFS_UNREFERENCED_DUE_KEY,
      nowSecs,
      "unreferenced",
    );
  }

  // 4. Reschedule next alarm if pending work remains (or leave getAlarm() === null when idle).
  await scheduleNextAlarm(storage, sqlHost);
}
