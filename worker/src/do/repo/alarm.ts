import { buildKnotConfig } from "../../config.js";
import type { RpcEnvelope } from "../../lib/errors.js";
import { createHostBridge } from "../../runtime/bridge.js";
import { runLfsGc, runRepoCompaction } from "../../runtime/wasm.js";
import type { HostedRepoDto } from "../../types.js";
import { nowUnixSecs } from "../util.js";
import { markOutboxDelivered } from "./atproto-store.js";
import { packObjectKey } from "./git-store.js";
import { lookupLfsObjects } from "./lfs.js";

const MAX_OUTBOX_BACKOFF_SECS = 3600;
const COMPACTION_BASE_BACKOFF_SECS = 30;
const MAX_COMPACTION_BACKOFF_SECS = 3600;
const RETIRED_PACK_RETRY_BACKOFF_SECS = 60;
const OUTBOX_ALARM_BATCH = 64;
const RETIRED_PACK_ALARM_BATCH = 128;
const UNVERIFIED_LFS_GRACE_SECS = 3600;
const LFS_PRESIGN_EXPIRES_SECS = 900;
const UNVERIFIED_LFS_LIST_LIMIT = 500;
const UNVERIFIED_LFS_ALARM_BATCH = 128;
const LFS_SWEEP_RETRY_BACKOFF_SECS = 60;
const LFS_OID_RE = /^[0-9a-f]{64}$/;

export const COMPACTION_RETRY_KEY = "_compaction_retry_attempts";
export const LFS_UNVERIFIED_DUE_KEY = "lfs_unverified_due_at";
export const LFS_UNREFERENCED_DUE_KEY = "lfs_unreferenced_due_at";
export const UNVERIFIED_LFS_INITIAL_DELAY_SECS =
  UNVERIFIED_LFS_GRACE_SECS + LFS_PRESIGN_EXPIRES_SECS;
export const UNREFERENCED_LFS_GRACE_SECS = 24 * 3600;

export async function scheduleLfsDue(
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
  now: number,
  nextDueAt: number | null,
): Promise<void> {
  const current = await storage.get<number>(key);
  let target = nextDueAt;
  if (current !== undefined && current > now) {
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
  now: number,
  repoDid: string,
  reason: string,
): Promise<void> {
  const prevAttempts = (await storage.get<number>(COMPACTION_RETRY_KEY)) ?? 0;
  const nextAttempts = prevAttempts + 1;
  const backoffSecs = Math.min(
    MAX_COMPACTION_BACKOFF_SECS,
    COMPACTION_BASE_BACKOFF_SECS * (1 << Math.min(nextAttempts - 1, 8)),
  );
  const nextRetryAt = now + backoffSecs;
  await storage.put(COMPACTION_RETRY_KEY, nextAttempts);
  storage.sql.exec(
    "INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, ?)",
    nextRetryAt,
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

export async function scheduleNextAlarm(storage: DurableObjectStorage): Promise<void> {
  const outboxMin = storage.sql
    .exec<{ next_at: number | null }>(
      "SELECT MIN(next_retry_at) AS next_at FROM outbox WHERE delivered = 0 AND visibility = 'public'",
    )
    .toArray()[0]?.next_at;

  const packMin = storage.sql
    .exec<{ next_at: number | null }>(
      "SELECT MIN(retiring_at) AS next_at FROM git_packs WHERE state = 'retiring' AND retiring_at IS NOT NULL",
    )
    .toArray()[0]?.next_at;

  const compactAt = storage.sql
    .exec<{ scheduled_at: number }>(
      "SELECT scheduled_at FROM compaction_schedule WHERE id = 1",
    )
    .toArray()[0]?.scheduled_at;

  const lfsDue = await storage.get<number>([LFS_UNVERIFIED_DUE_KEY, LFS_UNREFERENCED_DUE_KEY]);
  const lfsUnverifiedDueAt = lfsDue.get(LFS_UNVERIFIED_DUE_KEY);
  const lfsUnreferencedDueAt = lfsDue.get(LFS_UNREFERENCED_DUE_KEY);

  const candidates: number[] = [];
  if (typeof outboxMin === "number") {
    candidates.push(outboxMin);
  }
  if (typeof packMin === "number") {
    candidates.push(packMin);
  }
  if (typeof compactAt === "number") {
    candidates.push(compactAt);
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

async function sweepUnverifiedLfsObjects(
  storage: DurableObjectStorage,
  env: Env,
  repoDid: string,
  now: number,
): Promise<number | null> {
  const prefix = `lfs/${repoDid}/`;
  try {
    let cursor: string | undefined;
    let deleted = 0;
    let nextDueAt: number | null = null;
    let truncated = false;

    while (true) {
      const listOpts: R2ListOptions = {
        prefix,
        limit: UNVERIFIED_LFS_LIST_LIMIT,
      };
      if (cursor !== undefined) {
        listOpts.cursor = cursor;
      }
      const listed = await env.OBJECTS.list(listOpts);
      if (listed.objects.length > 0) {
        const pageItems: { key: string; oid: string; uploadedSecs: number }[] = [];
        for (const obj of listed.objects) {
          if (!obj.key.startsWith(prefix)) {
            continue;
          }
          const oid = obj.key.slice(prefix.length);
          if (!LFS_OID_RE.test(oid)) {
            continue;
          }
          const uploadedSecs = obj.uploaded ? Math.floor(obj.uploaded.getTime() / 1000) : null;
          if (uploadedSecs === null) {
            continue;
          }
          pageItems.push({ key: obj.key, oid, uploadedSecs });
        }

        if (pageItems.length > 0) {
          const verified = lookupLfsObjects(
            storage.sql,
            pageItems.map((c) => c.oid),
          );
          const remaining = Math.max(0, UNVERIFIED_LFS_ALARM_BATCH - deleted);
          const staleKeys: string[] = [];
          for (const item of pageItems) {
            if (Object.prototype.hasOwnProperty.call(verified, item.oid)) {
              continue;
            }
            if (now - item.uploadedSecs >= UNVERIFIED_LFS_GRACE_SECS) {
              if (staleKeys.length < remaining) {
                staleKeys.push(item.key);
              } else {
                truncated = true;
              }
            } else {
              const dueAt = item.uploadedSecs + UNVERIFIED_LFS_GRACE_SECS;
              nextDueAt = nextDueAt === null ? dueAt : Math.min(nextDueAt, dueAt);
            }
          }

          if (staleKeys.length > 0) {
            await env.OBJECTS.delete(staleKeys);
            deleted += staleKeys.length;
          }
        }
      }

      if (truncated) {
        break;
      }

      const nextCursor = listed.truncated ? listed.cursor : undefined;
      if (!nextCursor || nextCursor === cursor) {
        break;
      }
      if (deleted >= UNVERIFIED_LFS_ALARM_BATCH) {
        truncated = true;
        break;
      }
      cursor = nextCursor;
    }

    if (truncated) {
      const retryAt = now + LFS_SWEEP_RETRY_BACKOFF_SECS;
      nextDueAt = nextDueAt === null ? retryAt : Math.min(nextDueAt, retryAt);
    }

    return nextDueAt;
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "repo_do_unverified_lfs_gc_failed",
        repo: repoDid,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    return now + LFS_SWEEP_RETRY_BACKOFF_SECS;
  }
}

export async function runRepoAlarm(
  storage: DurableObjectStorage,
  env: Env,
  meta: HostedRepoDto,
  localRpc: (method: string, payloadJson: string) => Promise<string>,
): Promise<void> {
  const now = nowUnixSecs();

  // 1. Retry undelivered PUBLIC outbox frames to FIREHOSE_DO with exponential backoff.
  const pendingOutbox = storage.sql
    .exec<{ rev: string; frame: ArrayBuffer; attempts: number }>(
      "SELECT rev, frame, attempts FROM outbox WHERE delivered = 0 AND visibility = 'public' AND next_retry_at <= ? ORDER BY rev ASC LIMIT ?",
      now,
      OUTBOX_ALARM_BATCH,
    )
    .toArray();

  if (pendingOutbox.length > 0) {
    const firehose = env.FIREHOSE_DO.getByName("global");
    for (const entry of pendingOutbox) {
      try {
        const respRaw = await firehose.firehoseRpc(
          "deliverPublicFrame",
          JSON.stringify({
            repo_did: meta.did,
            rev: entry.rev,
            frame_b64: new Uint8Array(entry.frame).toBase64(),
          }),
        );
        const parsed = JSON.parse(respRaw) as RpcEnvelope<number>;
        if ("err" in parsed) {
          throw new Error("message" in parsed.err ? parsed.err.message : parsed.err.code);
        }
        markOutboxDelivered(storage.sql, entry.rev);
      } catch (err) {
        const nextAttempts = entry.attempts + 1;
        const backoffSecs = Math.min(MAX_OUTBOX_BACKOFF_SECS, 1 << Math.min(nextAttempts, 12));
        const nextRetryAt = now + backoffSecs;
        storage.sql.exec(
          "UPDATE outbox SET attempts = ?, next_retry_at = ? WHERE rev = ?",
          nextAttempts,
          nextRetryAt,
          entry.rev,
        );
        console.error(
          JSON.stringify({
            event: "repo_do_outbox_retry_failed",
            repo: meta.did,
            rev: entry.rev,
            attempts: nextAttempts,
            next_retry_at: nextRetryAt,
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      }
    }
  }

  // 2. Run due LSM packfile compaction via WASM (or offload.ts when configured).
  //    Only clear `compaction_schedule` after compaction succeeds (or when no
  //    active packs exist); on failure or missing signing key, reschedule with
  //    exponential backoff instead of dropping compaction.
  const dueCompaction = storage.sql
    .exec<{ scheduled_at: number }>(
      "SELECT scheduled_at FROM compaction_schedule WHERE id = 1 AND scheduled_at <= ?",
      now,
    )
    .toArray()[0];

  let compactionRan = false;
  if (dueCompaction) {
    const activePackCount =
      storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_packs WHERE state = 'active'")
        .toArray()[0]?.cnt ?? 0;

    if (activePackCount === 0) {
      storage.sql.exec("DELETE FROM compaction_schedule WHERE scheduled_at <= ?", now);
      await storage.delete(COMPACTION_RETRY_KEY);
    } else {
      const signingKeyHex = env.PRUSIK_SIGNING_KEY_HEX?.trim();
      if (!signingKeyHex) {
        await scheduleCompactionRetry(
          storage,
          now,
          meta.did,
          "PRUSIK_SIGNING_KEY_HEX secret is not configured",
        );
      } else {
        try {
          const configJson = JSON.stringify(buildKnotConfig(env));
          const bridge = createHostBridge(env, {
            localRepo: {
              repoDid: meta.did,
              rpc: localRpc,
            },
          });
          const summary = await runRepoCompaction(meta.did, configJson, signingKeyHex, bridge);
          compactionRan = true;
          storage.sql.exec("DELETE FROM compaction_schedule WHERE scheduled_at <= ?", now);
          await storage.delete(COMPACTION_RETRY_KEY);
          console.log(
            JSON.stringify({
              event: "repo_do_compaction_completed",
              repo: meta.did,
              new_pack_id: summary.new_pack_id ?? null,
              packs_merged: summary.packs_merged,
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
            now,
            meta.did,
            err instanceof Error ? err.message : String(err),
          );
        }
      }
    }
  }

  // 3. Delete retired packs past `retiring_at <= now` from R2 and SQLite.
  const retiredPacks = storage.sql
    .exec<{ pack_id: string; inline_bytes: ArrayBuffer | null }>(
      "SELECT pack_id, inline_bytes FROM git_packs WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ? ORDER BY retiring_at ASC, pack_id ASC LIMIT ?",
      now,
      RETIRED_PACK_ALARM_BATCH,
    )
    .toArray();

  if (retiredPacks.length > 0) {
    const packIdsJson = JSON.stringify(retiredPacks.map((p) => p.pack_id));
    const remoteKeys = retiredPacks
      .filter((p) => p.inline_bytes === null)
      .map((p) => packObjectKey(meta.did, p.pack_id));

    try {
      if (remoteKeys.length > 0) {
        await env.OBJECTS.delete(remoteKeys);
      }
      storage.transactionSync(() => {
        const deletedIds = storage.sql
          .exec<{ pack_id: string }>(
            "DELETE FROM git_packs WHERE pack_id IN (SELECT value FROM json_each(?)) AND state = 'retiring' RETURNING pack_id",
            packIdsJson,
          )
          .toArray()
          .map((r) => r.pack_id);
        if (deletedIds.length > 0) {
          storage.sql.exec(
            "DELETE FROM git_objects WHERE pack_id IN (SELECT value FROM json_each(?))",
            JSON.stringify(deletedIds),
          );
        }
      });
    } catch (err) {
      const retryAt = now + RETIRED_PACK_RETRY_BACKOFF_SECS;
      storage.sql.exec(
        "UPDATE git_packs SET retiring_at = ? WHERE pack_id IN (SELECT value FROM json_each(?)) AND state = 'retiring'",
        retryAt,
        packIdsJson,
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

  // 3b. Sweep abandoned unverified R2 LFS blobs when due (or after compaction),
  //     persisting the earliest remaining grace expiry or retry backoff.
  const lfsUnverifiedDueAt = await storage.get<number>(LFS_UNVERIFIED_DUE_KEY);
  if ((lfsUnverifiedDueAt !== undefined && lfsUnverifiedDueAt <= now) || compactionRan) {
    const nextDueAt = await sweepUnverifiedLfsObjects(storage, env, meta.did, now);
    await updateLfsDueAfterSweep(storage, LFS_UNVERIFIED_DUE_KEY, now, nextDueAt);
  }

  // 3c. Garbage-collect verified unreferenced LFS objects via WASM when due
  //     (including on LFS-only repos with 0 Git packs or no compaction schedule).
  const lfsUnreferencedDueAt = await storage.get<number>(LFS_UNREFERENCED_DUE_KEY);
  if (lfsUnreferencedDueAt !== undefined && lfsUnreferencedDueAt <= now) {
    const signingKeyHex = env.PRUSIK_SIGNING_KEY_HEX?.trim();
    if (!signingKeyHex) {
      const retryAt = now + LFS_SWEEP_RETRY_BACKOFF_SECS;
      await updateLfsDueAfterSweep(storage, LFS_UNREFERENCED_DUE_KEY, now, retryAt);
      console.error(
        JSON.stringify({
          event: "repo_do_lfs_gc_retry_scheduled",
          repo: meta.did,
          next_retry_at: retryAt,
          reason: "PRUSIK_SIGNING_KEY_HEX secret is not configured",
        }),
      );
    } else {
      try {
        const configJson = JSON.stringify(buildKnotConfig(env));
        const bridge = createHostBridge(env, {
          localRepo: {
            repoDid: meta.did,
            rpc: localRpc,
          },
        });
        const outcome = await runLfsGc(meta.did, configJson, signingKeyHex, bridge);
        await updateLfsDueAfterSweep(
          storage,
          LFS_UNREFERENCED_DUE_KEY,
          now,
          outcome.next_due_at ?? null,
        );
        if (outcome.deleted > 0) {
          console.log(
            JSON.stringify({
              event: "repo_do_lfs_gc_completed",
              repo: meta.did,
              deleted: outcome.deleted,
              next_due_at: outcome.next_due_at ?? null,
            }),
          );
        }
      } catch (err) {
        const retryAt = now + LFS_SWEEP_RETRY_BACKOFF_SECS;
        await updateLfsDueAfterSweep(storage, LFS_UNREFERENCED_DUE_KEY, now, retryAt);
        console.error(
          JSON.stringify({
            event: "repo_do_lfs_gc_failed",
            repo: meta.did,
            next_retry_at: retryAt,
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      }
    }
  }

  // 4. Reschedule next alarm if pending outbox retries, future pack retirements,
  //    compactions, or LFS sweeps remain (and guarantee getAlarm() === null when idle).
  await scheduleNextAlarm(storage);
}
