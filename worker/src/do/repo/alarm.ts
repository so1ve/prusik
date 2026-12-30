import { buildKnotConfig } from "../../config.js";
import type { RpcEnvelope } from "../../lib/errors.js";
import { createHostBridge } from "../../runtime/bridge.js";
import { wasmRunRepoCompaction } from "../../runtime/wasm.js";
import type { HostedRepoDto } from "../../types.js";
import { nowUnixSecs } from "../util.js";
import { markOutboxDelivered } from "./atproto-store.js";
import { packObjectKey } from "./git-store.js";

const MAX_OUTBOX_BACKOFF_SECS = 3600;
const COMPACTION_BASE_BACKOFF_SECS = 30;
const MAX_COMPACTION_BACKOFF_SECS = 3600;
const RETIRED_PACK_RETRY_BACKOFF_SECS = 60;
const OUTBOX_ALARM_BATCH = 64;
const RETIRED_PACK_ALARM_BATCH = 128;

export const COMPACTION_RETRY_KEY = "_compaction_retry_attempts";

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
          const summary = await wasmRunRepoCompaction(meta.did, configJson, signingKeyHex, bridge);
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

  // 4. Reschedule next alarm if pending outbox retries, future pack retirements,
  //    or future compactions remain (and guarantee getAlarm() === null when idle).
  await scheduleNextAlarm(storage);
}
