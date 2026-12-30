import { DurableObject } from "cloudflare:workers";
import firehoseInitSql from "../../../sql/firehose/0001_init.sql?raw";
import firehoseTotalBytesSql from "../../../sql/firehose/0002_total_bytes.sql?raw";
import { toSqlBlob } from "../lib/encoding.js";
import { PortBridgeError, errJson, okJson } from "../lib/errors.js";
import {
  makeErrorFrame,
  makeInfoFrame,
  parseFirehoseCursor,
  stampFirehoseFrame,
} from "../runtime/wasm.js";
import { applyMigrationsInTransaction, nowUnixSecs, type SchemaMigration } from "./util.js";

export const FIREHOSE_MIGRATIONS: readonly SchemaMigration[] = [
  { version: 1, sql: firehoseInitSql },
  { version: 2, sql: firehoseTotalBytesSql },
];

const DEFAULT_RETENTION_SECS = 72 * 60 * 60;
const MAX_RETAINED_BYTES = 128 * 1024 * 1024;
const MAX_SYNC_REPLAY_FRAMES = 2_000;
const MAX_SYNC_REPLAY_BYTES = 16 * 1024 * 1024;
const PRUNE_BATCH_SIZE = 512;
const WS_REPLAY_BATCH_SIZE = 1000;
const WS_CLOSE_POLICY_VIOLATION = 1008;

/**
 * Enforces both age (`maxAgeSecs`) and total retained byte (`maxRetainedBytes`)
 * caps on `firehose_frames`, pruning oldest frames first while always retaining
 * `keepSeq`.
 */
export function pruneRetainedFirehoseFrames(
  sql: SqlStorage,
  nowSecs: number,
  keepSeq: number,
  maxAgeSecs = DEFAULT_RETENTION_SECS,
  maxRetainedBytes = MAX_RETAINED_BYTES,
): void {
  const cutoff = Math.max(0, nowSecs - maxAgeSecs);
  const ageDeleted = sql
    .exec<{ size: number }>(
      "DELETE FROM firehose_frames WHERE created_at < ? AND seq < ? RETURNING LENGTH(bytes) AS size",
      cutoff,
      keepSeq,
    )
    .toArray();
  let ageDeletedBytes = 0;
  for (const row of ageDeleted) {
    ageDeletedBytes += row.size;
  }

  const metaRow = sql
    .exec<{ total_bytes: number }>("SELECT total_bytes FROM firehose_meta WHERE id = 1")
    .toArray()[0];
  const hasMeta = metaRow !== undefined;
  let totalBytes = hasMeta
    ? Math.max(0, metaRow.total_bytes - ageDeletedBytes)
    : (sql
        .exec<{ total: number }>(
          "SELECT COALESCE(SUM(LENGTH(bytes)), 0) AS total FROM firehose_frames",
        )
        .toArray()[0]?.total ?? 0);

  let sizeDeletedBytes = 0;
  while (totalBytes > maxRetainedBytes) {
    const batch = sql
      .exec<{ seq: number; size: number }>(
        "SELECT seq, LENGTH(bytes) AS size FROM firehose_frames WHERE seq < ? ORDER BY seq ASC LIMIT ?",
        keepSeq,
        PRUNE_BATCH_SIZE,
      )
      .toArray();
    if (batch.length === 0) {
      break;
    }
    let bytesToDrop = 0;
    let cutoffSeq = batch[0]!.seq;
    for (const row of batch) {
      bytesToDrop += row.size;
      cutoffSeq = row.seq;
      if (totalBytes - bytesToDrop <= maxRetainedBytes) {
        break;
      }
    }
    sql.exec("DELETE FROM firehose_frames WHERE seq <= ?", cutoffSeq);
    totalBytes = Math.max(0, totalBytes - bytesToDrop);
    sizeDeletedBytes += bytesToDrop;
  }

  if (hasMeta) {
    if (ageDeletedBytes > 0 || sizeDeletedBytes > 0) {
      sql.exec("UPDATE firehose_meta SET total_bytes = ? WHERE id = 1", totalBytes);
    }
  } else {
    sql.exec(
      "INSERT INTO firehose_meta (id, latest_seq, total_bytes) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET total_bytes = excluded.total_bytes",
      keepSeq,
      totalBytes,
    );
  }
}

/**
 * Computes a strictly bounded synchronous replay window ending at the latest
 * retained frame so reconnecting with a deep backlog cannot lock `FirehoseDO`.
 */
export function planSyncReplayWindow(
  sql: SqlStorage,
  cursor: number,
  maxFrames = MAX_SYNC_REPLAY_FRAMES,
  maxBytes = MAX_SYNC_REPLAY_BYTES,
): { startAfterSeq: number; truncated: boolean } {
  const boundedFrames = Math.max(1, Math.floor(maxFrames));
  const boundedBytes = Math.max(1, Math.floor(maxBytes));
  const rows = sql
    .exec<{ seq: number; size: number }>(
      "SELECT seq, LENGTH(bytes) AS size FROM firehose_frames WHERE seq > ? ORDER BY seq DESC LIMIT ?",
      cursor,
      boundedFrames + 1,
    )
    .toArray();

  if (rows.length === 0) {
    return { startAfterSeq: cursor, truncated: false };
  }

  let truncated = rows.length > boundedFrames;
  const scanCount = Math.min(rows.length, boundedFrames);
  let accumBytes = 0;
  let windowStartSeq = rows[0]!.seq;

  for (let i = 0; i < scanCount; i++) {
    const row = rows[i]!;
    if (i > 0 && accumBytes + row.size > boundedBytes) {
      truncated = true;
      break;
    }
    accumBytes += row.size;
    windowStartSeq = row.seq;
  }

  return {
    startAfterSeq: truncated ? windowStartSeq - 1 : cursor,
    truncated,
  };
}

interface WsAttachment {
  lastSeq: number;
}

function badRequest(message: string): Response {
  return Response.json(
    { error: "InvalidRequest", message },
    { status: 400, headers: { "Access-Control-Allow-Origin": "*" } },
  );
}

/**
 * Global Public Firehose SQLite Durable Object
 * (`env.FIREHOSE_DO.getByName("global")`).
 *
 * Uses the Cloudflare WebSocket Hibernation API (`acceptWebSocket`,
 * `serializeAttachment`, `setWebSocketAutoResponse`) to hold idle firehose
 * subscribers at zero compute cost while guaranteeing strictly monotonic `seq`
 * across replayed and live frames.
 */
export class FirehoseDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    void ctx.blockConcurrencyWhile(async () => {
      applyMigrationsInTransaction(this.ctx.storage, FIREHOSE_MIGRATIONS);
    });
  }

  private latestSeqSync(): number {
    const metaRow = this.ctx.storage.sql
      .exec<{ latest_seq: number }>("SELECT latest_seq FROM firehose_meta WHERE id = 1")
      .toArray()[0];
    const framesRow = this.ctx.storage.sql
      .exec<{ max_seq: number }>("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM firehose_frames")
      .toArray()[0];
    return Math.max(metaRow?.latest_seq ?? 0, framesRow?.max_seq ?? 0);
  }

  private oldestSeqSync(): number | null {
    const row = this.ctx.storage.sql
      .exec<{ min_seq: number | null }>("SELECT MIN(seq) AS min_seq FROM firehose_frames")
      .toArray()[0];
    return row?.min_seq ?? null;
  }

  private replayRawSync(
    afterSeq: number,
    limit: number,
  ): { seq: number; repo_did: string; rev: string; bytes: Uint8Array }[] {
    const rows = this.ctx.storage.sql
      .exec<{ seq: number; repo_did: string; rev: string; bytes: ArrayBuffer }>(
        "SELECT seq, repo_did, rev, bytes FROM firehose_frames WHERE seq > ? ORDER BY seq ASC LIMIT ?",
        afterSeq,
        Math.max(0, Math.floor(limit)),
      )
      .toArray();
    return rows.map((r) => ({
      seq: r.seq,
      repo_did: r.repo_did,
      rev: r.rev,
      bytes: new Uint8Array(r.bytes),
    }));
  }

  async firehoseRpc(method: string, payloadJson: string): Promise<string> {
    try {
      const payload: unknown = payloadJson.length > 0 ? JSON.parse(payloadJson) : {};
      switch (method) {
        case "deliverPublicFrame": {
          const p = payload as { repo_did: string; rev: string; frame_b64: string };
          return okJson(
            this.handleDeliverPublicFrame(p.repo_did, p.rev, Uint8Array.fromBase64(p.frame_b64)),
          );
        }
        default:
          return errJson(
            PortBridgeError.unsupported(`unknown FirehoseDO firehoseRpc method: ${method}`),
          );
      }
    } catch (err) {
      return errJson(err);
    }
  }

  private handleDeliverPublicFrame(repoDid: string, rev: string, frameBytes: Uint8Array): number {
    const outcome = this.ctx.storage.transactionSync(() => {
      const existing = this.ctx.storage.sql
        .exec<{ seq: number }>(
          "SELECT seq FROM firehose_frames WHERE repo_did = ? AND rev = ?",
          repoDid,
          rev,
        )
        .toArray()[0];
      if (existing) {
        return { seq: existing.seq, isNew: false as const };
      }

      const now = nowUnixSecs();
      const seq = this.latestSeqSync() + 1;
      const stamped = stampFirehoseFrame(frameBytes, BigInt(seq));

      this.ctx.storage.sql.exec(
        "INSERT INTO firehose_frames (seq, repo_did, rev, bytes, created_at) VALUES (?, ?, ?, ?, ?)",
        seq,
        repoDid,
        rev,
        toSqlBlob(stamped),
        now,
      );

      this.ctx.storage.sql.exec(
        "INSERT INTO firehose_meta (id, latest_seq, total_bytes) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET latest_seq = MAX(latest_seq, excluded.latest_seq), total_bytes = total_bytes + excluded.total_bytes",
        seq,
        stamped.byteLength,
      );

      pruneRetainedFirehoseFrames(this.ctx.storage.sql, now, seq);

      return { seq, isNew: true as const, stamped };
    });

    if (outcome.isNew) {
      for (const ws of this.ctx.getWebSockets()) {
        const attachment = ws.deserializeAttachment() as WsAttachment | null;
        if (attachment && outcome.seq <= attachment.lastSeq) {
          continue;
        }
        try {
          ws.send(outcome.stamped);
          ws.serializeAttachment({ lastSeq: outcome.seq } satisfies WsAttachment);
        } catch {
          try {
            ws.close(1011, "send failed");
          } catch {
            // Socket already closed.
          }
        }
      }
    }

    return outcome.seq;
  }

  // WebSocket Hibernation `com.atproto.sync.subscribeRepos`

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const upgradeHeader = request.headers.get("Upgrade");
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
      return badRequest("com.atproto.sync.subscribeRepos requires a WebSocket upgrade");
    }

    let cursor: number | null = null;
    try {
      const parsed = parseFirehoseCursor(url.searchParams.get("cursor"));
      cursor = parsed !== undefined ? Number(parsed) : null;
    } catch (err) {
      return badRequest(
        err instanceof Error ? err.message : "cursor must be a non-negative integer",
      );
    }

    const webSocketPair = new WebSocketPair();
    const client = webSocketPair[0];
    const server = webSocketPair[1];

    // Synchronous accept + replay + attachment update guarantees zero missed or
    // duplicated frames across the replay-to-live boundary.
    this.ctx.acceptWebSocket(server);

    const latest = this.latestSeqSync();
    if (cursor !== null) {
      if (cursor > latest) {
        const errFrame = makeErrorFrame(
          "FutureCursor",
          `cursor ${cursor} is ahead of latest sequence ${latest}`,
        );
        server.send(errFrame);
        server.close(WS_CLOSE_POLICY_VIOLATION, "FutureCursor");
        server.serializeAttachment({ lastSeq: latest } satisfies WsAttachment);
        return new Response(null, { status: 101, webSocket: client });
      }

      const oldest = this.oldestSeqSync();
      const outdatedByRetention = oldest !== null && cursor < Math.max(0, oldest - 1);
      const replayPlan = planSyncReplayWindow(this.ctx.storage.sql, cursor);
      if (outdatedByRetention || replayPlan.truncated) {
        const message = replayPlan.truncated
          ? `requested cursor ${cursor} exceeds per-connect replay window; fast-forwarding to sequence ${replayPlan.startAfterSeq + 1}`
          : `requested cursor ${cursor} is older than earliest retained sequence ${oldest}`;
        const infoFrame = makeInfoFrame("OutdatedCursor", message);
        server.send(infoFrame);
      }

      let lastSeq = replayPlan.startAfterSeq;
      let replayedCount = 0;
      while (replayedCount < MAX_SYNC_REPLAY_FRAMES) {
        const batchLimit = Math.min(WS_REPLAY_BATCH_SIZE, MAX_SYNC_REPLAY_FRAMES - replayedCount);
        const batch = this.replayRawSync(lastSeq, batchLimit);
        for (const frame of batch) {
          server.send(frame.bytes);
          lastSeq = frame.seq;
          replayedCount += 1;
        }
        if (batch.length < batchLimit) {
          break;
        }
      }
      server.serializeAttachment({ lastSeq } satisfies WsAttachment);
    } else {
      server.serializeAttachment({ lastSeq: latest } satisfies WsAttachment);
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
    _wasClean: boolean,
  ): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed.
    }
  }

  override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    try {
      ws.close(1011, "websocket error");
    } catch {
      // Socket already closed.
    }
  }
}
