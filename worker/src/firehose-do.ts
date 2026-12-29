import { DurableObject } from "cloudflare:workers";
import { nowUnixSecs } from "./do-util.js";
import { base64ToBytes, bytesToBase64, fromSqlBlob, toSqlBlob } from "./encoding.js";
import { PortBridgeError, errJson, okJson } from "./errors.js";
import {
  make_error_frame,
  make_info_frame,
  parse_firehose_cursor,
  stamp_firehose_frame,
} from "./wasm-runtime.js";

const SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS firehose_frames (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_did TEXT NOT NULL,
    rev TEXT NOT NULL,
    bytes BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(repo_did, rev)
  )`,
  `CREATE INDEX IF NOT EXISTS firehose_created_at ON firehose_frames (created_at)`,
  `CREATE TABLE IF NOT EXISTS firehose_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    latest_seq INTEGER NOT NULL
  )`,
];

const DEFAULT_RETENTION_SECS = 72 * 60 * 60;
const WS_REPLAY_BATCH_SIZE = 1000;
const WS_CLOSE_POLICY_VIOLATION = 1008;

interface WsAttachment {
  lastSeq: number;
}

interface FirehoseFrameDto {
  seq: number;
  repo_did: string;
  rev: string;
  bytes_b64: string;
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
      for (const stmt of SCHEMA_STATEMENTS) {
        this.ctx.storage.sql.exec(stmt);
      }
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
      bytes: fromSqlBlob(r.bytes),
    }));
  }

  async firehoseRpc(method: string, payloadJson: string): Promise<string> {
    try {
      const payload: unknown = payloadJson.length > 0 ? JSON.parse(payloadJson) : {};
      switch (method) {
        case "deliverPublicFrame": {
          const p = payload as { repo_did: string; rev: string; frame_b64: string };
          return okJson(
            this.handleDeliverPublicFrame(p.repo_did, p.rev, base64ToBytes(p.frame_b64)),
          );
        }
        case "latestSeq":
          return okJson(this.latestSeqSync());
        case "oldestSeq":
          return okJson(this.oldestSeqSync());
        case "replayFrames": {
          const p = payload as { after_seq: number; limit: number };
          const frames: FirehoseFrameDto[] = this.replayRawSync(p.after_seq, p.limit).map((f) => ({
            seq: f.seq,
            repo_did: f.repo_did,
            rev: f.rev,
            bytes_b64: bytesToBase64(f.bytes),
          }));
          return okJson(frames);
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
      const inserted = this.ctx.storage.sql
        .exec<{ seq: number }>(
          "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?, ?, ?, ?) RETURNING seq",
          repoDid,
          rev,
          toSqlBlob(frameBytes),
          now,
        )
        .one();
      const seq = inserted.seq;

      this.ctx.storage.sql.exec(
        "INSERT INTO firehose_meta (id, latest_seq) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET latest_seq = MAX(latest_seq, excluded.latest_seq)",
        seq,
      );

      const cutoff = Math.max(0, now - DEFAULT_RETENTION_SECS);
      this.ctx.storage.sql.exec("DELETE FROM firehose_frames WHERE created_at < ?", cutoff);

      const stamped = stamp_firehose_frame(frameBytes, BigInt(seq));
      this.ctx.storage.sql.exec(
        "UPDATE firehose_frames SET bytes = ? WHERE seq = ?",
        toSqlBlob(stamped),
        seq,
      );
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

  // -------------------------------------------------------------------------
  // WebSocket Hibernation `com.atproto.sync.subscribeRepos`
  // -------------------------------------------------------------------------

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const upgradeHeader = request.headers.get("Upgrade");
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
      return badRequest("com.atproto.sync.subscribeRepos requires a WebSocket upgrade");
    }

    let cursor: number | null = null;
    try {
      const parsed = parse_firehose_cursor(url.searchParams.get("cursor"));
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
        const errFrame = make_error_frame(
          "FutureCursor",
          `cursor ${cursor} is ahead of latest sequence ${latest}`,
        );
        server.send(errFrame);
        server.close(WS_CLOSE_POLICY_VIOLATION, "FutureCursor");
        server.serializeAttachment({ lastSeq: latest } satisfies WsAttachment);
        return new Response(null, { status: 101, webSocket: client });
      }

      const oldest = this.oldestSeqSync();
      if (oldest !== null && cursor < Math.max(0, oldest - 1)) {
        const infoFrame = make_info_frame(
          "OutdatedCursor",
          `requested cursor ${cursor} is older than earliest retained sequence ${oldest}`,
        );
        server.send(infoFrame);
      }

      let lastSeq = cursor;
      while (true) {
        const batch = this.replayRawSync(lastSeq, WS_REPLAY_BATCH_SIZE);
        for (const frame of batch) {
          server.send(frame.bytes);
          lastSeq = frame.seq;
        }
        if (batch.length < WS_REPLAY_BATCH_SIZE) {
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
