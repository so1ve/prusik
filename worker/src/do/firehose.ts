import { DurableObject } from "cloudflare:workers";
import { jsonError } from "../runtime/http-streaming.js";
import {
  doFirehosePlanReplay,
  doFirehoseReplayBatch,
  doFirehoseRpc,
  doMigrateFirehose,
  parseFirehoseCursor,
  type SqlHost,
} from "../runtime/wasm.js";
import { createSqlHost, logUnexpectedRpcError, nowUnixSecs } from "./sql-host.js";

const WS_REPLAY_BATCH_SIZE = 1_000;
const WS_CLOSE_POLICY_VIOLATION = 1008;

interface WsAttachment {
  lastSeq: number;
}

export function validateSubscribeReposRequest(
  request: Request,
  url: URL,
): { ok: true; cursor: bigint | undefined } | { ok: false; response: Response } {
  const hasAuth = request.headers.has("Authorization");
  let cursor: bigint | undefined;
  try {
    cursor = parseFirehoseCursor(url.searchParams.get("cursor"));
  } catch (err) {
    return {
      ok: false,
      response: jsonError(
        400,
        "InvalidRequest",
        err instanceof Error ? err.message : "cursor must be a non-negative integer",
        hasAuth,
      ),
    };
  }

  const upgrade = request.headers.get("Upgrade");
  if (!upgrade || upgrade.toLowerCase() !== "websocket") {
    return {
      ok: false,
      response: jsonError(
        400,
        "InvalidRequest",
        "com.atproto.sync.subscribeRepos requires a WebSocket upgrade",
        hasAuth,
      ),
    };
  }

  return { ok: true, cursor };
}

/**
 * Global Public Firehose SQLite Durable Object
 * (`env.FIREHOSE_DO.getByName("global")`).
 *
 * Delegates schema migrations, monotonic frame sequencing, CBOR stamping,
 * retention eviction, and bounded replay planning to `prusik-sqlite` inside
 * `prusik-wasm`, while managing Cloudflare WebSocket Hibernation fan-out.
 */
export class FirehoseDO extends DurableObject<Env> {
  private readonly sqlHost: SqlHost;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sqlHost = createSqlHost(this.ctx.storage);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    void ctx.blockConcurrencyWhile(async () => {
      doMigrateFirehose(this.sqlHost, nowUnixSecs());
    });
  }

  private broadcastFrame(seq: number, frameBytes: Uint8Array): void {
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment() as WsAttachment | null;
      if (attachment && seq <= attachment.lastSeq) {
        continue;
      }
      try {
        ws.send(frameBytes);
        ws.serializeAttachment({ lastSeq: seq } satisfies WsAttachment);
      } catch {
        try {
          ws.close(1011, "send failed");
        } catch {
          // Socket already closed.
        }
      }
    }
  }

  async firehoseRpc(method: string, payloadJson: string): Promise<string> {
    const outcome = doFirehoseRpc(this.sqlHost, method, payloadJson, nowUnixSecs());
    if (outcome.broadcastSeq !== undefined && outcome.broadcastFrame !== undefined) {
      this.broadcastFrame(outcome.broadcastSeq, outcome.broadcastFrame);
    }
    logUnexpectedRpcError("FirehoseDO firehoseRpc", method, outcome.unexpectedError);
    return outcome.envelopeJson;
  }

  // WebSocket Hibernation `com.atproto.sync.subscribeRepos`

  override async fetch(request: Request): Promise<Response> {
    const validated = validateSubscribeReposRequest(request, new URL(request.url));
    if (!validated.ok) {
      return validated.response;
    }

    // Plan replay synchronously before accepting the WebSocket so storage
    // errors never leave a zombie accepted socket, while zero `await`s keep
    // the replay-to-live handoff atomic.
    const plan = doFirehosePlanReplay(this.sqlHost, validated.cursor);

    const webSocketPair = new WebSocketPair();
    const client = webSocketPair[0];
    const server = webSocketPair[1];

    this.ctx.acceptWebSocket(server);

    try {
      if (plan.kind === "live") {
        server.serializeAttachment({ lastSeq: plan.latestSeq } satisfies WsAttachment);
      } else if (plan.kind === "future_cursor") {
        server.send(plan.errorFrame);
        server.close(WS_CLOSE_POLICY_VIOLATION, "FutureCursor");
        server.serializeAttachment({ lastSeq: plan.latestSeq } satisfies WsAttachment);
      } else {
        if (plan.infoFrame) {
          server.send(plan.infoFrame);
        }
        let lastSeq = plan.afterSeq;
        let replayedCount = 0;
        while (replayedCount < plan.maxFrames) {
          const batchLimit = Math.min(WS_REPLAY_BATCH_SIZE, plan.maxFrames - replayedCount);
          const batch = doFirehoseReplayBatch(this.sqlHost, lastSeq, batchLimit);
          for (const frame of batch) {
            server.send(frame.frameBytes);
            lastSeq = frame.seq;
            replayedCount += 1;
          }
          if (batch.length < batchLimit) {
            break;
          }
        }
        server.serializeAttachment({ lastSeq } satisfies WsAttachment);
      }
    } catch (err) {
      try {
        server.close(1011, "replay failed");
      } catch {
        // Socket already closed.
      }
      throw err;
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
