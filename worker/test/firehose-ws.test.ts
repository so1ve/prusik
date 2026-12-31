import { SELF, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import firehoseInitSql from "../../sql/firehose/0001_init.sql?raw";
import { createSqlHost } from "../src/do/sql-host.js";
import { doFirehoseBounds, doMigrateFirehose } from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  createRepo,
  createTestAccount,
  decodeFirehoseFrame,
  encodeTestInfoFrame,
  firehoseLatestSeq,
  installMockPlc,
  parseEnvelope,
  postSignedXrpc,
  testTid,
  type DecodedFirehoseFrame,
  type TestAccount,
} from "./helpers.js";

async function decodeWsBinary(data: unknown): Promise<DecodedFirehoseFrame> {
  if (data instanceof ArrayBuffer) {
    return decodeFirehoseFrame(new Uint8Array(data));
  }
  if (ArrayBuffer.isView(data)) {
    return decodeFirehoseFrame(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
  }
  if (data instanceof Blob) {
    return decodeFirehoseFrame(new Uint8Array(await data.arrayBuffer()));
  }
  throw new Error(
    `unexpected ws message type: ${typeof data} ${Object.prototype.toString.call(data)}`,
  );
}

function collectWsFrames(
  ws: WebSocket,
  expectedCount: number,
  timeoutMs = 3000,
): Promise<{ binary: DecodedFirehoseFrame[]; text: string[]; closed: { code: number; reason: string } | null }> {
  return new Promise((resolve, reject) => {
    const binary: DecodedFirehoseFrame[] = [];
    const text: string[] = [];
    let closed: { code: number; reason: string } | null = null;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      ws.removeEventListener("message", onMessage);
      ws.removeEventListener("close", onClose);
      ws.removeEventListener("error", onError);
    };

    const finish = () => {
      if (!settled) {
        settled = true;
        cleanup();
        resolve({ binary, text, closed });
      }
    };

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(
          new Error(
            `timed out waiting for ${expectedCount} frames (got ${binary.length} binary, ${text.length} text, closed=${JSON.stringify(closed)})`,
          ),
        );
      }
    }, timeoutMs);

    const onMessage = (evt: MessageEvent) => {
      void (async () => {
        try {
          if (typeof evt.data === "string") {
            text.push(evt.data);
          } else {
            binary.push(await decodeWsBinary(evt.data));
          }
          if (binary.length + text.length >= expectedCount) {
            finish();
          }
        } catch (err) {
          if (!settled) {
            settled = true;
            cleanup();
            reject(err instanceof Error ? err : new Error(String(err)));
          }
        }
      })();
    };

    const onClose = (evt: CloseEvent) => {
      closed = { code: evt.code, reason: evt.reason };
      finish();
    };

    const onError = (err: Event) => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error(`websocket error: ${String(err)}`));
      }
    };

    ws.addEventListener("message", onMessage);
    ws.addEventListener("close", onClose);
    ws.addEventListener("error", onError);
  });
}

describe("FirehoseDO WebSocket Hibernation", () => {
  let alice: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:firehosealice0000000000001", "firehose-alice.test");
    installMockPlc([alice]);
  });

  it("rejects invalid cursors and non-WebSocket calls pre-upgrade", async () => {
    const negCursor = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=-5`);
    expect(negCursor.status).toBe(400);
    expect(((await negCursor.json()) as { error: string }).error).toBe("InvalidRequest");

    const badCursor = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=abc`);
    expect(badCursor.status).toBe(400);

    const noUpgrade = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=0`);
    expect(noUpgrade.status).toBe(400);
    expect(((await noUpgrade.json()) as { error: string }).error).toBe("InvalidRequest");
  });

  it("replays monotonic stamped frames, streams live updates, responds ping->pong, and handles FutureCursor 1008", async () => {
    // Seed a public repo -> emits onboarding frames (#identity, #account, #commit, #sync)
    const { did: repoDid } = await createRepo(alice, { name: "ws-repo" });

    expect(await firehoseLatestSeq()).toBe(4);

    // 1. Connect with cursor=0 -> replays all onboarding frames with strictly monotonic seq
    const wsResp = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=0`, {
      headers: { Upgrade: "websocket" },
    });
    expect(wsResp.status).toBe(101);
    const ws = wsResp.webSocket!;
    expect(ws).toBeTruthy();

    const replayPromise = collectWsFrames(ws, 4);
    ws.accept();
    const replayed = await replayPromise;
    expect(replayed.binary.length).toBe(4);
    const seqs = replayed.binary.map((f) => f.body.seq as number);
    expect(seqs).toEqual([1, 2, 3, 4]);
    expect(replayed.binary.map((f) => f.header.t)).toEqual([
      "#identity",
      "#account",
      "#commit",
      "#sync",
    ]);

    // 2. Live event delivered while connected receives next monotonic seq=5
    const livePromise = collectWsFrames(ws, 1);
    const ticketResp = await postSignedXrpc(
      alice,
      "com.atproto.repo.createRecord",
      {
        repo: repoDid,
        collection: "org.tangled.track.ticket",
        record: {
          $type: "org.tangled.track.ticket",
          title: "Live firehose ticket",
          state: "open",
        },
      },
      { aud: repoDid },
    );
    expect(ticketResp.status).toBe(200);

    const live = await livePromise;
    expect(live.binary).toHaveLength(1);
    expect(live.binary[0]?.header.t).toBe("#commit");
    expect(live.binary[0]?.body.seq).toBe(5);
    expect(live.binary[0]?.body.repo).toBe(repoDid);

    // 3. WebSocket Hibernation auto-response "ping" -> "pong"
    const pongPromise = collectWsFrames(ws, 1);
    ws.send("ping");
    const pong = await pongPromise;
    expect(pong.text).toEqual(["pong"]);
    ws.close(1000, "done");

    // 4. FutureCursor -> emits op=-1 error frame + closes with code 1008
    const futureResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=999999`,
      { headers: { Upgrade: "websocket" } },
    );
    expect(futureResp.status).toBe(101);
    const fws = futureResp.webSocket!;
    const futureFramePromises: Promise<DecodedFirehoseFrame>[] = [];
    const closeInfo = await new Promise<{ code: number; reason: string }>((resolve) => {
      fws.addEventListener("message", (evt) => {
        if (typeof evt.data !== "string") {
          futureFramePromises.push(decodeWsBinary(evt.data));
        }
      });
      fws.addEventListener("close", (evt) => {
        resolve({ code: evt.code, reason: evt.reason });
      });
      fws.accept();
    });
    const futureFrames = await Promise.all(futureFramePromises);
    expect(futureFrames).toHaveLength(1);
    expect(futureFrames[0]?.header.op).toBe(-1);
    expect(futureFrames[0]?.body.error).toBe("FutureCursor");
    expect(closeInfo.code).toBe(1008);

    // 5. OutdatedCursor -> emits #info OutdatedCursor frame before replaying surviving frames
    const firehose = env.FIREHOSE_DO.getByName("global");
    await runInDurableObject(firehose, async (_instance, state) => {
      state.storage.sql.exec("DELETE FROM firehose_frames WHERE seq <= 2");
    });
    const outdatedResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=0`,
      { headers: { Upgrade: "websocket" } },
    );
    expect(outdatedResp.status).toBe(101);
    const ows = outdatedResp.webSocket!;
    const outdatedPromise = collectWsFrames(ows, 4); // 1 #info + 3 surviving frames (seq 3, 4, 5)
    ows.accept();
    const outdated = await outdatedPromise;
    expect(outdated.binary[0]?.header.t).toBe("#info");
    expect(outdated.binary[0]?.body.name).toBe("OutdatedCursor");
    expect(outdated.binary.slice(1).map((f) => f.body.seq)).toEqual([3, 4, 5]);
    ows.close(1000, "done");
  });

  it("enforces FirehoseDO 128 MiB byte-budget / 72h age eviction and bounded per-connect replay window", async () => {
    const firehose = env.FIREHOSE_DO.getByName("firehose-cap-and-window-test");
    const repoDid = "did:plc:firehosecap0000000000001";
    const paddedFrame = encodeTestInfoFrame("CapTest", "a".repeat(1000));

    // Deliver 6 frames of ~1 KiB each via real FirehoseDO -> seq 1..6
    const insertedSeqs: number[] = [];
    for (let i = 0; i < 6; i++) {
      const seq = await firehose.deliverPublicFrame(
        repoDid,
        testTid(i),
        paddedFrame,
      );
      insertedSeqs.push(seq);
    }
    expect(insertedSeqs).toEqual([1, 2, 3, 4, 5, 6]);

    // Bounded replay window truncates when backlog exceeds max_frames or max_bytes
    const frameBounded = parseEnvelope<{
      kind: string;
      after_seq: number;
      truncated: boolean;
      info_frame?: string;
    }>(
      await firehose.firehoseRpc(
        "planSyncReplayWindow",
        JSON.stringify({ cursor: 0, max_frames: 3, max_bytes: 1024 * 1024 }),
      ),
    );
    expect(frameBounded).toMatchObject({
      ok: { kind: "replay", after_seq: 3, truncated: true },
    });
    if ("ok" in frameBounded) {
      expect(frameBounded.ok.info_frame).toBeTruthy();
      const decodedInfo = decodeFirehoseFrame(Uint8Array.fromBase64(frameBounded.ok.info_frame!));
      expect(decodedInfo.header.t).toBe("#info");
      expect(decodedInfo.body.name).toBe("OutdatedCursor");
    }

    const byteBounded = parseEnvelope<{
      kind: string;
      after_seq: number;
      truncated: boolean;
    }>(
      await firehose.firehoseRpc(
        "planSyncReplayWindow",
        JSON.stringify({ cursor: 0, max_frames: 100, max_bytes: 2200 }),
      ),
    );
    expect(byteBounded).toMatchObject({
      ok: { kind: "replay", after_seq: 4, truncated: true },
    });

    const smallEnough = parseEnvelope<{
      kind: string;
      after_seq: number;
      truncated: boolean;
      info_frame?: string;
    }>(
      await firehose.firehoseRpc(
        "planSyncReplayWindow",
        JSON.stringify({ cursor: 4, max_frames: 100, max_bytes: 1024 * 1024 }),
      ),
    );
    expect(smallEnough).toMatchObject({
      ok: { kind: "replay", after_seq: 4, truncated: false },
    });
    if ("ok" in smallEnough) {
      expect(smallEnough.ok.info_frame).toBeUndefined();
    }

    // 128 MiB byte-budget eviction: set tracked total_bytes to exact 128 MiB cap so the
    // next delivery pushes over the budget and evicts oldest frames while keeping newest seq.
    const MAX_RETAINED_BYTES = 128 * 1024 * 1024;
    await runInDurableObject(firehose, (_instance, state) => {
      state.storage.sql.exec(
        "UPDATE firehose_meta SET total_bytes = ? WHERE id = 1",
        MAX_RETAINED_BYTES,
      );
    });
    const seq7 = await firehose.deliverPublicFrame(repoDid, testTid(6), paddedFrame);
    expect(seq7).toBe(7);

    const afterByteCap = await runInDurableObject(firehose, (_instance, state) => {
      const surviving = state.storage.sql
        .exec<{ seq: number }>("SELECT seq FROM firehose_frames ORDER BY seq ASC")
        .toArray()
        .map((r) => r.seq);
      const totalBytes = state.storage.sql
        .exec<{ total_bytes: number }>("SELECT total_bytes FROM firehose_meta WHERE id = 1")
        .one().total_bytes;
      const bounds = JSON.parse(doFirehoseBounds(createSqlHost(state.storage))) as {
        oldest_seq: number | null;
        latest_seq: number;
      };
      return { surviving, totalBytes, bounds };
    });
    expect(afterByteCap.surviving).toEqual([2, 3, 4, 5, 6, 7]);
    expect(afterByteCap.totalBytes).toBeLessThanOrEqual(MAX_RETAINED_BYTES);
    expect(afterByteCap.bounds).toEqual({ oldest_seq: 2, latest_seq: 7 });

    // 72h age-based eviction: backdate seq=2..4 past 72h and deliver seq=8 -> evicted cleanly
    // and total_bytes decrements by exact deleted frame lengths.
    await runInDurableObject(firehose, (_instance, state) => {
      const sql = state.storage.sql;
      const actualSum = sql
        .exec<{ total: number }>("SELECT COALESCE(SUM(LENGTH(bytes)), 0) AS total FROM firehose_frames")
        .one().total;
      sql.exec("UPDATE firehose_meta SET total_bytes = ? WHERE id = 1", actualSum);
      const expiredAt = Math.floor(Date.now() / 1000) - 73 * 3600;
      sql.exec("UPDATE firehose_frames SET created_at = ? WHERE seq <= 4", expiredAt);
    });
    const seq8 = await firehose.deliverPublicFrame(repoDid, testTid(7), paddedFrame);
    expect(seq8).toBe(8);

    const afterAgePrune = await runInDurableObject(firehose, (_instance, state) => {
      const sql = state.storage.sql;
      const surviving = sql
        .exec<{ seq: number }>("SELECT seq FROM firehose_frames ORDER BY seq ASC")
        .toArray()
        .map((r) => r.seq);
      const metaTotal = sql
        .exec<{ total_bytes: number }>("SELECT total_bytes FROM firehose_meta WHERE id = 1")
        .one().total_bytes;
      const actualSum = sql
        .exec<{ total: number }>("SELECT COALESCE(SUM(LENGTH(bytes)), 0) AS total FROM firehose_frames")
        .one().total;
      return { surviving, metaTotal, actualSum };
    });
    expect(afterAgePrune.surviving).toEqual([5, 6, 7, 8]);
    expect(afterAgePrune.metaTotal).toBe(afterAgePrune.actualSum);
  });

  it("tracks incremental total_bytes across single-write deliverPublicFrame and v1->v2 FirehoseDO migration", async () => {
    const firehose = env.FIREHOSE_DO.getByName("firehose-total-bytes-test");

    // 1. Live v1 -> v2 upgrade backfills firehose_meta.total_bytes from existing frames
    await runInDurableObject(firehose, (_instance, state) => {
      const sql = state.storage.sql;
      const tables = sql
        .exec<{ name: string }>(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
        )
        .toArray();
      for (const { name } of tables) {
        sql.exec(`DROP TABLE "${name.replace(/"/g, '""')}"`);
      }

      sql.exec(
        "CREATE TABLE IF NOT EXISTS _schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
      );
      sql.exec(firehoseInitSql);
      sql.exec("INSERT INTO _schema_migrations (version, applied_at) VALUES (1, 1700000000)");
      sql.exec(
        "INSERT INTO firehose_frames (seq, repo_did, rev, bytes, created_at) VALUES (1, 'did:plc:fhv1', 'rev-1', ?, 1700000000)",
        new Uint8Array(120).fill(0x41),
      );
      sql.exec("INSERT INTO firehose_meta (id, latest_seq) VALUES (1, 1)");

      const host = createSqlHost(state.storage);
      doMigrateFirehose(host, 1_700_000_001);
      doMigrateFirehose(host, 1_700_000_002);

      expect(
        sql
          .exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC")
          .toArray(),
      ).toEqual([{ version: 1 }, { version: 2 }]);
      expect(
        sql
          .exec<{ latest_seq: number; total_bytes: number }>(
            "SELECT latest_seq, total_bytes FROM firehose_meta WHERE id = 1",
          )
          .one(),
      ).toEqual({ latest_seq: 1, total_bytes: 120 });
    });

    // 2. Direct binary deliverPublicFrame + JSON firehoseRpc stamp seq once,
    //    increment total_bytes, stay idempotent on replay, and dispatch unknown RPCs cleanly.
    const frameA = encodeTestInfoFrame("TestEvent", "frame-a");
    const frameB = encodeTestInfoFrame("TestEvent", "frame-b-longer");
    const frameC = encodeTestInfoFrame("TestEvent", "frame-c-direct");
    const deliverA1 = parseEnvelope<number>(
      await firehose.firehoseRpc(
        "deliverPublicFrame",
        JSON.stringify({
          repo_did: "did:plc:fhv2repo00000000000001",
          rev: testTid(10),
          frame_b64: frameA.toBase64(),
        }),
      ),
    );
    expect(deliverA1).toEqual({ ok: 2 });

    // Duplicate delivery via direct binary RPC returns existing seq without inflating total_bytes
    expect(
      await firehose.deliverPublicFrame("did:plc:fhv2repo00000000000001", testTid(10), frameA),
    ).toBe(2);

    const deliverB = parseEnvelope<number>(
      await firehose.firehoseRpc(
        "deliverPublicFrame",
        JSON.stringify({
          repo_did: "did:plc:fhv2repo00000000000001",
          rev: testTid(11),
          frame_b64: frameB.toBase64(),
        }),
      ),
    );
    expect(deliverB).toEqual({ ok: 3 });

    expect(
      await firehose.deliverPublicFrame("did:plc:fhv2repo00000000000001", testTid(12), frameC),
    ).toBe(4);

    expect(parseEnvelope(await firehose.firehoseRpc("unknownMethod", "{}"))).toMatchObject({
      err: { code: "unsupported" },
    });

    await runInDurableObject(firehose, (_instance, state) => {
      const sql = state.storage.sql;
      const meta = sql
        .exec<{ latest_seq: number; total_bytes: number }>(
          "SELECT latest_seq, total_bytes FROM firehose_meta WHERE id = 1",
        )
        .one();
      const actualSum = sql
        .exec<{ total: number }>("SELECT COALESCE(SUM(LENGTH(bytes)), 0) AS total FROM firehose_frames")
        .one().total;
      expect(meta.latest_seq).toBe(4);
      expect(meta.total_bytes).toBe(actualSum);

      const stored = sql
        .exec<{ seq: number; bytes: ArrayBuffer }>(
          "SELECT seq, bytes FROM firehose_frames WHERE seq IN (2, 3, 4) ORDER BY seq ASC",
        )
        .toArray();
      expect(decodeFirehoseFrame(new Uint8Array(stored[0]!.bytes)).body.seq).toBe(2);
      expect(decodeFirehoseFrame(new Uint8Array(stored[1]!.bytes)).body.seq).toBe(3);
      expect(decodeFirehoseFrame(new Uint8Array(stored[2]!.bytes)).body.seq).toBe(4);
    });
  });
});
