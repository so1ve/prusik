import { SELF, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import { planSyncReplayWindow, pruneRetainedFirehoseFrames } from "../src/do/firehose.js";
import type { OutboxEntryDto } from "../src/do/repo/atproto-store.js";
import type { PackMetaDto } from "../src/do/repo/git-store.js";
import { bytesToBase64 } from "../src/lib/encoding.js";
import { make_info_frame } from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  createRepo,
  createTestAccount,
  decodeFirehoseFrame,
  installMockPlc,
  parseEnvelope,
  postSignedXrpc,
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

describe("FirehoseDO WebSocket Hibernation & RepoDO Alarm", () => {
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

    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqAfterCreate = parseEnvelope<number>(await firehose.firehoseRpc("latestSeq", "{}"));
    expect(seqAfterCreate).toEqual({ ok: 4 });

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

  it("RepoDO alarm retries undelivered public outbox frames to FirehoseDO and deletes retired R2 packs", async () => {
    const { did: repoDid } = await createRepo(alice, { name: "alarm-repo" });

    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBefore = (parseEnvelope<number>(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }).ok;

    // Seed an undelivered public outbox entry and a retiring R2 pack directly in RepoDO
    const repoStub = env.REPO_DO.getByName(repoDid);
    const packKey = `packs/${repoDid}/retired-pack-1.pack`;
    await env.OBJECTS.put(packKey, new Uint8Array([0x50, 0x41, 0x43, 0x4b]));

    const infoFrameBytes = make_info_frame("OutboxRetry", "alarm delivered frame");
    const pushTxRes = parseEnvelope(
      await repoStub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [],
          new_default_branch: null,
          pack: {
            pack_id: "retired-pack-1",
            level: 0,
            byte_size: 4,
            object_count: 1,
            state: { Retiring: { retiring_at_secs: 1 } },
            created_at_secs: 1,
          },
          objects: [],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: {
            repo_did: repoDid,
            rev: "3lubrptx57d99",
            visibility: "public",
            frame_b64: bytesToBase64(infoFrameBytes),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: 0,
          },
        }),
      ),
    );
    expect("ok" in pushTxRes).toBe(true);

    // Trigger DO alarm -> delivers public outbox frame to FirehoseDO AND deletes retired R2 pack
    const ran = await runDurableObjectAlarm(repoStub);
    expect(ran).toBe(true);

    const seqAfter = (parseEnvelope<number>(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }).ok;
    expect(seqAfter).toBe(seqBefore + 1);

    const pendingAfter = parseEnvelope<OutboxEntryDto[]>(
      await repoStub.rpc("outboxPending", JSON.stringify({ limit: 10 })),
    );
    expect(pendingAfter).toEqual({ ok: [] });

    expect(await env.OBJECTS.head(packKey)).toBeNull();
    const packsAfter = parseEnvelope<PackMetaDto[]>(await repoStub.rpc("listPacks", "{}"));
    expect(packsAfter).toEqual({ ok: [] });
  });

  it("enforces FirehoseDO byte-size retention pruning and bounded per-connect replay window", async () => {
    const firehose = env.FIREHOSE_DO.getByName("global");
    await runInDurableObject(firehose, (_instance, state) => {
      const sql = state.storage.sql;
      sql.exec("DELETE FROM firehose_frames");
      const now = Math.floor(Date.now() / 1000);
      const payload = new Uint8Array(1024).fill(0x61);
      const insertedSeqs: number[] = [];
      for (let i = 0; i < 6; i++) {
        const row = sql
          .exec<{ seq: number }>(
            "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?, ?, ?, ?) RETURNING seq",
            "did:plc:firehosecap0000000000001",
            `rev-cap-${i}`,
            payload,
            now,
          )
          .one();
        insertedSeqs.push(row.seq);
      }

      // Bounded replay window truncates when backlog exceeds maxFrames or maxBytes
      const frameBounded = planSyncReplayWindow(sql, 0, 3, 1024 * 1024);
      expect(frameBounded).toEqual({
        startAfterSeq: insertedSeqs[3]! - 1,
        truncated: true,
      });

      const byteBounded = planSyncReplayWindow(sql, 0, 100, 2048);
      expect(byteBounded).toEqual({
        startAfterSeq: insertedSeqs[4]! - 1,
        truncated: true,
      });

      const smallEnough = planSyncReplayWindow(sql, insertedSeqs[3]!, 100, 1024 * 1024);
      expect(smallEnough).toEqual({
        startAfterSeq: insertedSeqs[3]!,
        truncated: false,
      });

      // Byte-size retention cap drops oldest frames while keeping newest keepSeq
      const latestSeq = insertedSeqs[5]!;
      pruneRetainedFirehoseFrames(sql, now, latestSeq, 72 * 60 * 60, 2500);
      const surviving = sql
        .exec<{ seq: number }>("SELECT seq FROM firehose_frames ORDER BY seq ASC")
        .toArray()
        .map((r) => r.seq);
      expect(surviving).toEqual([insertedSeqs[4]!, insertedSeqs[5]!]);
    });
  });
});
