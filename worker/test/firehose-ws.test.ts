import { SELF, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import { bytesToBase64 } from "../src/encoding.js";
import type { RpcEnvelope } from "../src/errors.js";
import type { OutboxEntryDto } from "../src/repo/atproto-store.js";
import type { PackMetaDto } from "../src/repo/git-store.js";
import { make_info_frame } from "../src/wasm-runtime.js";
import {
  createTestAccount,
  decodeFirehoseFrame,
  installMockPlc,
  type DecodedFirehoseFrame,
  type TestAccount,
} from "./helpers.js";

const BASE = "https://knot.test.local";
const KNOT_DID = "did:web:knot.test.local";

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
    const negCursor = await SELF.fetch(`${BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=-5`);
    expect(negCursor.status).toBe(400);
    expect(((await negCursor.json()) as { error: string }).error).toBe("InvalidRequest");

    const badCursor = await SELF.fetch(`${BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=abc`);
    expect(badCursor.status).toBe(400);

    const noUpgrade = await SELF.fetch(`${BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=0`);
    expect(noUpgrade.status).toBe(400);
    expect(((await noUpgrade.json()) as { error: string }).error).toBe("InvalidRequest");
  });

  it("replays monotonic stamped frames, streams live updates, responds ping->pong, and handles FutureCursor 1008", async () => {
    // Seed a public repo -> emits onboarding frames (#identity, #account, #commit, #sync)
    const createTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "ws-repo" }),
    });
    expect(createResp.status).toBe(200);
    const { did: repoDid } = (await createResp.json()) as { did: string };

    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqAfterCreate = JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number };
    expect(seqAfterCreate.ok).toBe(4);

    // 1. Connect with cursor=0 -> replays all onboarding frames with strictly monotonic seq
    const wsResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=0`, {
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
    const ticketTok = await alice.mintJwt(repoDid, "com.atproto.repo.createRecord");
    const ticketResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ticketTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repo: repoDid,
        collection: "org.tangled.track.ticket",
        record: {
          $type: "org.tangled.track.ticket",
          title: "Live firehose ticket",
          state: "open",
        },
      }),
    });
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
      `${BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=999999`,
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
      `${BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=0`,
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
    const createTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "alarm-repo" }),
    });
    expect(createResp.status).toBe(200);
    const { did: repoDid } = (await createResp.json()) as { did: string };

    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBefore = (JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }).ok;

    // Seed an undelivered public outbox entry and a retiring R2 pack directly in RepoDO
    const repoStub = env.REPO_DO.getByName(repoDid);
    const packKey = `packs/${repoDid}/retired-pack-1.pack`;
    await env.OBJECTS.put(packKey, new Uint8Array([0x50, 0x41, 0x43, 0x4b]));

    const infoFrameBytes = make_info_frame("OutboxRetry", "alarm delivered frame");
    const pushTxRes = JSON.parse(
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
    ) as RpcEnvelope<unknown>;
    expect("ok" in pushTxRes).toBe(true);

    // Trigger DO alarm -> delivers public outbox frame to FirehoseDO AND deletes retired R2 pack
    const ran = await runDurableObjectAlarm(repoStub);
    expect(ran).toBe(true);

    const seqAfter = (JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }).ok;
    expect(seqAfter).toBe(seqBefore + 1);

    const pendingAfter = JSON.parse(
      await repoStub.rpc("outboxPending", JSON.stringify({ limit: 10 })),
    ) as RpcEnvelope<OutboxEntryDto[]>;
    expect(pendingAfter).toEqual({ ok: [] });

    expect(await env.OBJECTS.head(packKey)).toBeNull();
    const packsAfter = JSON.parse(await repoStub.rpc("listPacks", "{}")) as RpcEnvelope<PackMetaDto[]>;
    expect(packsAfter).toEqual({ ok: [] });
  });
});
