import { SELF, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  TEST_BASE,
  createRepo,
  createTestAccount,
  decodeFirehoseFrame,
  firehoseLatestSeq,
  installMockPlc,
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
): Promise<{
  binary: DecodedFirehoseFrame[];
  text: string[];
  closed: { code: number; reason: string } | null;
}> {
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

async function expectFutureCursorClose(cursor: string): Promise<void> {
  const resp = await SELF.fetch(
    `${TEST_BASE}/xrpc/com.atproto.sync.subscribeRepos?cursor=${cursor}`,
    { headers: { Upgrade: "websocket" } },
  );
  expect(resp.status, `cursor=${cursor}`).toBe(101);
  const ws = resp.webSocket!;
  const framePromises: Promise<DecodedFirehoseFrame>[] = [];
  const closeInfo = await new Promise<{ code: number; reason: string }>((resolve) => {
    ws.addEventListener("message", (evt) => {
      if (typeof evt.data !== "string") {
        framePromises.push(decodeWsBinary(evt.data));
      }
    });
    ws.addEventListener("close", (evt) => {
      resolve({ code: evt.code, reason: evt.reason });
    });
    ws.accept();
  });
  const frames = await Promise.all(framePromises);
  expect(frames, `cursor=${cursor}`).toHaveLength(1);
  expect(frames[0]?.header.op, `cursor=${cursor}`).toBe(-1);
  expect(frames[0]?.body.error, `cursor=${cursor}`).toBe("FutureCursor");
  expect(closeInfo.code, `cursor=${cursor}`).toBe(1008);
}

describe("FirehoseDO WebSocket Hibernation", () => {
  let alice: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:firehosealice0000000000001", "firehose-alice.test");
    installMockPlc([alice]);
  });

  afterAll(() => {
    vi.restoreAllMocks();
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

  it("replays monotonic stamped frames, streams live updates, responds ping->pong, and handles FutureCursor/OutdatedCursor", async () => {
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
    expect(replayed.binary.map((f) => f.body.seq as number)).toEqual([1, 2, 3, 4]);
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
    await expectFutureCursorClose("999999");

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

  it("handles i64 cursors above JS Number.MAX_SAFE_INTEGER with FutureCursor 1008 and zero zombie WebSockets", async () => {
    const firehose = env.FIREHOSE_DO.getByName("global");

    for (const bigCursor of ["9007199254740992", "9223372036854775807"]) {
      await expectFutureCursorClose(bigCursor);
    }

    const openSockets = await runInDurableObject(firehose, (_instance, state) =>
      state.getWebSockets().length,
    );
    expect(openSockets).toBe(0);
  });
});
