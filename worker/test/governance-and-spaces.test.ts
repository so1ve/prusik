import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handleNotifyQueue, type SpaceNotifyQueueMessage } from "../src/runtime/queue.js";
import {
  TEST_ADMIN_DID,
  TEST_BASE,
  TEST_KNOT_DID,
  basicAuth,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  decodeJwtClaims,
  fetchWithEnv,
  firehoseLatestSeq,
  getHeaderValue,
  installMockPlc,
  postSignedXrpc,
  requestBodyToText,
  sha256,
} from "./helpers.js";

describe("Governance, Private Spaces, Notify Queue & Storage Quotas", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("supports Private Spaces: registerNotify confirm handshake, refreshLease, cross-repo monotonic listSpaces, notifyWrite webhook, listRepoOps & 400 SpaceNotFound, zero firehose leak", async () => {
    const owner = await createTestAccount("did:plc:m3spaceowner000000000001", "space-owner.test");
    const indexer = await createTestAccount("did:web:indexer.example.test", "indexer.example.test");
    const stranger = await createTestAccount("did:plc:m3spacestranger000000002", "stranger.test");

    const webhooks: { path: string; auth: string | null; body: Record<string, unknown> }[] = [];
    installMockPlc([owner, indexer, stranger], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://indexer.example.test" || !url.pathname.startsWith("/xrpc/")) {
            return null;
          }
          const parsed = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          const auth = getHeaderValue(init, "Authorization");
          webhooks.push({ path: url.pathname, auth, body: parsed });

          if (url.pathname === "/xrpc/org.tangled.space.confirmNotify") {
            return Response.json({ challenge: parsed.challenge });
          }
          if (
            url.pathname === "/xrpc/org.tangled.space.notifyWrite" ||
            url.pathname === "/xrpc/org.tangled.knot.notifyLeaseChanged"
          ) {
            return new Response(null, { status: 200 });
          }
          return null;
        },
      ],
    });

    const spaceEnv: Env = {
      ...env,
      PRUSIK_TRUSTED_INDEXERS: indexer.did,
    };

    const seqBefore = await firehoseLatestSeq();

    // 1. Listed indexer registers notify endpoint -> triggers live confirmNotify challenge handshake
    const notifyToken = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3";
    const regResp = await postSignedXrpc(
      indexer,
      "org.tangled.space.registerNotify",
      { endpoint: "https://indexer.example.test", token: notifyToken },
      { env: spaceEnv },
    );
    expect(regResp.status).toBe(200);
    expect(await regResp.json()).toEqual({ created: true });
    expect(webhooks.some((w) => w.path === "/xrpc/org.tangled.space.confirmNotify")).toBe(true);

    // Idempotent re-registration returns created: false
    const regResp2 = await postSignedXrpc(
      indexer,
      "org.tangled.space.registerNotify",
      { endpoint: "https://indexer.example.test", token: notifyToken },
      { env: spaceEnv },
    );
    expect(regResp2.status).toBe(200);
    expect(await regResp2.json()).toEqual({ created: false });

    // 2. Owner creates two private repositories
    const { did: spaceDid } = await createRepo(
      owner,
      { name: "private-space-m3", private: true },
      { env: spaceEnv },
    );
    const { did: spaceDid2 } = await createRepo(
      owner,
      { name: "private-space-m3-b", private: true },
      { env: spaceEnv },
    );

    // 3. Owner refreshes lease for the trusted indexer -> fires notifyLeaseChanged
    const leaseResp = await postSignedXrpc(
      owner,
      "org.tangled.space.refreshLease",
      { repo: spaceDid, indexer: indexer.did },
      { aud: spaceDid, env: spaceEnv },
    );
    expect(leaseResp.status).toBe(200);
    const leaseJson = (await leaseResp.json()) as {
      leases: { indexer: string; expiresAt: string; leaseSeconds: number }[];
    };
    expect(leaseJson.leases).toHaveLength(1);
    expect(leaseJson.leases[0]?.indexer).toBe(indexer.did);
    expect(leaseJson.leases[0]?.leaseSeconds).toBeGreaterThan(250_000);
    expect(webhooks.some((w) => w.path === "/xrpc/org.tangled.knot.notifyLeaseChanged")).toBe(true);

    // 4. listSpaces: indexer sees leased space + cross-repo monotonic knot version
    const listTok = await indexer.mintJwt(TEST_KNOT_DID, "org.tangled.space.listSpaces");
    const listResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.space.listSpaces`, {
        headers: { Authorization: `Bearer ${listTok}` },
      }),
      spaceEnv,
    );
    expect(listResp.status).toBe(200);
    const listed = (await listResp.json()) as {
      version: number;
      spaces: { uri: string; expiresAt?: string; leaseSeconds?: number }[];
    };
    expect(listed.version).toBeGreaterThanOrEqual(1);
    expect(listed.spaces.some((s) => s.uri === spaceDid && s.expiresAt !== undefined)).toBe(true);

    expect(
      (
        await postSignedXrpc(
          owner,
          "org.tangled.space.refreshLease",
          { repo: spaceDid2, indexer: indexer.did },
          { aud: spaceDid2, env: spaceEnv },
        )
      ).status,
    ).toBe(200);
    const listTok2 = await indexer.mintJwt(TEST_KNOT_DID, "org.tangled.space.listSpaces");
    const listResp2 = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.space.listSpaces?spaces=${encodeURIComponent(spaceDid2)}`,
        { headers: { Authorization: `Bearer ${listTok2}` } },
      ),
      spaceEnv,
    );
    expect(listResp2.status).toBe(200);
    const listed2 = (await listResp2.json()) as { version: number; spaces: { uri: string }[] };
    expect(listed2.version).toBeGreaterThan(listed.version);
    expect(listed2.spaces.map((s) => s.uri)).toEqual([spaceDid2]);

    // 5. Owner creates a ticket inside private space -> triggers knot-signed notifyWrite webhook, zero Firehose leak
    const ticketResp = await postSignedXrpc(
      owner,
      "com.atproto.repo.createRecord",
      {
        repo: spaceDid,
        collection: "org.tangled.track.ticket",
        record: {
          $type: "org.tangled.track.ticket",
          title: "Private space ticket",
          state: "open",
        },
      },
      { aud: spaceDid, env: spaceEnv },
    );
    expect(ticketResp.status).toBe(200);

    const notifyWriteHook = webhooks.find((w) => w.path === "/xrpc/org.tangled.space.notifyWrite");
    expect(notifyWriteHook).toBeDefined();
    expect(notifyWriteHook?.auth).toMatch(/^Bearer /);
    expect(notifyWriteHook?.body.space).toBe(spaceDid);

    expect(await firehoseLatestSeq()).toBe(seqBefore);

    // 6. listRepoOps: leased indexer reads private ops; unauthorized stranger receives 400 SpaceNotFound
    const opsIdxTok = await indexer.mintJwt(spaceDid, "org.tangled.space.listRepoOps");
    const opsIdxResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.space.listRepoOps?space=${encodeURIComponent(spaceDid)}`,
        { headers: { Authorization: `Bearer ${opsIdxTok}` } },
      ),
      spaceEnv,
    );
    expect(opsIdxResp.status).toBe(200);
    const opsBody = (await opsIdxResp.json()) as {
      ops: { collection: string; action: string }[];
    };
    expect(opsBody.ops.some((op) => op.collection === "org.tangled.track.ticket")).toBe(true);

    const strangerOpsTok = await stranger.mintJwt(spaceDid, "org.tangled.space.listRepoOps");
    const strangerOpsResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.space.listRepoOps?space=${encodeURIComponent(spaceDid)}`,
        { headers: { Authorization: `Bearer ${strangerOpsTok}` } },
      ),
      spaceEnv,
    );
    expect(strangerOpsResp.status).toBe(400);
    const strangerErr = (await strangerOpsResp.json()) as { error: string; message: string };
    expect(strangerErr.error).toBe("SpaceNotFound");
    expect(strangerErr.message).not.toContain(spaceDid);
  });

  it("enqueues failed private-space notify webhooks via NotifyRetryQueue into NOTIFY_QUEUE and handles 200 ack, 503 backoff, SSRF ack, and fresh 60s JWTs with unique jti", async () => {
    const owner = await createTestAccount("did:plc:m3qspaceowner00000000001", "q-space-owner.test");
    const indexer = await createTestAccount("did:web:q-indexer.example.test", "q-indexer.example.test");

    const enqueued: SpaceNotifyQueueMessage[] = [];
    const fakeQueue = {
      async send(msg: SpaceNotifyQueueMessage) {
        enqueued.push(msg);
      },
    } as unknown as Queue<SpaceNotifyQueueMessage>;

    let notifyMode: "503" | "network_error" | "400" | "200" = "503";
    const deliveredAfterRetry: { path: string; auth: string | null }[] = [];

    installMockPlc([owner, indexer], {
      interceptors: [
        async (url, init) => {
          if (url.origin === "https://flaky-hook.example.test") {
            return new Response("try again", { status: 503 });
          }
          if (url.origin !== "https://q-indexer.example.test" || !url.pathname.startsWith("/xrpc/")) {
            return null;
          }
          if (url.pathname === "/xrpc/org.tangled.space.confirmNotify") {
            const parsed = JSON.parse(requestBodyToText(init)) as { challenge: string };
            return Response.json({ challenge: parsed.challenge });
          }
          if (notifyMode === "503") {
            return new Response("indexer unavailable", { status: 503 });
          }
          if (notifyMode === "network_error") {
            throw new TypeError("simulated indexer network disconnect");
          }
          if (notifyMode === "400") {
            return new Response("bad payload", { status: 400 });
          }
          deliveredAfterRetry.push({
            path: url.pathname,
            auth: getHeaderValue(init, "Authorization"),
          });
          return new Response(null, { status: 200 });
        },
      ],
    });

    const queueEnv: Env = {
      ...env,
      PRUSIK_TRUSTED_INDEXERS: indexer.did,
      NOTIFY_QUEUE: fakeQueue,
    };

    const regResp = await postSignedXrpc(
      indexer,
      "org.tangled.space.registerNotify",
      { endpoint: "https://q-indexer.example.test", token: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3" },
      { env: queueEnv },
    );
    expect(regResp.status).toBe(200);

    const { did: spaceDid } = await createRepo(
      owner,
      { name: "queued-private-space", private: true },
      { env: queueEnv },
    );

    // 1. refreshLease -> notifyLeaseChanged gets HTTP 503 -> enqueued via NotifyRetryQueue
    notifyMode = "503";
    expect(
      (
        await postSignedXrpc(
          owner,
          "org.tangled.space.refreshLease",
          { repo: spaceDid, indexer: indexer.did },
          { aud: spaceDid, env: queueEnv },
        )
      ).status,
    ).toBe(200);

    // 2. createRecord -> notifyWrite hits network error -> enqueued
    notifyMode = "network_error";
    expect(
      (
        await postSignedXrpc(
          owner,
          "com.atproto.repo.createRecord",
          {
            repo: spaceDid,
            collection: "org.tangled.track.ticket",
            record: { $type: "org.tangled.track.ticket", title: "Retry me", state: "open" },
          },
          { aud: spaceDid, env: queueEnv },
        )
      ).status,
    ).toBe(200);

    // 3. Permanent HTTP 400 on notifyWrite must NOT enqueue a retry
    notifyMode = "400";
    expect(
      (
        await postSignedXrpc(
          owner,
          "com.atproto.repo.createRecord",
          {
            repo: spaceDid,
            collection: "org.tangled.track.ticket",
            record: { $type: "org.tangled.track.ticket", title: "No retry on 400", state: "open" },
          },
          { aud: spaceDid, env: queueEnv },
        )
      ).status,
    ).toBe(200);

    // 4. deleteRepo -> notifySpaceDeleted gets HTTP 503 -> enqueued
    notifyMode = "503";
    expect(
      (
        await postSignedXrpc(
          owner,
          "org.tangled.repo.deleteRepo",
          { repo: spaceDid },
          { aud: spaceDid, env: queueEnv },
        )
      ).status,
    ).toBe(200);

    expect(enqueued.map((m) => m.lxm)).toEqual([
      "org.tangled.knot.notifyLeaseChanged",
      "org.tangled.space.notifyWrite",
      "org.tangled.space.notifySpaceDeleted",
    ]);
    for (const msg of enqueued) {
      expect(msg.kind).toBe("space_notify");
      expect(msg.audience).toBe(indexer.did);
      expect(msg.url).toBe(`https://q-indexer.example.test/xrpc/${msg.lxm}`);
      expect(msg.repo_did).toBe(spaceDid);
      expect("headers" in msg).toBe(false);
      expect("authorization" in msg).toBe(false);
    }
    expect(enqueued[1]?.rev).toBeTypeOf("string");

    // 5. Feed producer-enqueued messages + 503 flaky + SSRF-blocked host into handleNotifyQueue
    notifyMode = "200";
    const actions: string[] = [];
    const mkMsg = (
      id: string,
      body: SpaceNotifyQueueMessage,
      attempts = 1,
    ): Message<SpaceNotifyQueueMessage> => ({
      id,
      timestamp: new Date(),
      body,
      attempts,
      ack: () => actions.push(`ack:${id}`),
      retry: (opts) => actions.push(`retry:${id}:${opts?.delaySeconds ?? 0}`),
    });

    const batch: MessageBatch<SpaceNotifyQueueMessage> = {
      queue: "prusik-notify-retries",
      metadata: { metrics: { backlogCount: 0, backlogBytes: 0 } },
      messages: [
        ...enqueued.map((body, idx) => mkMsg(`msg-${idx}`, body, 1)),
        mkMsg(
          "m-flaky",
          {
            kind: "space_notify",
            audience: "did:web:flaky-hook.example.test",
            url: "https://flaky-hook.example.test/xrpc/org.tangled.space.notifyWrite",
            lxm: "org.tangled.space.notifyWrite",
            body: "{}",
          },
          2,
        ),
        mkMsg("m-ssrf", {
          kind: "space_notify",
          audience: "did:web:ssrf.example.test",
          url: "http://169.254.169.254/xrpc/org.tangled.space.notifyWrite",
          lxm: "org.tangled.space.notifyWrite",
          body: "{}",
        }),
      ],
      ackAll: () => {},
      retryAll: () => {},
    };
    const qCtx = createExecutionContext();
    await handleNotifyQueue(batch, queueEnv, qCtx);
    await waitOnExecutionContext(qCtx);

    expect(actions).toEqual(["ack:msg-0", "ack:msg-1", "ack:msg-2", "retry:m-flaky:10", "ack:m-ssrf"]);
    expect(deliveredAfterRetry).toHaveLength(3);
    const seenJtis = new Set<string>();
    for (const delivery of deliveredAfterRetry) {
      expect(delivery.auth).toMatch(/^Bearer /);
      const claims = decodeJwtClaims(delivery.auth!.slice("Bearer ".length));
      expect(claims.iss).toBe(TEST_KNOT_DID);
      expect(claims.aud).toBe(indexer.did);
      expect((claims.exp as number) - (claims.iat as number)).toBe(60);
      seenJtis.add(claims.jti as string);
    }
    expect(seenJtis.size).toBe(3);
  });

  it("wires PRUSIK_OPEN_ADMISSION=false and PRUSIK_ADMIN_SECRET for invite onboarding", async () => {
    const admin = await createTestAccount(TEST_ADMIN_DID, "admin.test");
    const bob = await createTestAccount("did:plc:m3govbob000000000000000001", "bob.test");
    installMockPlc([admin, bob]);

    const closedEnv: Env = {
      ...env,
      PRUSIK_OPEN_ADMISSION: "false",
      PRUSIK_ADMIN_SECRET: "admin-secret-42",
    };

    // Closed admission blocks non-member Bob
    const deniedCreate = await postSignedXrpc(
      bob,
      "org.tangled.repo.createRepo",
      { name: "denied-repo" },
      { env: closedEnv },
    );
    expect(deniedCreate.status).toBe(403);

    // Admin creates invite via HTTP Basic `admin:<secret>`, Bob redeems and can now create
    const invResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.temp.server.createInviteCode`, {
        method: "POST",
        headers: {
          Authorization: basicAuth("admin", "admin-secret-42"),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ maxUses: 1 }),
      }),
      closedEnv,
    );
    expect(invResp.status).toBe(200);
    const { code } = (await invResp.json()) as { code: string };

    expect(
      (
        await postSignedXrpc(
          bob,
          "org.tangled.temp.server.redeemInviteCode",
          { code },
          { env: closedEnv },
        )
      ).status,
    ).toBe(200);

    const allowedCreate = await postSignedXrpc(
      bob,
      "org.tangled.repo.createRepo",
      { name: "admitted-repo" },
      { env: closedEnv },
    );
    expect(allowedCreate.status).toBe(200);
  });

  it("enforces PRUSIK_QUOTA_REPO_BYTES with 507 QuotaExceeded on LFS upload", async () => {
    const bob = await createTestAccount("did:plc:m3quotabob000000000000001", "quota-bob.test");
    installMockPlc([bob]);

    const { repoDid } = await createRepoAndPush(bob, {
      name: "quota-repo",
      files: { "tiny.txt": "hi\n" },
    });

    const quotaEnv: Env = {
      ...env,
      PRUSIK_QUOTA_REPO_BYTES: "32",
    };
    const bigLfs = new Uint8Array(128).fill(0x42);
    const bigLfsOid = (await sha256(bigLfs)).toHex();
    const lfsTok = await bob.mintJwt(repoDid, "org.tangled.git.receivePack");
    const lfsPut = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/${bigLfsOid}`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${lfsTok}`,
          "Content-Type": "application/octet-stream",
          "Content-Length": String(bigLfs.byteLength),
        },
        body: bigLfs,
      }),
      quotaEnv,
    );
    expect(lfsPut.status).toBe(507);
    expect(lfsPut.headers.get("Content-Type")).toBe("application/vnd.git-lfs+json");
    expect(((await lfsPut.json()) as { message: string }).message).toMatch(/insufficient storage/i);
  });
});
