import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  TEST_ADMIN_DID,
  TEST_BASE,
  TEST_KNOT_DID,
  basicAuth,
  createRepo,
  createTestAccount,
  decodeJwtClaims,
  fetchWithEnv,
  firehoseLatestSeq,
  getHeaderValue,
  installMockPlc,
  makeNotifyQueueHarness,
  postSignedXrpc,
  requestBodyToText,
} from "./helpers.js";

describe("Governance, Private Spaces & Notify Queue", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("wires PRUSIK_TRUSTED_INDEXERS for Private Spaces (confirmNotify, refreshLease, notifyWrite, listRepoOps) with zero firehose leak", async () => {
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
          webhooks.push({
            path: url.pathname,
            auth: getHeaderValue(init, "Authorization"),
            body: parsed,
          });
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

    const spaceEnv: Env = { ...env, PRUSIK_TRUSTED_INDEXERS: indexer.did };
    const seqBefore = await firehoseLatestSeq();

    // 1. Trusted indexer registers notify endpoint (live confirmNotify challenge handshake)
    const regResp = await postSignedXrpc(
      indexer,
      "org.tangled.space.registerNotify",
      { endpoint: "https://indexer.example.test", token: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3" },
      { env: spaceEnv },
    );
    expect(regResp.status).toBe(200);
    expect(await regResp.json()).toEqual({ created: true });
    expect(webhooks.some((w) => w.path === "/xrpc/org.tangled.space.confirmNotify")).toBe(true);

    // 2. Owner creates private repo and refreshes lease -> fires notifyLeaseChanged
    const { did: spaceDid } = await createRepo(
      owner,
      { name: "private-space-m3", private: true },
      { env: spaceEnv },
    );
    const leaseResp = await postSignedXrpc(
      owner,
      "org.tangled.space.refreshLease",
      { repo: spaceDid, indexer: indexer.did },
      { aud: spaceDid, env: spaceEnv },
    );
    expect(leaseResp.status).toBe(200);
    expect(webhooks.some((w) => w.path === "/xrpc/org.tangled.knot.notifyLeaseChanged")).toBe(true);

    // 3. Private write triggers knot-signed notifyWrite webhook with zero Firehose leak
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
    expect(notifyWriteHook?.auth).toMatch(/^Bearer /);
    expect(notifyWriteHook?.body.space).toBe(spaceDid);
    expect(await firehoseLatestSeq()).toBe(seqBefore);

    // 4. Leased indexer reads listRepoOps; stranger receives opaque 400 SpaceNotFound
    const opsIdxTok = await indexer.mintJwt(spaceDid, "org.tangled.space.listRepoOps");
    const opsIdxResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.space.listRepoOps?space=${encodeURIComponent(spaceDid)}`,
        { headers: { Authorization: `Bearer ${opsIdxTok}` } },
      ),
      spaceEnv,
    );
    expect(opsIdxResp.status).toBe(200);
    const opsBody = (await opsIdxResp.json()) as { ops: { collection: string }[] };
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

  it("enqueues failed private-space notify webhooks into NOTIFY_QUEUE and handles 200 ack, 503 backoff, SSRF ack, and fresh 60s JWTs with unique jti", async () => {
    const owner = await createTestAccount("did:plc:m3qspaceowner00000000001", "q-space-owner.test");
    const indexer = await createTestAccount("did:web:q-indexer.example.test", "q-indexer.example.test");
    const notifyHarness = makeNotifyQueueHarness();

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
      NOTIFY_QUEUE: notifyHarness.queue,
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

    expect(notifyHarness.enqueued.map((m) => m.lxm)).toEqual([
      "org.tangled.knot.notifyLeaseChanged",
      "org.tangled.space.notifyWrite",
      "org.tangled.space.notifySpaceDeleted",
    ]);
    for (const msg of notifyHarness.enqueued) {
      expect(msg.kind).toBe("space_notify");
      expect(msg.audience).toBe(indexer.did);
      expect(msg.url).toBe(`https://q-indexer.example.test/xrpc/${msg.lxm}`);
      expect(msg.repo_did).toBe(spaceDid);
    }
    expect(notifyHarness.enqueued[1]?.rev).toBeTypeOf("string");

    // 5. Feed producer-enqueued messages + 503 flaky + SSRF-blocked host into handleNotifyQueue
    notifyMode = "200";
    const actions = await notifyHarness.runBatch(queueEnv, [
      ...notifyHarness.enqueued.map((body, idx) => ({ id: `msg-${idx}`, body })),
      {
        id: "m-flaky",
        attempts: 2,
        body: {
          kind: "space_notify",
          audience: "did:web:flaky-hook.example.test",
          url: "https://flaky-hook.example.test/xrpc/org.tangled.space.notifyWrite",
          lxm: "org.tangled.space.notifyWrite",
          body: "{}",
        },
      },
      {
        id: "m-ssrf",
        body: {
          kind: "space_notify",
          audience: "did:web:ssrf.example.test",
          url: "http://169.254.169.254/xrpc/org.tangled.space.notifyWrite",
          lxm: "org.tangled.space.notifyWrite",
          body: "{}",
        },
      },
    ]);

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
});
