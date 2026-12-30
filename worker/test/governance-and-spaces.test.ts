import { SELF, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { bytesToHex } from "../src/lib/encoding.js";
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
  getHeaderValue,
  installMockPlc,
  parseEnvelope,
  postSignedXrpc,
  pushSimpleCommit,
  requestBodyToText,
  sha256,
} from "./helpers.js";

describe("Governance, Private Spaces, and RegistryDO/RepoDO M3 RPCs", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("advertises Milestone 3 capabilities via describeKnot", async () => {
    const resp = await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.knot.describeKnot`);
    expect(resp.status).toBe(200);
    const body = (await resp.json()) as { did: string; capabilities: string[] };
    expect(body.did).toBe(TEST_KNOT_DID);
    for (const cap of [
      "tangled1.0",
      "knot-acl",
      "repo-did-input",
      "atproto-firehose",
      "knot-repo-token-mint",
      "knot-link",
      "knot-social-writes",
      "tfm",
      "knot-private-repos",
      "knot-repo-write-tokens",
      "knot-foster",
    ]) {
      expect(body.capabilities).toContain(cap);
    }
  });

  it("supports Private Spaces: registerNotify confirm handshake, refreshLease, listSpaces, notifyWrite webhook, listRepoOps & 400 SpaceNotFound, zero firehose leak", async () => {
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

    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBefore = (JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number })
      .ok;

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

    // 2. Owner creates a private repository
    const { did: spaceDid } = await createRepo(
      owner,
      { name: "private-space-m3", private: true },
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

    // 4. listSpaces: indexer sees leased space + monotonic version
    const listTok = await indexer.mintJwt(TEST_KNOT_DID, "org.tangled.space.listSpaces");
    const listResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.space.listSpaces`, {
        headers: { Authorization: `Bearer ${listTok}` },
      }),
      spaceEnv,
    );
    expect(listResp.status).toBe(200);
    const listed = (await listResp.json()) as {
      version?: number;
      spaces: { uri: string; expiresAt?: string; leaseSeconds?: number }[];
    };
    expect(listed.version).toBeGreaterThanOrEqual(1);
    expect(listed.spaces.some((s) => s.uri === spaceDid && s.expiresAt !== undefined)).toBe(true);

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

    const seqAfter = (JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number })
      .ok;
    expect(seqAfter).toBe(seqBefore);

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

  it("enqueues failed private-space notify webhooks (503 & network error) into NOTIFY_QUEUE via bridge.ts without frozen Authorization and delivers via handleNotifyQueue", async () => {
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

    // Register notify target (confirmNotify succeeds)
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

    // 1. refreshLease -> notifyLeaseChanged gets HTTP 503 -> enqueued
    notifyMode = "503";
    const leaseResp = await postSignedXrpc(
      owner,
      "org.tangled.space.refreshLease",
      { repo: spaceDid, indexer: indexer.did },
      { aud: spaceDid, env: queueEnv },
    );
    expect(leaseResp.status).toBe(200);

    // 2. createRecord -> notifyWrite hits network error -> enqueued via catch branch
    notifyMode = "network_error";
    const ticketResp = await postSignedXrpc(
      owner,
      "com.atproto.repo.createRecord",
      {
        repo: spaceDid,
        collection: "org.tangled.track.ticket",
        record: { $type: "org.tangled.track.ticket", title: "Retry me", state: "open" },
      },
      { aud: spaceDid, env: queueEnv },
    );
    expect(ticketResp.status).toBe(200);

    // 3. Permanent HTTP 400 on notifyWrite must NOT enqueue a retry
    notifyMode = "400";
    const ticket400Resp = await postSignedXrpc(
      owner,
      "com.atproto.repo.createRecord",
      {
        repo: spaceDid,
        collection: "org.tangled.track.ticket",
        record: { $type: "org.tangled.track.ticket", title: "No retry on 400", state: "open" },
      },
      { aud: spaceDid, env: queueEnv },
    );
    expect(ticket400Resp.status).toBe(200);

    // 4. deleteRepo -> notifySpaceDeleted gets HTTP 503 -> enqueued
    notifyMode = "503";
    const delResp = await postSignedXrpc(
      owner,
      "org.tangled.repo.deleteRepo",
      { repo: spaceDid },
      { aud: spaceDid, env: queueEnv },
    );
    expect(delResp.status).toBe(200);

    expect(enqueued.map((m) => m.lxm)).toEqual([
      "org.tangled.knot.notifyLeaseChanged",
      "org.tangled.space.notifyWrite",
      "org.tangled.space.notifySpaceDeleted",
    ]);
    for (const msg of enqueued) {
      expect(msg.kind).toBe("space_notify");
      expect(msg.audience).toBe(indexer.did);
      expect(msg.url).toBe(`https://q-indexer.example.test/xrpc/${msg.lxm}`);
      expect("headers" in msg).toBe(false);
      expect("authorization" in msg).toBe(false);
    }
    expect(enqueued[1]?.repo_did).toBe(spaceDid);

    // 5. Feed the exact producer-enqueued messages into handleNotifyQueue -> freshly signed JWTs delivered
    notifyMode = "200";
    const acked: string[] = [];
    const batch: MessageBatch<SpaceNotifyQueueMessage> = {
      queue: "prusik-notify-retries",
      metadata: { metrics: { backlogCount: 0, backlogBytes: 0 } },
      messages: enqueued.map((body, idx) => ({
        id: `msg-${idx}`,
        timestamp: new Date(),
        body,
        attempts: 1,
        ack: () => acked.push(`msg-${idx}`),
        retry: () => {
          throw new Error("unexpected retry after indexer recovery");
        },
      })),
      ackAll: () => {},
      retryAll: () => {},
    };
    const qCtx = createExecutionContext();
    await handleNotifyQueue(batch, queueEnv, qCtx);
    await waitOnExecutionContext(qCtx);

    expect(acked).toEqual(["msg-0", "msg-1", "msg-2"]);
    expect(deliveredAfterRetry).toHaveLength(3);
    for (const delivery of deliveredAfterRetry) {
      expect(delivery.auth).toMatch(/^Bearer /);
      const claims = decodeJwtClaims(delivery.auth!.slice("Bearer ".length));
      expect(claims.iss).toBe(TEST_KNOT_DID);
      expect(claims.aud).toBe(indexer.did);
    }
  });

  it("enforces closed admission, invite code lifecycle (+ InviteNotFound), and Knot ACL member/blocklist (+ admin-unbannable)", async () => {
    const admin = await createTestAccount(TEST_ADMIN_DID, "admin.test");
    const bob = await createTestAccount("did:plc:m3govbob000000000000000001", "bob.test");
    const carol = await createTestAccount("did:plc:m3govcarol0000000000000002", "carol.test");
    installMockPlc([admin, bob, carol]);

    const closedEnv: Env = {
      ...env,
      PRUSIK_OPEN_ADMISSION: "false",
      PRUSIK_ADMIN_SECRET: "admin-secret-42",
    };

    // 1. Closed admission blocks non-member Bob
    const deniedCreate = await postSignedXrpc(
      bob,
      "org.tangled.repo.createRepo",
      { name: "denied-repo" },
      { env: closedEnv },
    );
    expect(deniedCreate.status).toBe(403);

    // 2. Admin creates invite code via HTTP Basic `admin:<secret>`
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
    expect(code.length).toBeGreaterThanOrEqual(16);

    // Invalid invite returns 400 InviteNotFound
    const badRedeem = await postSignedXrpc(
      bob,
      "org.tangled.temp.server.redeemInviteCode",
      { code: "definitely-not-a-real-invite" },
      { env: closedEnv },
    );
    expect(badRedeem.status).toBe(400);
    expect(((await badRedeem.json()) as { error: string }).error).toBe("InviteNotFound");

    // Valid invite redeems and admits Bob as member
    const redeemResp = await postSignedXrpc(
      bob,
      "org.tangled.temp.server.redeemInviteCode",
      { code },
      { env: closedEnv },
    );
    expect(redeemResp.status).toBe(200);

    // Exhausted invite returns 400 InviteNotFound for Carol
    const spentResp = await postSignedXrpc(
      carol,
      "org.tangled.temp.server.redeemInviteCode",
      { code },
      { env: closedEnv },
    );
    expect(spentResp.status).toBe(400);
    expect(((await spentResp.json()) as { error: string }).error).toBe("InviteNotFound");

    // 3. Knot ACL records (`org.tangled.knot.member` and `org.tangled.knot.block` + admin-unbannable)
    const addMemberResp = await postSignedXrpc(
      admin,
      "com.atproto.repo.createRecord",
      {
        repo: TEST_KNOT_DID,
        collection: "org.tangled.knot.member",
        rkey: carol.did,
        record: { $type: "org.tangled.knot.member", subject: carol.did },
      },
      { env: closedEnv },
    );
    expect(addMemberResp.status).toBe(200);

    // Admins CANNOT be banned (403 Forbidden)
    const banAdminResp = await postSignedXrpc(
      admin,
      "com.atproto.repo.createRecord",
      {
        repo: TEST_KNOT_DID,
        collection: "org.tangled.knot.block",
        rkey: admin.did,
        record: { $type: "org.tangled.knot.block", subject: admin.did, reason: "nope" },
      },
      { env: closedEnv },
    );
    expect(banAdminResp.status).toBe(403);

    // Banning Carol blocks her from creating repos
    const banCarolResp = await postSignedXrpc(
      admin,
      "com.atproto.repo.createRecord",
      {
        repo: TEST_KNOT_DID,
        collection: "org.tangled.knot.block",
        rkey: carol.did,
        record: { $type: "org.tangled.knot.block", subject: carol.did, reason: "spam" },
      },
      { env: closedEnv },
    );
    expect(banCarolResp.status).toBe(200);

    const carolBlockedCreate = await postSignedXrpc(
      carol,
      "org.tangled.repo.createRepo",
      { name: "carol-blocked" },
      { env: closedEnv },
    );
    expect(carolBlockedCreate.status).toBe(403);
  });

  it("redirects GET /invite/<code> with 302 Location + Cache-Control: no-store without caching", async () => {
    const code = "0123456789abcdef0123456789abcdef";
    const inviteUrl = `${TEST_BASE}/invite/${code}`;

    const resp = await SELF.fetch(inviteUrl, { redirect: "manual" });
    expect(resp.status).toBe(302);
    expect(resp.headers.get("Location")).toBe(
      `https://tangled.org/invite?knot=knot.test.local&code=${code}`,
    );
    expect(resp.headers.get("Cache-Control")).toBe("no-store");

    // Redirect responses must never be stored in the Workers edge cache.
    expect(await caches.default.match(new Request(inviteUrl))).toBeUndefined();

    // Missing/nested paths return 404; invalid single-segment codes return 400 InvalidRequest.
    const emptyResp = await SELF.fetch(`${TEST_BASE}/invite/`, { redirect: "manual" });
    expect(emptyResp.status).toBe(404);

    const nestedResp = await SELF.fetch(`${TEST_BASE}/invite/a/b`, { redirect: "manual" });
    expect(nestedResp.status).toBe(404);

    const badCodeResp = await SELF.fetch(`${TEST_BASE}/invite/bad!code`, { redirect: "manual" });
    expect(badCodeResp.status).toBe(400);
    expect(((await badCodeResp.json()) as { error: string }).error).toBe("InvalidRequest");
  });

  it("supports reserveKey + createRepo(did), mintToken with #fragment audience, and mintLink private read URL with security headers", async () => {
    const bob = await createTestAccount("did:plc:m3mintbob00000000000000001", "mint-bob.test");
    const spindleDid = "did:web:spindle.example.test";
    const reservedRepoDid = "did:plc:m3reservedrepo000000000001";

    const extraDidDocs: Record<string, Record<string, unknown>> = {};
    installMockPlc([bob], { extraDidDocs });

    // 1. reserveKey + publish matching DID document on mock PLC
    const reserveResp = await postSignedXrpc(bob, "org.tangled.repo.reserveKey", {
      repo: reservedRepoDid,
    });
    expect(reserveResp.status).toBe(200);
    const { key: reservedMultikey } = (await reserveResp.json()) as { repo: string; key: string };

    extraDidDocs[reservedRepoDid] = {
      id: reservedRepoDid,
      verificationMethod: [
        {
          id: `${reservedRepoDid}#atproto`,
          type: "Multikey",
          controller: reservedRepoDid,
          publicKeyMultibase: reservedMultikey,
        },
      ],
      service: [
        {
          id: "#atproto_pds",
          type: "AtprotoPersonalDataServer",
          serviceEndpoint: TEST_BASE,
        },
      ],
    };

    const createdReserved = await createRepo(bob, {
      name: "bob-reserved",
      did: reservedRepoDid,
      private: true,
      spindle: spindleDid,
    });
    expect(createdReserved.did).toBe(reservedRepoDid);

    await pushSimpleCommit(bob, reservedRepoDid, {
      files: { "hello.txt": "minted-link-payload\n" },
      message: "init",
    });

    // 2. mintToken with `#fragment` audience
    const mintTokenResp = await postSignedXrpc(
      bob,
      "org.tangled.repo.mintToken",
      {
        repo: reservedRepoDid,
        aud: `${spindleDid}#spindle_ci`,
        lxm: "org.tangled.ci.getPipeline",
        exp: Math.floor(Date.now() / 1000) + 120,
      },
      { aud: reservedRepoDid },
    );
    expect(mintTokenResp.status).toBe(200);
    const { token: mintedJwt } = (await mintTokenResp.json()) as { token: string };
    const mintedPayload = decodeJwtClaims(mintedJwt) as {
      iss: string;
      aud: string;
      lxm: string;
      act: { sub: string };
    };
    expect(mintedPayload.iss).toBe(reservedRepoDid);
    expect(mintedPayload.aud).toBe(`${spindleDid}#spindle_ci`);
    expect(mintedPayload.act.sub).toBe(bob.did);

    // 3. mintLink read URL grants anonymous read of private blob with strict security headers
    const mintLinkResp = await postSignedXrpc(
      bob,
      "org.tangled.repo.mintLink",
      {
        repo: reservedRepoDid,
        method: "org.tangled.git.getBlob",
        params: { repo: reservedRepoDid, ref: "main", path: "hello.txt" },
        download: "hello.txt",
      },
      { aud: reservedRepoDid },
    );
    expect(mintLinkResp.status).toBe(200);
    const { url: signedReadUrl } = (await mintLinkResp.json()) as {
      url: string;
      expiresAt: string;
    };
    const linkReadResp = await SELF.fetch(signedReadUrl);
    expect(linkReadResp.status).toBe(200);
    expect(linkReadResp.headers.get("Cache-Control")).toBe("no-store");
    expect(linkReadResp.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(linkReadResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await linkReadResp.text()).toBe("minted-link-payload\n");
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
    const bigLfsOid = bytesToHex(await sha256(bigLfs));
    const lfsTok = await bob.mintJwt(repoDid, "org.tangled.git.receivePack");
    const lfsPut = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/${bigLfsOid}`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${lfsTok}`,
          "Content-Type": "application/octet-stream",
        },
        body: bigLfs,
      }),
      quotaEnv,
    );
    expect(lfsPut.status).toBe(507);
    expect(((await lfsPut.json()) as { error: string }).error).toBe("QuotaExceeded");
  });

  it("verifies RegistryDO M3 SQLite registry RPCs, owner storage aggregation & cleanup on deleteRepo", async () => {
    const reg = env.REGISTRY_DO.getByName("global");
    const owner = "did:plc:m3storowner00000000000001";
    const r1Did = "did:plc:m3storrepo000000000000001";
    const r2Did = "did:plc:m3storrepo000000000000002";

    for (const [did, rkey] of [
      [r1Did, "s-one"],
      [r2Did, "s-two"],
    ] as const) {
      expect(
        parseEnvelope(
          await reg.registryRpc(
            "registerRepo",
            JSON.stringify({
              did,
              owner,
              rkey,
              name: rkey,
              object_format: "sha256",
              visibility: "public",
              contribution_policy: "anyone",
              default_branch: "main",
              description: null,
              created_at_secs: 1_700_000_000,
            }),
          ),
        ),
      ).toEqual({ ok: null });
    }

    await reg.registryRpc(
      "updateRepoStorageBytes",
      JSON.stringify({ repo: r1Did, total_bytes: 1_200 }),
    );
    await reg.registryRpc(
      "updateRepoStorageBytes",
      JSON.stringify({ repo: r2Did, total_bytes: 3_800 }),
    );
    expect(
      parseEnvelope(await reg.registryRpc("ownerStorageBytes", JSON.stringify({ owner }))),
    ).toEqual({ ok: 5_000 });

    // Deleting r1 cleans `repo_storage_usage` automatically
    await reg.registryRpc("deleteRepo", JSON.stringify({ did: r1Did }));
    expect(
      parseEnvelope(await reg.registryRpc("ownerStorageBytes", JSON.stringify({ owner }))),
    ).toEqual({ ok: 3_800 });

    // Verify RepoDO M3 RPCs (upsertLease / listLeases / revokeExpiredLeases / recordLfsObject / deleteLfsObject)
    const repoStub = env.REPO_DO.getByName("did:plc:m3repodoprobes0000000001");
    await repoStub.rpc(
      "createRepo",
      JSON.stringify({
        did: "did:plc:m3repodoprobes0000000001",
        owner,
        rkey: "probes",
        name: "probes",
        object_format: "sha256",
        visibility: "private",
        contribution_policy: "collaborators",
        default_branch: "main",
        description: null,
        created_at_secs: 1_700_000_000,
      }),
    );

    const lease1 = parseEnvelope<{ lease_version: number }>(
      await repoStub.rpc(
        "upsertLease",
        JSON.stringify({
          indexer: "did:web:idx1.example.test",
          expires_at: 1_700_100_000,
          lease_seconds: 86_400,
          notify_url: "https://idx1.example.test",
          lease_version: 0,
        }),
      ),
    );
    expect("ok" in lease1 && lease1.ok.lease_version).toBe(1);

    const revoked = parseEnvelope<number>(
      await repoStub.rpc("revokeExpiredLeases", JSON.stringify({ now: 1_700_200_000 })),
    );
    expect(revoked).toEqual({ ok: 1 });

    await repoStub.rpc(
      "recordLfsObject",
      JSON.stringify({ oid: "ab".repeat(32), size: 4096 }),
    );
    expect(parseEnvelope(await repoStub.rpc("storageUsage", "{}"))).toEqual({
      ok: { pack_bytes: 0, lfs_bytes: 4096, blob_bytes: 0 },
    });
    await repoStub.rpc("deleteLfsObject", JSON.stringify({ oid: "ab".repeat(32) }));
    expect(parseEnvelope(await repoStub.rpc("storageUsage", "{}"))).toEqual({
      ok: { pack_bytes: 0, lfs_bytes: 0, blob_bytes: 0 },
    });
  });

  it("supports Tangled 1.0 service DIDs without #atproto_pds, SPINDLE_READS tightening, indexer.{allow,blocks} seeding/blocking, and knot-wide monotonic lease versions in workerd", async () => {
    const owner = await createTestAccount("did:plc:m3interopowner0000000001", "interop-owner.test");
    const spindle = await createTestAccount(
      "did:web:spindle.tangled.network",
      "spindle.tangled.network",
    );
    const mirror = await createTestAccount(
      "did:web:mirror.tangled.network",
      "mirror.tangled.network",
    );

    // Strip `#atproto_pds` from both service DID documents to match live Tangled 1.0.
    spindle.didDocument = {
      id: spindle.did,
      verificationMethod: spindle.didDocument.verificationMethod,
      service: [
        {
          id: "#tangled_spindle",
          type: "TangledSpindle",
          serviceEndpoint: "https://spindle.tangled.network",
        },
      ],
    };
    mirror.didDocument = {
      id: mirror.did,
      verificationMethod: mirror.didDocument.verificationMethod,
      service: [
        {
          id: "#tangled_indexer",
          type: "TangledIndexer",
          serviceEndpoint: "https://mirror.tangled.network",
        },
      ],
    };

    installMockPlc([owner, spindle, mirror]);

    const interopEnv: Env = {
      ...env,
      PRUSIK_TRUSTED_INDEXERS: mirror.did,
    };

    // 1. Create two private repos naming `spindle.tangled.network`.
    const { did: repoA } = await createRepo(
      owner,
      { name: "interop-space-a", private: true, spindle: spindle.did },
      { env: interopEnv },
    );
    const { did: repoB } = await createRepo(
      owner,
      { name: "interop-space-b", private: true, spindle: spindle.did },
      { env: interopEnv },
    );

    // 2. Service DID without `#atproto_pds` (P-256 spindle) reads manifest via
    //    `com.atproto.repo.getRecord` (in SPINDLE_READS), denied `com.atproto.sync.getRepo`.
    const spindleGetRecTok = await spindle.mintJwt(repoA, "com.atproto.repo.getRecord");
    const spindleGetRec = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/com.atproto.repo.getRecord?repo=${encodeURIComponent(repoA)}&collection=org.tangled.repo.manifest&rkey=self`,
        { headers: { Authorization: `Bearer ${spindleGetRecTok}` } },
      ),
      interopEnv,
    );
    expect(spindleGetRec.status).toBe(200);

    const spindleSyncTok = await spindle.mintJwt(repoA, "com.atproto.sync.getRepo");
    const spindleSync = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/com.atproto.sync.getRepo?did=${encodeURIComponent(repoA)}`,
        { headers: { Authorization: `Bearer ${spindleSyncTok}` } },
      ),
      interopEnv,
    );
    expect(spindleSync.status).toBe(400);

    // 3. Standard `refreshLease` (no `indexer` field) grants leases on repoA (twice)
    //    then repoB; targeted `?spaces=<repoB>` version stays monotonic >= earlier full scan.
    for (let i = 0; i < 2; i += 1) {
      const rlA = await postSignedXrpc(
        owner,
        "org.tangled.space.refreshLease",
        { repo: repoA },
        { aud: repoA, env: interopEnv },
      );
      expect(rlA.status).toBe(200);
    }

    const lsFullTok = await mirror.mintJwt(TEST_KNOT_DID, "org.tangled.space.listSpaces");
    const lsFull = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.space.listSpaces`, {
        headers: { Authorization: `Bearer ${lsFullTok}` },
      }),
      interopEnv,
    );
    expect(lsFull.status).toBe(200);
    const fullBody = (await lsFull.json()) as { version: number; spaces: { uri: string }[] };
    expect(fullBody.version).toBeGreaterThan(1_000_000_000_000);
    expect(fullBody.spaces.some((s) => s.uri === repoA)).toBe(true);

    const rlB = await postSignedXrpc(
      owner,
      "org.tangled.space.refreshLease",
      { repo: repoB },
      { aud: repoB, env: interopEnv },
    );
    expect(rlB.status).toBe(200);

    const lsTargetedTok = await mirror.mintJwt(TEST_KNOT_DID, "org.tangled.space.listSpaces");
    const lsTargeted = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.space.listSpaces?spaces=${encodeURIComponent(repoB)}`,
        { headers: { Authorization: `Bearer ${lsTargetedTok}` } },
      ),
      interopEnv,
    );
    expect(lsTargeted.status).toBe(200);
    const targetedBody = (await lsTargeted.json()) as {
      version: number;
      spaces: { uri: string }[];
    };
    expect(targetedBody.version).toBeGreaterThanOrEqual(fullBody.version);
    expect(targetedBody.spaces.map((s) => s.uri)).toEqual([repoB]);

    // 4. Blocking `mirror.tangled.network` in `org.tangled.space.indexer.blocks/self`
    //    immediately revokes its reads on repoA.
    const ownerGetBlocksTok = await owner.mintJwt(repoA, "com.atproto.repo.getRecord");
    const blocksRecResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/com.atproto.repo.getRecord?repo=${encodeURIComponent(repoA)}&collection=org.tangled.space.indexer.blocks&rkey=self`,
        { headers: { Authorization: `Bearer ${ownerGetBlocksTok}` } },
      ),
      interopEnv,
    );
    expect(blocksRecResp.status).toBe(200);
    const blocksRec = (await blocksRecResp.json()) as { cid: string; value: { indexers: string[] } };
    expect(blocksRec.value.indexers).toEqual([]);

    const blockResp = await postSignedXrpc(
      owner,
      "com.atproto.repo.putRecord",
      {
        repo: repoA,
        collection: "org.tangled.space.indexer.blocks",
        rkey: "self",
        swapRecord: blocksRec.cid,
        record: {
          $type: "org.tangled.space.indexer.blocks",
          indexers: [mirror.did],
        },
      },
      { aud: repoA, env: interopEnv },
    );
    expect(blockResp.status).toBe(200);

    const mirrorBlockedTok = await mirror.mintJwt(repoA, "com.atproto.sync.getRepo");
    const mirrorBlocked = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/com.atproto.sync.getRepo?did=${encodeURIComponent(repoA)}`,
        { headers: { Authorization: `Bearer ${mirrorBlockedTok}` } },
      ),
      interopEnv,
    );
    expect(mirrorBlocked.status).toBe(400);

    // 5. Targeted listSpaces for an absent DID and after deleteRepo MUST return
    //    `spaces: []` with a monotonic wall-clock `version` (never 0).
    const lsAbsentTok = await mirror.mintJwt(TEST_KNOT_DID, "org.tangled.space.listSpaces");
    const lsAbsent = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.space.listSpaces?spaces=${encodeURIComponent("did:plc:absentworkerd000000000001")}`,
        { headers: { Authorization: `Bearer ${lsAbsentTok}` } },
      ),
      interopEnv,
    );
    expect(lsAbsent.status).toBe(200);
    const absentBody = (await lsAbsent.json()) as { version: number; spaces: unknown[] };
    expect(absentBody.spaces).toEqual([]);
    expect(absentBody.version).toBeGreaterThanOrEqual(targetedBody.version);

    const delRepoB = await postSignedXrpc(
      owner,
      "org.tangled.repo.deleteRepo",
      { repo: repoB },
      { aud: repoB, env: interopEnv },
    );
    expect(delRepoB.status).toBe(200);

    const lsDeletedTok = await mirror.mintJwt(TEST_KNOT_DID, "org.tangled.space.listSpaces");
    const lsDeleted = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.space.listSpaces?spaces=${encodeURIComponent(repoB)}`,
        { headers: { Authorization: `Bearer ${lsDeletedTok}` } },
      ),
      interopEnv,
    );
    expect(lsDeleted.status).toBe(200);
    const deletedBody = (await lsDeleted.json()) as { version: number; spaces: unknown[] };
    expect(deletedBody.spaces).toEqual([]);
    expect(deletedBody.version).toBeGreaterThanOrEqual(absentBody.version);
  });
});
