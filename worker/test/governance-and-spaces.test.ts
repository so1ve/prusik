import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64ToBytes, bytesToHex } from "../src/encoding.js";
import type { RpcEnvelope } from "../src/errors.js";
import {
  basicAuth,
  buildCommitPayload,
  buildPackfile,
  buildReceivePackBody,
  buildTreePayload,
  createTestAccount,
  fetchWithEnv,
  getHeaderValue,
  hashGitObject,
  installMockPlc,
  nullOidHex,
  requestBodyToText,
  sha256,
} from "./helpers.js";

const BASE = "https://knot.test.local";
const KNOT_DID = "did:web:knot.test.local";
const ADMIN_DID = "did:plc:admin000000000000000000000";
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

describe("Governance, Private Spaces, and RegistryDO/RepoDO M3 RPCs", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("advertises Milestone 3 capabilities via describeKnot", async () => {
    const resp = await SELF.fetch(`${BASE}/xrpc/org.tangled.knot.describeKnot`);
    expect(resp.status).toBe(200);
    const body = (await resp.json()) as { did: string; capabilities: string[] };
    expect(body.did).toBe(KNOT_DID);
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
      KNOT_TRUSTED_INDEXERS: indexer.did,
    };

    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBefore = (JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number })
      .ok;

    // 1. Listed indexer registers notify endpoint -> triggers live confirmNotify challenge handshake
    const regTok = await indexer.mintJwt(KNOT_DID, "org.tangled.space.registerNotify");
    const notifyToken = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"; // 24-byte base64url
    const regResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.space.registerNotify`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${regTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          endpoint: "https://indexer.example.test",
          token: notifyToken,
        }),
      }),
      spaceEnv,
    );
    expect(regResp.status).toBe(200);
    expect(await regResp.json()).toEqual({ created: true });
    expect(webhooks.some((w) => w.path === "/xrpc/org.tangled.space.confirmNotify")).toBe(true);

    // Idempotent re-registration returns created: false
    const regTok2 = await indexer.mintJwt(KNOT_DID, "org.tangled.space.registerNotify");
    const regResp2 = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.space.registerNotify`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${regTok2}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          endpoint: "https://indexer.example.test",
          token: notifyToken,
        }),
      }),
      spaceEnv,
    );
    expect(regResp2.status).toBe(200);
    expect(await regResp2.json()).toEqual({ created: false });

    // 2. Owner creates a private repository
    const createTok = await owner.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${createTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ name: "private-space-m3", private: true }),
      }),
      spaceEnv,
    );
    expect(createResp.status).toBe(200);
    const { did: spaceDid } = (await createResp.json()) as { did: string };

    // 3. Owner refreshes lease for the trusted indexer -> fires notifyLeaseChanged
    const leaseTok = await owner.mintJwt(spaceDid, "org.tangled.space.refreshLease");
    const leaseResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.space.refreshLease`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${leaseTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ repo: spaceDid, indexer: indexer.did }),
      }),
      spaceEnv,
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
    const listTok = await indexer.mintJwt(KNOT_DID, "org.tangled.space.listSpaces");
    const listResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.space.listSpaces`, {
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
    const ticketTok = await owner.mintJwt(spaceDid, "com.atproto.repo.createRecord");
    const ticketResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${ticketTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: spaceDid,
          collection: "org.tangled.track.ticket",
          record: {
            $type: "org.tangled.track.ticket",
            title: "Private space ticket",
            state: "open",
          },
        }),
      }),
      spaceEnv,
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
      new Request(`${BASE}/xrpc/org.tangled.space.listRepoOps?space=${encodeURIComponent(spaceDid)}`, {
        headers: { Authorization: `Bearer ${opsIdxTok}` },
      }),
      spaceEnv,
    );
    expect(opsIdxResp.status).toBe(200);
    const opsBody = (await opsIdxResp.json()) as {
      ops: { collection: string; action: string }[];
    };
    expect(opsBody.ops.some((op) => op.collection === "org.tangled.track.ticket")).toBe(true);

    const strangerOpsTok = await stranger.mintJwt(spaceDid, "org.tangled.space.listRepoOps");
    const strangerOpsResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.space.listRepoOps?space=${encodeURIComponent(spaceDid)}`, {
        headers: { Authorization: `Bearer ${strangerOpsTok}` },
      }),
      spaceEnv,
    );
    expect(strangerOpsResp.status).toBe(400);
    const strangerErr = (await strangerOpsResp.json()) as { error: string; message: string };
    expect(strangerErr.error).toBe("SpaceNotFound");
    expect(strangerErr.message).not.toContain(spaceDid);
  });

  it("enforces Governance: invite codes (+ InviteNotFound), member/blocklist (+ admin-unbannable), reserveKey + createRepo(did), mintToken #fragment, mintLink, and 507 QuotaExceeded", async () => {
    const admin = await createTestAccount(ADMIN_DID, "admin.test");
    const bob = await createTestAccount("did:plc:m3govbob000000000000000001", "bob.test");
    const carol = await createTestAccount("did:plc:m3govcarol0000000000000002", "carol.test");
    const spindleDid = "did:web:spindle.example.test";
    const reservedRepoDid = "did:plc:m3reservedrepo000000000001";

    const extraDidDocs: Record<string, Record<string, unknown>> = {};
    installMockPlc([admin, bob, carol], { extraDidDocs });

    const closedEnv: Env = {
      ...env,
      KNOT_OPEN_ADMISSION: "false",
      KNOT_LEGACY_ADMIN_SECRET: "legacy-secret-42",
    };

    // 1. Closed admission blocks non-member Bob
    const deniedCreateTok = await bob.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const deniedCreate = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${deniedCreateTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ name: "denied-repo" }),
      }),
      closedEnv,
    );
    expect(deniedCreate.status).toBe(403);

    // 2. Admin creates invite code via legacy HTTP Basic `admin:<secret>`
    const invResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.createInviteCode`, {
        method: "POST",
        headers: {
          Authorization: basicAuth("admin", "legacy-secret-42"),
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
    const badRedeemTok = await bob.mintJwt(KNOT_DID, "org.tangled.temp.server.redeemInviteCode");
    const badRedeem = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.redeemInviteCode`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${badRedeemTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code: "definitely-not-a-real-invite" }),
      }),
      closedEnv,
    );
    expect(badRedeem.status).toBe(400);
    expect(((await badRedeem.json()) as { error: string }).error).toBe("InviteNotFound");

    // Valid invite redeems and admits Bob as member
    const redeemTok = await bob.mintJwt(KNOT_DID, "org.tangled.temp.server.redeemInviteCode");
    const redeemResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.redeemInviteCode`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${redeemTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code }),
      }),
      closedEnv,
    );
    expect(redeemResp.status).toBe(200);

    // Exhausted invite returns 400 InviteNotFound for Carol
    const spentTok = await carol.mintJwt(KNOT_DID, "org.tangled.temp.server.redeemInviteCode");
    const spentResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.redeemInviteCode`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${spentTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code }),
      }),
      closedEnv,
    );
    expect(spentResp.status).toBe(400);
    expect(((await spentResp.json()) as { error: string }).error).toBe("InviteNotFound");

    // 3. Knot ACL records (`org.tangled.knot.member` and `org.tangled.knot.block` + admin-unbannable)
    const addMemberTok = await admin.mintJwt(KNOT_DID, "com.atproto.repo.createRecord");
    const addMemberResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${addMemberTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: KNOT_DID,
          collection: "org.tangled.knot.member",
          rkey: carol.did,
          record: { $type: "org.tangled.knot.member", subject: carol.did },
        }),
      }),
      closedEnv,
    );
    expect(addMemberResp.status).toBe(200);

    // Admins CANNOT be banned (403 Forbidden)
    const banAdminTok = await admin.mintJwt(KNOT_DID, "com.atproto.repo.createRecord");
    const banAdminResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${banAdminTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: KNOT_DID,
          collection: "org.tangled.knot.block",
          rkey: admin.did,
          record: { $type: "org.tangled.knot.block", subject: admin.did, reason: "nope" },
        }),
      }),
      closedEnv,
    );
    expect(banAdminResp.status).toBe(403);

    // Banning Carol blocks her from creating repos
    const banCarolTok = await admin.mintJwt(KNOT_DID, "com.atproto.repo.createRecord");
    const banCarolResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${banCarolTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: KNOT_DID,
          collection: "org.tangled.knot.block",
          rkey: carol.did,
          record: { $type: "org.tangled.knot.block", subject: carol.did, reason: "spam" },
        }),
      }),
      closedEnv,
    );
    expect(banCarolResp.status).toBe(200);

    const carolBlockedCreateTok = await carol.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const carolBlockedCreate = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${carolBlockedCreateTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ name: "carol-blocked" }),
      }),
      closedEnv,
    );
    expect(carolBlockedCreate.status).toBe(403);

    // 4. reserveKey + createRepo(did) with reserved DID + spindle manifest
    const reserveTok = await bob.mintJwt(KNOT_DID, "org.tangled.repo.reserveKey");
    const reserveResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.reserveKey`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${reserveTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ repo: reservedRepoDid }),
      }),
      closedEnv,
    );
    expect(reserveResp.status).toBe(200);
    const { key: reservedMultikey } = (await reserveResp.json()) as { repo: string; key: string };

    // Publish matching DID document on mock PLC for `reservedRepoDid`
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
          serviceEndpoint: BASE,
        },
      ],
    };

    const createReservedTok = await bob.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createReservedResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${createReservedTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          name: "bob-reserved",
          did: reservedRepoDid,
          private: true,
          spindle: spindleDid,
        }),
      }),
      closedEnv,
    );
    expect(createReservedResp.status).toBe(200);
    const createdReserved = (await createReservedResp.json()) as { did: string };
    expect(createdReserved.did).toBe(reservedRepoDid);

    // Push a file so we can test mintLink read URL
    const blob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("minted-link-payload\n"));
    const tree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "hello.txt", oidBytes: blob.oidBytes }]),
    );
    const commit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: tree.oidHex, message: "init" }),
    );
    const pack = await buildPackfile("sha256", [
      { kind: "object", obj: blob },
      { kind: "object", obj: tree },
      { kind: "object", obj: commit },
    ]);
    const pushTok = await bob.mintJwt(reservedRepoDid, "org.tangled.git.receivePack");
    const pushResp = await fetchWithEnv(
      new Request(`${BASE}/${reservedRepoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${pushTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
        },
        body: buildReceivePackBody(
          [`${nullOidHex("sha256")} ${commit.oidHex} refs/heads/main`],
          pack,
        ),
      }),
      closedEnv,
    );
    expect(pushResp.status).toBe(200);
    expect(await pushResp.text()).toContain("ok refs/heads/main");

    // 5. mintToken with `#fragment` audience
    const mintTokenJwt = await bob.mintJwt(reservedRepoDid, "org.tangled.repo.mintToken");
    const mintTokenResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.mintToken`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${mintTokenJwt}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: reservedRepoDid,
          aud: `${spindleDid}#spindle_ci`,
          lxm: "org.tangled.ci.getPipeline",
          exp: Math.floor(Date.now() / 1000) + 120,
        }),
      }),
      closedEnv,
    );
    expect(mintTokenResp.status).toBe(200);
    const { token: mintedJwt } = (await mintTokenResp.json()) as { token: string };
    const parts = mintedJwt.split(".");
    expect(parts).toHaveLength(3);
    const mintedPayload = JSON.parse(
      TEXT_DECODER.decode(
        base64ToBytes(
          parts[1]!.replace(/-/g, "+").replace(/_/g, "/") +
            "===".slice((parts[1]!.length + 3) % 4),
        ),
      ),
    ) as { iss: string; aud: string; lxm: string; act: { sub: string } };
    expect(mintedPayload.iss).toBe(reservedRepoDid);
    expect(mintedPayload.aud).toBe(`${spindleDid}#spindle_ci`);
    expect(mintedPayload.act.sub).toBe(bob.did);

    // 6. mintLink read URL grants anonymous read of private blob with strict security headers
    const mintLinkJwt = await bob.mintJwt(reservedRepoDid, "org.tangled.repo.mintLink");
    const mintLinkResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.mintLink`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${mintLinkJwt}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repo: reservedRepoDid,
          method: "org.tangled.git.getBlob",
          params: { repo: reservedRepoDid, ref: "main", path: "hello.txt" },
          download: "hello.txt",
        }),
      }),
      closedEnv,
    );
    expect(mintLinkResp.status).toBe(200);
    const { url: signedReadUrl } = (await mintLinkResp.json()) as {
      url: string;
      expiresAt: string;
    };
    const linkReadResp = await fetchWithEnv(new Request(signedReadUrl), closedEnv);
    expect(linkReadResp.status).toBe(200);
    expect(linkReadResp.headers.get("Cache-Control")).toBe("no-store");
    expect(linkReadResp.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(linkReadResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await linkReadResp.text()).toBe("minted-link-payload\n");

    // 7. StorageQuota enforcement -> 507 QuotaExceeded on LFS PUT
    const quotaEnv: Env = {
      ...closedEnv,
      KNOT_QUOTA_REPO_BYTES: "32",
    };
    const bigLfs = new Uint8Array(128).fill(0x42);
    const bigLfsOid = bytesToHex(await sha256(bigLfs));
    const lfsTok = await bob.mintJwt(reservedRepoDid, "org.tangled.git.receivePack");
    const lfsPut = await fetchWithEnv(
      new Request(`${BASE}/${reservedRepoDid}/info/lfs/objects/${bigLfsOid}`, {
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
        JSON.parse(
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
      JSON.parse(await reg.registryRpc("ownerStorageBytes", JSON.stringify({ owner }))),
    ).toEqual({ ok: 5_000 });

    // Deleting r1 cleans `repo_storage_usage` automatically
    await reg.registryRpc("deleteRepo", JSON.stringify({ did: r1Did }));
    expect(
      JSON.parse(await reg.registryRpc("ownerStorageBytes", JSON.stringify({ owner }))),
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

    const lease1 = JSON.parse(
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
    ) as RpcEnvelope<{ lease_version: number }>;
    expect("ok" in lease1 && lease1.ok.lease_version).toBe(1);

    const revoked = JSON.parse(
      await repoStub.rpc("revokeExpiredLeases", JSON.stringify({ now: 1_700_200_000 })),
    ) as RpcEnvelope<number>;
    expect(revoked).toEqual({ ok: 1 });

    await repoStub.rpc(
      "recordLfsObject",
      JSON.stringify({ oid: "ab".repeat(32), size: 4096 }),
    );
    expect(JSON.parse(await repoStub.rpc("storageUsage", "{}"))).toEqual({
      ok: { pack_bytes: 0, lfs_bytes: 4096, blob_bytes: 0 },
    });
    await repoStub.rpc("deleteLfsObject", JSON.stringify({ oid: "ab".repeat(32) }));
    expect(JSON.parse(await repoStub.rpc("storageUsage", "{}"))).toEqual({
      ok: { pack_bytes: 0, lfs_bytes: 0, blob_bytes: 0 },
    });
  });
});
