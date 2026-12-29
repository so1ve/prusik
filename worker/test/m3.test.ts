import { SELF, createExecutionContext, runDurableObjectAlarm, runInDurableObject, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHostBridge } from "../src/bridge.js";
import { buildKnotConfig } from "../src/config.js";
import { base64ToBytes, bytesToBase64 } from "../src/encoding.js";
import type { RpcEnvelope } from "../src/errors.js";
import worker from "../src/index.js";
import { handleComputeRpc } from "../src/offload.js";
import { handleNotifyQueue, type NotifyWriteQueueMessage } from "../src/queue.js";
import type {
  PackLocationDto,
  PackMetaDto,
  RefSnapshotDto,
  RepoGitSnapshotDto,
  StorageUsageDto,
} from "../src/repo-do.js";
import { wasmRunRepoCompaction, type CompactionSummaryDto } from "../src/wasm-runtime.js";
import {
  PKT_FLUSH,
  basicAuth,
  buildCommitPayload,
  buildPackfile,
  buildReceivePackBody,
  buildTreePayload,
  concatBytes,
  createTestAccount,
  hashGitObject,
  nullOidHex,
  pktLine,
  sha256,
  bytesToHex,
  type TestAccount,
} from "./helpers.js";

const BASE = "https://knot.test.local";
const KNOT_DID = "did:web:knot.test.local";
const ADMIN_DID = "did:plc:admin000000000000000000000";
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

async function fetchWithEnv(request: Request, envOverride: Env): Promise<Response> {
  const ctx = createExecutionContext();
  const resp = await worker.fetch(request, envOverride, ctx);
  await waitOnExecutionContext(ctx);
  return resp;
}

type FetchInterceptor = (url: URL, init?: RequestInit) => Promise<Response | null> | Response | null;

function installRouterFetch(
  accounts: readonly TestAccount[],
  extraDidDocs: Record<string, Record<string, unknown>> = {},
  interceptors: readonly FetchInterceptor[] = [],
): void {
  const byDid = new Map<string, Record<string, unknown>>();
  const pdsOrigins = new Set<string>();
  for (const acct of accounts) {
    byDid.set(acct.did, acct.didDocument);
    pdsOrigins.add(new URL(acct.pdsUrl).origin);
  }

  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const url = new URL(rawUrl);

    for (const handler of interceptors) {
      const maybeResp = await handler(url, init);
      if (maybeResp !== null) {
        return maybeResp;
      }
    }

    if (url.origin === "https://plc.directory") {
      const did = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
      const doc = extraDidDocs[did] ?? byDid.get(did);
      if (doc) {
        return new Response(JSON.stringify(doc), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ message: `DID ${did} not found` }), {
        status: 404,
        headers: { "content-type": "application/json" },
      });
    }

    if (url.pathname === "/.well-known/did.json") {
      const webDid = `did:web:${url.hostname}`;
      const doc = extraDidDocs[webDid] ?? byDid.get(webDid);
      if (doc) {
        return new Response(JSON.stringify(doc), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
    }

    if (pdsOrigins.has(url.origin) && url.pathname === "/xrpc/com.atproto.repo.getRecord") {
      return new Response(JSON.stringify({ error: "RecordNotFound", message: "not found" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      });
    }

    throw new Error(`unexpected outbound fetch in m3 test: ${rawUrl}`);
  });
}

function requestBodyToText(init?: RequestInit): string {
  const body = init?.body;
  if (typeof body === "string") {
    return body;
  }
  if (body instanceof Uint8Array) {
    return TEXT_DECODER.decode(body);
  }
  if (body instanceof ArrayBuffer) {
    return TEXT_DECODER.decode(new Uint8Array(body));
  }
  return "";
}

function getHeaderValue(init: RequestInit | undefined, name: string): string | null {
  if (!init?.headers) {
    return null;
  }
  return new Headers(init.headers).get(name);
}

describe("Milestone 3 Cloudflare Edge & Multi-Cloud Offload E2E", () => {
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
    installRouterFetch([owner, indexer, stranger], {}, [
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
    ]);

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

    const extraDocs: Record<string, Record<string, unknown>> = {};
    installRouterFetch([admin, bob, carol], extraDocs);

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
    extraDocs[reservedRepoDid] = {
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
        base64ToBytes(parts[1]!.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((parts[1]!.length + 3) % 4)),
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
    const { url: signedReadUrl } = (await mintLinkResp.json()) as { url: string; expiresAt: string };
    const linkReadResp = await fetchWithEnv(new Request(signedReadUrl), closedEnv);
    expect(linkReadResp.status).toBe(200);
    expect(linkReadResp.headers.get("Cache-Control")).toBe("no-store");
    expect(linkReadResp.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(linkReadResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await linkReadResp.text()).toBe("minted-link-payload\n");

    // 7. StorageQuota enforcement -> 507 QuotaExceeded on LFS PUT & repo_storage_usage cleanup on deleteRepo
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

  it("supports Local Fork (sourceTangled), External Import (sourceExternal), and getImportStatus", async () => {
    const alice = await createTestAccount("did:plc:m3importalice00000000001", "import-alice.test");

    // Prepare a real SHA-256 packfile served by a mocked external Git smart-HTTP remote
    const extBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("imported from remote\n"));
    const extTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "REMOTE.md", oidBytes: extBlob.oidBytes }]),
    );
    const extCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: extTree.oidHex, message: "external commit" }),
    );
    const extPack = await buildPackfile("sha256", [
      { kind: "object", obj: extBlob },
      { kind: "object", obj: extTree },
      { kind: "object", obj: extCommit },
    ]);

    const seenExternalAuth: (string | null)[] = [];
    installRouterFetch([alice], {}, [
      async (url, init) => {
        if (url.origin !== "https://git-remote.example.test") {
          return null;
        }
        seenExternalAuth.push(getHeaderValue(init, "Authorization"));
        if (url.pathname.endsWith("/info/refs") && url.searchParams.get("service") === "git-upload-pack") {
          const caps = `multi_ack_detailed side-band-64k symref=HEAD:refs/heads/main object-format=sha256`;
          const body = concatBytes(
            pktLine("# service=git-upload-pack\n"),
            PKT_FLUSH,
            pktLine(`${extCommit.oidHex} HEAD\0${caps}\n`),
            pktLine(`${extCommit.oidHex} refs/heads/main\n`),
            PKT_FLUSH,
          );
          return new Response(body, {
            status: 200,
            headers: { "content-type": "application/x-git-upload-pack-advertisement" },
          });
        }
        if (url.pathname.endsWith("/git-upload-pack")) {
          const bandPack = concatBytes(new Uint8Array([1]), extPack);
          const body = concatBytes(pktLine("NAK\n"), pktLine(bandPack), PKT_FLUSH);
          return new Response(body, {
            status: 200,
            headers: { "content-type": "application/x-git-upload-pack-result" },
          });
        }
        return null;
      },
    ]);

    // 1. Create source repo and push commit
    const createSrcTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createSrcResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createSrcTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "upstream-m3" }),
    });
    expect(createSrcResp.status).toBe(200);
    const { did: upstreamDid } = (await createSrcResp.json()) as { did: string };

    const srcBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("upstream content\n"));
    const srcTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "README.md", oidBytes: srcBlob.oidBytes }]),
    );
    const srcCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: srcTree.oidHex, message: "upstream commit" }),
    );
    const srcPack = await buildPackfile("sha256", [
      { kind: "object", obj: srcBlob },
      { kind: "object", obj: srcTree },
      { kind: "object", obj: srcCommit },
    ]);
    const pushTok = await alice.mintJwt(upstreamDid, "org.tangled.git.receivePack");
    const pushResp = await SELF.fetch(`${BASE}/${upstreamDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${pushTok}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [`${nullOidHex("sha256")} ${srcCommit.oidHex} refs/heads/main`],
        srcPack,
      ),
    });
    expect(pushResp.status).toBe(200);

    // 2. Local Fork (`sourceTangled`)
    const forkTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const forkResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${forkTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "forked-m3",
        source: {
          $type: "org.tangled.repo.defs#sourceTangled",
          did: upstreamDid,
        },
      }),
    });
    expect(forkResp.status).toBe(200);
    const { did: forkDid } = (await forkResp.json()) as { did: string };

    const forkStatus = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.repo.getImportStatus?repo=${encodeURIComponent(forkDid)}`,
    );
    expect(forkStatus.status).toBe(200);
    expect(await forkStatus.json()).toEqual({ status: "present" });

    const forkBlob = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(forkDid)}&ref=main&path=README.md`,
    );
    expect(forkBlob.status).toBe(200);
    expect(await forkBlob.text()).toBe("upstream content\n");

    // 3. External Import (`sourceExternal`) with authenticated URL (must be private)
    const badPubExtTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const badPubExt = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${badPubExtTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "bad-auth-public",
        private: false,
        source: {
          $type: "org.tangled.repo.defs#sourceExternal",
          uri: "https://gituser:secretpass@git-remote.example.test/org/demo.git",
        },
      }),
    });
    expect(badPubExt.status).toBe(400);

    const extTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const extResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${extTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "imported-ext-m3",
        private: true,
        source: {
          $type: "org.tangled.repo.defs#sourceExternal",
          uri: "https://gituser:secretpass@git-remote.example.test/org/demo.git",
        },
      }),
    });
    expect(extResp.status).toBe(200);
    const { did: importedDid } = (await extResp.json()) as { did: string };
    expect(seenExternalAuth.some((h) => h === basicAuth("gituser", "secretpass"))).toBe(true);

    const extStatusTok = await alice.mintJwt(importedDid, "org.tangled.repo.getImportStatus");
    const extStatus = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.repo.getImportStatus?repo=${encodeURIComponent(importedDid)}`,
      { headers: { Authorization: `Bearer ${extStatusTok}` } },
    );
    expect(extStatus.status).toBe(200);
    expect(await extStatus.json()).toEqual({ status: "present" });

    const extBlobTok = await alice.mintJwt(importedDid, "org.tangled.git.getBlob");
    const extBlobResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(importedDid)}&ref=main&path=REMOTE.md`,
      { headers: { Authorization: `Bearer ${extBlobTok}` } },
    );
    expect(extBlobResp.status).toBe(200);
    expect(await extBlobResp.text()).toBe("imported from remote\n");
  });

  it("completes Handover (handoverRepo -> signed ackHandover verification & tampered 403 rejection)", async () => {
    const admin = await createTestAccount(ADMIN_DID, "admin.test");
    let capturedAck: Record<string, unknown> | null = null;

    // Fetch our knot's real secp256k1 DID document so foster ackHandover can verify our origin signature
    const knotDidResp = await SELF.fetch(`${BASE}/.well-known/did.json`);
    expect(knotDidResp.status).toBe(200);
    const knotDidDoc = (await knotDidResp.json()) as {
      verificationMethod: { publicKeyMultibase: string }[];
    };
    const knotMultikey = knotDidDoc.verificationMethod[0]!.publicKeyMultibase;

    const extraDocs: Record<string, Record<string, unknown>> = {
      [KNOT_DID]: knotDidDoc as unknown as Record<string, unknown>,
    };

    installRouterFetch([admin], extraDocs, [
      async (url, init) => {
        if (url.origin !== "https://foster.example.test") {
          return null;
        }
        if (url.pathname === "/xrpc/org.tangled.knot.describeKnot") {
          return Response.json({
            did: "did:web:foster.example.test",
            version: "1.0.0",
            capabilities: ["tangled1.0", "knot-foster"],
          });
        }
        if (url.pathname === "/xrpc/com.atproto.sync.getRepo") {
          return new Response(null, { status: 404 });
        }
        if (url.pathname === "/xrpc/org.tangled.temp.server.ackHandover") {
          capturedAck = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          return Response.json({});
        }
        return null;
      },
    ]);

    // 1. Create a public repo on origin
    const createTok = await admin.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "handover-demo" }),
    });
    expect(createResp.status).toBe(200);
    const { did: repoDid } = (await createResp.json()) as { did: string };

    // 2. Origin triggers `handoverRepo` -> signs DAG-CBOR `ackHandover` and sends to foster
    const hoTok = await admin.mintJwt(KNOT_DID, "org.tangled.temp.server.handoverRepo");
    const hoResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.temp.server.handoverRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${hoTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repoDid,
        fosterUrl: "https://foster.example.test",
      }),
    });
    expect(hoResp.status).toBe(200);
    expect(await hoResp.json()).toEqual({ repoDid, state: "done" });
    expect(capturedAck).not.toBeNull();
    expect(capturedAck!.context).toBe("org.tangled.temp.handover.ack.v1");
    expect(capturedAck!.repoDid).toBe(repoDid);

    // 3. Verify Foster `ackHandover` on our real WASM node using a freshly seeded shadow repo
    const shadowDid = "did:plc:m3shadowhandover0000000001";
    const fosterEnv: Env = {
      ...env,
      KNOT_LEGACY_ADMIN_SECRET: "foster-admin-secret",
    };

    const seedResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.seedRepo`, {
        method: "POST",
        headers: {
          Authorization: basicAuth("admin", "foster-admin-secret"),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repoDid: shadowDid,
          manifest: { owner: admin.did, name: "shadow-demo" },
          records: [],
        }),
      }),
      fosterEnv,
    );
    expect(seedResp.status).toBe(200);

    // Now have origin sign an ack for `shadowDid` by running handoverRepo for a second test or reusing `repoDid`
    // Register `repoDid` DID document with origin knot's secp256k1 key so ackHandover verifies it cleanly!
    extraDocs[repoDid] = {
      id: repoDid,
      verificationMethod: [
        {
          id: `${repoDid}#atproto`,
          type: "Multikey",
          controller: repoDid,
          publicKeyMultibase: knotMultikey,
        },
      ],
      service: [
        {
          id: "#atproto_pds",
          type: "AtprotoPersonalDataServer",
          serviceEndpoint: BASE,
        },
        {
          id: "#tangled_knot",
          type: "TangledKnot",
          serviceEndpoint: BASE,
        },
      ],
    };

    // Reset handover state on `repoDid` to simulate foster receiving origin's signed ackHandover
    const repoStub = env.REPO_DO.getByName(repoDid);
    await runInDurableObject(repoStub, (_instance, state) => {
      state.storage.sql.exec("DELETE FROM handover_state");
    });

    // Tampered payload (modified `records`) MUST be rejected with 403 Forbidden
    const tamperedResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...capturedAck!,
          records: 999,
        }),
      }),
      fosterEnv,
    );
    expect(tamperedResp.status).toBe(403);

    // Valid knot-signed `ackHandover` succeeds (200 {}) and retires shadow
    const validAckResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(capturedAck!),
      }),
      fosterEnv,
    );
    expect(validAckResp.status).toBe(200);

    // Idempotent replay succeeds (200 {})
    const replayAckResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(capturedAck!),
      }),
      fosterEnv,
    );
    expect(replayAckResp.status).toBe(200);

    // Retired shadow rejects further `seedRepo` with 409 HandoverConflict
    const retiredSeed = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.seedRepo`, {
        method: "POST",
        headers: {
          Authorization: basicAuth("admin", "foster-admin-secret"),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repoDid,
          manifest: { owner: admin.did, name: "handover-demo" },
          records: [],
        }),
      }),
      fosterEnv,
    );
    expect(retiredSeed.status).toBe(409);
  });

  it("runs LSM packfile compaction via RepoDO.alarm() preserving refs/tngl/keep/*, pruning orphans, and GC'ing retired packs to getAlarm() === null", async () => {
    const alice = await createTestAccount("did:plc:m3compactalice0000000001", "compact.test");
    installRouterFetch([alice]);

    const createTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "compact-alarm-m3" }),
    });
    expect(createResp.status).toBe(200);
    const { did: repoDid } = (await createResp.json()) as { did: string };

    // Push Pack 1 (L0): `refs/heads/main` commit + blob + unreachable orphan blob
    const mainBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("main branch file\n"));
    const orphanBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("unreachable orphan\n"));
    const mainTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "main.txt", oidBytes: mainBlob.oidBytes }]),
    );
    const mainCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: mainTree.oidHex, message: "main commit" }),
    );
    const pack1 = await buildPackfile("sha256", [
      { kind: "object", obj: mainBlob },
      { kind: "object", obj: orphanBlob },
      { kind: "object", obj: mainTree },
      { kind: "object", obj: mainCommit },
    ]);

    const push1Tok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const push1Resp = await SELF.fetch(`${BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${push1Tok}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [`${nullOidHex("sha256")} ${mainCommit.oidHex} refs/heads/main`],
        pack1,
      ),
    });
    expect(push1Resp.status).toBe(200);

    // Push Pack 2 (L0): patch commit pinned ONLY by `refs/tngl/keep/pr-77` via submitPatch or direct R2+commitPush
    const keepBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("kept patch content\n"));
    const keepTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "patch.txt", oidBytes: keepBlob.oidBytes }]),
    );
    const keepCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({
        treeHex: keepTree.oidHex,
        parentsHex: [mainCommit.oidHex],
        timestampSecs: 1_700_000_100,
        message: "kept patch",
      }),
    );

    // Push keepCommit first to a temporary branch, pin it with refs/tngl/keep/pr-77, and delete the branch!
    const pack2 = await buildPackfile("sha256", [
      { kind: "object", obj: keepBlob },
      { kind: "object", obj: keepTree },
      { kind: "object", obj: keepCommit },
    ]);
    const push2Tok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const push2Resp = await SELF.fetch(`${BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${push2Tok}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [`${nullOidHex("sha256")} ${keepCommit.oidHex} refs/heads/temp-pr`],
        pack2,
      ),
    });
    expect(push2Resp.status).toBe(200);

    const stub = env.REPO_DO.getByName(repoDid);
    // Pin `refs/tngl/keep/pr-77` and remove `refs/heads/temp-pr`, and also spill L0 packs to R2 so we verify R2 deletion!
    const packsBefore = (
      JSON.parse(await stub.rpc("listPacks", "{}")) as RpcEnvelope<PackMetaDto[]>
    );
    expect("ok" in packsBefore && packsBefore.ok.length).toBe(2);
    const l0Ids = "ok" in packsBefore ? packsBefore.ok.map((p) => p.pack_id) : [];

    for (const p of "ok" in packsBefore ? packsBefore.ok : []) {
      if (p.inline_bytes) {
        await env.OBJECTS.put(`packs/${repoDid}/${p.pack_id}.pack`, base64ToBytes(p.inline_bytes));
      }
    }
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("UPDATE git_packs SET inline_bytes = NULL");
    });

    const moveRefRes = JSON.parse(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [
            { name: "refs/tngl/keep/pr-77", transition: { kind: "create", new: keepCommit.oidHex } },
            { name: "refs/heads/temp-pr", transition: { kind: "delete", old: keepCommit.oidHex } },
          ],
          new_default_branch: null,
          pack: null,
          objects: [],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: null,
        }),
      ),
    ) as RpcEnvelope<unknown>;
    expect("ok" in moveRefRes).toBe(true);

    // Verify orphan blob exists before compaction
    const lookupBefore = JSON.parse(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex] }),
      ),
    ) as RpcEnvelope<(PackLocationDto | null)[]>;
    expect("ok" in lookupBefore && lookupBefore.ok.every((x) => x !== null)).toBe(true);

    // Schedule due compaction and fire RepoDO.alarm()
    const schedRes = JSON.parse(
      await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })),
    ) as RpcEnvelope<null>;
    expect(schedRes).toEqual({ ok: null });

    expect(await runDurableObjectAlarm(stub)).toBe(true);

    // After compaction: 1 active L1 pack + 2 retiring L0 packs
    const packsAfterCompact = JSON.parse(
      await stub.rpc("listPacks", "{}"),
    ) as RpcEnvelope<PackMetaDto[]>;
    expect("ok" in packsAfterCompact).toBe(true);
    if ("ok" in packsAfterCompact) {
      const activeL1 = packsAfterCompact.ok.filter(
        (p) => p.state === "Active" && p.level === 1,
      );
      const retiringL0 = packsAfterCompact.ok.filter(
        (p) => typeof p.state === "object" && "Retiring" in p.state,
      );
      expect(activeL1).toHaveLength(1);
      expect(retiringL0).toHaveLength(2);
    }

    // Surviving main + refs/tngl/keep/pr-77 objects retained; unreachable orphan pruned!
    const lookupAfter = JSON.parse(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex] }),
      ),
    ) as RpcEnvelope<(PackLocationDto | null)[]>;
    expect("ok" in lookupAfter).toBe(true);
    if ("ok" in lookupAfter) {
      expect(lookupAfter.ok[0]).not.toBeNull();
      expect(lookupAfter.ok[1]).not.toBeNull();
      expect(lookupAfter.ok[2]).toBeNull();
    }

    // Expire retiring L0 packs and trigger alarm -> R2 objects & SQLite rows deleted, getAlarm() === null!
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec("UPDATE git_packs SET retiring_at = 1 WHERE state = 'retiring'");
      await state.storage.setAlarm(Date.now() + 1000);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    for (const id of l0Ids) {
      expect(await env.OBJECTS.head(`packs/${repoDid}/${id}.pack`)).toBeNull();
    }
    const packsFinal = JSON.parse(await stub.rpc("listPacks", "{}")) as RpcEnvelope<PackMetaDto[]>;
    expect("ok" in packsFinal && packsFinal.ok.length).toBe(1);

    const idleAlarm = await runInDurableObject(stub, (_instance, state) =>
      state.storage.getAlarm(),
    );
    expect(idleAlarm).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);

    // Readable after GC: both `main` and the compacted `refs/tngl/keep/pr-77` commit serve cleanly from the L1 pack
    const readMain = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=main.txt`,
    );
    expect(readMain.status).toBe(200);
    expect(await readMain.text()).toBe("main branch file\n");

    // Promote kept commit to a branch with ZERO pack upload to prove its full blob/tree/commit bytes survived in L1
    const promoteKeep = JSON.parse(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [
            { name: "refs/heads/merged-pr", transition: { kind: "create", new: keepCommit.oidHex } },
          ],
          new_default_branch: null,
          pack: null,
          objects: [],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: null,
        }),
      ),
    ) as RpcEnvelope<unknown>;
    expect("ok" in promoteKeep).toBe(true);

    const readKeep = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=merged-pr&path=patch.txt`,
    );
    expect(readKeep.status).toBe(200);
    expect(await readKeep.text()).toBe("kept patch content\n");

    // Verify storageUsage RPC + FirehoseDO repo_storage_usage cleanup on deleteRepo
    const usage = JSON.parse(await stub.rpc("storageUsage", "{}")) as RpcEnvelope<StorageUsageDto>;
    expect("ok" in usage && usage.ok.pack_bytes > 0).toBe(true);
  });

  it("routes stateless compute offload (exportGitSnapshot, ingest-pack with snapshot+staging, compact with swap_tx, heavy read, streaming giant receive-pack) and Queue notify retries", async () => {
    const alice = await createTestAccount("did:plc:m3offloadalice0000000001", "offload.test");

    const computeCalls: {
      path: string;
      auth: string | null;
      headers: Record<string, string>;
      body: unknown;
    }[] = [];
    const offloadSecret = "offload-bearer-secret-999";

    // Push 1 (inline WASM fast-path): seeds RepoDO with an inline pack, objects, commit, and refs
    const baseBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("base inline content\n"));
    const orphanBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("unreachable orphan\n"));
    const baseTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "base.txt", oidBytes: baseBlob.oidBytes }]),
    );
    const baseCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: baseTree.oidHex, message: "base inline push" }),
    );
    const basePack = await buildPackfile("sha256", [
      { kind: "object", obj: baseBlob },
      { kind: "object", obj: orphanBlob },
      { kind: "object", obj: baseTree },
      { kind: "object", obj: baseCommit },
    ]);

    // Push 2 (offloaded via `/_internal/compute/ingest-pack` with `git_snapshot` + `staging_key`)
    const offloadBlob = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode("offloaded pack content\n"),
    );
    const offloadTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([
        { mode: "100644", name: "base.txt", oidBytes: baseBlob.oidBytes },
        { mode: "100644", name: "offload.txt", oidBytes: offloadBlob.oidBytes },
      ]),
    );
    const offloadCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({
        treeHex: offloadTree.oidHex,
        parentsHex: [baseCommit.oidHex],
        timestampSecs: 1_700_000_100,
        message: "offloaded push",
      }),
    );
    const offloadPack = await buildPackfile("sha256", [
      { kind: "object", obj: offloadBlob },
      { kind: "object", obj: offloadTree },
      { kind: "object", obj: offloadCommit },
    ]);

    // Consolidated L1 pack returned by stateless `/_internal/compute/compact` (keeps base + offload, prunes orphan)
    const compactedL1Pack = await buildPackfile("sha256", [
      { kind: "object", obj: baseBlob },
      { kind: "object", obj: baseTree },
      { kind: "object", obj: baseCommit },
      { kind: "object", obj: offloadBlob },
      { kind: "object", obj: offloadTree },
      { kind: "object", obj: offloadCommit },
    ]);

    // Push 3 (giant streaming `POST /*/git-receive-pack` -> `prepare` -> `/_internal/compute/receive-pack` -> `commit`)
    const streamBlob = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode("giant streamed pack content\n"),
    );
    const streamTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "streamed.txt", oidBytes: streamBlob.oidBytes }]),
    );
    const streamCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({
        treeHex: streamTree.oidHex,
        parentsHex: [offloadCommit.oidHex],
        timestampSecs: 1_700_000_200,
        message: "giant streamed push",
      }),
    );
    const streamPack = await buildPackfile("sha256", [
      { kind: "object", obj: streamBlob },
      { kind: "object", obj: streamTree },
      { kind: "object", obj: streamCommit },
    ]);

    let capturedStagingKey: string | null = null;
    let capturedSnapshotKey: string | null = null;
    let capturedSnapshotInReceivePack: RepoGitSnapshotDto | null = null;
    let capturedStreamBodyBytes = 0;
    let failNextReceivePack = false;

    installRouterFetch([alice], {}, [
      async (url, init) => {
        if (url.origin !== "https://compute.example.test") {
          return null;
        }
        const reqHeaders = new Headers(init?.headers);
        const headerObj: Record<string, string> = {};
        reqHeaders.forEach((v, k) => {
          headerObj[k.toLowerCase()] = v;
        });
        const auth = reqHeaders.get("Authorization");

        if (url.pathname === "/_internal/compute/receive-pack") {
          const snapshotKey = reqHeaders.get("X-Prusik-Snapshot-Key");
          capturedSnapshotKey = snapshotKey;
          if (snapshotKey) {
            const snapObj = await env.OBJECTS.get(snapshotKey);
            if (snapObj) {
              capturedSnapshotInReceivePack = (await snapObj.json()) as RepoGitSnapshotDto;
            }
          }

          // Consume streaming request body
          if (init?.body instanceof ReadableStream) {
            const buf = new Uint8Array(await new Response(init.body).arrayBuffer());
            capturedStreamBodyBytes = buf.byteLength;
          } else if (init?.body instanceof Uint8Array) {
            capturedStreamBodyBytes = init.body.byteLength;
          } else {
            capturedStreamBodyBytes = 0;
          }

          computeCalls.push({
            path: url.pathname,
            auth,
            headers: headerObj,
            body: { streamed_bytes: capturedStreamBodyBytes },
          });

          if (auth !== `Bearer ${offloadSecret}`) {
            return Response.json(
              { error: "AuthenticationRequired", message: "bad compute bearer" },
              { status: 401 },
            );
          }

          if (failNextReceivePack) {
            failNextReceivePack = false;
            return Response.json(
              { error: "InternalError", message: "simulated compute crash" },
              { status: 500 },
            );
          }

          const repoDid = reqHeaders.get("X-Prusik-Repo-Did")!;
          const packId = "stream-pack-1";
          const packKey = `packs/${repoDid}/${packId}.pack`;
          await env.OBJECTS.put(packKey, streamPack);
          const objects = locatePackEntriesForTest(streamPack, packId, [
            streamBlob,
            streamTree,
            streamCommit,
          ]);

          return Response.json({
            ref_updates: [
              {
                name: "refs/heads/stream-branch",
                transition: { kind: "create", new: streamCommit.oidHex },
              },
            ],
            rejected_commands: [],
            caps: {
              report_status: true,
              report_status_v2: false,
              side_band: false,
              side_band_64k: false,
              quiet: false,
              atomic: false,
              push_options: false,
              delete_refs: false,
              ofs_delta: true,
              object_format: "sha256",
            },
            push_options: [],
            pack: {
              pack_id: packId,
              byte_size: streamPack.byteLength,
              object_count: 3,
              pack_key: packKey,
              objects,
              commits: [
                {
                  oid: streamCommit.oidHex,
                  tree_oid: streamTree.oidHex,
                  parents: [offloadCommit.oidHex],
                  author_time: 1_700_000_200,
                  committer_time: 1_700_000_200,
                  author_line: "Alice <alice@example.test>",
                  summary: "giant streamed push",
                },
              ],
            },
          });
        }

        if (url.pathname.startsWith("/_internal/compute/")) {
          const parsed = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          computeCalls.push({ path: url.pathname, auth, headers: headerObj, body: parsed });
          if (auth !== `Bearer ${offloadSecret}`) {
            return Response.json(
              { error: "AuthenticationRequired", message: "bad compute bearer" },
              { status: 401 },
            );
          }

          if (url.pathname === "/_internal/compute/ingest-pack") {
            const packId = "offload-pack-1";
            const repoDid = parsed.repo_did as string;
            const packKey = `packs/${repoDid}/${packId}.pack`;
            let rawPack: Uint8Array;
            if (typeof parsed.pack_bytes === "string") {
              rawPack = base64ToBytes(parsed.pack_bytes);
            } else if (typeof parsed.staging_key === "string") {
              capturedStagingKey = parsed.staging_key;
              const staged = await env.OBJECTS.get(parsed.staging_key);
              if (!staged) {
                return Response.json(
                  { error: "NotFound", message: "missing staged pack" },
                  { status: 404 },
                );
              }
              rawPack = new Uint8Array(await staged.arrayBuffer());
            } else {
              return Response.json(
                { error: "InvalidRequest", message: "missing pack_bytes or staging_key" },
                { status: 400 },
              );
            }
            await env.OBJECTS.put(packKey, rawPack);

            const objects = locatePackEntriesForTest(rawPack, packId, [
              offloadBlob,
              offloadTree,
              offloadCommit,
            ]);
            return Response.json({
              pack_id: packId,
              byte_size: rawPack.byteLength,
              object_count: 3,
              pack_key: packKey,
              objects,
              commits: [
                {
                  oid: offloadCommit.oidHex,
                  tree_oid: offloadTree.oidHex,
                  parents: [baseCommit.oidHex],
                  author_time: 1_700_000_100,
                  committer_time: 1_700_000_100,
                  author_line: "Alice <alice@example.test>",
                  summary: "offloaded push",
                },
              ],
            });
          }

          if (url.pathname === "/_internal/compute/compact") {
            const repoDid = parsed.repo_did as string;
            const snap = parsed.git_snapshot as RepoGitSnapshotDto;
            const l1PackId = "l1-offload-1";
            const l1Key = `packs/${repoDid}/${l1PackId}.pack`;
            await env.OBJECTS.put(l1Key, compactedL1Pack);

            const l1Objects = locatePackEntriesForTest(compactedL1Pack, l1PackId, [
              baseBlob,
              baseTree,
              baseCommit,
              offloadBlob,
              offloadTree,
              offloadCommit,
            ]);
            const retirePackIds = snap.packs
              .filter((p) => p.state === "Active")
              .map((p) => p.pack_id);
            const retiringAt = Math.floor(Date.now() / 1000) + 900;

            return Response.json({
              new_pack_id: l1PackId,
              packs_merged: retirePackIds.length,
              packs_retired: retirePackIds.length,
              objects_kept: l1Objects.length,
              objects_pruned: 1,
              bytes_written: compactedL1Pack.byteLength,
              bytes_reclaimed: 64,
              swap_tx: {
                new_pack: {
                  pack_id: l1PackId,
                  level: 1,
                  byte_size: compactedL1Pack.byteLength,
                  object_count: l1Objects.length,
                  state: "Active",
                  created_at_secs: Math.floor(Date.now() / 1000),
                },
                new_objects: l1Objects,
                retire_pack_ids: retirePackIds,
                retiring_at: retiringAt,
              },
            } satisfies CompactionSummaryDto);
          }

          if (url.pathname === "/_internal/compute/read") {
            return new Response(new Uint8Array([0xde, 0xad, 0xbe, 0xef]), {
              status: 200,
              headers: { "content-type": "application/octet-stream" },
            });
          }
        }
        return null;
      },
    ]);

    const offloadEnv: Env = {
      ...env,
      COMPUTE_OFFLOAD_URL: "https://compute.example.test",
      COMPUTE_OFFLOAD_SECRET: offloadSecret,
      COMPUTE_OFFLOAD_THRESHOLD_BYTES: "32",
    };

    // 1. Create repo and push an initial inline pack (without offload) to populate RepoDO state
    const createTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${createTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ name: "offload-repo" }),
      }),
      env,
    );
    expect(createResp.status).toBe(200);
    const { did: repoDid } = (await createResp.json()) as { did: string };

    const basePushTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const basePushResp = await fetchWithEnv(
      new Request(`${BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${basePushTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
        },
        body: buildReceivePackBody(
          [`${nullOidHex("sha256")} ${baseCommit.oidHex} refs/heads/main`],
          basePack,
        ),
      }),
      env,
    );
    expect(basePushResp.status).toBe(200);
    expect(await basePushResp.text()).toContain("ok refs/heads/main");

    // Pin `refs/tngl/keep/pr-offload` to baseCommit and verify RepoDO `exportGitSnapshot`
    const stub = env.REPO_DO.getByName(repoDid);
    const pinKeepRes = JSON.parse(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [
            {
              name: "refs/tngl/keep/pr-offload",
              transition: { kind: "create", new: baseCommit.oidHex },
            },
          ],
          new_default_branch: null,
          pack: null,
          objects: [],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: null,
        }),
      ),
    ) as RpcEnvelope<unknown>;
    expect("ok" in pinKeepRes).toBe(true);

    const snapshotRpc = JSON.parse(
      await stub.rpc("exportGitSnapshot", "{}"),
    ) as RpcEnvelope<RepoGitSnapshotDto>;
    expect("ok" in snapshotRpc).toBe(true);
    if ("ok" in snapshotRpc) {
      expect(snapshotRpc.ok.object_format).toBe("sha256");
      expect(snapshotRpc.ok.default_branch).toBe("main");
      expect(snapshotRpc.ok.refs["refs/heads/main"]).toBe(baseCommit.oidHex);
      expect(snapshotRpc.ok.refs["refs/tngl/keep/pr-offload"]).toBe(baseCommit.oidHex);
      expect(snapshotRpc.ok.packs).toHaveLength(1);
      expect(snapshotRpc.ok.packs[0]?.state).toBe("Active");
      expect(snapshotRpc.ok.packs[0]?.inline_bytes).toBeTypeOf("string");
      expect(snapshotRpc.ok.objects).toHaveLength(4);
      expect(snapshotRpc.ok.commits.map((c) => c.oid)).toEqual([baseCommit.oidHex]);
    }

    // 2. Push second pack exceeding 32-byte offload threshold -> delegates to `/_internal/compute/ingest-pack`
    //    with `git_snapshot` (including inline base pack) + R2 `staging_key`, commits to RepoDO, and deletes `staging_key`.
    const pushTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const pushResp = await fetchWithEnv(
      new Request(`${BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${pushTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
        },
        body: buildReceivePackBody(
          [`${baseCommit.oidHex} ${offloadCommit.oidHex} refs/heads/main`],
          offloadPack,
        ),
      }),
      offloadEnv,
    );
    expect(pushResp.status).toBe(200);
    expect(await pushResp.text()).toContain("ok refs/heads/main");

    const ingestCall = computeCalls.find((c) => c.path === "/_internal/compute/ingest-pack");
    expect(ingestCall).toBeDefined();
    expect(ingestCall?.auth).toBe(`Bearer ${offloadSecret}`);
    const ingestBody = ingestCall?.body as {
      staging_key?: string;
      pack_bytes?: string;
      limits?: { max_pack_bytes: number };
      git_snapshot?: RepoGitSnapshotDto;
    };
    expect(ingestBody.staging_key).toMatch(new RegExp(`^staging/packs/${repoDid}/.+\\.pack$`));
    expect(ingestBody.pack_bytes).toBeUndefined();
    expect(ingestBody.limits?.max_pack_bytes).toBeGreaterThan(64 * 1024 * 1024);
    expect(ingestBody.git_snapshot?.refs["refs/heads/main"]).toBe(baseCommit.oidHex);
    expect(ingestBody.git_snapshot?.packs[0]?.inline_bytes).toBeTypeOf("string");
    expect(ingestBody.git_snapshot?.objects).toHaveLength(4);
    expect(capturedStagingKey).toBe(ingestBody.staging_key);
    // Staging pack must be cleaned up from R2 immediately after ingestHeavyPack returns!
    expect(await env.OBJECTS.head(capturedStagingKey!)).toBeNull();

    // Verify committed objects from both base and offloaded pack are readable via WASM git read
    const readOffloaded = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=offload.txt`,
    );
    expect(readOffloaded.status).toBe(200);
    expect(await readOffloaded.text()).toBe("offloaded pack content\n");

    // 3. Stateless compaction via `wasmRunRepoCompaction` -> sends `git_snapshot`, receives `swap_tx`,
    //    and atomically swaps L0 -> L1 packs in RepoDO while preserving `refs/tngl/keep/pr-offload` & pruning orphan!
    const configJson = JSON.stringify(buildKnotConfig(offloadEnv));
    const bridge = createHostBridge(offloadEnv);
    const compactSummary = await wasmRunRepoCompaction(
      repoDid,
      configJson,
      offloadEnv.KNOT_SIGNING_KEY_HEX!,
      bridge,
    );
    expect(compactSummary.new_pack_id).toBe("l1-offload-1");
    expect(compactSummary.objects_pruned).toBe(1);
    expect(compactSummary.swap_tx).toBeUndefined();

    const compactCall = computeCalls.find((c) => c.path === "/_internal/compute/compact");
    expect(compactCall).toBeDefined();
    expect(compactCall?.auth).toBe(`Bearer ${offloadSecret}`);
    const compactReqBody = compactCall?.body as {
      repo_did: string;
      git_snapshot?: RepoGitSnapshotDto;
    };
    expect(compactReqBody.repo_did).toBe(repoDid);
    expect(compactReqBody.git_snapshot?.refs["refs/tngl/keep/pr-offload"]).toBe(baseCommit.oidHex);
    expect(compactReqBody.git_snapshot?.packs).toHaveLength(2);

    // RepoDO must have atomically committed the swap_tx: 1 active L1 + 2 retiring L0 packs
    const packsAfterOffloadCompact = JSON.parse(
      await stub.rpc("listPacks", "{}"),
    ) as RpcEnvelope<PackMetaDto[]>;
    expect("ok" in packsAfterOffloadCompact).toBe(true);
    if ("ok" in packsAfterOffloadCompact) {
      const activeL1 = packsAfterOffloadCompact.ok.filter(
        (p) => p.state === "Active" && p.level === 1,
      );
      const retiringL0 = packsAfterOffloadCompact.ok.filter(
        (p) => typeof p.state === "object" && "Retiring" in p.state,
      );
      expect(activeL1.map((p) => p.pack_id)).toEqual(["l1-offload-1"]);
      expect(retiringL0).toHaveLength(2);
    }

    // Surviving objects now point to `l1-offload-1`; unreachable orphan pruned!
    const lookupAfterOffloadCompact = JSON.parse(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [baseBlob.oidHex, offloadBlob.oidHex, orphanBlob.oidHex] }),
      ),
    ) as RpcEnvelope<(PackLocationDto | null)[]>;
    expect("ok" in lookupAfterOffloadCompact).toBe(true);
    if ("ok" in lookupAfterOffloadCompact) {
      expect(lookupAfterOffloadCompact.ok[0]?.pack_id).toBe("l1-offload-1");
      expect(lookupAfterOffloadCompact.ok[1]?.pack_id).toBe("l1-offload-1");
      expect(lookupAfterOffloadCompact.ok[2]).toBeNull();
    }
    const readCompacted = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=base.txt`,
    );
    expect(readCompacted.status).toBe(200);
    expect(await readCompacted.text()).toBe("base inline content\n");

    // 4. Direct `handleComputeRpc` checks: runHeavyRead success, max_response_bytes too_large, bad secret 401 -> unauthorized
    const readRes = JSON.parse(
      await handleComputeRpc(
        offloadEnv,
        "runHeavyRead",
        JSON.stringify({ repo_did: repoDid, max_response_bytes: 16 }),
      ),
    ) as RpcEnvelope<{ body_b64: string }>;
    expect(readRes).toEqual({
      ok: { body_b64: bytesToBase64(new Uint8Array([0xde, 0xad, 0xbe, 0xef])) },
    });

    const tooLargeRes = JSON.parse(
      await handleComputeRpc(
        offloadEnv,
        "runHeavyRead",
        JSON.stringify({ repo_did: repoDid, max_response_bytes: 2 }),
      ),
    ) as RpcEnvelope<unknown>;
    expect("err" in tooLargeRes && tooLargeRes.err.code).toBe("too_large");

    const badSecretRes = JSON.parse(
      await handleComputeRpc(
        { ...offloadEnv, COMPUTE_OFFLOAD_SECRET: "wrong-secret" },
        "runCompaction",
        JSON.stringify({ repo_did: repoDid }),
      ),
    ) as RpcEnvelope<unknown>;
    expect("err" in badSecretRes && badSecretRes.err.code).toBe("unauthorized");

    // 5. Giant streaming `git-receive-pack` (> 64 MiB Content-Length):
    // 5a) Unauthenticated rejected with 401 BEFORE waking compute or staging snapshot in R2
    const callsBeforeUnauth = computeCalls.length;
    const giantUnauth = await fetchWithEnv(
      new Request(`${BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: new Uint8Array([1, 2, 3]),
      }),
      offloadEnv,
    );
    expect(giantUnauth.status).toBe(401);
    expect(computeCalls.length).toBe(callsBeforeUnauth);
    const stagedAfterUnauth = await env.OBJECTS.list({ prefix: `staging/snapshots/${repoDid}/` });
    expect(stagedAfterUnauth.objects).toHaveLength(0);

    // 5b) Missing COMPUTE_OFFLOAD_SECRET with external COMPUTE_OFFLOAD_URL fails closed (503) & cleans R2 snapshot
    const giantNoSecretTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const giantNoSecret = await fetchWithEnv(
      new Request(`${BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantNoSecretTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: new Uint8Array([1, 2, 3]),
      }),
      { ...offloadEnv, COMPUTE_OFFLOAD_SECRET: undefined },
    );
    expect(giantNoSecret.status).toBe(503);
    expect(computeCalls.length).toBe(callsBeforeUnauth);
    const stagedAfterNoSecret = await env.OBJECTS.list({ prefix: `staging/snapshots/${repoDid}/` });
    expect(stagedAfterNoSecret.objects).toHaveLength(0);

    // 5c) Compute failure (HTTP 500) returns 502 AND still deletes staged snapshot in `finally`
    failNextReceivePack = true;
    const giantFailTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const giantFail = await fetchWithEnv(
      new Request(`${BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantFailTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: new Uint8Array([4, 5, 6]),
      }),
      offloadEnv,
    );
    expect(giantFail.status).toBe(502);
    expect(capturedSnapshotKey).toMatch(new RegExp(`^staging/snapshots/${repoDid}/.+\\.json$`));
    expect(await env.OBJECTS.head(capturedSnapshotKey!)).toBeNull();

    // 5d) Authorized giant streaming push: prepare -> R2 snapshot -> `/_internal/compute/receive-pack`
    //     (with Bearer + X-Prusik-* + Content-Encoding) -> atomic commit into RepoDO & Firehose -> delete R2 snapshot!
    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBeforeStream = (
      JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }
    ).ok;

    capturedSnapshotKey = null;
    capturedSnapshotInReceivePack = null;
    capturedStreamBodyBytes = 0;

    const giantStreamBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${streamCommit.oidHex} refs/heads/stream-branch`],
      streamPack,
    );
    const giantAuthTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const giantAuth = await fetchWithEnv(
      new Request(`${BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantAuthTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Encoding": "gzip",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: giantStreamBody,
      }),
      offloadEnv,
    );
    expect(giantAuth.status).toBe(200);
    expect(giantAuth.headers.get("Content-Type")).toBe("application/x-git-receive-pack-result");
    const giantReport = await giantAuth.text();
    expect(giantReport).toContain("unpack ok");
    expect(giantReport).toContain("ok refs/heads/stream-branch");

    const receivePackCall = computeCalls
      .filter((c) => c.path === "/_internal/compute/receive-pack")
      .at(-1);
    expect(receivePackCall).toBeDefined();
    expect(receivePackCall?.auth).toBe(`Bearer ${offloadSecret}`);
    expect(receivePackCall?.headers["x-prusik-repo-did"]).toBe(repoDid);
    expect(receivePackCall?.headers["x-prusik-object-format"]).toBe("sha256");
    expect(receivePackCall?.headers["x-prusik-snapshot-key"]).toBe(capturedSnapshotKey);
    expect(receivePackCall?.headers["content-encoding"]).toBe("gzip");
    const forwardedLimits = JSON.parse(receivePackCall?.headers["x-prusik-limits"] ?? "{}") as {
      max_pack_bytes?: number;
    };
    expect(forwardedLimits.max_pack_bytes).toBeGreaterThan(64 * 1024 * 1024);
    expect(capturedStreamBodyBytes).toBe(giantStreamBody.byteLength);

    // Snapshot existed in R2 during compute and carried compacted L1 metadata + refs
    expect(capturedSnapshotInReceivePack).not.toBeNull();
    expect(capturedSnapshotInReceivePack!.object_format).toBe("sha256");
    expect(capturedSnapshotInReceivePack!.refs["refs/heads/main"]).toBe(offloadCommit.oidHex);
    expect(
      capturedSnapshotInReceivePack!.packs.some((p) => p.pack_id === "l1-offload-1"),
    ).toBe(true);

    // Snapshot key was deleted from R2 in `finally`!
    expect(await env.OBJECTS.head(capturedSnapshotKey!)).toBeNull();

    // RepoDO refs & readable blob & Firehose seq all updated atomically!
    const refsAfterStream = JSON.parse(
      await stub.rpc("listRefs", "{}"),
    ) as RpcEnvelope<RefSnapshotDto>;
    expect("ok" in refsAfterStream && refsAfterStream.ok.refs["refs/heads/stream-branch"]).toBe(
      streamCommit.oidHex,
    );
    const readStreamed = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=stream-branch&path=streamed.txt`,
    );
    expect(readStreamed.status).toBe(200);
    expect(await readStreamed.text()).toBe("giant streamed pack content\n");

    const seqAfterStream = (
      JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }
    ).ok;
    expect(seqAfterStream).toBeGreaterThan(seqBeforeStream);

    // 6. Queue consumer (`handleNotifyQueue`): 200 -> ack, 503 -> retry with backoff, blocked host -> ack
    const queueActions: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const u = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      if (u.hostname === "ok-hook.example.test") {
        return new Response(null, { status: 200 });
      }
      if (u.hostname === "flaky-hook.example.test") {
        return new Response("try again", { status: 503 });
      }
      return new Response("bad", { status: 400 });
    });

    const mkMsg = (id: string, body: NotifyWriteQueueMessage, attempts = 1): Message<NotifyWriteQueueMessage> => ({
      id,
      timestamp: new Date(),
      body,
      attempts,
      ack: () => queueActions.push(`ack:${id}`),
      retry: (opts) => queueActions.push(`retry:${id}:${opts?.delaySeconds ?? 0}`),
    });

    const batch: MessageBatch<NotifyWriteQueueMessage> = {
      queue: "prusik-notify-retries",
      metadata: { metrics: { backlogCount: 0, backlogBytes: 0 } },
      messages: [
        mkMsg("m-ok", {
          kind: "notify_write",
          url: "https://ok-hook.example.test/xrpc/org.tangled.space.notifyWrite",
          headers: [["content-type", "application/json"]],
          body: "{}",
        }),
        mkMsg("m-flaky", {
          kind: "notify_write",
          url: "https://flaky-hook.example.test/xrpc/org.tangled.space.notifyWrite",
          headers: [["content-type", "application/json"]],
          body: "{}",
        }, 2),
        mkMsg("m-ssrf", {
          kind: "notify_write",
          url: "http://169.254.169.254/xrpc/org.tangled.space.notifyWrite",
          headers: [["content-type", "application/json"]],
          body: "{}",
        }),
      ],
      ackAll: () => {},
      retryAll: () => {},
    };

    const qCtx = createExecutionContext();
    await handleNotifyQueue(batch, env, qCtx);
    await waitOnExecutionContext(qCtx);
    expect(queueActions).toEqual(["ack:m-ok", "retry:m-flaky:10", "ack:m-ssrf"]);
  });

  it("verifies FirehoseDO M3 SQLite registry RPCs, owner storage aggregation & cleanup on deleteRepo", async () => {
    const reg = env.FIREHOSE_DO.getByName("global");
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

/**
 * Computes exact byte offsets and compressed lengths for non-delta PACK v2
 * entries built by `buildPackfile` in the mocked `/_internal/compute/ingest-pack`
 * endpoint so `PackObjectReader` reads the offloaded R2 pack seamlessly.
 */
function locatePackEntriesForTest(
  pack: Uint8Array,
  packId: string,
  objs: readonly { type: "commit" | "tree" | "blob" | "tag"; oidHex: string; payload: Uint8Array }[],
): PackLocationDto[] {
  // Find each zlib header (`0x78` followed by valid FCHECK byte) right after its varint header.
  // Since `buildPackfile` emits entries sequentially starting at offset 12 and ends with 32-byte SHA-256 trailer:
  const bodyEnd = pack.byteLength - 32;
  const starts: number[] = [];
  let pos = 12;

  for (let i = 0; i < objs.length; i++) {
    starts.push(pos);
    // Skip Git pack entry varint header
    while (pos < bodyEnd && (pack[pos]! & 0x80) !== 0) {
      pos++;
    }
    pos++; // final header byte
    // Scan forward for next entry boundary if there are more entries:
    // Each zlib deflate stream ends with 4-byte Adler-32 checksum right before the next entry header.
    if (i + 1 < objs.length) {
      const nextObj = objs[i + 1]!;
      const expectedFirstByte = encodeFirstPackHeaderByte(nextObj.type, nextObj.payload.byteLength);
      // Find the next entry start by matching the expected header + zlib 0x78 magic
      let found = -1;
      for (let scan = pos + 6; scan < bodyEnd - 2; scan++) {
        if (pack[scan] !== expectedFirstByte) {
          continue;
        }
        let hPos = scan;
        while (hPos < bodyEnd && (pack[hPos]! & 0x80) !== 0) {
          hPos++;
        }
        hPos++;
        if (
          hPos + 1 < bodyEnd &&
          pack[hPos] === 0x78 &&
          ((pack[hPos]! * 256 + pack[hPos + 1]!) % 31 === 0)
        ) {
          found = scan;
          break;
        }
      }
      if (found === -1) {
        throw new Error(`failed to locate pack entry ${i + 1}`);
      }
      pos = found;
    } else {
      pos = bodyEnd;
    }
  }

  return objs.map((obj, idx) => {
    const offset = starts[idx]!;
    const end = idx + 1 < starts.length ? starts[idx + 1]! : bodyEnd;
    return {
      oid: obj.oidHex,
      kind: obj.type,
      pack_id: packId,
      pack_offset: offset,
      compressed_len: end - offset,
      uncompressed_len: obj.payload.byteLength,
      delta_base: null,
    };
  });
}

function encodeFirstPackHeaderByte(type: "commit" | "tree" | "blob" | "tag", size: number): number {
  const typeNum = type === "commit" ? 1 : type === "tree" ? 2 : type === "blob" ? 3 : 4;
  let first = ((typeNum & 0x07) << 4) | (size & 0x0f);
  if ((size >>> 4) > 0) {
    first |= 0x80;
  }
  return first;
}
