import { createHmac } from "node:crypto";
import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { bytesToHex } from "../src/lib/encoding.js";
import {
  TEST_BASE,
  base64UrlEncode,
  buildCommitPayload,
  buildPackfile,
  buildReceivePackBody,
  buildTreePayload,
  createRepo,
  createTestAccount,
  fetchWithEnv,
  hashGitObject,
  installMockPlc,
  nullOidHex,
  postSignedXrpc,
  sha256,
  type TestAccount,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();
const LFS_MEDIA_TYPE = "application/vnd.git-lfs+json";
const SSH_GATEWAY_SECRET = "worker-ssh-gateway-hmac-secret-test";

function signPrusikSsh(
  secret: string,
  claims:
    | { kind: "transfer"; sub: string; exp: number }
    | { kind: "repo-access"; exp: number },
): string {
  const payloadB64 = base64UrlEncode(TEXT_ENCODER.encode(JSON.stringify(claims)));
  const mac = new Uint8Array(createHmac("sha256", secret).update(payloadB64).digest());
  return `PrusikSsh ${payloadB64}.${base64UrlEncode(mac)}`;
}

describe("PrusikSsh Gateway Auth, Internal Repo Access, and DoH Handle Resolution", () => {
  let alice: TestAccount;
  let bob: TestAccount;
  let stranger: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:sshowner00000000000000001", "ssh-owner.test");
    bob = await createTestAccount("did:plc:sshcollab0000000000000002", "ssh-collab.test");
    stranger = await createTestAccount("did:plc:sshstranger00000000000003", "ssh-stranger.test");
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    installMockPlc([alice, bob, stranger], {
      interceptors: [
        (url) => {
          if (
            url.origin === "https://cloudflare-dns.com" &&
            url.pathname === "/dns-query" &&
            url.searchParams.get("name") === `_atproto.${alice.handle}` &&
            url.searchParams.get("type") === "TXT"
          ) {
            return Response.json({
              Status: 0,
              Answer: [{ type: 16, data: `"did=${alice.did}"` }],
            });
          }
          return null;
        },
      ],
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("enforces PrusikSsh transfer auth on Git/LFS, rejects on XRPC, and serves /_internal/ssh/repo-access", async () => {
    const sshEnv: Env = {
      ...env,
      PRUSIK_SSH_GATEWAY_SECRET: SSH_GATEWAY_SECRET,
    };
    const now = Math.floor(Date.now() / 1000);
    const aliceTransfer = signPrusikSsh(SSH_GATEWAY_SECRET, {
      kind: "transfer",
      sub: alice.did,
      exp: now + 1800,
    });
    const bobTransfer = signPrusikSsh(SSH_GATEWAY_SECRET, {
      kind: "transfer",
      sub: bob.did,
      exp: now + 1800,
    });
    const strangerTransfer = signPrusikSsh(SSH_GATEWAY_SECRET, {
      kind: "transfer",
      sub: stranger.did,
      exp: now + 1800,
    });
    const repoAccessTok = signPrusikSsh(SSH_GATEWAY_SECRET, {
      kind: "repo-access",
      exp: now + 60,
    });
    const badSigTok = signPrusikSsh("wrong-secret", {
      kind: "transfer",
      sub: alice.did,
      exp: now + 1800,
    });

    // Create a private repository owned by Alice and add Bob as collaborator.
    const { did: privDid } = await createRepo(alice, {
      name: "ssh-private-repo",
      private: true,
    });
    const addCollab = await postSignedXrpc(
      alice,
      "com.atproto.repo.createRecord",
      {
        repo: privDid,
        collection: "org.tangled.graph.collaborator",
        rkey: bob.did,
        record: {
          $type: "org.tangled.graph.collaborator",
        },
      },
      { aud: privDid },
    );
    expect(addCollab.status).toBe(200);

    // 1. Unconfigured PRUSIK_SSH_GATEWAY_SECRET: repo-access returns 404,
    //    PrusikSsh transfer returns 401.
    const disabledAccess = await SELF.fetch(
      `${TEST_BASE}/_internal/ssh/repo-access?seg1=${encodeURIComponent(privDid)}`,
      { headers: { Authorization: repoAccessTok } },
    );
    expect(disabledAccess.status).toBe(404);

    const disabledGit = await SELF.fetch(
      `${TEST_BASE}/${privDid}/info/refs?service=git-upload-pack`,
      { headers: { Authorization: aliceTransfer } },
    );
    expect(disabledGit.status).toBe(401);

    // 2. Configured secret: /_internal/ssh/repo-access rejects unauthenticated
    //    and Transfer tokens (401), succeeds for RepoAccess on both DID and
    //    DoH-resolved handle/name paths (200 + Cache-Control: no-store).
    const unauthAccess = await fetchWithEnv(
      new Request(`${TEST_BASE}/_internal/ssh/repo-access?seg1=${encodeURIComponent(privDid)}`),
      sshEnv,
    );
    expect(unauthAccess.status).toBe(401);

    const wrongKindAccess = await fetchWithEnv(
      new Request(`${TEST_BASE}/_internal/ssh/repo-access?seg1=${encodeURIComponent(privDid)}`, {
        headers: { Authorization: aliceTransfer },
      }),
      sshEnv,
    );
    expect(wrongKindAccess.status).toBe(401);

    const accessByDid = await fetchWithEnv(
      new Request(`${TEST_BASE}/_internal/ssh/repo-access?seg1=${encodeURIComponent(privDid)}`, {
        headers: { Authorization: repoAccessTok },
      }),
      sshEnv,
    );
    expect(accessByDid.status).toBe(200);
    expect(accessByDid.headers.get("Cache-Control")).toBe("no-store");
    expect(await accessByDid.json()).toEqual({
      repoDid: privDid,
      visibility: "private",
      owner: alice.did,
      collaborators: [bob.did],
    });

    // Resolve `owner_handle/name.git` via DoH `_atproto.<handle>` TXT!
    const accessByHandle = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/_internal/ssh/repo-access?seg1=${encodeURIComponent(alice.handle)}&seg2=ssh-private-repo.git`,
        { headers: { Authorization: repoAccessTok } },
      ),
      sshEnv,
    );
    expect(accessByHandle.status).toBe(200);
    expect(await accessByHandle.json()).toEqual({
      repoDid: privDid,
      visibility: "private",
      owner: alice.did,
      collaborators: [bob.did],
    });

    // 3. Git Smart HTTP push & read via PrusikSsh Transfer token
    const blob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("hello ssh\n"));
    const tree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "hello.txt", oidBytes: blob.oidBytes }]),
    );
    const commit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: tree.oidHex, message: "ssh push" }),
    );
    const pack = await buildPackfile("sha256", [
      { kind: "object", obj: blob },
      { kind: "object", obj: tree },
      { kind: "object", obj: commit },
    ]);
    const pushBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${commit.oidHex} refs/heads/main`],
      pack,
    );

    const bobPush = await fetchWithEnv(
      new Request(`${TEST_BASE}/${alice.handle}/ssh-private-repo.git/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: bobTransfer,
          "Content-Type": "application/x-git-receive-pack-request",
        },
        body: pushBody,
      }),
      sshEnv,
    );
    expect(bobPush.status).toBe(200);
    expect(await bobPush.text()).toContain("ok refs/heads/main");

    // Stranger masked as 404 on private Git read; bad sig -> 401
    const strangerRead = await fetchWithEnv(
      new Request(`${TEST_BASE}/${privDid}/info/refs?service=git-upload-pack`, {
        headers: { Authorization: strangerTransfer },
      }),
      sshEnv,
    );
    expect(strangerRead.status).toBe(404);

    const badSigRead = await fetchWithEnv(
      new Request(`${TEST_BASE}/${privDid}/info/refs?service=git-upload-pack`, {
        headers: { Authorization: badSigTok },
      }),
      sshEnv,
    );
    expect(badSigRead.status).toBe(401);

    // 4. Git LFS upload + download via PrusikSsh
    const lfsPayload = TEXT_ENCODER.encode("ssh lfs binary");
    const lfsOid = bytesToHex(await sha256(lfsPayload));
    const lfsBatch = await fetchWithEnv(
      new Request(`${TEST_BASE}/${privDid}/info/lfs/objects/batch`, {
        method: "POST",
        headers: {
          Authorization: bobTransfer,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({
          operation: "upload",
          transfers: ["basic"],
          objects: [{ oid: lfsOid, size: lfsPayload.byteLength }],
        }),
      }),
      sshEnv,
    );
    expect(lfsBatch.status).toBe(200);

    const lfsPut = await fetchWithEnv(
      new Request(`${TEST_BASE}/${privDid}/info/lfs/objects/${lfsOid}`, {
        method: "PUT",
        headers: {
          Authorization: bobTransfer,
          "Content-Type": "application/octet-stream",
          "Content-Length": String(lfsPayload.byteLength),
        },
        body: lfsPayload,
      }),
      sshEnv,
    );
    expect(lfsPut.status).toBe(200);

    const lfsGetOwner = await fetchWithEnv(
      new Request(`${TEST_BASE}/${privDid}/info/lfs/objects/${lfsOid}`, {
        headers: { Authorization: aliceTransfer },
      }),
      sshEnv,
    );
    expect(lfsGetOwner.status).toBe(200);
    expect(new Uint8Array(await lfsGetOwner.arrayBuffer())).toEqual(lfsPayload);

    // 5. XRPC endpoints MUST reject PrusikSsh with 401
    const xrpcCreate = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.repo.createRepo`, {
        method: "POST",
        headers: {
          Authorization: aliceTransfer,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ name: "nope" }),
      }),
      sshEnv,
    );
    expect(xrpcCreate.status).toBe(401);

    const xrpcRefreshLease = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.space.refreshLease`, {
        method: "POST",
        headers: {
          Authorization: aliceTransfer,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ repo: privDid }),
      }),
      sshEnv,
    );
    expect(xrpcRefreshLease.status).toBe(401);

    const xrpcGetRecord = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/com.atproto.repo.getRecord?repo=${encodeURIComponent(privDid)}&collection=org.tangled.repo.manifest&rkey=self`,
        { headers: { Authorization: aliceTransfer } },
      ),
      sshEnv,
    );
    expect(xrpcGetRecord.status).toBe(401);
  });
});
