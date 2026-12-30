import { createHmac } from "node:crypto";
import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  TEST_BASE,
  base64UrlEncode,
  buildReceivePackBody,
  buildSimpleCommitPack,
  createRepo,
  createTestAccount,
  fetchWithEnv,
  installMockPlc,
  nullOidHex,
  postSignedXrpc,
  type TestAccount,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();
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

describe("PrusikSsh Gateway Auth & DoH Handle Resolution Boundary", () => {
  let alice: TestAccount;
  let bob: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:sshowner00000000000000001", "ssh-owner.test");
    bob = await createTestAccount("did:plc:sshcollab0000000000000002", "ssh-collab.test");
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    installMockPlc([alice, bob], {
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

  it("wires PRUSIK_SSH_GATEWAY_SECRET, resolves DoH handles via guardedHttpFetch, allows Git push, and rejects XRPC", async () => {
    const sshEnv: Env = {
      ...env,
      PRUSIK_SSH_GATEWAY_SECRET: SSH_GATEWAY_SECRET,
    };
    const now = Math.floor(Date.now() / 1000);
    const bobTransfer = signPrusikSsh(SSH_GATEWAY_SECRET, {
      kind: "transfer",
      sub: bob.did,
      exp: now + 1800,
    });
    const repoAccessTok = signPrusikSsh(SSH_GATEWAY_SECRET, {
      kind: "repo-access",
      exp: now + 60,
    });

    const { did: privDid } = await createRepo(alice, {
      name: "ssh-private-repo",
      private: true,
    });
    expect(
      (
        await postSignedXrpc(
          alice,
          "com.atproto.repo.createRecord",
          {
            repo: privDid,
            collection: "org.tangled.graph.collaborator",
            rkey: bob.did,
            record: { $type: "org.tangled.graph.collaborator" },
          },
          { aud: privDid },
        )
      ).status,
    ).toBe(200);

    // 1. Unconfigured secret -> /_internal/ssh/repo-access returns 404
    const disabledAccess = await SELF.fetch(
      `${TEST_BASE}/_internal/ssh/repo-access?seg1=${encodeURIComponent(privDid)}`,
      { headers: { Authorization: repoAccessTok } },
    );
    expect(disabledAccess.status).toBe(404);

    // 2. Configured secret + Cloudflare DoH `_atproto.<handle>` TXT resolution
    const accessByHandle = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/_internal/ssh/repo-access?seg1=${encodeURIComponent(alice.handle)}&seg2=ssh-private-repo.git`,
        { headers: { Authorization: repoAccessTok } },
      ),
      sshEnv,
    );
    expect(accessByHandle.status).toBe(200);
    expect(accessByHandle.headers.get("Cache-Control")).toBe("no-store");
    expect(await accessByHandle.json()).toEqual({
      repoDid: privDid,
      visibility: "private",
      owner: alice.did,
      collaborators: [bob.did],
    });

    // 3. Git push via PrusikSsh Transfer token over handle/repo.git path
    const built = await buildSimpleCommitPack({
      files: { "hello.txt": "hello ssh\n" },
      message: "ssh push",
    });
    const bobPush = await fetchWithEnv(
      new Request(`${TEST_BASE}/${alice.handle}/ssh-private-repo.git/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: bobTransfer,
          "Content-Type": "application/x-git-receive-pack-request",
        },
        body: buildReceivePackBody(
          [`${nullOidHex("sha256")} ${built.commit.oidHex} refs/heads/main`],
          built.pack,
        ),
      }),
      sshEnv,
    );
    expect(bobPush.status).toBe(200);
    expect(await bobPush.text()).toContain("ok refs/heads/main");

    // 4. XRPC endpoint rejects PrusikSsh with 401
    const xrpcCreate = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.repo.createRepo`, {
        method: "POST",
        headers: {
          Authorization: bobTransfer,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ name: "nope" }),
      }),
      sshEnv,
    );
    expect(xrpcCreate.status).toBe(401);
  });
});
