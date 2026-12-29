import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { OutboxEntryDto } from "../src/do/repo/atproto-store.js";
import { bytesToHex } from "../src/lib/encoding.js";
import {
  TEST_BASE,
  TEST_KNOT_DID,
  basicAuth,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  fetchWithEnv,
  installMockPlc,
  parseEnvelope,
  postSignedXrpc,
  sha256,
  type TestAccount,
} from "./helpers.js";

const LFS_MEDIA_TYPE = "application/vnd.git-lfs+json";
const TEXT_ENCODER = new TextEncoder();

describe("Private Repo Zero-Leak, Existence Oracle Closure, and Git LFS", () => {
  let alice: TestAccount;
  let stranger: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:privowner0000000000000001", "priv-owner.test");
    stranger = await createTestAccount("did:plc:stranger00000000000000002", "stranger.test");
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    installMockPlc([alice, stranger]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("enforces zero firehose leaks and closes 401/404 existence oracle for private repos", async () => {
    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBefore = (JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number })
      .ok;

    // Create private repository and push initial commit
    const { repoDid: privDid } = await createRepoAndPush(alice, {
      name: "secret-repo",
      private: true,
      files: { "secret.txt": "top secret\n" },
      message: "secret commit",
    });

    // Create a ticket inside the private repo as owner
    const ticketResp = await postSignedXrpc(
      alice,
      "com.atproto.repo.createRecord",
      {
        repo: privDid,
        collection: "org.tangled.track.ticket",
        record: {
          $type: "org.tangled.track.ticket",
          title: "Confidential issue",
          state: "open",
        },
      },
      { aud: privDid },
    );
    expect(ticketResp.status).toBe(200);

    // ZERO Firehose frames emitted for private repo!
    const seqAfter = (JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number })
      .ok;
    expect(seqAfter).toBe(seqBefore);

    // Public outboxPending on private RepoDO is strictly empty
    const repoStub = env.REPO_DO.getByName(privDid);
    const pending = parseEnvelope<OutboxEntryDto[]>(
      await repoStub.rpc("outboxPending", JSON.stringify({ limit: 50 })),
    );
    expect(pending).toEqual({ ok: [] });

    // sync.listRepos omits private repo
    const listReposResp = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.sync.listRepos`);
    expect(listReposResp.status).toBe(200);
    const listed = (await listReposResp.json()) as { repos: { did: string }[] };
    expect(listed.repos.some((r) => r.did === privDid)).toBe(false);

    // Existence oracle closure on Git Smart HTTP:
    // Anonymous request to private repo and nonexistent repo BOTH return identical 401 Basic challenge
    const fakeDid = "did:plc:doesnotexist0000000000000";
    const anonPrivGit = await SELF.fetch(
      `${TEST_BASE}/${privDid}/info/refs?service=git-upload-pack`,
    );
    const anonMissingGit = await SELF.fetch(
      `${TEST_BASE}/${fakeDid}/info/refs?service=git-upload-pack`,
    );
    expect(anonPrivGit.status).toBe(401);
    expect(anonMissingGit.status).toBe(401);
    expect(anonPrivGit.headers.get("WWW-Authenticate")).toBe('Basic realm="knot"');
    expect(anonMissingGit.headers.get("WWW-Authenticate")).toBe('Basic realm="knot"');

    // Authenticated stranger receives 404 (not 403) for both private repo and nonexistent repo
    const strangerPrivTok = await stranger.mintJwt(TEST_KNOT_DID, "org.tangled.git.uploadPack");
    const strangerPrivGit = await SELF.fetch(
      `${TEST_BASE}/${privDid}/info/refs?service=git-upload-pack`,
      { headers: { Authorization: basicAuth("git", strangerPrivTok) } },
    );
    const strangerMissingTok = await stranger.mintJwt(TEST_KNOT_DID, "org.tangled.git.uploadPack");
    const strangerMissingGit = await SELF.fetch(
      `${TEST_BASE}/${fakeDid}/info/refs?service=git-upload-pack`,
      { headers: { Authorization: basicAuth("git", strangerMissingTok) } },
    );
    expect(strangerPrivGit.status).toBe(404);
    expect(strangerMissingGit.status).toBe(404);

    // XRPC reads by anonymous & unauthorized stranger return 404 RepoNotFound (indistinguishable)
    const anonPrivTree = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(privDid)}`,
    );
    const anonMissingTree = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(fakeDid)}`,
    );
    expect(anonPrivTree.status).toBe(404);
    expect(anonMissingTree.status).toBe(404);

    // Owner authenticated read succeeds with Cache-Control: no-store and is NEVER stored in Edge Cache
    const privBlobUrl = `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(privDid)}&ref=main&path=secret.txt`;
    const ownerReadTok = await alice.mintJwt(privDid, "org.tangled.git.getBlob");
    const ownerBlob = await SELF.fetch(privBlobUrl, {
      headers: { Authorization: `Bearer ${ownerReadTok}` },
    });
    expect(ownerBlob.status).toBe(200);
    expect(ownerBlob.headers.get("Cache-Control")).toBe("no-store");
    expect(await ownerBlob.text()).toBe("top secret\n");

    // Verify private blob was never cached in Edge Cache and anonymous follow-up still fails
    expect(await caches.default.match(new Request(privBlobUrl))).toBeUndefined();
    const anonAfterOwner = await SELF.fetch(privBlobUrl);
    expect(anonAfterOwner.status).toBe(404);
  });

  it("handles Git LFS Batch (knot-hosted fallback, zero-copy R2 GET + Range + 304, 422 mismatch, and R2 SigV4 presign)", async () => {
    const { did: repoDid } = await createRepo(alice, { name: "lfs-repo" });

    const lfsPayload = TEXT_ENCODER.encode("large binary asset content for git lfs testing");
    const lfsOid = bytesToHex(await sha256(lfsPayload));

    // 1. Knot-hosted fallback (no R2 S3 presign secrets set)
    const upTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const batchUpResp = await SELF.fetch(`${TEST_BASE}/${repoDid}/info/lfs/objects/batch`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${upTok}`,
        Accept: LFS_MEDIA_TYPE,
        "Content-Type": LFS_MEDIA_TYPE,
      },
      body: JSON.stringify({
        operation: "upload",
        transfers: ["basic"],
        objects: [{ oid: lfsOid, size: lfsPayload.byteLength }],
      }),
    });
    expect(batchUpResp.status).toBe(200);
    const batchUp = (await batchUpResp.json()) as {
      transfer: string;
      objects: {
        oid: string;
        size: number;
        authenticated?: boolean;
        actions?: { upload?: { href: string } };
      }[];
    };
    expect(batchUp.transfer).toBe("basic");
    expect(batchUp.objects[0]?.authenticated).toBeUndefined();
    const uploadHref = batchUp.objects[0]?.actions?.upload?.href;
    expect(uploadHref).toBe(`${TEST_BASE}/${repoDid}/info/lfs/objects/${lfsOid}`);

    // 2. SHA-256 mismatch on PUT returns 422
    const badPutResp = await SELF.fetch(uploadHref!, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${upTok}`,
        "Content-Type": "application/octet-stream",
      },
      body: TEXT_ENCODER.encode("wrong bytes that fail sha256 check"),
    });
    expect(badPutResp.status).toBe(422);

    // 3. Valid PUT uploads to R2
    const goodPutResp = await SELF.fetch(uploadHref!, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${upTok}`,
        "Content-Type": "application/octet-stream",
      },
      body: lfsPayload,
    });
    expect(goodPutResp.status).toBe(200);

    // 4. Download batch + zero-copy R2 GET + Range 206 + If-None-Match 304
    const batchDownResp = await SELF.fetch(`${TEST_BASE}/${repoDid}/info/lfs/objects/batch`, {
      method: "POST",
      headers: {
        Accept: LFS_MEDIA_TYPE,
        "Content-Type": LFS_MEDIA_TYPE,
      },
      body: JSON.stringify({
        operation: "download",
        transfers: ["basic"],
        objects: [{ oid: lfsOid, size: lfsPayload.byteLength }],
      }),
    });
    expect(batchDownResp.status).toBe(200);
    const batchDown = (await batchDownResp.json()) as {
      objects: { authenticated?: boolean; actions?: { download?: { href: string } } }[];
    };
    expect(batchDown.objects[0]?.authenticated).toBe(true);
    const downloadHref = batchDown.objects[0]?.actions?.download?.href!;
    expect(downloadHref).toBe(`${TEST_BASE}/${repoDid}/info/lfs/objects/${lfsOid}`);

    const getObjResp = await SELF.fetch(downloadHref);
    expect(getObjResp.status).toBe(200);
    expect(getObjResp.headers.get("ETag")).toBe(`"${lfsOid}"`);
    expect(getObjResp.headers.get("Cache-Control")).toContain("public");
    expect(getObjResp.headers.get("Cache-Control")).toContain("immutable");
    expect(new Uint8Array(await getObjResp.arrayBuffer())).toEqual(lfsPayload);

    // Zero-copy R2 byte range 206 Partial Content
    const rangeResp = await SELF.fetch(downloadHref, {
      headers: { Range: "bytes=0-11" },
    });
    expect(rangeResp.status).toBe(206);
    expect(rangeResp.headers.get("Content-Range")).toBe(`bytes 0-11/${lfsPayload.byteLength}`);
    expect(await rangeResp.text()).toBe("large binary");

    // Conditional 304 Not Modified
    const notModResp = await SELF.fetch(downloadHref, {
      headers: { "If-None-Match": `"${lfsOid}"` },
    });
    expect(notModResp.status).toBe(304);

    // 5. R2 WebCrypto SigV4 presigned URL mode when S3 credentials are provided
    const presignEnv: Env = {
      ...env,
      PRUSIK_S3_ACCOUNT_ID: "abcdef0123456789abcdef0123456789",
      PRUSIK_S3_ACCESS_KEY_ID: "test-r2-access-key",
      PRUSIK_S3_SECRET_ACCESS_KEY: "test-r2-secret-key",
      PRUSIK_S3_BUCKET: "prusik-objects",
    };

    const presignDownResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/batch`, {
        method: "POST",
        headers: {
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({
          operation: "download",
          transfers: ["basic"],
          objects: [{ oid: lfsOid, size: lfsPayload.byteLength }],
        }),
      }),
      presignEnv,
    );
    expect(presignDownResp.status).toBe(200);
    const presignDown = (await presignDownResp.json()) as {
      objects: {
        authenticated?: boolean;
        actions?: { download?: { href: string; expires_in?: number } };
      }[];
    };
    expect(presignDown.objects[0]?.authenticated).toBe(true);
    const signedUrl = new URL(presignDown.objects[0]!.actions!.download!.href);
    expect(signedUrl.host).toBe("abcdef0123456789abcdef0123456789.r2.cloudflarestorage.com");
    expect(signedUrl.pathname).toBe(`/prusik-objects/lfs/${encodeURIComponent(repoDid)}/${lfsOid}`);
    expect(signedUrl.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(signedUrl.searchParams.get("X-Amz-Credential")).toContain("test-r2-access-key/");
    expect(signedUrl.searchParams.get("X-Amz-Credential")).toContain("/auto/s3/aws4_request");
    expect(signedUrl.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(signedUrl.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  });
});
