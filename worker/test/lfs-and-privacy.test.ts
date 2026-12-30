import { SELF, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  TEST_BASE,
  TEST_KNOT_DID,
  basicAuth,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  fetchWithEnv,
  firehoseLatestSeq,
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
    const seqBefore = await firehoseLatestSeq();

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
    expect(await firehoseLatestSeq()).toBe(seqBefore);

    // Public outbox rows on private RepoDO are strictly empty
    const repoStub = env.REPO_DO.getByName(privDid);
    const publicOutboxCount = await runInDurableObject(repoStub, (_instance, state) =>
      state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM outbox WHERE visibility = 'public'")
        .one().cnt,
    );
    expect(publicOutboxCount).toBe(0);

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
    const lfsOid = (await sha256(lfsPayload)).toHex();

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
        actions?: {
          upload?: { href: string; header?: Record<string, string>; expires_in?: number };
          verify?: { href: string; header?: Record<string, string>; expires_in?: number };
        };
      }[];
    };
    expect(batchUp.transfer).toBe("basic");
    expect(batchUp.objects[0]?.authenticated).toBeUndefined();
    expect(batchUp.objects[0]?.actions?.verify).toBeUndefined();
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
    expect(presignDown.objects[0]?.actions?.download?.expires_in).toBe(900);
    const signedUrl = new URL(presignDown.objects[0]!.actions!.download!.href);
    expect(signedUrl.host).toBe("abcdef0123456789abcdef0123456789.r2.cloudflarestorage.com");
    expect(signedUrl.pathname).toBe(`/prusik-objects/lfs/${encodeURIComponent(repoDid)}/${lfsOid}`);
    expect(signedUrl.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(signedUrl.searchParams.get("X-Amz-Credential")).toContain("test-r2-access-key/");
    expect(signedUrl.searchParams.get("X-Amz-Credential")).toContain("/auto/s3/aws4_request");
    expect(signedUrl.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(signedUrl.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  });

  it("hardens presigned Git LFS upload -> verify -> download, blocks unverified objects with 404, and enforces quota with 507", async () => {
    const { did: repoDid } = await createRepo(alice, { name: "lfs-hardened" });
    const presignEnv: Env = {
      ...env,
      PRUSIK_S3_ACCOUNT_ID: "abcdef0123456789abcdef0123456789",
      PRUSIK_S3_ACCESS_KEY_ID: "test-r2-access-key",
      PRUSIK_S3_SECRET_ACCESS_KEY: "test-r2-secret-key",
      PRUSIK_S3_BUCKET: "prusik-objects",
    };

    const upTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const payload = TEXT_ENCODER.encode("verified presigned lfs payload bytes");
    const digest = await sha256(payload);
    const oid = digest.toHex();
    const expectedChecksumB64 = digest.toBase64();

    // 1. Presigned batch upload returns signed upload headers (without Content-Length) + verify action with scoped PrusikLfsVerify token
    const batchUpResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/batch`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${upTok}`,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({
          operation: "upload",
          transfers: ["basic"],
          objects: [{ oid, size: payload.byteLength }],
        }),
      }),
      presignEnv,
    );
    expect(batchUpResp.status).toBe(200);
    const batchUp = (await batchUpResp.json()) as {
      objects: {
        oid: string;
        size: number;
        authenticated?: boolean;
        actions?: {
          upload?: { href: string; header?: Record<string, string>; expires_in?: number };
          verify?: { href: string; header?: Record<string, string>; expires_in?: number };
        };
        error?: { code: number; message: string };
      }[];
    };
    const objPlan = batchUp.objects[0]!;
    expect(objPlan.authenticated).toBe(true);
    expect(objPlan.error).toBeUndefined();

    const uploadAction = objPlan.actions?.upload!;
    expect(uploadAction.expires_in).toBe(900);
    const uploadUrl = new URL(uploadAction.href);
    expect(uploadUrl.searchParams.get("X-Amz-SignedHeaders")).toBe(
      "content-length;content-type;host;if-none-match;x-amz-checksum-sha256",
    );
    expect(uploadAction.header).toEqual({
      "Content-Type": "application/octet-stream",
      "If-None-Match": "*",
      "x-amz-checksum-sha256": expectedChecksumB64,
    });
    expect(
      Object.keys(uploadAction.header ?? {}).some((k) => k.toLowerCase() === "content-length"),
    ).toBe(false);

    const verifyAction = objPlan.actions?.verify!;
    expect(verifyAction.href).toBe(`${TEST_BASE}/${repoDid}/info/lfs/objects/verify`);
    expect(verifyAction.expires_in).toBe(1800);
    const verifyAuth = verifyAction.header?.Authorization;
    expect(verifyAuth).toBeDefined();
    expect(verifyAuth!.startsWith("PrusikLfsVerify ")).toBe(true);

    // 2. Verify before R2 upload using ONLY actions.verify.header (exact real git-lfs flow) returns 404
    const earlyVerify = await fetchWithEnv(
      new Request(verifyAction.href, {
        method: "POST",
        headers: {
          ...verifyAction.header,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({ oid, size: payload.byteLength }),
      }),
      presignEnv,
    );
    expect(earlyVerify.status).toBe(404);

    // 3. Simulate direct presigned PUT into R2: while unverified, BOTH batch download and direct GET return 404!
    await env.OBJECTS.put(`lfs/${repoDid}/${oid}`, payload);

    const unverifiedBatchDown = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/batch`, {
        method: "POST",
        headers: {
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({
          operation: "download",
          transfers: ["basic"],
          objects: [{ oid, size: payload.byteLength }],
        }),
      }),
      presignEnv,
    );
    expect(unverifiedBatchDown.status).toBe(200);
    const unverifiedDownBody = (await unverifiedBatchDown.json()) as {
      objects: { actions?: unknown; error?: { code: number } }[];
    };
    expect(unverifiedDownBody.objects[0]?.actions).toBeUndefined();
    expect(unverifiedDownBody.objects[0]?.error?.code).toBe(404);

    const unverifiedDirectGet = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/${oid}`),
      presignEnv,
    );
    expect(unverifiedDirectGet.status).toBe(404);

    // 4. Tampered or mismatched PrusikLfsVerify token returns 401; real git-lfs callback with ONLY verifyAction.header returns 200
    const lastChar = verifyAuth!.slice(-1);
    const tamperedVerifyAuth = `${verifyAuth!.slice(0, -1)}${lastChar === "A" ? "B" : "A"}`;
    const tamperedVerify = await fetchWithEnv(
      new Request(verifyAction.href, {
        method: "POST",
        headers: {
          Authorization: tamperedVerifyAuth,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({ oid, size: payload.byteLength }),
      }),
      presignEnv,
    );
    expect(tamperedVerify.status).toBe(401);

    const verifyTokenWrongSize = await fetchWithEnv(
      new Request(verifyAction.href, {
        method: "POST",
        headers: {
          ...verifyAction.header,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({ oid, size: payload.byteLength + 1 }),
      }),
      presignEnv,
    );
    expect(verifyTokenWrongSize.status).toBe(401);

    const verifyOk = await fetchWithEnv(
      new Request(verifyAction.href, {
        method: "POST",
        headers: {
          ...verifyAction.header,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({ oid, size: payload.byteLength }),
      }),
      presignEnv,
    );
    expect(verifyOk.status).toBe(200);
    expect(verifyOk.headers.get("Content-Type")).toBe(LFS_MEDIA_TYPE);
    expect(await verifyOk.json()).toEqual({});

    const verifyRetry = await fetchWithEnv(
      new Request(verifyAction.href, {
        method: "POST",
        headers: {
          ...verifyAction.header,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({ oid, size: payload.byteLength }),
      }),
      presignEnv,
    );
    expect(verifyRetry.status).toBe(200);

    const verifyWrongSize = await fetchWithEnv(
      new Request(verifyAction.href, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${upTok}`,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({ oid, size: payload.byteLength + 1 }),
      }),
      presignEnv,
    );
    expect(verifyWrongSize.status).toBe(422);

    // 5. After verify, batch download & direct GET succeed and storageUsage accounts for lfs_bytes
    const verifiedBatchDown = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/batch`, {
        method: "POST",
        headers: {
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({
          operation: "download",
          transfers: ["basic"],
          objects: [{ oid, size: payload.byteLength }],
        }),
      }),
      presignEnv,
    );
    expect(verifiedBatchDown.status).toBe(200);
    const verifiedDownBody = (await verifiedBatchDown.json()) as {
      objects: {
        authenticated?: boolean;
        actions?: { download?: { href: string; expires_in?: number } };
        error?: { code: number };
      }[];
    };
    expect(verifiedDownBody.objects[0]?.error).toBeUndefined();
    expect(verifiedDownBody.objects[0]?.authenticated).toBe(true);
    expect(verifiedDownBody.objects[0]?.actions?.download?.expires_in).toBe(900);

    const directGet = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/${oid}`),
      presignEnv,
    );
    expect(directGet.status).toBe(200);
    expect(new Uint8Array(await directGet.arrayBuffer())).toEqual(payload);

    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("storageUsage", "{}"))).toEqual({
      ok: { pack_bytes: 0, lfs_bytes: payload.byteLength, blob_bytes: 0 },
    });

    // 6. Over-quota enforcement returns 507 in batch upload AND in verify (deleting the unverified R2 blob)
    const quotaEnv: Env = {
      ...presignEnv,
      PRUSIK_QUOTA_REPO_BYTES: String(payload.byteLength + 10),
    };
    const overQuotaPayload = new Uint8Array(64).fill(0x7a);
    const overQuotaOid = (await sha256(overQuotaPayload)).toHex();

    const overQuotaBatch = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/batch`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${upTok}`,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({
          operation: "upload",
          transfers: ["basic"],
          objects: [{ oid: overQuotaOid, size: overQuotaPayload.byteLength }],
        }),
      }),
      quotaEnv,
    );
    expect(overQuotaBatch.status).toBe(200);
    const overQuotaBatchBody = (await overQuotaBatch.json()) as {
      objects: { actions?: unknown; error?: { code: number; message: string } }[];
    };
    expect(overQuotaBatchBody.objects[0]?.actions).toBeUndefined();
    expect(overQuotaBatchBody.objects[0]?.error?.code).toBe(507);

    // Even if an attacker bypassed batch pre-check and uploaded directly to R2, verify enforces 507 and deletes R2 blob
    const overQuotaKey = `lfs/${repoDid}/${overQuotaOid}`;
    await env.OBJECTS.put(overQuotaKey, overQuotaPayload);
    const overQuotaVerify = await fetchWithEnv(
      new Request(verifyAction.href, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${upTok}`,
          Accept: LFS_MEDIA_TYPE,
          "Content-Type": LFS_MEDIA_TYPE,
        },
        body: JSON.stringify({ oid: overQuotaOid, size: overQuotaPayload.byteLength }),
      }),
      quotaEnv,
    );
    expect(overQuotaVerify.status).toBe(507);
    expect(await env.OBJECTS.head(overQuotaKey)).toBeNull();
  });
});
