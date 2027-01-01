import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  TEST_BASE,
  TEST_R2_S3_CREDS,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  expectOk,
  fetchWithEnv,
  firehoseLatestSeq,
  installMockPlc,
  presignEnv,
  sha256,
  type TestAccount,
} from "./helpers.js";

const LFS_MEDIA_TYPE = "application/vnd.git-lfs+json";
const TEXT_ENCODER = new TextEncoder();

interface BatchRespBody {
  transfer: string;
  objects: {
    oid: string;
    size: number;
    authenticated?: boolean;
    actions?: {
      upload?: { href: string; header?: Record<string, string>; expires_in?: number };
      download?: { href: string; expires_in?: number };
      verify?: { href: string; header?: Record<string, string> };
    };
  }[];
}

async function postLfsBatch(
  repoDid: string,
  operation: "upload" | "download",
  objects: { oid: string; size: number }[],
  opts: { token?: string; env?: Env } = {},
): Promise<BatchRespBody> {
  const headers: Record<string, string> = { Accept: LFS_MEDIA_TYPE, "Content-Type": LFS_MEDIA_TYPE };
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
  const req = new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/batch`, {
    method: "POST",
    headers,
    body: JSON.stringify({ operation, transfers: ["basic"], objects }),
  });
  const resp = opts.env ? await fetchWithEnv(req, opts.env) : await SELF.fetch(req);
  expect(resp.status).toBe(200);

  return (await resp.json()) as BatchRespBody;
}

describe("Private Repo Zero-Leak & R2 Git LFS", () => {
  let alice: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:privowner0000000000000001", "priv-owner.test");
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    installMockPlc([alice]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("enforces zero firehose leaks and no-store Edge Cache exclusion for private repos", async () => {
    const seqBefore = await firehoseLatestSeq();
    const { repoDid: privDid } = await createRepoAndPush(alice, {
      name: "secret-repo",
      private: true,
      files: { "secret.txt": "top secret\n" },
      message: "secret commit",
    });

    expect(await firehoseLatestSeq()).toBe(seqBefore);

    const privBlobUrl = `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(privDid)}&ref=main&path=secret.txt`;
    const ownerTok = await alice.mintJwt(privDid, "org.tangled.git.getBlob");
    const ownerBlob = await SELF.fetch(privBlobUrl, {
      headers: { Authorization: `Bearer ${ownerTok}` },
    });

    expect(ownerBlob.status).toBe(200);
    expect(ownerBlob.headers.get("Cache-Control")).toBe("no-store");
    expect(await ownerBlob.text()).toBe("top secret\n");

    expect(await caches.default.match(new Request(privBlobUrl))).toBeUndefined();
    expect((await SELF.fetch(privBlobUrl)).status).toBe(404);
  });

  it("handles knot-hosted R2 LFS PUT/Range 206 and WebCrypto SigV4 presigned upload -> verify -> download", async () => {
    const { did: repoDid } = await createRepo(alice, { name: "lfs-repo" });
    const upTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");

    // 1. Knot-hosted R2 fallback: batch upload -> PUT -> batch download -> GET + 206 Range
    const payload1 = TEXT_ENCODER.encode("large binary asset content for git lfs testing");
    const oid1 = (await sha256(payload1)).toHex();

    const batchUp = await postLfsBatch(repoDid, "upload", [{ oid: oid1, size: payload1.byteLength }], {
      token: upTok,
    });
    expect(batchUp.objects[0]?.authenticated).toBeUndefined();
    const uploadHref = batchUp.objects[0]!.actions!.upload!.href;
    expect(uploadHref).toBe(`${TEST_BASE}/${repoDid}/info/lfs/objects/${oid1}`);

    const putResp = await SELF.fetch(uploadHref, {
      method: "PUT",
      headers: { Authorization: `Bearer ${upTok}`, "Content-Type": "application/octet-stream" },
      body: payload1,
    });
    expect(putResp.status).toBe(200);

    const batchDown = await postLfsBatch(repoDid, "download", [{ oid: oid1, size: payload1.byteLength }]);
    const downloadHref = batchDown.objects[0]!.actions!.download!.href;
    const getResp = await SELF.fetch(downloadHref);
    expect(getResp.status).toBe(200);
    expect(getResp.headers.get("ETag")).toBe(`"${oid1}"`);
    expect(new Uint8Array(await getResp.arrayBuffer())).toEqual(payload1);

    const rangeResp = await SELF.fetch(downloadHref, { headers: { Range: "bytes=0-11" } });
    expect(rangeResp.status).toBe(206);
    expect(rangeResp.headers.get("Content-Range")).toBe(`bytes 0-11/${payload1.byteLength}`);
    expect(await rangeResp.text()).toBe("large binary");

    // 2. WebCrypto R2 SigV4 presign: download URL + upload -> verify -> direct R2 GET
    const s3Env = presignEnv();
    const presignDown = await postLfsBatch(repoDid, "download", [{ oid: oid1, size: payload1.byteLength }], {
      env: s3Env,
    });
    const signedGet = new URL(presignDown.objects[0]!.actions!.download!.href);
    expect(signedGet.host).toBe(`${TEST_R2_S3_CREDS.accountId}.r2.cloudflarestorage.com`);
    expect(signedGet.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(signedGet.searchParams.get("X-Amz-SignedHeaders")).toBe("host");

    const payload2 = TEXT_ENCODER.encode("verified presigned lfs payload bytes");
    const digest2 = await sha256(payload2);
    const oid2 = digest2.toHex();
    const presignUp = await postLfsBatch(repoDid, "upload", [{ oid: oid2, size: payload2.byteLength }], {
      token: upTok,
      env: s3Env,
    });
    const uploadAction = presignUp.objects[0]!.actions!.upload!;
    const verifyAction = presignUp.objects[0]!.actions!.verify!;
    expect(new URL(uploadAction.href).searchParams.get("X-Amz-SignedHeaders")).toBe(
      "content-length;content-type;host;if-none-match;x-amz-checksum-sha256",
    );
    expect(uploadAction.header).toEqual({
      "Content-Type": "application/octet-stream",
      "If-None-Match": "*",
      "x-amz-checksum-sha256": digest2.toBase64(),
    });
    expect(verifyAction.header?.Authorization).toMatch(/^PrusikLfsVerify /);

    // Direct R2 upload stays hidden until verified, then becomes readable and tracked in storageUsage
    await env.OBJECTS.put(`lfs/${repoDid}/${oid2}`, payload2);
    expect((await fetchWithEnv(new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/${oid2}`), s3Env)).status).toBe(404);

    const verifyOk = await fetchWithEnv(
      new Request(verifyAction.href, {
        method: "POST",
        headers: { ...verifyAction.header, Accept: LFS_MEDIA_TYPE, "Content-Type": LFS_MEDIA_TYPE },
        body: JSON.stringify({ oid: oid2, size: payload2.byteLength }),
      }),
      s3Env,
    );
    expect(verifyOk.status).toBe(200);

    const directGet = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/info/lfs/objects/${oid2}`),
      s3Env,
    );

    expect(directGet.status).toBe(200);
    expect(new Uint8Array(await directGet.arrayBuffer())).toEqual(payload2);
    expect(expectOk(await env.REPO_DO.getByName(repoDid).rpc("storageUsage", "{}"))).toEqual({
      pack_bytes: 0,
      lfs_bytes: payload1.byteLength + payload2.byteLength,
      blob_bytes: 0,
    });
  });
});
