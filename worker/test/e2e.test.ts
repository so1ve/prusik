import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  TEST_BASE,
  TEST_KNOT_DID,
  buildV2FetchBody,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  extractPackFromV2Fetch,
  fetchWithEnv,
  incompressibleBytes,
  installMockCompute,
  installMockPlc,
  postSignedXrpc,
  pushSimpleCommit,
  readPackHeader,
  wrapR2Bucket,
  type TestAccount,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();

function failOnTouchEnv(): Env {
  return {
    ...env,
    REPO_DO: {
      getByName() {
        throw new Error("REPO_DO should not run on Edge Cache hit");
      },
    },

    OBJECTS: {
      head() {
        throw new Error("OBJECTS should not run on Edge Cache hit");
      },

      get() {
        throw new Error("OBJECTS should not run on Edge Cache hit");
      },
    },
  } as unknown as Env;
}

describe("Cloudflare Worker + prusik-wasm E2E", () => {
  let alice: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:alice000000000000000000001", "alice.test");
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    installMockPlc([alice]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("serves /.well-known/did.json, non-cached /invite redirect, and CORS OPTIONS preflight", async () => {
    const didResp = await SELF.fetch(`${TEST_BASE}/.well-known/did.json`);
    expect(didResp.status).toBe(200);
    expect(didResp.headers.get("Access-Control-Allow-Origin")).toBe("*");

    const didDoc = (await didResp.json()) as {
      id: string;
      verificationMethod: { publicKeyMultibase: string }[];
    };
    expect(didDoc.id).toBe(TEST_KNOT_DID);
    expect(didDoc.verificationMethod[0]?.publicKeyMultibase).toMatch(/^zQ3sh/);

    const inviteUrl = `${TEST_BASE}/invite/0123456789abcdef0123456789abcdef`;
    const inviteResp = await SELF.fetch(inviteUrl, { redirect: "manual" });
    expect(inviteResp.status).toBe(302);
    expect(inviteResp.headers.get("Location")).toBe(
      "https://tangled.org/invite?knot=knot.test.local&code=0123456789abcdef0123456789abcdef",
    );
    expect(inviteResp.headers.get("Cache-Control")).toBe("no-store");
    expect(await caches.default.match(new Request(inviteUrl))).toBeUndefined();

    const preflight = await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "OPTIONS",
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(preflight.headers.get("Access-Control-Allow-Headers")).toContain("Authorization");
  });

  it("supports SHA-256 R2 pack push, Git Protocol v2 fetch, and repo deletion with permanent tombstone", async () => {
    const { repoDid, commit } = await createRepoAndPush(alice, {
      name: "prusik-sha256-git",
      files: {
        "README.md": incompressibleBytes(70 * 1024, 0x101),
        "lib.rs": "pub fn answer() -> u32 {\n    42\n}\n",
      },
      timestampSecs: 1_700_000_100,
      message: "Initial commit",
      authMode: "basic",
    });

    const fetchResp = await SELF.fetch(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
      method: "POST",
      headers: {
        "Git-Protocol": "version=2",
        "Content-Type": "application/x-git-upload-pack-request",
      },
      body: buildV2FetchBody({ wants: [commit.oidHex] }),
    });
    expect(fetchResp.status).toBe(200);
    expect(
      readPackHeader(extractPackFromV2Fetch(new Uint8Array(await fetchResp.arrayBuffer()))),
    ).toEqual({ magic: "PACK", version: 2, count: 4 });

    expect(
      (
        await postSignedXrpc(alice, "org.tangled.repo.deleteRepo", { repo: repoDid }, { aud: repoDid })
      ).status,
    ).toBe(200);

    const statusResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/com.atproto.sync.getRepoStatus?did=${encodeURIComponent(repoDid)}`,
    );
    expect(await statusResp.json()).toEqual({ did: repoDid, active: false, status: "deleted" });
    expect(
      (await postSignedXrpc(alice, "org.tangled.repo.createRepo", { name: "reused", did: repoDid }))
        .status,
    ).toBe(409);
  });

  it("caches public Git JSON reads (mutable + immutable OID) in Edge Cache with 304/412 bypass & HEAD, excluding getBlob and ?token=", async () => {
    const initial = await createRepoAndPush(alice, {
      name: "prusik-git-reads",
      files: { "README.md": "# Prusik\n", "lib.rs": "pub fn answer() -> u32 {\n    41\n}\n" },
      timestampSecs: 1_700_000_100,
      message: "Initial commit",
    });
    const repoDid = initial.repoDid;
    const { commit: commit2 } = await pushSimpleCommit(alice, repoDid, {
      files: { "lib.rs": "pub fn answer() -> u32 {\n    42\n}\n" },
      reusedTreeEntries: [
        { mode: "100644", name: "README.md", oidBytes: initial.blobs["README.md"]!.oidBytes },
      ],
      oldOid: initial.commit.oidHex,
      parentsHex: [initial.commit.oidHex],
      timestampSecs: 1_700_000_200,
      message: "Fix answer to 42",
    });

    // 1. Mutable branch read populates Edge Cache; repeat skips DO/R2
    const commitsUrl = `${TEST_BASE}/xrpc/org.tangled.git.listCommits?repo=${encodeURIComponent(repoDid)}&ref=main`;
    const commitsResp = await fetchWithEnv(new Request(commitsUrl), env);
    expect(commitsResp.status).toBe(200);
    expect(commitsResp.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );

    const commitsEtag = commitsResp.headers.get("ETag")!;
    const commitsText = await commitsResp.text();
    expect(await (await fetchWithEnv(new Request(commitsUrl), failOnTouchEnv())).text()).toBe(
      commitsText,
    );

    // 304/412 bypass Edge Cache; HEAD returns empty body with headers
    expect(
      (
        await fetchWithEnv(
          new Request(commitsUrl, { headers: { "If-None-Match": commitsEtag } }),
          env,
        )
      ).status,
    ).toBe(304);
    expect(
      (
        await fetchWithEnv(
          new Request(commitsUrl, { headers: { "If-Match": '"wrong-etag"' } }),
          env,
        )
      ).status,
    ).toBe(412);

    const commitsHead = await fetchWithEnv(new Request(commitsUrl, { method: "HEAD" }), env);
    expect(commitsHead.status).toBe(200);
    expect(commitsHead.headers.get("ETag")).toBe(commitsEtag);
    expect(commitsHead.body).toBeNull();

    // 2. Exact commit OID read uses immutable Edge Cache
    const immUrl = `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=${commit2.oidHex}`;
    const immResp = await fetchWithEnv(new Request(immUrl), env);
    expect(immResp.headers.get("Cache-Control")).toBe("public, max-age=31536000, immutable");

    const immBody = await immResp.text();
    expect(await (await fetchWithEnv(new Request(immUrl), failOnTouchEnv())).text()).toBe(immBody);

    // 3. getBlob (`no-cache`) and `?token=` (`no-store`) stay out of Edge Cache
    const gitBlobUrl = `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`;
    const blobResp = await fetchWithEnv(new Request(gitBlobUrl), env);
    expect(blobResp.headers.get("Cache-Control")).toBe("no-cache");
    expect(await blobResp.text()).toBe("pub fn answer() -> u32 {\n    42\n}\n");
    expect(await caches.default.match(new Request(gitBlobUrl))).toBeUndefined();

    const badTokenUrl = `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=main&token=bogus`;
    const badTokResp = await fetchWithEnv(new Request(badTokenUrl), env);
    expect(badTokResp.headers.get("Cache-Control")).toBe("no-store");
    expect(badTokResp.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(await caches.default.match(new Request(badTokenUrl))).toBeUndefined();
  });

  it("streams com.atproto.sync.getBlob from R2 with 206 Range, HEAD (0 full R2 GETs), no-cache/no-store exclusion, and TOCTOU 404", async () => {
    const { did: repoDid } = await createRepo(alice, { name: "prusik-blobs-cache" });
    const { did: privRepoDid } = await createRepo(alice, {
      name: "prusik-blobs-private",
      private: true,
    });
    const pngBytes = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
      0x52, 0x70, 0x72, 0x75, 0x73, 0x69, 0x6b,
    ]);

    const uploadBlob = async (targetRepo: string, bytes: Uint8Array, contentType: string) => {
      const tok = await alice.mintJwt(targetRepo, "com.atproto.repo.uploadBlob");
      const resp = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.repo.uploadBlob`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}`, "Content-Type": contentType },
        body: bytes,
      });
      expect(resp.status).toBe(200);

      return ((await resp.json()) as { blob: { ref: { $link: string } } }).blob.ref.$link;
    };

    const blobCid = await uploadBlob(repoDid, pngBytes, "image/png");
    const syncBlobUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(blobCid)}`;

    const firstResp = await fetchWithEnv(new Request(syncBlobUrl), env);
    expect(firstResp.status).toBe(200);
    expect(firstResp.headers.get("Content-Type")).toBe("image/png");
    expect(firstResp.headers.get("Cache-Control")).toBe("no-cache");
    expect(new Uint8Array(await firstResp.arrayBuffer())).toEqual(pngBytes);
    expect(await caches.default.match(new Request(syncBlobUrl))).toBeUndefined();

    const rangeResp = await fetchWithEnv(
      new Request(syncBlobUrl, { headers: { Range: "bytes=0-7" } }),
      env,
    );
    expect(rangeResp.status).toBe(206);
    expect(rangeResp.headers.get("Content-Range")).toBe(`bytes 0-7/${pngBytes.byteLength}`);
    expect(new Uint8Array(await rangeResp.arrayBuffer())).toEqual(pngBytes.subarray(0, 8));

    let fullR2GetCalls = 0;
    const headSpyEnv: Env = {
      ...env,
      OBJECTS: wrapR2Bucket(env.OBJECTS, {
        get: (key: string, options?: R2GetOptions) => {
          if (!options?.range) fullR2GetCalls++;
          return env.OBJECTS.get(key, options);
        },
      }),
    };

    const headFull = await fetchWithEnv(new Request(syncBlobUrl, { method: "HEAD" }), headSpyEnv);
    expect(headFull.status).toBe(200);
    expect(headFull.body).toBeNull();

    const headRange = await fetchWithEnv(
      new Request(syncBlobUrl, { method: "HEAD", headers: { Range: "bytes=0-7" } }),
      headSpyEnv,
    );
    expect(headRange.status).toBe(206);
    expect(headRange.headers.get("Content-Length")).toBe("8");
    expect(fullR2GetCalls).toBe(0);

    const privCid = await uploadBlob(privRepoDid, pngBytes, "image/png");
    const privBlobUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(privRepoDid)}&cid=${encodeURIComponent(privCid)}`;
    const privTok = await alice.mintJwt(privRepoDid, "com.atproto.sync.getBlob");
    const privResp = await fetchWithEnv(
      new Request(privBlobUrl, { headers: { Authorization: `Bearer ${privTok}` } }),
      env,
    );

    expect(privResp.headers.get("Cache-Control")).toBe("no-store");
    expect(await caches.default.match(new Request(privBlobUrl))).toBeUndefined();

    // TOCTOU missing deferred R2 object: anon 404 (no-store absent), authed 404 (no-store set)
    const missingCid = await uploadBlob(repoDid, TEXT_ENCODER.encode("vanishing"), "text/plain");
    const missingUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(missingCid)}`;
    const toctouEnv: Env = {
      ...env,
      OBJECTS: wrapR2Bucket(env.OBJECTS, {
        get: async (key, options) => (options?.range ? env.OBJECTS.get(key, options) : null),
      }),
    };

    const anonMissing = await fetchWithEnv(new Request(missingUrl), toctouEnv);
    expect(anonMissing.status).toBe(404);
    expect(anonMissing.headers.get("Cache-Control")).toBeNull();

    const authMissing = await fetchWithEnv(
      new Request(missingUrl, {
        headers: { Authorization: `Bearer ${await alice.mintJwt(repoDid, "com.atproto.sync.getBlob")}` },
      }),
      toctouEnv,
    );

    expect(authMissing.status).toBe(404);
    expect(authMissing.headers.get("Cache-Control")).toBe("no-store");
  });

  it("skips Edge Cache put for unsized or >16 MiB streaming passthroughs and catches cache.put rejections", async () => {
    const smallBody = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04]);
    let headersForArchive: Record<string, string> = {};

    vi.restoreAllMocks();
    installMockCompute([alice], (pathname) =>
      pathname === "/_internal/compute/archive"
        ? new Response(smallBody, { status: 200, headers: headersForArchive })
        : null,
    );

    const { repoDid } = await createRepoAndPush(alice, {
      name: "stream-cache-guard",
      files: { "a.txt": "hello\n" },
    });
    const offloadEnv: Env = {
      ...env,
      PRUSIK_COMPUTE_OFFLOAD_URL: "https://compute.example.test",
      PRUSIK_COMPUTE_SECRET: "secret-cache-guard",
      PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "32",
    };

    const putSpy = vi.spyOn(caches.default, "put");
    for (const [prefix, contentLength, expectPut] of [
      ["unsized", undefined, false],
      ["oversized", String(16 * 1024 * 1024 + 1), false],
      ["small", String(smallBody.byteLength), true],
    ] as const) {
      headersForArchive = {
        "Content-Type": "application/gzip",
        "Cache-Control": "public, max-age=300",
        ...(contentLength !== undefined ? { "Content-Length": contentLength } : {}),
      };
      if (expectPut) putSpy.mockRejectedValueOnce(new Error("simulated edge cache failure"));

      const resp = await fetchWithEnv(
        new Request(
          `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(repoDid)}&ref=main&format=tar.gz&prefix=${prefix}`,
        ),
        offloadEnv,
      );
      expect(resp.status, prefix).toBe(200);
      expect(new Uint8Array(await resp.arrayBuffer()), prefix).toEqual(smallBody);
    }

    expect(putSpy).toHaveBeenCalledTimes(1);
  });
});
