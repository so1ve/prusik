import {
  SELF,
  createExecutionContext,
  runInDurableObject,
  waitOnExecutionContext,
} from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { handleNotifyQueue, type SpaceNotifyQueueMessage } from "../src/runtime/queue.js";
import {
  PKT_FLUSH,
  TEST_BASE,
  TEST_KNOT_DID,
  buildCommitPayload,
  buildPackfile,
  buildSimpleCommitPack,
  buildTreePayload,
  buildV2FetchBody,
  buildV2LsRefsBody,
  concatBytes,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  decodeJwtClaims,
  encodeGitDelta,
  extractPackFromV2Fetch,
  fetchWithEnv,
  getHeaderValue,
  hashGitObject,
  incompressibleBytes,
  inspectCarV1,
  installMockPlc,
  nullOidHex,
  pktLine,
  postSignedXrpc,
  pushPack,
  pushSimpleCommit,
  readPackHeader,
  requestBodyToText,
  type TestAccount,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

describe("Cloudflare Worker + prusik-wasm E2E", () => {
  let alice: TestAccount;
  let bob: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:alice000000000000000000001", "alice.test");
    bob = await createTestAccount("did:plc:bob00000000000000000000002", "bob.test");
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    installMockPlc([alice, bob]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("serves homepage (/), identity (/.well-known/did.json), _health, describeKnot, /invite redirect non-caching, and CORS OPTIONS preflight", async () => {
    const homeResp = await SELF.fetch(`${TEST_BASE}/`);
    expect(homeResp.status).toBe(200);
    expect(homeResp.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
    expect(homeResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(await homeResp.text()).toContain(TEST_KNOT_DID);

    const didResp = await SELF.fetch(`${TEST_BASE}/.well-known/did.json`);
    expect(didResp.status).toBe(200);
    expect(didResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    const didDoc = (await didResp.json()) as {
      id: string;
      verificationMethod: { publicKeyMultibase: string }[];
    };
    expect(didDoc.id).toBe(TEST_KNOT_DID);
    expect(didDoc.verificationMethod[0]?.publicKeyMultibase).toMatch(/^zQ3sh/);

    const healthResp = await SELF.fetch(`${TEST_BASE}/xrpc/_health`);
    expect(healthResp.status).toBe(200);
    const health = (await healthResp.json()) as { version: string };
    expect(health.version).toMatch(/^prusik /);

    const descResp = await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.knot.describeKnot`);
    expect(descResp.status).toBe(200);
    const desc = (await descResp.json()) as {
      did: string;
      capabilities: string[];
      contact: { email: string };
    };
    const expectedDefaultCapabilities = [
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
    ];
    expect(desc.did).toBe(TEST_KNOT_DID);
    expect(desc.capabilities).toEqual(expectedDefaultCapabilities);
    expect(desc.capabilities).not.toContain("knot-keepcommit");
    expect(desc.capabilities).not.toContain("knot-foster");
    expect(desc.contact.email).toBe("admin@knot.test.local");

    const fosterDescResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.knot.describeKnot`),
      { ...env, PRUSIK_ADMIN_SECRET: "test-foster-secret" },
    );
    expect(fosterDescResp.status).toBe(200);
    const fosterDesc = (await fosterDescResp.json()) as { capabilities: string[] };
    expect(fosterDesc.capabilities).toEqual([...expectedDefaultCapabilities, "knot-foster"]);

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
    expect(preflight.headers.get("Access-Control-Allow-Methods")).toContain("POST");
    expect(preflight.headers.get("Access-Control-Allow-Headers")).toContain("Authorization");
  });

  it("supports SHA-256 R2 pack push, thin-pack REF_DELTA push, and Git Protocol v2 ls-refs + partial-clone filters", async () => {
    const created = await createRepo(alice, {
      name: "prusik-sha256-git",
      description: "End-to-end SHA-256 Git wire test repo",
    });
    expect(created.response.headers.get("Cache-Control")).toBe("no-store");
    expect(created.did).toMatch(/^did:plc:/);
    expect(created.key).toMatch(/^zQ3sh/);
    const repoDid = created.did;

    // 1. Push initial commit (> 64 KiB incompressible blob so pack persists into R2)
    const pushed1 = await pushSimpleCommit(alice, repoDid, {
      files: {
        "README.md": incompressibleBytes(70 * 1024, 0x101),
        "lib.rs": "pub fn answer() -> u32 {\n    41\n}\n",
      },
      timestampSecs: 1_700_000_100,
      message: "Initial commit",
      authMode: "basic",
    });
    const blobReadme = pushed1.blobs["README.md"]!;
    const blobLibV1 = pushed1.blobs["lib.rs"]!;
    const commit1 = pushed1.commit;

    // 2. Thin-pack push (REF_DELTA referencing blobLibV1 from push #1) + second branch `dev`
    const blobLibV2 = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode("pub fn answer() -> u32 {\n    42\n}\n"),
    );
    const tree2 = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([
        { mode: "100644", name: "README.md", oidBytes: blobReadme.oidBytes },
        { mode: "100644", name: "lib.rs", oidBytes: blobLibV2.oidBytes },
      ]),
    );
    const commit2 = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({
        treeHex: tree2.oidHex,
        parentsHex: [commit1.oidHex],
        timestampSecs: 1_700_000_200,
        message: "Fix answer to 42",
      }),
    );
    const thinPack = await buildPackfile("sha256", [
      {
        kind: "ref_delta",
        baseOidBytes: blobLibV1.oidBytes,
        deltaBytes: encodeGitDelta(blobLibV1.payload, blobLibV2.payload),
      },
      { kind: "object", obj: tree2 },
      { kind: "object", obj: commit2 },
    ]);
    const pushResp2 = await pushPack(alice, repoDid, {
      pack: thinPack,
      commands: [
        `${commit1.oidHex} ${commit2.oidHex} refs/heads/main`,
        `${nullOidHex("sha256")} ${commit2.oidHex} refs/heads/dev`,
      ],
    });
    expect(pushResp2.status).toBe(200);
    const pushReport2 = await pushResp2.text();
    expect(pushReport2).toContain("unpack ok");
    expect(pushReport2).toContain("ok refs/heads/main");
    expect(pushReport2).toContain("ok refs/heads/dev");

    // 3. Git Protocol v2: info/refs advertisement, ls-refs, and fetch (full, blob:none, tree:0)
    const infoRefsResp = await SELF.fetch(
      `${TEST_BASE}/${repoDid}/info/refs?service=git-upload-pack`,
      { headers: { "Git-Protocol": "version=2" } },
    );
    expect(infoRefsResp.status).toBe(200);
    const infoRefsText = await infoRefsResp.text();
    expect(infoRefsText).toContain("version 2");
    expect(infoRefsText).toContain("object-format=sha256");
    expect(infoRefsText).toContain("filter");

    const lsRefsResp = await SELF.fetch(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
      method: "POST",
      headers: {
        "Git-Protocol": "version=2",
        "Content-Type": "application/x-git-upload-pack-request",
      },
      body: buildV2LsRefsBody(["refs/heads/"]),
    });
    expect(lsRefsResp.status).toBe(200);
    const lsRefsText = await lsRefsResp.text();
    expect(lsRefsText).toContain(`${commit2.oidHex} refs/heads/main`);
    expect(lsRefsText).toContain(`${commit2.oidHex} refs/heads/dev`);

    const v2Fetch = (opts: { wants: string[]; filter?: string }) =>
      SELF.fetch(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
        method: "POST",
        headers: {
          "Git-Protocol": "version=2",
          "Content-Type": "application/x-git-upload-pack-request",
        },
        body: buildV2FetchBody(opts),
      });

    // Full v2 fetch -> 2 commits + 2 trees + 3 blobs = 7 objects
    const fullFetchResp = await v2Fetch({ wants: [commit2.oidHex] });
    expect(fullFetchResp.status).toBe(200);
    const fullPack = readPackHeader(
      extractPackFromV2Fetch(new Uint8Array(await fullFetchResp.arrayBuffer())),
    );
    expect(fullPack).toEqual({ magic: "PACK", version: 2, count: 7 });

    // Partial clone --filter=blob:none -> 2 commits + 2 trees = 4 objects
    const blobNoneResp = await v2Fetch({ wants: [commit2.oidHex], filter: "blob:none" });
    expect(blobNoneResp.status).toBe(200);
    expect(
      readPackHeader(extractPackFromV2Fetch(new Uint8Array(await blobNoneResp.arrayBuffer()))).count,
    ).toBe(4);

    // Partial clone --filter=tree:0 -> 2 commits only
    const treeZeroResp = await v2Fetch({ wants: [commit2.oidHex], filter: "tree:0" });
    expect(treeZeroResp.status).toBe(200);
    expect(
      readPackHeader(extractPackFromV2Fetch(new Uint8Array(await treeZeroResp.arrayBuffer()))).count,
    ).toBe(2);
  });

  it("serves public Git JSON reads with ETag/304/412/HEAD/Edge Cache and org.tangled.git.getBlob with If-Match 412, HEAD, RFC 5987 mintLink, and ?token= security headers", async () => {
    const initial = await createRepoAndPush(alice, {
      name: "prusik-git-reads",
      files: {
        "README.md": "# Prusik\n",
        "lib.rs": "pub fn answer() -> u32 {\n    41\n}\n",
      },
      timestampSecs: 1_700_000_100,
      message: "Initial commit",
    });
    const repoDid = initial.repoDid;
    const commit1 = initial.commit;

    const updated = await pushSimpleCommit(alice, repoDid, {
      files: { "lib.rs": "pub fn answer() -> u32 {\n    42\n}\n" },
      reusedTreeEntries: [
        { mode: "100644", name: "README.md", oidBytes: initial.blobs["README.md"]!.oidBytes },
      ],
      oldOid: commit1.oidHex,
      parentsHex: [commit1.oidHex],
      timestampSecs: 1_700_000_200,
      message: "Fix answer to 42",
    });
    const commit2 = updated.commit;

    // 1. Public Git JSON XRPC reads: ETag, Cache-Control: public, max-age=15, stale-while-revalidate=60,
    //    Edge Cache hit on repeat GET, 304 on If-None-Match, 412 on mismatched/weak If-Match, and HEAD.
    const commitsUrl = `${TEST_BASE}/xrpc/org.tangled.git.listCommits?repo=${encodeURIComponent(repoDid)}&ref=main`;
    const commitsResp = await fetchWithEnv(new Request(commitsUrl), env);
    expect(commitsResp.status).toBe(200);
    expect(commitsResp.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );
    const commitsEtag = commitsResp.headers.get("ETag");
    expect(commitsEtag).toMatch(/^"[0-9a-f]{64}"$/);
    const commitsText = await commitsResp.text();
    expect(commitsResp.headers.get("Content-Length")).toBe(
      String(TEXT_ENCODER.encode(commitsText).byteLength),
    );
    const commitsJson = JSON.parse(commitsText) as {
      commits: { hash: string; message: string }[];
    };
    expect(commitsJson.commits.map((c) => c.hash)).toEqual([commit2.oidHex, commit1.oidHex]);

    // Edge Cache populated for public Git JSON read; second anonymous GET serves from cache without touching DO/R2
    expect(await caches.default.match(new Request(commitsUrl, { method: "GET" }))).toBeDefined();
    const failOnTouchEnv = {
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
    const cachedCommits = await fetchWithEnv(new Request(commitsUrl), failOnTouchEnv);
    expect(cachedCommits.status).toBe(200);
    expect(await cachedCommits.text()).toBe(commitsText);

    // If-None-Match -> 304 (bypasses cache.match)
    const commits304 = await fetchWithEnv(
      new Request(commitsUrl, { headers: { "If-None-Match": commitsEtag! } }),
      env,
    );
    expect(commits304.status).toBe(304);
    expect(commits304.headers.get("ETag")).toBe(commitsEtag);
    expect(commits304.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );
    expect(commits304.body).toBeNull();

    // If-Match mismatch / weak ETag -> 412 (bypasses cache.match even while cached!)
    for (const badIm of ['"wrong-etag"', `W/${commitsEtag!}`]) {
      const commits412 = await fetchWithEnv(
        new Request(commitsUrl, { headers: { "If-Match": badIm } }),
        env,
      );
      expect(commits412.status).toBe(412);
      expect(commits412.headers.get("ETag")).toBe(commitsEtag);
      expect(commits412.body).toBeNull();
    }

    // HEAD on public Git JSON read preserves headers with empty body
    const commitsHead = await fetchWithEnv(new Request(commitsUrl, { method: "HEAD" }), env);
    expect(commitsHead.status).toBe(200);
    expect(commitsHead.headers.get("Content-Type")).toBe("application/json");
    expect(commitsHead.headers.get("Content-Length")).toBe(
      String(TEXT_ENCODER.encode(commitsText).byteLength),
    );
    expect(commitsHead.headers.get("ETag")).toBe(commitsEtag);
    expect(commitsHead.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );
    expect(commitsHead.body).toBeNull();

    // Also verify getTree returns same strong ETag + Cache-Control + 304
    const treeUrl = `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=main`;
    const treeResp = await fetchWithEnv(new Request(treeUrl), env);
    expect(treeResp.status).toBe(200);
    expect(treeResp.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );
    const treeEtag = treeResp.headers.get("ETag")!;
    expect(treeEtag).toMatch(/^"[0-9a-f]{64}"$/);
    const tree304 = await fetchWithEnv(
      new Request(treeUrl, { headers: { "If-None-Match": treeEtag } }),
      env,
    );
    expect(tree304.status).toBe(304);

    // 2. org.tangled.git.getBlob: no-cache (NOT edge-cached), ETag, 304, If-Match 412, HEAD
    const gitBlobUrl = `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`;
    const blobResp = await fetchWithEnv(new Request(gitBlobUrl), env);
    expect(blobResp.status).toBe(200);
    const expectedBlobBody = "pub fn answer() -> u32 {\n    42\n}\n";
    expect(blobResp.headers.get("Cache-Control")).toBe("no-cache");
    expect(blobResp.headers.get("Content-Length")).toBe(
      String(TEXT_ENCODER.encode(expectedBlobBody).byteLength),
    );
    expect(await blobResp.text()).toBe(expectedBlobBody);
    const blobEtag = blobResp.headers.get("ETag")!;
    expect(blobEtag).toBeTruthy();
    expect(await caches.default.match(new Request(gitBlobUrl, { method: "GET" }))).toBeUndefined();

    const blob304 = await fetchWithEnv(
      new Request(gitBlobUrl, { headers: { "If-None-Match": blobEtag } }),
      env,
    );
    expect(blob304.status).toBe(304);
    expect(blob304.body).toBeNull();

    for (const badIm of ['"mismatch"', `W/${blobEtag}`]) {
      const blob412 = await fetchWithEnv(
        new Request(gitBlobUrl, {
          headers: { "If-Match": badIm, "If-None-Match": blobEtag },
        }),
        env,
      );
      expect(blob412.status).toBe(412);
      expect(blob412.headers.get("ETag")).toBe(blobEtag);
      expect(blob412.headers.get("Cache-Control")).toBe("no-cache");
      expect(blob412.body).toBeNull();
    }

    const blobHead = await fetchWithEnv(new Request(gitBlobUrl, { method: "HEAD" }), env);
    expect(blobHead.status).toBe(200);
    expect(blobHead.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(blobHead.headers.get("Content-Length")).toBe(
      String(TEXT_ENCODER.encode(expectedBlobBody).byteLength),
    );
    expect(blobHead.headers.get("ETag")).toBe(blobEtag);
    expect(blobHead.headers.get("Cache-Control")).toBe("no-cache");
    expect(blobHead.body).toBeNull();

    // 3. RFC 5987 non-ASCII mintLink download + invalid ?token= security headers
    const { repoDid: privDid } = await createRepoAndPush(alice, {
      name: "prusik-mintlink-priv",
      private: true,
      files: { "notes.txt": "private notes\n" },
      message: "private init",
    });

    const mintZhResp = await postSignedXrpc(
      alice,
      "org.tangled.repo.mintLink",
      {
        repo: privDid,
        method: "org.tangled.git.getBlob",
        params: { repo: privDid, ref: "main", path: "notes.txt" },
        download: "使用说明.txt",
      },
      { aud: privDid },
    );
    expect(mintZhResp.status).toBe(200);
    const { url: zhLinkUrl } = (await mintZhResp.json()) as { url: string };

    const zhDownloadResp = await fetchWithEnv(new Request(zhLinkUrl), env);
    expect(zhDownloadResp.status).toBe(200);
    expect(zhDownloadResp.headers.get("Content-Disposition")).toBe(
      "attachment; filename=\"____.txt\"; filename*=UTF-8''%E4%BD%BF%E7%94%A8%E8%AF%B4%E6%98%8E.txt",
    );
    expect(zhDownloadResp.headers.get("Cache-Control")).toBe("no-store");
    expect(zhDownloadResp.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(zhDownloadResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await zhDownloadResp.text()).toBe("private notes\n");
    expect(await caches.default.match(new Request(zhLinkUrl, { method: "GET" }))).toBeUndefined();

    const zhHeadResp = await fetchWithEnv(new Request(zhLinkUrl, { method: "HEAD" }), env);
    expect(zhHeadResp.status).toBe(200);
    expect(zhHeadResp.headers.get("Content-Disposition")).toBe(
      "attachment; filename=\"____.txt\"; filename*=UTF-8''%E4%BD%BF%E7%94%A8%E8%AF%B4%E6%98%8E.txt",
    );
    expect(zhHeadResp.headers.get("Content-Length")).toBe(
      String(TEXT_ENCODER.encode("private notes\n").byteLength),
    );
    expect(zhHeadResp.body).toBeNull();

    // Pure non-ASCII filename falls back to filename="download"
    const mintPureResp = await postSignedXrpc(
      alice,
      "org.tangled.repo.mintLink",
      {
        repo: privDid,
        method: "org.tangled.git.getBlob",
        params: { repo: privDid, ref: "main", path: "notes.txt" },
        download: "秘密",
      },
      { aud: privDid },
    );
    expect(mintPureResp.status).toBe(200);
    const { url: pureLinkUrl } = (await mintPureResp.json()) as { url: string };
    const pureDownloadResp = await fetchWithEnv(new Request(pureLinkUrl), env);
    expect(pureDownloadResp.status).toBe(200);
    expect(pureDownloadResp.headers.get("Content-Disposition")).toBe(
      "attachment; filename=\"download\"; filename*=UTF-8''%E7%A7%98%E5%AF%86",
    );

    // Invalid ?token= MUST always emit security headers across 404, 400, and degraded public 200
    for (const [badTokenUrl, expectedStatus] of [
      [
        `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(privDid)}&ref=main&path=notes.txt&token=bogus`,
        404,
      ],
      [`${TEST_BASE}/xrpc/org.tangled.git.getBlob?token=bogus`, 400],
      [
        `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=main&token=bogus`,
        200,
      ],
    ] as const) {
      const badTokResp = await fetchWithEnv(new Request(badTokenUrl), env);
      expect(badTokResp.status, badTokenUrl).toBe(expectedStatus);
      expect(badTokResp.headers.get("Cache-Control"), badTokenUrl).toBe("no-store");
      expect(badTokResp.headers.get("Referrer-Policy"), badTokenUrl).toBe("no-referrer");
      expect(badTokResp.headers.get("X-Content-Type-Options"), badTokenUrl).toBe("nosniff");
      expect(await caches.default.match(new Request(badTokenUrl, { method: "GET" }))).toBeUndefined();
    }
  });

  it("serves com.atproto.sync.getBlob with 206/416/If-Range/304/412/HEAD, magic-byte-only MIME, no-cache/no-store non-caching, and TOCTOU 404", async () => {
    const { did: repoDid } = await createRepo(alice, { name: "prusik-blobs-cache" });
    const { did: privRepoDid } = await createRepo(alice, {
      name: "prusik-blobs-private",
      private: true,
    });

    const pngBytes = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
      0x52, 0x70, 0x72, 0x75, 0x73, 0x69, 0x6b,
    ]);
    const uploadTok = await alice.mintJwt(repoDid, "com.atproto.repo.uploadBlob");
    const uploadResp = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.repo.uploadBlob`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${uploadTok}`,
        "Content-Type": "image/png",
      },
      body: pngBytes,
    });
    expect(uploadResp.status).toBe(200);
    const uploaded = (await uploadResp.json()) as {
      blob: { $type: string; ref: { $link: string }; mimeType: string; size: number };
    };
    const blobCid = uploaded.blob.ref.$link;
    expect(uploaded.blob.mimeType).toBe("image/png");
    expect(uploaded.blob.size).toBe(pngBytes.byteLength);

    // Upload a JS-looking text blob and spoof its DB mime_type to "text/javascript"
    const jsBytes = TEXT_ENCODER.encode("console.log('spoofed');");
    const jsUploadTok = await alice.mintJwt(repoDid, "com.atproto.repo.uploadBlob");
    const jsUploadResp = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.repo.uploadBlob`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jsUploadTok}`,
        "Content-Type": "text/plain",
      },
      body: jsBytes,
    });
    expect(jsUploadResp.status).toBe(200);
    const jsCid = ((await jsUploadResp.json()) as { blob: { ref: { $link: string } } }).blob.ref
      .$link;
    const repoStub = env.REPO_DO.getByName(repoDid);
    await runInDurableObject(repoStub, (_instance, state) => {
      state.storage.sql.exec(
        "UPDATE blobs SET mime_type = 'text/javascript' WHERE cid IN (?, ?)",
        blobCid,
        jsCid,
      );
    });

    // 1. Magic-byte-only MIME: spoofed DB mime_type is ignored on both JS (octet-stream) and PNG (image/png)
    const jsUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(jsCid)}`;
    const jsResp = await fetchWithEnv(new Request(jsUrl), env);
    expect(jsResp.status).toBe(200);
    expect(jsResp.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(jsResp.headers.get("Cache-Control")).toBe("no-cache");
    expect(jsResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(jsResp.headers.get("Content-Security-Policy")).toContain("sandbox");
    expect(new Uint8Array(await jsResp.arrayBuffer())).toEqual(jsBytes);
    expect(await caches.default.match(new Request(jsUrl, { method: "GET" }))).toBeUndefined();

    // 2. Public PNG sync.getBlob: no-cache (NOT edge-cached), strong ETag, Accept-Ranges: bytes
    const syncBlobUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(blobCid)}`;
    const firstResp = await fetchWithEnv(new Request(syncBlobUrl), env);
    expect(firstResp.status).toBe(200);
    expect(firstResp.headers.get("Content-Type")).toBe("image/png");
    expect(firstResp.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));
    expect(firstResp.headers.get("Accept-Ranges")).toBe("bytes");
    expect(firstResp.headers.get("Cache-Control")).toBe("no-cache");
    const pngEtag = firstResp.headers.get("ETag")!;
    expect(pngEtag).toMatch(/^"[0-9a-f]{64}"$/);
    expect(new Uint8Array(await firstResp.arrayBuffer())).toEqual(pngBytes);
    expect(await caches.default.match(new Request(syncBlobUrl, { method: "GET" }))).toBeUndefined();

    // 3. 206 Partial Content (explicit & suffix), 416 Range Not Satisfiable, If-Range, 304, 412
    const rangeResp = await fetchWithEnv(
      new Request(syncBlobUrl, { headers: { Range: "bytes=0-7" } }),
      env,
    );
    expect(rangeResp.status).toBe(206);
    expect(rangeResp.headers.get("Content-Length")).toBe("8");
    expect(rangeResp.headers.get("Content-Range")).toBe(`bytes 0-7/${pngBytes.byteLength}`);
    expect(rangeResp.headers.get("Accept-Ranges")).toBe("bytes");
    expect(new Uint8Array(await rangeResp.arrayBuffer())).toEqual(pngBytes.subarray(0, 8));

    const suffixResp = await fetchWithEnv(
      new Request(syncBlobUrl, { headers: { Range: "bytes=-6" } }),
      env,
    );
    expect(suffixResp.status).toBe(206);
    expect(new Uint8Array(await suffixResp.arrayBuffer())).toEqual(pngBytes.subarray(-6));

    const unsatResp = await fetchWithEnv(
      new Request(syncBlobUrl, { headers: { Range: "bytes=999-1000" } }),
      env,
    );
    expect(unsatResp.status).toBe(416);
    expect(unsatResp.headers.get("Content-Range")).toBe(`bytes */${pngBytes.byteLength}`);
    expect(unsatResp.headers.get("Accept-Ranges")).toBe("bytes");
    expect(unsatResp.body).toBeNull();

    const ifRangeMatch = await fetchWithEnv(
      new Request(syncBlobUrl, {
        headers: { Range: "bytes=0-3", "If-Range": pngEtag },
      }),
      env,
    );
    expect(ifRangeMatch.status).toBe(206);
    expect(new Uint8Array(await ifRangeMatch.arrayBuffer())).toEqual(pngBytes.subarray(0, 4));

    for (const badIfRange of ['"stale-etag"', `W/${pngEtag}`]) {
      const ifRangeFallback = await fetchWithEnv(
        new Request(syncBlobUrl, {
          headers: { Range: "bytes=0-3", "If-Range": badIfRange },
        }),
        env,
      );
      expect(ifRangeFallback.status).toBe(200);
      expect(ifRangeFallback.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));
      expect(new Uint8Array(await ifRangeFallback.arrayBuffer())).toEqual(pngBytes);
    }

    const blob304 = await fetchWithEnv(
      new Request(syncBlobUrl, { headers: { "If-None-Match": pngEtag } }),
      env,
    );
    expect(blob304.status).toBe(304);
    expect(blob304.headers.get("ETag")).toBe(pngEtag);
    expect(blob304.headers.get("Cache-Control")).toBe("no-cache");
    expect(blob304.body).toBeNull();

    const blob412 = await fetchWithEnv(
      new Request(syncBlobUrl, { headers: { "If-Match": '"wrong-etag"' } }),
      env,
    );
    expect(blob412.status).toBe(412);
    expect(blob412.headers.get("ETag")).toBe(pngEtag);
    expect(blob412.headers.get("Cache-Control")).toBe("no-cache");
    expect(blob412.body).toBeNull();

    // 4. HEAD (full & ranged) preserves headers with empty body and NEVER fetches full R2 body
    let fullR2GetCalls = 0;
    const headSpyObjects = {
      head: (key: string) => env.OBJECTS.head(key),
      get: (key: string, options?: R2GetOptions) => {
        if (!options?.range) {
          fullR2GetCalls++;
        }
        return env.OBJECTS.get(key, options);
      },
      put: env.OBJECTS.put.bind(env.OBJECTS),
      delete: env.OBJECTS.delete.bind(env.OBJECTS),
      list: env.OBJECTS.list.bind(env.OBJECTS),
    } as unknown as R2Bucket;

    const headFull = await fetchWithEnv(new Request(syncBlobUrl, { method: "HEAD" }), {
      ...env,
      OBJECTS: headSpyObjects,
    });
    expect(headFull.status).toBe(200);
    expect(headFull.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));
    expect(headFull.headers.get("Content-Type")).toBe("image/png");
    expect(headFull.headers.get("Accept-Ranges")).toBe("bytes");
    expect(headFull.headers.get("ETag")).toBe(pngEtag);
    expect(headFull.headers.get("Cache-Control")).toBe("no-cache");
    expect(headFull.body).toBeNull();

    const headRange = await fetchWithEnv(
      new Request(syncBlobUrl, { method: "HEAD", headers: { Range: "bytes=0-7" } }),
      { ...env, OBJECTS: headSpyObjects },
    );
    expect(headRange.status).toBe(206);
    expect(headRange.headers.get("Content-Length")).toBe("8");
    expect(headRange.headers.get("Content-Range")).toBe(`bytes 0-7/${pngBytes.byteLength}`);
    expect(headRange.body).toBeNull();
    expect(fullR2GetCalls).toBe(0);

    // 5. Private repo sync.getBlob returns Cache-Control: no-store and is never edge-cached
    const privUploadTok = await alice.mintJwt(privRepoDid, "com.atproto.repo.uploadBlob");
    const privUploadResp = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.repo.uploadBlob`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${privUploadTok}`,
        "Content-Type": "image/png",
      },
      body: pngBytes,
    });
    expect(privUploadResp.status).toBe(200);
    const privCid = ((await privUploadResp.json()) as { blob: { ref: { $link: string } } }).blob.ref
      .$link;
    const privBlobUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(privRepoDid)}&cid=${encodeURIComponent(privCid)}`;
    const privGetTok = await alice.mintJwt(privRepoDid, "com.atproto.sync.getBlob");
    const privBlobResp = await fetchWithEnv(
      new Request(privBlobUrl, { headers: { Authorization: `Bearer ${privGetTok}` } }),
      env,
    );
    expect(privBlobResp.status).toBe(200);
    expect(privBlobResp.headers.get("Content-Type")).toBe("image/png");
    expect(privBlobResp.headers.get("Cache-Control")).toBe("no-store");
    expect(await caches.default.match(new Request(privBlobUrl, { method: "GET" }))).toBeUndefined();

    // 6. Missing R2 deferred object (TOCTOU between head/sniff and deferred get):
    //    anonymous returns 404 (not cached), authenticated includes Cache-Control: no-store
    const missingBytes = TEXT_ENCODER.encode("vanishing blob");
    const uploadTok2 = await alice.mintJwt(repoDid, "com.atproto.repo.uploadBlob");
    const uploadResp2 = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.repo.uploadBlob`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${uploadTok2}`,
        "Content-Type": "text/plain",
      },
      body: missingBytes,
    });
    expect(uploadResp2.status).toBe(200);
    const missingCid = (
      (await uploadResp2.json()) as { blob: { ref: { $link: string } } }
    ).blob.ref.$link;

    const missingUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(missingCid)}`;
    const toctouObjects = {
      head: (key: string) => env.OBJECTS.head(key),
      get: async (key: string, options?: R2GetOptions) => {
        // Allow the bounded sniff read during resolve_blob_download, then vanish on deferred stream get.
        if (options?.range) {
          return env.OBJECTS.get(key, options);
        }
        return null;
      },
      put: env.OBJECTS.put.bind(env.OBJECTS),
      delete: env.OBJECTS.delete.bind(env.OBJECTS),
      list: env.OBJECTS.list.bind(env.OBJECTS),
    } as unknown as R2Bucket;

    const anonMissing = await fetchWithEnv(new Request(missingUrl), {
      ...env,
      OBJECTS: toctouObjects,
    });
    expect(anonMissing.status).toBe(404);
    expect(((await anonMissing.json()) as { error: string }).error).toBe("NotFound");
    expect(anonMissing.headers.get("Cache-Control")).toBeNull();
    expect(await caches.default.match(new Request(missingUrl, { method: "GET" }))).toBeUndefined();

    const getTok = await alice.mintJwt(repoDid, "com.atproto.sync.getBlob");
    const authMissing = await fetchWithEnv(
      new Request(missingUrl, { headers: { Authorization: `Bearer ${getTok}` } }),
      { ...env, OBJECTS: toctouObjects },
    );
    expect(authMissing.status).toBe(404);
    expect(authMissing.headers.get("Cache-Control")).toBe("no-store");
  });

  it("enforces ATProto record create and 409 InvalidSwap CAS across RepoDO RPC and WASM", async () => {
    const { did: repoDid } = await createRepo(alice, { name: "prusik-social" });

    const ticketResp = await postSignedXrpc(
      bob,
      "com.atproto.repo.createRecord",
      {
        repo: repoDid,
        collection: "org.tangled.track.ticket",
        record: {
          $type: "org.tangled.track.ticket",
          title: "Improve answer()",
          state: "open",
        },
      },
      { aud: repoDid },
    );
    expect(ticketResp.status).toBe(200);
    const ticket = (await ticketResp.json()) as { uri: string; cid: string };
    const ticketRkey = ticket.uri.split("/").pop()!;

    // Stale swapRecord returns 409 InvalidSwap with authoritative current cid from RepoDO
    const stalePutResp = await postSignedXrpc(
      bob,
      "com.atproto.repo.putRecord",
      {
        repo: repoDid,
        collection: "org.tangled.track.ticket",
        rkey: ticketRkey,
        swapRecord: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        record: {
          $type: "org.tangled.track.ticket",
          title: "Stale edit",
          state: "open",
        },
      },
      { aud: repoDid },
    );
    expect(stalePutResp.status).toBe(409);
    const staleErr = (await stalePutResp.json()) as { error: string; cid?: string };
    expect(staleErr.error).toBe("InvalidSwap");
    expect(staleErr.cid).toBe(ticket.cid);
  });

  it("exports CAR v1 repositories/proofs and enforces branch/repo deletion with permanent tombstone", async () => {
    const initial = await createRepoAndPush(alice, {
      name: "prusik-lifecycle",
      files: { "README.md": "lifecycle test\n" },
      message: "init",
    });
    const repoDid = initial.repoDid;

    const devResp = await pushPack(alice, repoDid, {
      pack: initial.pack,
      ref: "refs/heads/dev",
      newOid: initial.commit.oidHex,
    });
    expect(devResp.status).toBe(200);

    const ticket1Resp = await postSignedXrpc(
      bob,
      "com.atproto.repo.createRecord",
      {
        repo: repoDid,
        collection: "org.tangled.track.ticket",
        record: { $type: "org.tangled.track.ticket", title: "Ticket 1", state: "open" },
      },
      { aud: repoDid },
    );
    expect(ticket1Resp.status).toBe(200);
    const ticket1 = (await ticket1Resp.json()) as { uri: string };
    const ticketRkey = ticket1.uri.split("/").pop()!;

    const ticket2Resp = await postSignedXrpc(
      bob,
      "com.atproto.repo.createRecord",
      {
        repo: repoDid,
        collection: "org.tangled.track.ticket",
        record: { $type: "org.tangled.track.ticket", title: "Ticket 2", state: "open" },
      },
      { aud: repoDid },
    );
    expect(ticket2Resp.status).toBe(200);

    // sync.getRepo & sync.getRecord CAR v1 export
    const carRepoResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/com.atproto.sync.getRepo?did=${encodeURIComponent(repoDid)}`,
    );
    expect(carRepoResp.status).toBe(200);
    expect(carRepoResp.headers.get("Content-Type")).toBe("application/vnd.ipld.car");
    const fullCar = inspectCarV1(new Uint8Array(await carRepoResp.arrayBuffer()));
    expect(fullCar.version).toBe(1);
    expect(fullCar.rootCount).toBe(1);
    expect(fullCar.blockCount).toBeGreaterThanOrEqual(4);

    const carRecordResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/com.atproto.sync.getRecord?did=${encodeURIComponent(repoDid)}&collection=org.tangled.track.ticket&rkey=${encodeURIComponent(ticketRkey)}`,
    );
    expect(carRecordResp.status).toBe(200);
    const proofCar = inspectCarV1(new Uint8Array(await carRecordResp.arrayBuffer()));
    expect(proofCar.version).toBe(1);
    expect(proofCar.rootCount).toBe(1);
    expect(proofCar.blockCount).toBeLessThan(fullCar.blockCount);

    // setDefaultBranch -> deleteBranch -> deleteRepo + tombstone
    const setDefResp = await postSignedXrpc(
      alice,
      "org.tangled.git.setDefaultBranch",
      { repo: repoDid, branch: "dev" },
      { aud: repoDid },
    );
    expect(setDefResp.status).toBe(200);

    const delBranchResp = await postSignedXrpc(
      alice,
      "org.tangled.git.deleteBranch",
      { repo: repoDid, branch: "main" },
      { aud: repoDid },
    );
    expect(delBranchResp.status).toBe(200);

    const delRepoResp = await postSignedXrpc(
      alice,
      "org.tangled.repo.deleteRepo",
      { repo: repoDid },
      { aud: repoDid },
    );
    expect(delRepoResp.status).toBe(200);

    // Deleted tombstone persists and prevents DID reuse
    const statusResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/com.atproto.sync.getRepoStatus?did=${encodeURIComponent(repoDid)}`,
    );
    expect(statusResp.status).toBe(200);
    expect(await statusResp.json()).toEqual({
      did: repoDid,
      active: false,
      status: "deleted",
    });

    const reuseResp = await postSignedXrpc(alice, "org.tangled.repo.createRepo", {
      name: "reused",
      did: repoDid,
    });
    expect(reuseResp.status).toBe(409);
  });

  it("supports SHA-1 Git repositories end-to-end (push + v2 fetch + getBlob)", async () => {
    const sha1Env: Env = {
      ...env,
      PRUSIK_OBJECT_FORMAT: "sha1",
    };

    const { repoDid, commit } = await createRepoAndPush(alice, {
      name: "legacy-sha1",
      format: "sha1",
      files: { "hello.txt": "hello sha1\n" },
      message: "sha1 init",
      env: sha1Env,
    });

    const fetchResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
        method: "POST",
        headers: {
          "Git-Protocol": "version=2",
          "Content-Type": "application/x-git-upload-pack-request",
        },
        body: buildV2FetchBody({ wants: [commit.oidHex] }),
      }),
      sha1Env,
    );
    expect(fetchResp.status).toBe(200);
    const fetchedPack = readPackHeader(
      extractPackFromV2Fetch(new Uint8Array(await fetchResp.arrayBuffer())),
    );
    expect(fetchedPack).toEqual({ magic: "PACK", version: 2, count: 3 });

    const blobResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=hello.txt`,
      ),
      sha1Env,
    );
    expect(blobResp.status).toBe(200);
    expect(await blobResp.text()).toBe("hello sha1\n");
  });

  it("returns fileCount and hex color from listLanguages and serves immutable Edge-cached responses for exact commit OIDs while keeping mutable branch caching", async () => {
    const pushed = await createRepoAndPush(alice, {
      name: "prusik-langs-and-immutable",
      files: {
        "main.rs": "fn main() {\n    println!(\"hello\");\n}\n",
        "lib.rs": "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        "index.ts": "export const greeting: string = \"hello\";\n",
      },
      timestampSecs: 1_700_020_000,
      message: "Add Rust and TypeScript files",
    });
    const repoDid = pushed.repoDid;
    const commitOid = pushed.commit.oidHex;

    // 1. org.tangled.git.listLanguages with mutable branch ref returns fileCount + hex color
    //    and mutable Cache-Control (public, max-age=15, stale-while-revalidate=60)
    const mutableLangsUrl = `${TEST_BASE}/xrpc/org.tangled.git.listLanguages?repo=${encodeURIComponent(repoDid)}&ref=main`;
    const mutableLangsResp = await fetchWithEnv(new Request(mutableLangsUrl), env);
    expect(mutableLangsResp.status).toBe(200);
    expect(mutableLangsResp.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );
    const langsJson = (await mutableLangsResp.json()) as {
      ref: string;
      languages: {
        name: string;
        size: number;
        percentage: number;
        fileCount?: number;
        color?: string;
      }[];
      totalSize?: number;
      totalFiles?: number;
    };
    expect(langsJson.ref).toBe("main");
    expect(langsJson.totalFiles).toBe(3);
    expect(langsJson.totalSize).toBeGreaterThan(0);

    const rustLang = langsJson.languages.find((l) => l.name === "Rust");
    const tsLang = langsJson.languages.find((l) => l.name === "TypeScript");
    expect(rustLang).toBeDefined();
    expect(rustLang!.fileCount).toBe(2);
    expect(rustLang!.color).toMatch(/^#[0-9a-fA-F]{6}$/);
    expect(tsLang).toBeDefined();
    expect(tsLang!.fileCount).toBe(1);
    expect(tsLang!.color).toMatch(/^#[0-9a-fA-F]{6}$/);

    // 2. Public XRPC Git reads addressed by exact commit OID return immutable Cache-Control
    //    and serve subsequent anonymous GETs from Cloudflare Edge Cache without touching DO/R2,
    //    while mutable branch refs keep short stale-while-revalidate caching.
    const failOnTouchEnv = {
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

    const mutableTreeUrl = `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=main`;
    const mutableTreeResp = await fetchWithEnv(new Request(mutableTreeUrl), env);
    expect(mutableTreeResp.status).toBe(200);
    expect(mutableTreeResp.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );

    const immutableEndpoints = [
      `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=${commitOid}`,
      `${TEST_BASE}/xrpc/org.tangled.git.listCommits?repo=${encodeURIComponent(repoDid)}&ref=${commitOid}`,
      `${TEST_BASE}/xrpc/org.tangled.git.listLanguages?repo=${encodeURIComponent(repoDid)}&ref=${commitOid}`,
    ];
    for (const immutableUrl of immutableEndpoints) {
      const firstResp = await fetchWithEnv(new Request(immutableUrl), env);
      expect(firstResp.status, immutableUrl).toBe(200);
      expect(firstResp.headers.get("Cache-Control"), immutableUrl).toBe(
        "public, max-age=31536000, immutable",
      );
      const firstBody = await firstResp.text();

      expect(
        await caches.default.match(new Request(immutableUrl, { method: "GET" })),
        immutableUrl,
      ).toBeDefined();

      const cachedResp = await fetchWithEnv(new Request(immutableUrl), failOnTouchEnv);
      expect(cachedResp.status, immutableUrl).toBe(200);
      expect(cachedResp.headers.get("Cache-Control"), immutableUrl).toBe(
        "public, max-age=31536000, immutable",
      );
      expect(await cachedResp.text(), immutableUrl).toBe(firstBody);
    }
  });

  it("delivers Knot -> Spindle org.tangled.event.notifyEvent on git-receive-pack, echoes ci.message on sideband channel 2, and replays 503 retries via handleNotifyQueue", async () => {
    const spindleDid = "did:web:spindle.example.test";
    const spindleOrigin = "https://spindle.example.test";
    const spindleDidDoc = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: spindleDid,
      verificationMethod: [
        {
          id: `${spindleDid}#atproto`,
          type: "Multikey",
          controller: spindleDid,
          publicKeyMultibase: alice.multikey,
        },
      ],
      service: [
        {
          id: "#tangled_spindle",
          type: "TangledSpindle",
          serviceEndpoint: spindleOrigin,
        },
      ],
    };

    const enqueued: SpaceNotifyQueueMessage[] = [];
    const fakeQueue = {
      async send(msg: SpaceNotifyQueueMessage) {
        enqueued.push(msg);
      },
    } as unknown as Queue<SpaceNotifyQueueMessage>;

    let spindleMode: "200" | "503" = "200";
    const capturedEvents: { url: string; auth: string | null; body: Record<string, unknown> }[] = [];

    vi.restoreAllMocks();
    installMockPlc([alice, bob], {
      extraDidDocs: { [spindleDid]: spindleDidDoc },
      interceptors: [
        async (url, init) => {
          if (url.origin !== spindleOrigin || url.pathname !== "/xrpc/org.tangled.event.notifyEvent") {
            return null;
          }
          const auth = getHeaderValue(init, "Authorization");
          const body = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          capturedEvents.push({ url: url.toString(), auth, body });
          if (spindleMode === "503") {
            return new Response("spindle temporarily unavailable", { status: 503 });
          }
          return Response.json({
            ci: {
              pipelines: ["build", "test"],
              message: "queued 2 pipelines\nhttps://spindle.example.test/runs/1",
            },
          });
        },
      ],
    });

    const queueEnv: Env = {
      ...env,
      NOTIFY_QUEUE: fakeQueue,
    };

    const { did: repoDid } = await createRepo(
      alice,
      { name: "spindle-e2e", spindle: spindleDid },
      { env: queueEnv },
    );

    const parseReceivePackSideband = (
      wire: Uint8Array,
    ): { dataText: string; progressLines: string[] } => {
      const dataChunks: Uint8Array[] = [];
      const progressLines: string[] = [];
      let pos = 0;
      let sawFlush = false;
      while (pos + 4 <= wire.byteLength) {
        const lenHex = TEXT_DECODER.decode(wire.subarray(pos, pos + 4));
        const len = Number.parseInt(lenHex, 16);
        if (len === 0) {
          sawFlush = true;
          pos += 4;
          break;
        }
        expect(len).toBeGreaterThan(5);
        const payload = wire.subarray(pos + 4, pos + len);
        const channel = payload[0];
        const chunk = payload.subarray(1);
        if (channel === 0x01) {
          dataChunks.push(chunk);
        } else if (channel === 0x02) {
          progressLines.push(TEXT_DECODER.decode(chunk));
        } else {
          throw new Error(`unexpected sideband channel ${String(channel)}`);
        }
        pos += len;
      }
      expect(sawFlush).toBe(true);
      expect(pos).toBe(wire.byteLength);
      return {
        dataText: TEXT_DECODER.decode(concatBytes(...dataChunks)),
        progressLines,
      };
    };

    const pushSideband = async (
      oldOid: string,
      newOid: string,
      ref: string,
      pack: Uint8Array,
    ): Promise<{ dataText: string; progressLines: string[] }> => {
      const body = concatBytes(
        pktLine(`${oldOid} ${newOid} ${ref}\0report-status side-band-64k\n`),
        PKT_FLUSH,
        pack,
      );
      const tok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
      const resp = await fetchWithEnv(
        new Request(`${TEST_BASE}/${repoDid}/git-receive-pack`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${tok}`,
            "Content-Type": "application/x-git-receive-pack-request",
          },
          body,
        }),
        queueEnv,
      );
      expect(resp.status).toBe(200);
      return parseReceivePackSideband(new Uint8Array(await resp.arrayBuffer()));
    };

    // 1. Successful push delivers org.tangled.event.notifyEvent + Knot Service JWT
    //    and echoes Spindle ci.message lines on sideband channel 2.
    const commit1 = await buildSimpleCommitPack({
      files: { "README.md": "hello spindle\n" },
      timestampSecs: 1_700_030_000,
      message: "Initial spindle commit",
    });
    const push1 = await pushSideband(
      nullOidHex("sha256"),
      commit1.commit.oidHex,
      "refs/heads/main",
      commit1.pack,
    );
    expect(push1.dataText).toContain("unpack ok");
    expect(push1.dataText).toContain("ok refs/heads/main");
    expect(push1.progressLines).toEqual([
      "queued 2 pipelines\n",
      "https://spindle.example.test/runs/1\n",
    ]);

    expect(capturedEvents).toHaveLength(1);
    const firstCall = capturedEvents[0]!;
    expect(firstCall.url).toBe(`${spindleOrigin}/xrpc/org.tangled.event.notifyEvent`);
    expect(firstCall.auth).toMatch(/^Bearer /);
    const firstClaims = decodeJwtClaims(firstCall.auth!.slice("Bearer ".length));
    expect(firstClaims.iss).toBe(TEST_KNOT_DID);
    expect(firstClaims.aud).toBe(spindleDid);
    expect(firstClaims.lxm).toBe("org.tangled.event.notifyEvent");
    expect((firstClaims.exp as number) - (firstClaims.iat as number)).toBe(60);
    expect(typeof firstClaims.jti).toBe("string");
    expect(firstCall.body).toEqual({
      repo: repoDid,
      event: {
        $type: "org.tangled.event.push",
        repo: repoDid,
        ref: "refs/heads/main",
        oldSha: nullOidHex("sha256"),
        newSha: commit1.commit.oidHex,
        actor: alice.did,
      },
    });
    expect(enqueued).toHaveLength(0);

    // 2. Transient 503 from Spindle does not fail push and enqueues a NOTIFY_QUEUE job
    //    that succeeds when replayed through handleNotifyQueue with a fresh Service JWT.
    spindleMode = "503";
    const commit2 = await buildSimpleCommitPack({
      files: { "README.md": "hello spindle v2\n" },
      parentsHex: [commit1.commit.oidHex],
      timestampSecs: 1_700_030_100,
      message: "Second spindle commit",
    });
    const push2 = await pushSideband(
      commit1.commit.oidHex,
      commit2.commit.oidHex,
      "refs/heads/main",
      commit2.pack,
    );
    expect(push2.dataText).toContain("unpack ok");
    expect(push2.dataText).toContain("ok refs/heads/main");
    expect(push2.progressLines).toEqual([]);

    expect(enqueued).toHaveLength(1);
    const queuedMsg = enqueued[0]!;
    expect(queuedMsg.kind).toBe("space_notify");
    expect(queuedMsg.audience).toBe(spindleDid);
    expect(queuedMsg.url).toBe(`${spindleOrigin}/xrpc/org.tangled.event.notifyEvent`);
    expect(queuedMsg.lxm).toBe("org.tangled.event.notifyEvent");
    expect(queuedMsg.repo_did).toBe(repoDid);
    expect(queuedMsg.rev).toBeUndefined();
    const expectedRetryPayload = {
      repo: repoDid,
      event: {
        $type: "org.tangled.event.push",
        repo: repoDid,
        ref: "refs/heads/main",
        oldSha: commit1.commit.oidHex,
        newSha: commit2.commit.oidHex,
        actor: alice.did,
      },
    };
    expect(JSON.parse(queuedMsg.body)).toEqual(expectedRetryPayload);

    // Replay queued message through handleNotifyQueue after Spindle recovers.
    const seenJtis = new Set<string>([
      firstClaims.jti as string,
      decodeJwtClaims(capturedEvents[1]!.auth!.slice("Bearer ".length)).jti as string,
    ]);
    capturedEvents.length = 0;
    spindleMode = "200";

    const actions: string[] = [];
    const batch: MessageBatch<SpaceNotifyQueueMessage> = {
      queue: "prusik-notify-retries",
      metadata: { metrics: { backlogCount: 0, backlogBytes: 0 } },
      messages: [
        {
          id: "spindle-retry-1",
          timestamp: new Date(),
          body: queuedMsg,
          attempts: 1,
          ack: () => actions.push("ack:spindle-retry-1"),
          retry: (opts) => actions.push(`retry:spindle-retry-1:${opts?.delaySeconds ?? 0}`),
        },
      ],
      ackAll: () => {},
      retryAll: () => {},
    };
    const qCtx = createExecutionContext();
    await handleNotifyQueue(batch, queueEnv, qCtx);
    await waitOnExecutionContext(qCtx);

    expect(actions).toEqual(["ack:spindle-retry-1"]);
    expect(capturedEvents).toHaveLength(1);
    const replayed = capturedEvents[0]!;
    expect(replayed.url).toBe(`${spindleOrigin}/xrpc/org.tangled.event.notifyEvent`);
    expect(replayed.auth).toMatch(/^Bearer /);
    const replayClaims = decodeJwtClaims(replayed.auth!.slice("Bearer ".length));
    expect(replayClaims.iss).toBe(TEST_KNOT_DID);
    expect(replayClaims.aud).toBe(spindleDid);
    expect(replayClaims.lxm).toBe("org.tangled.event.notifyEvent");
    expect((replayClaims.exp as number) - (replayClaims.iat as number)).toBe(60);
    expect(seenJtis.has(replayClaims.jti as string)).toBe(false);
    expect(replayed.body).toEqual(expectedRetryPayload);
  });
});
