import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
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
  makeNotifyQueueHarness,
  nullOidHex,
  parseReceivePackSideband,
  pktLine,
  postSignedXrpc,
  pushPack,
  pushSimpleCommit,
  readPackHeader,
  requestBodyToText,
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
    expect(((await healthResp.json()) as { version: string }).version).toMatch(/^prusik /);

    const descResp = await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.knot.describeKnot`);
    expect(descResp.status).toBe(200);
    const desc = (await descResp.json()) as {
      did: string;
      capabilities: string[];
      contact: { email: string };
    };
    expect(desc.did).toBe(TEST_KNOT_DID);
    expect(desc.capabilities).toContain("tangled1.0");
    expect(desc.capabilities).toContain("knot-private-repos");
    expect(desc.capabilities).not.toContain("knot-foster");
    expect(desc.contact.email).toBe("admin@knot.test.local");

    const fosterDescResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/org.tangled.knot.describeKnot`),
      { ...env, PRUSIK_ADMIN_SECRET: "test-foster-secret" },
    );
    expect(fosterDescResp.status).toBe(200);
    const fosterDesc = (await fosterDescResp.json()) as { capabilities: string[] };
    expect(fosterDesc.capabilities).toEqual([...desc.capabilities, "knot-foster"]);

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
    const { pack: thinPack } = await buildPackfile("sha256", [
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

    const fullFetchResp = await v2Fetch({ wants: [commit2.oidHex] });
    expect(fullFetchResp.status).toBe(200);
    expect(
      readPackHeader(extractPackFromV2Fetch(new Uint8Array(await fullFetchResp.arrayBuffer()))),
    ).toEqual({ magic: "PACK", version: 2, count: 7 });

    const blobNoneResp = await v2Fetch({ wants: [commit2.oidHex], filter: "blob:none" });
    expect(blobNoneResp.status).toBe(200);
    expect(
      readPackHeader(extractPackFromV2Fetch(new Uint8Array(await blobNoneResp.arrayBuffer()))).count,
    ).toBe(4);

    const treeZeroResp = await v2Fetch({ wants: [commit2.oidHex], filter: "tree:0" });
    expect(treeZeroResp.status).toBe(200);
    expect(
      readPackHeader(extractPackFromV2Fetch(new Uint8Array(await treeZeroResp.arrayBuffer()))).count,
    ).toBe(2);
  });

  it("serves public Git JSON reads via Edge Cache with 304/412 bypass and HEAD, and keeps getBlob + ?token= out of Edge Cache", async () => {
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

    // 1. Public Git JSON read populates Edge Cache; repeat GET skips DO/R2
    const commitsUrl = `${TEST_BASE}/xrpc/org.tangled.git.listCommits?repo=${encodeURIComponent(repoDid)}&ref=main`;
    const commitsResp = await fetchWithEnv(new Request(commitsUrl), env);
    expect(commitsResp.status).toBe(200);
    expect(commitsResp.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );
    const commitsEtag = commitsResp.headers.get("ETag")!;
    expect(commitsEtag).toMatch(/^"[0-9a-f]{64}"$/);
    const commitsText = await commitsResp.text();
    const commitsJson = JSON.parse(commitsText) as { commits: { hash: string }[] };
    expect(commitsJson.commits.map((c) => c.hash)).toEqual([commit2.oidHex, commit1.oidHex]);

    expect(await caches.default.match(new Request(commitsUrl, { method: "GET" }))).toBeDefined();
    const cachedCommits = await fetchWithEnv(new Request(commitsUrl), failOnTouchEnv());
    expect(cachedCommits.status).toBe(200);
    expect(await cachedCommits.text()).toBe(commitsText);

    // If-None-Match 304 and If-Match 412 bypass Edge Cache even while cached
    const commits304 = await fetchWithEnv(
      new Request(commitsUrl, { headers: { "If-None-Match": commitsEtag } }),
      env,
    );
    expect(commits304.status).toBe(304);
    expect(commits304.body).toBeNull();

    const commits412 = await fetchWithEnv(
      new Request(commitsUrl, { headers: { "If-Match": '"wrong-etag"' } }),
      env,
    );
    expect(commits412.status).toBe(412);
    expect(commits412.body).toBeNull();

    // HEAD preserves headers with empty body
    const commitsHead = await fetchWithEnv(new Request(commitsUrl, { method: "HEAD" }), env);
    expect(commitsHead.status).toBe(200);
    expect(commitsHead.headers.get("Content-Length")).toBe(
      String(TEXT_ENCODER.encode(commitsText).byteLength),
    );
    expect(commitsHead.headers.get("ETag")).toBe(commitsEtag);
    expect(commitsHead.body).toBeNull();

    // 2. org.tangled.git.getBlob: no-cache (excluded from Edge Cache), HEAD empty body
    const gitBlobUrl = `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`;
    const blobResp = await fetchWithEnv(new Request(gitBlobUrl), env);
    expect(blobResp.status).toBe(200);
    const expectedBlobBody = "pub fn answer() -> u32 {\n    42\n}\n";
    expect(blobResp.headers.get("Cache-Control")).toBe("no-cache");
    expect(await blobResp.text()).toBe(expectedBlobBody);
    expect(await caches.default.match(new Request(gitBlobUrl, { method: "GET" }))).toBeUndefined();

    const blobHead = await fetchWithEnv(new Request(gitBlobUrl, { method: "HEAD" }), env);
    expect(blobHead.status).toBe(200);
    expect(blobHead.headers.get("Content-Length")).toBe(
      String(TEXT_ENCODER.encode(expectedBlobBody).byteLength),
    );
    expect(blobHead.body).toBeNull();

    // 3. Query ?token= responses are never stored in Edge Cache
    const badTokenUrl = `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=main&token=bogus`;
    const badTokResp = await fetchWithEnv(new Request(badTokenUrl), env);
    expect(badTokResp.status).toBe(200);
    expect(badTokResp.headers.get("Cache-Control")).toBe("no-store");
    expect(badTokResp.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(await caches.default.match(new Request(badTokenUrl, { method: "GET" }))).toBeUndefined();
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

    // 1. Public deferred R2 stream: image/png, no-cache (excluded from Edge Cache), 206 Range
    const firstResp = await fetchWithEnv(new Request(syncBlobUrl), env);
    expect(firstResp.status).toBe(200);
    expect(firstResp.headers.get("Content-Type")).toBe("image/png");
    expect(firstResp.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));
    expect(firstResp.headers.get("Cache-Control")).toBe("no-cache");
    expect(new Uint8Array(await firstResp.arrayBuffer())).toEqual(pngBytes);
    expect(await caches.default.match(new Request(syncBlobUrl, { method: "GET" }))).toBeUndefined();

    const rangeResp = await fetchWithEnv(
      new Request(syncBlobUrl, { headers: { Range: "bytes=0-7" } }),
      env,
    );
    expect(rangeResp.status).toBe(206);
    expect(rangeResp.headers.get("Content-Range")).toBe(`bytes 0-7/${pngBytes.byteLength}`);
    expect(new Uint8Array(await rangeResp.arrayBuffer())).toEqual(pngBytes.subarray(0, 8));

    // 2. HEAD (full & ranged) returns headers with empty body and ZERO full R2 GETs
    let fullR2GetCalls = 0;
    const headSpyEnv: Env = {
      ...env,
      OBJECTS: wrapR2Bucket(env.OBJECTS, {
        get: (key: string, options?: R2GetOptions) => {
          if (!options?.range) {
            fullR2GetCalls++;
          }
          return env.OBJECTS.get(key, options);
        },
      }),
    };

    const headFull = await fetchWithEnv(new Request(syncBlobUrl, { method: "HEAD" }), headSpyEnv);
    expect(headFull.status).toBe(200);
    expect(headFull.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));
    expect(headFull.body).toBeNull();

    const headRange = await fetchWithEnv(
      new Request(syncBlobUrl, { method: "HEAD", headers: { Range: "bytes=0-7" } }),
      headSpyEnv,
    );
    expect(headRange.status).toBe(206);
    expect(headRange.headers.get("Content-Length")).toBe("8");
    expect(headRange.body).toBeNull();
    expect(fullR2GetCalls).toBe(0);

    // 3. Private repo sync.getBlob returns Cache-Control: no-store and is never edge-cached
    const privCid = await uploadBlob(privRepoDid, pngBytes, "image/png");
    const privBlobUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(privRepoDid)}&cid=${encodeURIComponent(privCid)}`;
    const privGetTok = await alice.mintJwt(privRepoDid, "com.atproto.sync.getBlob");
    const privBlobResp = await fetchWithEnv(
      new Request(privBlobUrl, { headers: { Authorization: `Bearer ${privGetTok}` } }),
      env,
    );
    expect(privBlobResp.status).toBe(200);
    expect(privBlobResp.headers.get("Cache-Control")).toBe("no-store");
    expect(await caches.default.match(new Request(privBlobUrl, { method: "GET" }))).toBeUndefined();

    // 4. Missing R2 deferred object (TOCTOU between head/sniff and deferred get):
    //    anonymous returns 404 (not cached), authenticated includes Cache-Control: no-store
    const missingCid = await uploadBlob(repoDid, TEXT_ENCODER.encode("vanishing blob"), "text/plain");
    const missingUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(missingCid)}`;
    const toctouEnv: Env = {
      ...env,
      OBJECTS: wrapR2Bucket(env.OBJECTS, {
        get: async (key: string, options?: R2GetOptions) =>
          options?.range ? env.OBJECTS.get(key, options) : null,
      }),
    };

    const anonMissing = await fetchWithEnv(new Request(missingUrl), toctouEnv);
    expect(anonMissing.status).toBe(404);
    expect(((await anonMissing.json()) as { error: string }).error).toBe("NotFound");
    expect(anonMissing.headers.get("Cache-Control")).toBeNull();
    expect(await caches.default.match(new Request(missingUrl, { method: "GET" }))).toBeUndefined();

    const getTok = await alice.mintJwt(repoDid, "com.atproto.sync.getBlob");
    const authMissing = await fetchWithEnv(
      new Request(missingUrl, { headers: { Authorization: `Bearer ${getTok}` } }),
      toctouEnv,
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
    const ticketRkey = ((await ticket1Resp.json()) as { uri: string }).uri.split("/").pop()!;

    expect(
      (
        await postSignedXrpc(
          bob,
          "com.atproto.repo.createRecord",
          {
            repo: repoDid,
            collection: "org.tangled.track.ticket",
            record: { $type: "org.tangled.track.ticket", title: "Ticket 2", state: "open" },
          },
          { aud: repoDid },
        )
      ).status,
    ).toBe(200);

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

    // setDefaultBranch -> deleteBranch -> deleteRepo + permanent tombstone
    expect(
      (
        await postSignedXrpc(
          alice,
          "org.tangled.git.setDefaultBranch",
          { repo: repoDid, branch: "dev" },
          { aud: repoDid },
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await postSignedXrpc(
          alice,
          "org.tangled.git.deleteBranch",
          { repo: repoDid, branch: "main" },
          { aud: repoDid },
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await postSignedXrpc(
          alice,
          "org.tangled.repo.deleteRepo",
          { repo: repoDid },
          { aud: repoDid },
        )
      ).status,
    ).toBe(200);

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
    const sha1Env: Env = { ...env, PRUSIK_OBJECT_FORMAT: "sha1" };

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
    expect(
      readPackHeader(extractPackFromV2Fetch(new Uint8Array(await fetchResp.arrayBuffer()))),
    ).toEqual({ magic: "PACK", version: 2, count: 3 });

    const blobResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=hello.txt`,
      ),
      sha1Env,
    );
    expect(blobResp.status).toBe(200);
    expect(await blobResp.text()).toBe("hello sha1\n");
  });

  it("serves immutable Edge-cached responses for exact commit OIDs while keeping mutable branch caching", async () => {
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

    const mutableLangsUrl = `${TEST_BASE}/xrpc/org.tangled.git.listLanguages?repo=${encodeURIComponent(repoDid)}&ref=main`;
    const mutableLangsResp = await fetchWithEnv(new Request(mutableLangsUrl), env);
    expect(mutableLangsResp.status).toBe(200);
    expect(mutableLangsResp.headers.get("Cache-Control")).toBe(
      "public, max-age=15, stale-while-revalidate=60",
    );
    const langsJson = (await mutableLangsResp.json()) as {
      totalFiles?: number;
      languages: { name: string; fileCount?: number; color?: string }[];
    };
    expect(langsJson.totalFiles).toBe(3);
    expect(langsJson.languages.find((l) => l.name === "Rust")).toMatchObject({
      fileCount: 2,
      color: expect.stringMatching(/^#[0-9a-fA-F]{6}$/),
    });

    const immutableEndpoints = [
      `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=${commitOid}`,
      `${TEST_BASE}/xrpc/org.tangled.git.listCommits?repo=${encodeURIComponent(repoDid)}&ref=${commitOid}`,
      `${TEST_BASE}/xrpc/org.tangled.git.listLanguages?repo=${encodeURIComponent(repoDid)}&ref=${commitOid}`,
    ];
    const tripwireEnv = failOnTouchEnv();
    for (const immutableUrl of immutableEndpoints) {
      const firstResp = await fetchWithEnv(new Request(immutableUrl), env);
      expect(firstResp.status, immutableUrl).toBe(200);
      expect(firstResp.headers.get("Cache-Control"), immutableUrl).toBe(
        "public, max-age=31536000, immutable",
      );
      const firstBody = await firstResp.text();

      const cachedResp = await fetchWithEnv(new Request(immutableUrl), tripwireEnv);
      expect(cachedResp.status, immutableUrl).toBe(200);
      expect(cachedResp.headers.get("Cache-Control"), immutableUrl).toBe(
        "public, max-age=31536000, immutable",
      );
      expect(await cachedResp.text(), immutableUrl).toBe(firstBody);
    }
  });

  it("delivers Knot -> Spindle notifyEvent on git-receive-pack and replays 503 retries via NOTIFY_QUEUE with fresh Service JWT", async () => {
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

    const notifyHarness = makeNotifyQueueHarness();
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
          capturedEvents.push({
            url: url.toString(),
            auth: getHeaderValue(init, "Authorization"),
            body: JSON.parse(requestBodyToText(init)) as Record<string, unknown>,
          });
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

    const queueEnv: Env = { ...env, NOTIFY_QUEUE: notifyHarness.queue };
    const { did: repoDid } = await createRepo(
      alice,
      { name: "spindle-e2e", spindle: spindleDid },
      { env: queueEnv },
    );

    const pushSideband = async (oldOid: string, newOid: string, pack: Uint8Array) => {
      const body = concatBytes(
        pktLine(`${oldOid} ${newOid} refs/heads/main\0report-status side-band-64k\n`),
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

    // 1. Successful push echoes Spindle ci.message on sideband channel 2 with Knot Service JWT
    const commit1 = await buildSimpleCommitPack({
      files: { "README.md": "hello spindle\n" },
      timestampSecs: 1_700_030_000,
      message: "Initial spindle commit",
    });
    const push1 = await pushSideband(nullOidHex("sha256"), commit1.commit.oidHex, commit1.pack);
    expect(push1.dataText).toContain("ok refs/heads/main");
    expect(push1.progressLines).toEqual([
      "queued 2 pipelines\n",
      "https://spindle.example.test/runs/1\n",
    ]);
    expect(capturedEvents).toHaveLength(1);
    const firstClaims = decodeJwtClaims(capturedEvents[0]!.auth!.slice("Bearer ".length));
    expect(firstClaims.aud).toBe(spindleDid);
    expect(firstClaims.lxm).toBe("org.tangled.event.notifyEvent");
    expect(notifyHarness.enqueued).toHaveLength(0);

    // 2. Transient 503 enqueues into NOTIFY_QUEUE and replays with a fresh Service JWT
    spindleMode = "503";
    const commit2 = await buildSimpleCommitPack({
      files: { "README.md": "hello spindle v2\n" },
      parentsHex: [commit1.commit.oidHex],
      timestampSecs: 1_700_030_100,
      message: "Second spindle commit",
    });
    const push2 = await pushSideband(commit1.commit.oidHex, commit2.commit.oidHex, commit2.pack);
    expect(push2.dataText).toContain("ok refs/heads/main");
    expect(notifyHarness.enqueued).toHaveLength(1);
    const queuedMsg = notifyHarness.enqueued[0]!;
    expect(queuedMsg.audience).toBe(spindleDid);
    expect(queuedMsg.lxm).toBe("org.tangled.event.notifyEvent");

    const seenJtis = new Set<string>([
      firstClaims.jti as string,
      decodeJwtClaims(capturedEvents[1]!.auth!.slice("Bearer ".length)).jti as string,
    ]);
    capturedEvents.length = 0;
    spindleMode = "200";

    const actions = await notifyHarness.runBatch(queueEnv, [
      { id: "spindle-retry-1", body: queuedMsg },
    ]);
    expect(actions).toEqual(["ack:spindle-retry-1"]);
    expect(capturedEvents).toHaveLength(1);
    const replayClaims = decodeJwtClaims(capturedEvents[0]!.auth!.slice("Bearer ".length));
    expect(replayClaims.iss).toBe(TEST_KNOT_DID);
    expect(replayClaims.aud).toBe(spindleDid);
    expect(replayClaims.lxm).toBe("org.tangled.event.notifyEvent");
    expect(seenJtis.has(replayClaims.jti as string)).toBe(false);
  });

  it("skips Edge Cache put for unsized or >16 MiB streaming passthroughs and catches cache.put rejections gracefully", async () => {
    let archiveMode: "unsized" | "oversized" | "small" = "unsized";
    let computeArchiveHits = 0;
    const smallBody = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04]);

    vi.restoreAllMocks();
    installMockPlc([alice], {
      interceptors: [
        (url) => {
          if (
            url.origin !== "https://compute.example.test" ||
            url.pathname !== "/_internal/compute/archive"
          ) {
            return null;
          }
          computeArchiveHits += 1;
          if (archiveMode === "unsized") {
            return new Response(smallBody, {
              status: 200,
              headers: {
                "Content-Type": "application/gzip",
                "Cache-Control": "public, max-age=300",
              },
            });
          }
          if (archiveMode === "oversized") {
            return new Response(smallBody, {
              status: 200,
              headers: {
                "Content-Type": "application/gzip",
                "Content-Length": String(16 * 1024 * 1024 + 1),
                "Cache-Control": "public, max-age=300",
              },
            });
          }
          return new Response(smallBody, {
            status: 200,
            headers: {
              "Content-Type": "application/gzip",
              "Content-Length": String(smallBody.byteLength),
              "Cache-Control": "public, max-age=300",
            },
          });
        },
      ],
    });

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

    // 1. Unsized streaming passthrough skips cache.put (no OOM tee)
    archiveMode = "unsized";
    const unsizedResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(repoDid)}&ref=main&format=tar.gz&prefix=unsized`,
      ),
      offloadEnv,
    );
    expect(unsizedResp.status).toBe(200);
    expect(new Uint8Array(await unsizedResp.arrayBuffer())).toEqual(smallBody);
    expect(putSpy).not.toHaveBeenCalled();

    // 2. >16 MiB streaming passthrough skips cache.put
    archiveMode = "oversized";
    const oversizedResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(repoDid)}&ref=main&format=tar.gz&prefix=oversized`,
      ),
      offloadEnv,
    );
    expect(oversizedResp.status).toBe(200);
    expect(new Uint8Array(await oversizedResp.arrayBuffer())).toEqual(smallBody);
    expect(putSpy).not.toHaveBeenCalled();

    // 3. Small sized stream attempts cache.put and catches rejected cache.put without failing request or waitUntil
    archiveMode = "small";
    putSpy.mockRejectedValueOnce(new Error("simulated edge cache storage failure"));
    const smallResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(repoDid)}&ref=main&format=tar.gz&prefix=small`,
      ),
      offloadEnv,
    );
    expect(smallResp.status).toBe(200);
    expect(new Uint8Array(await smallResp.arrayBuffer())).toEqual(smallBody);
    expect(putSpy).toHaveBeenCalledTimes(1);
    expect(computeArchiveHits).toBe(3);
  });
});
