import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { RefSnapshotDto } from "../src/do/repo/git-store.js";
import {
  TEST_BASE,
  TEST_KNOT_DID,
  buildCommitPayload,
  buildPackfile,
  buildTreePayload,
  buildV2FetchBody,
  buildV2LsRefsBody,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  encodeGitDelta,
  extractPackFromV2Fetch,
  fetchWithEnv,
  hashGitObject,
  incompressibleBytes,
  inspectCarV1,
  installMockPlc,
  nullOidHex,
  parseEnvelope,
  postSignedXrpc,
  pushPack,
  pushSimpleCommit,
  readPackHeader,
  type TestAccount,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();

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

  it("serves homepage (/), identity (/.well-known/did.json), _health, describeKnot, and CORS OPTIONS preflight", async () => {
    const homeResp = await SELF.fetch(`${TEST_BASE}/`);
    expect(homeResp.status).toBe(200);
    expect(homeResp.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
    expect(homeResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(await homeResp.text()).toBe(
      [
        "     │",
        "   ╭─┼─╮   prusik v0.1.0",
        "   │═╪═│   Tangled 1.0 Knot",
        "   │═╪═│",
        `   ╰─┼─╯   ${TEST_KNOT_DID}`,
        "     │     https://tangled.org/so1ve.dev/prusik",
        "",
      ].join("\n"),
    );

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
    expect(health.version).toMatch(/^knot /);

    const descResp = await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.knot.describeKnot`);
    expect(descResp.status).toBe(200);
    const desc = (await descResp.json()) as {
      did: string;
      capabilities: string[];
      contact: { email: string };
    };
    expect(desc.did).toBe(TEST_KNOT_DID);
    expect(desc.capabilities.length).toBeGreaterThan(0);
    expect(desc.contact.email).toBe("admin@knot.test.local");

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

  it("serves Git Read XRPC queries (getTree, listCommits, getBlob + ETag/304, getDiff, getBlame, getArchive, listLanguages, listRefs)", async () => {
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

    const devBranch = await pushPack(alice, repoDid, {
      pack: updated.pack,
      ref: "refs/heads/dev",
      newOid: commit2.oidHex,
    });
    expect(devBranch.status).toBe(200);

    const treeResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=main`,
    );
    expect(treeResp.status).toBe(200);
    const treeJson = (await treeResp.json()) as { entries: { name: string }[] };
    expect(treeJson.entries.map((e) => e.name).sort()).toEqual(["README.md", "lib.rs"]);

    const commitsResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.listCommits?repo=${encodeURIComponent(repoDid)}&ref=main`,
    );
    expect(commitsResp.status).toBe(200);
    const commitsJson = (await commitsResp.json()) as {
      commits: { hash: string; message: string }[];
    };
    expect(commitsJson.commits.map((c) => c.hash)).toEqual([commit2.oidHex, commit1.oidHex]);

    // getBlob + ETag + 304 Not Modified
    const blobResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`,
    );
    expect(blobResp.status).toBe(200);
    expect(await blobResp.text()).toBe("pub fn answer() -> u32 {\n    42\n}\n");
    const blobEtag = blobResp.headers.get("ETag");
    expect(blobEtag).toBeTruthy();

    const blob304 = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`,
      { headers: { "If-None-Match": blobEtag! } },
    );
    expect(blob304.status).toBe(304);

    // getDiff between commit1 and commit2
    const diffResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getDiff?repo=${encodeURIComponent(repoDid)}&base=${commit1.oidHex}&head=${commit2.oidHex}`,
    );
    expect(diffResp.status).toBe(200);
    const diffJson = (await diffResp.json()) as { diffs: { rhsSrc: { path: string } }[] };
    expect(diffJson.diffs.some((f) => f.rhsSrc.path === "lib.rs")).toBe(true);

    // getBlame
    const blameResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlame?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`,
    );
    expect(blameResp.status).toBe(200);
    const blameJson = (await blameResp.json()) as { runs: { commit: { oid: string } }[] };
    expect(blameJson.runs.length).toBeGreaterThanOrEqual(2);

    // getArchive tar.gz & zip
    const tgzResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(repoDid)}&ref=main&prefix=src&format=tar.gz`,
    );
    expect(tgzResp.status).toBe(200);
    const tgzBytes = new Uint8Array(await tgzResp.arrayBuffer());
    expect([tgzBytes[0], tgzBytes[1]]).toEqual([0x1f, 0x8b]);

    const zipResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(repoDid)}&ref=main&prefix=src&format=zip`,
    );
    expect(zipResp.status).toBe(200);
    const zipBytes = new Uint8Array(await zipResp.arrayBuffer());
    expect([zipBytes[0], zipBytes[1]]).toEqual([0x50, 0x4b]);

    // listLanguages
    const langsResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.listLanguages?repo=${encodeURIComponent(repoDid)}&ref=main`,
    );
    expect(langsResp.status).toBe(200);
    const langsJson = (await langsResp.json()) as { languages: { name: string }[] };
    expect(langsJson.languages.some((l) => l.name === "Rust")).toBe(true);

    // listRefs
    const refsResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.listRefs?repo=${encodeURIComponent(repoDid)}`,
    );
    expect(refsResp.status).toBe(200);
    const refsJson = (await refsResp.json()) as { refs: { ref: string; sha: string }[] };
    expect(refsJson.refs.map((r) => r.ref).sort()).toEqual(["refs/heads/dev", "refs/heads/main"]);
  });

  it("uploads blobs, serves zero-copy R2 sync.getBlob with Edge Cache hits, and returns 404 on missing R2 deferred object", async () => {
    const { did: repoDid } = await createRepo(alice, { name: "prusik-blobs-cache" });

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

    // 1. First anonymous GET streams zero-copy from R2 and populates Edge Cache
    const syncBlobUrl = `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(blobCid)}`;
    const firstResp = await fetchWithEnv(new Request(syncBlobUrl), env);
    expect(firstResp.status).toBe(200);
    expect(firstResp.headers.get("Content-Type")).toBe("image/png");
    expect(firstResp.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));
    expect(firstResp.headers.get("Cache-Control")).toContain("public");
    expect(firstResp.headers.get("Cache-Control")).toContain("immutable");
    expect(new Uint8Array(await firstResp.arrayBuffer())).toEqual(pngBytes);

    const cachedEntry = await caches.default.match(new Request(syncBlobUrl, { method: "GET" }));
    expect(cachedEntry).toBeDefined();

    // 2. Second anonymous GET hits Edge Cache directly without touching R2
    let r2Touched = false;
    const failOnTouchObjects = {
      head: async () => {
        r2Touched = true;
        throw new Error("R2 head should not run on Edge Cache hit");
      },
      get: async () => {
        r2Touched = true;
        throw new Error("R2 get should not run on Edge Cache hit");
      },
      put: env.OBJECTS.put.bind(env.OBJECTS),
      delete: env.OBJECTS.delete.bind(env.OBJECTS),
      list: env.OBJECTS.list.bind(env.OBJECTS),
    } as unknown as R2Bucket;

    const cachedResp = await fetchWithEnv(new Request(syncBlobUrl), {
      ...env,
      OBJECTS: failOnTouchObjects,
    });
    expect(cachedResp.status).toBe(200);
    expect(new Uint8Array(await cachedResp.arrayBuffer())).toEqual(pngBytes);
    expect(r2Touched).toBe(false);

    // 3. Anonymous missing R2 deferred object (TOCTOU between head and deferred get) returns 404 and is never cached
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
      get: async () => null,
      put: env.OBJECTS.put.bind(env.OBJECTS),
      delete: env.OBJECTS.delete.bind(env.OBJECTS),
      list: env.OBJECTS.list.bind(env.OBJECTS),
    } as unknown as R2Bucket;

    const missingResp = await fetchWithEnv(new Request(missingUrl), {
      ...env,
      OBJECTS: toctouObjects,
    });
    expect(missingResp.status).toBe(404);
    expect(((await missingResp.json()) as { error: string }).error).toBe("NotFound");
    expect(missingResp.headers.get("Cache-Control")).toBeNull();
    expect(await caches.default.match(new Request(missingUrl, { method: "GET" }))).toBeUndefined();
  });

  it("enforces ATProto social records (tickets, 409 InvalidSwap CAS, comments, reactions, labels, artifacts, submitPatch keep-refs)", async () => {
    const initial = await createRepoAndPush(alice, {
      name: "prusik-social",
      files: { "lib.rs": "pub fn v() -> u32 { 1 }\n" },
      timestampSecs: 1_700_000_100,
      message: "v1",
    });
    const repoDid = initial.repoDid;
    const commit1 = initial.commit;

    const next = await pushSimpleCommit(alice, repoDid, {
      files: { "lib.rs": "pub fn v() -> u32 { 2 }\n" },
      oldOid: commit1.oidHex,
      parentsHex: [commit1.oidHex],
      timestampSecs: 1_700_000_200,
      message: "v2",
    });
    const commit2 = next.commit;

    const uploadTok = await alice.mintJwt(repoDid, "com.atproto.repo.uploadBlob");
    const uploadResp = await SELF.fetch(`${TEST_BASE}/xrpc/com.atproto.repo.uploadBlob`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${uploadTok}`,
        "Content-Type": "image/png",
      },
      body: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    });
    expect(uploadResp.status).toBe(200);
    const { blob: uploadedBlob } = (await uploadResp.json()) as { blob: Record<string, unknown> };

    // Ticket (as bob, ContributionPolicy::Anyone)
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

    // Stale swapRecord returns 409 InvalidSwap with current cid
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

    // Comment on ticket
    const commentResp = await postSignedXrpc(
      alice,
      "com.atproto.repo.createRecord",
      {
        repo: repoDid,
        collection: "org.tangled.feed.comment",
        record: {
          $type: "org.tangled.feed.comment",
          subject: { uri: ticket.uri, cid: ticket.cid },
          body: { $type: "org.tangled.markup.markdown", text: "Looks great!" },
        },
      },
      { aud: repoDid },
    );
    expect(commentResp.status).toBe(200);
    const comment = (await commentResp.json()) as { uri: string; cid: string };

    // Reaction on comment
    const reactResp = await postSignedXrpc(
      bob,
      "com.atproto.repo.createRecord",
      {
        repo: repoDid,
        collection: "org.tangled.feed.reaction",
        record: {
          $type: "org.tangled.feed.reaction",
          subject: { uri: comment.uri, cid: comment.cid },
          reaction: "👍",
        },
      },
      { aud: repoDid },
    );
    expect(reactResp.status).toBe(200);

    // Label definition (owner only, slug rkey)
    const labelResp = await postSignedXrpc(
      alice,
      "com.atproto.repo.createRecord",
      {
        repo: repoDid,
        collection: "org.tangled.label.definition",
        rkey: "bug",
        record: {
          $type: "org.tangled.label.definition",
          name: "Bug",
          color: "#FF0000",
        },
      },
      { aud: repoDid },
    );
    expect(labelResp.status).toBe(200);

    // Artifact referencing uploaded blob (owner only)
    const artResp = await postSignedXrpc(
      alice,
      "com.atproto.repo.createRecord",
      {
        repo: repoDid,
        collection: "org.tangled.repo.artifact",
        record: {
          $type: "org.tangled.repo.artifact",
          subject: { $type: "org.tangled.git.oid", oid: commit2.oidHex },
          name: "logo.png",
          artifact: uploadedBlob,
        },
      },
      { aud: repoDid },
    );
    expect(artResp.status).toBe(200);

    // submitPatch pinning base & head under refs/tngl/keep/*
    const patchResp = await postSignedXrpc(
      bob,
      "org.tangled.review.submitPatch",
      {
        repo: repoDid,
        patch: {
          ticket: ticketRkey,
          base: { oid: commit1.oidHex },
          head: { oid: commit2.oidHex },
          sourceRepo: repoDid,
          sourceBranch: "main",
        },
      },
      { aud: repoDid },
    );
    expect(patchResp.status).toBe(200);

    // Confirm refs/tngl/keep/* exist inside RepoDO SQLite while hidden from public listRefs
    const repoStub = env.REPO_DO.getByName(repoDid);
    const snapEnv = parseEnvelope<RefSnapshotDto>(await repoStub.rpc("listRefs", "{}"));
    expect("ok" in snapEnv).toBe(true);
    if ("ok" in snapEnv) {
      const keepRefs = Object.keys(snapEnv.ok.refs).filter((r) => r.startsWith("refs/tngl/keep/"));
      expect(keepRefs.length).toBe(2);
    }
    const pubRefsResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.listRefs?repo=${encodeURIComponent(repoDid)}`,
    );
    const pubRefs = (await pubRefsResp.json()) as { refs: { ref: string }[] };
    expect(pubRefs.refs.some((r) => r.ref.startsWith("refs/tngl/keep/"))).toBe(false);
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
});
