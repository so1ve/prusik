import { SELF, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";
import worker from "../src/index.js";
import type { RpcEnvelope } from "../src/errors.js";
import type { RefSnapshotDto } from "../src/repo-do.js";
import {
  basicAuth,
  buildCommitPayload,
  buildPackfile,
  buildReceivePackBody,
  buildTreePayload,
  buildV2FetchBody,
  buildV2LsRefsBody,
  createTestAccount,
  encodeGitDelta,
  extractPackFromV2Fetch,
  hashGitObject,
  inspectCarV1,
  installMockPlc,
  nullOidHex,
  readPackHeader,
  type TestAccount,
} from "./helpers.js";

const BASE = "https://knot.test.local";
const KNOT_DID = "did:web:knot.test.local";
const TEXT_ENCODER = new TextEncoder();

async function fetchWithEnv(request: Request, envOverride: Env): Promise<Response> {
  const ctx = createExecutionContext();
  const resp = await worker.fetch(request, envOverride, ctx);
  await waitOnExecutionContext(ctx);
  return resp;
}

describe("Cloudflare Worker + prusik-wasm E2E", () => {
  let alice: TestAccount;
  let bob: TestAccount;

  beforeAll(async () => {
    alice = await createTestAccount("did:plc:alice000000000000000000001", "alice.test");
    bob = await createTestAccount("did:plc:bob00000000000000000000002", "bob.test");
    installMockPlc([alice, bob]);
  });

  it("serves identity (/.well-known/did.json), _health, describeKnot, and CORS OPTIONS preflight", async () => {
    const didResp = await SELF.fetch(`${BASE}/.well-known/did.json`);
    expect(didResp.status).toBe(200);
    expect(didResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    const didDoc = (await didResp.json()) as { id: string; verificationMethod: { publicKeyMultibase: string }[] };
    expect(didDoc.id).toBe(KNOT_DID);
    expect(didDoc.verificationMethod[0]?.publicKeyMultibase).toMatch(/^zQ3sh/);

    const healthResp = await SELF.fetch(`${BASE}/xrpc/_health`);
    expect(healthResp.status).toBe(200);
    const health = (await healthResp.json()) as { version: string };
    expect(health.version).toMatch(/^knot /);

    const descResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.knot.describeKnot`);
    expect(descResp.status).toBe(200);
    const desc = (await descResp.json()) as {
      did: string;
      capabilities: string[];
      contact: { email: string };
    };
    expect(desc.did).toBe(KNOT_DID);
    expect(desc.capabilities.length).toBeGreaterThan(0);
    expect(desc.contact.email).toBe("admin@knot.test.local");

    const preflight = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "OPTIONS",
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(preflight.headers.get("Access-Control-Allow-Methods")).toContain("POST");
    expect(preflight.headers.get("Access-Control-Allow-Headers")).toContain("Authorization");
  });

  it("runs full SHA-256 Git push, thin-pack push, v2 ls-refs/fetch filters, Git Read XRPC, and ATProto PDS + Social", async () => {
    // 1. Create SHA-256 repo in offline local PLC mode
    const createTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "prusik-sha256",
        description: "End-to-end SHA-256 test repo",
      }),
    });
    expect(createResp.status).toBe(200);
    expect(createResp.headers.get("Cache-Control")).toBe("no-store");
    const created = (await createResp.json()) as { did: string; key: string };
    const repoDid = created.did;
    expect(repoDid).toMatch(/^did:plc:/);
    expect(created.key).toMatch(/^zQ3sh/);

    // 2. Push initial commit (large enough > 64 KiB blob so pack is persisted into R2!)
    const largeReadme = `# Prusik\n${"line of rust docs\n".repeat(4500)}`;
    const blobReadme = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode(largeReadme));
    const blobLibV1 = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode('pub fn answer() -> u32 {\n    41\n}\n'),
    );
    const tree1 = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([
        { mode: "100644", name: "README.md", oidBytes: blobReadme.oidBytes },
        { mode: "100644", name: "lib.rs", oidBytes: blobLibV1.oidBytes },
      ]),
    );
    const commit1 = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({
        treeHex: tree1.oidHex,
        timestampSecs: 1_700_000_100,
        message: "Initial commit",
      }),
    );
    const pack1 = await buildPackfile("sha256", [
      { kind: "object", obj: blobReadme },
      { kind: "object", obj: blobLibV1 },
      { kind: "object", obj: tree1 },
      { kind: "object", obj: commit1 },
    ]);
    const receiveTok1 = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const pushResp1 = await SELF.fetch(`${BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: basicAuth("git", receiveTok1),
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [`${nullOidHex("sha256")} ${commit1.oidHex} refs/heads/main`],
        pack1,
      ),
    });
    expect(pushResp1.status).toBe(200);
    const pushReport1 = await pushResp1.text();
    expect(pushReport1).toContain("unpack ok");
    expect(pushReport1).toContain("ok refs/heads/main");

    // 3. Thin-pack push (REF_DELTA referencing blobLibV1 from push #1!) + second branch `dev`
    const libV2Bytes = TEXT_ENCODER.encode('pub fn answer() -> u32 {\n    42\n}\n');
    const blobLibV2 = await hashGitObject("sha256", "blob", libV2Bytes);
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
    const receiveTok2 = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const pushResp2 = await SELF.fetch(`${BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${receiveTok2}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [
          `${commit1.oidHex} ${commit2.oidHex} refs/heads/main`,
          `${nullOidHex("sha256")} ${commit2.oidHex} refs/heads/dev`,
        ],
        thinPack,
      ),
    });
    expect(pushResp2.status).toBe(200);
    const pushReport2 = await pushResp2.text();
    expect(pushReport2).toContain("unpack ok");
    expect(pushReport2).toContain("ok refs/heads/main");
    expect(pushReport2).toContain("ok refs/heads/dev");

    // 4. Git Protocol v2: info/refs advertisement, ls-refs, and fetch (full, blob:none, tree:0)
    const infoRefsResp = await SELF.fetch(
      `${BASE}/${repoDid}/info/refs?service=git-upload-pack`,
      { headers: { "Git-Protocol": "version=2" } },
    );
    expect(infoRefsResp.status).toBe(200);
    const infoRefsText = await infoRefsResp.text();
    expect(infoRefsText).toContain("version 2");
    expect(infoRefsText).toContain("object-format=sha256");
    expect(infoRefsText).toContain("filter");

    const lsRefsResp = await SELF.fetch(`${BASE}/${repoDid}/git-upload-pack`, {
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

    // Full v2 fetch -> commit2 + commit1 + tree2 + tree1 + blobReadme + blobLibV2 + blobLibV1 (7 objects)
    const fullFetchResp = await SELF.fetch(`${BASE}/${repoDid}/git-upload-pack`, {
      method: "POST",
      headers: {
        "Git-Protocol": "version=2",
        "Content-Type": "application/x-git-upload-pack-request",
      },
      body: buildV2FetchBody({ wants: [commit2.oidHex] }),
    });
    expect(fullFetchResp.status).toBe(200);
    const fullPack = readPackHeader(extractPackFromV2Fetch(new Uint8Array(await fullFetchResp.arrayBuffer())));
    expect(fullPack.magic).toBe("PACK");
    expect(fullPack.version).toBe(2);
    expect(fullPack.count).toBe(7);

    // Partial clone --filter=blob:none -> 2 commits + 2 trees = 4 objects (0 blobs)
    const blobNoneResp = await SELF.fetch(`${BASE}/${repoDid}/git-upload-pack`, {
      method: "POST",
      headers: {
        "Git-Protocol": "version=2",
        "Content-Type": "application/x-git-upload-pack-request",
      },
      body: buildV2FetchBody({ wants: [commit2.oidHex], filter: "blob:none" }),
    });
    expect(blobNoneResp.status).toBe(200);
    const blobNonePack = readPackHeader(
      extractPackFromV2Fetch(new Uint8Array(await blobNoneResp.arrayBuffer())),
    );
    expect(blobNonePack.count).toBe(4);

    // Partial clone --filter=tree:0 -> only 2 commits (0 trees, 0 blobs)
    const treeZeroResp = await SELF.fetch(`${BASE}/${repoDid}/git-upload-pack`, {
      method: "POST",
      headers: {
        "Git-Protocol": "version=2",
        "Content-Type": "application/x-git-upload-pack-request",
      },
      body: buildV2FetchBody({ wants: [commit2.oidHex], filter: "tree:0" }),
    });
    expect(treeZeroResp.status).toBe(200);
    const treeZeroPack = readPackHeader(
      extractPackFromV2Fetch(new Uint8Array(await treeZeroResp.arrayBuffer())),
    );
    expect(treeZeroPack.count).toBe(2);

    // 5. All Git Read XRPC queries
    const treeResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getTree?repo=${encodeURIComponent(repoDid)}&ref=main`,
    );
    expect(treeResp.status).toBe(200);
    const treeJson = (await treeResp.json()) as { entries: { name: string }[] };
    expect(treeJson.entries.map((e) => e.name).sort()).toEqual(["README.md", "lib.rs"]);

    const commitsResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.listCommits?repo=${encodeURIComponent(repoDid)}&ref=main`,
    );
    expect(commitsResp.status).toBe(200);
    const commitsJson = (await commitsResp.json()) as { commits: { hash: string; message: string }[] };
    expect(commitsJson.commits.map((c) => c.hash)).toEqual([commit2.oidHex, commit1.oidHex]);

    // getBlob + ETag + 304 Not Modified
    const blobResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`,
    );
    expect(blobResp.status).toBe(200);
    expect(await blobResp.text()).toBe('pub fn answer() -> u32 {\n    42\n}\n');
    const blobEtag = blobResp.headers.get("ETag");
    expect(blobEtag).toBeTruthy();

    const blob304 = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`,
      { headers: { "If-None-Match": blobEtag! } },
    );
    expect(blob304.status).toBe(304);

    // getDiff between commit1 and commit2
    const diffResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getDiff?repo=${encodeURIComponent(repoDid)}&base=${commit1.oidHex}&head=${commit2.oidHex}`,
    );
    expect(diffResp.status).toBe(200);
    const diffJson = (await diffResp.json()) as { diffs: { rhsSrc: { path: string } }[] };
    expect(diffJson.diffs.some((f) => f.rhsSrc.path === "lib.rs")).toBe(true);

    // getBlame
    const blameResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlame?repo=${encodeURIComponent(repoDid)}&ref=main&path=lib.rs`,
    );
    expect(blameResp.status).toBe(200);
    const blameJson = (await blameResp.json()) as { runs: { commit: { oid: string } }[] };
    expect(blameJson.runs.length).toBeGreaterThanOrEqual(2);

    // getArchive tar.gz & zip
    const tgzResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(repoDid)}&ref=main&prefix=src&format=tar.gz`,
    );
    expect(tgzResp.status).toBe(200);
    const tgzBytes = new Uint8Array(await tgzResp.arrayBuffer());
    expect(tgzBytes[0]).toBe(0x1f);
    expect(tgzBytes[1]).toBe(0x8b); // gzip magic

    const zipResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(repoDid)}&ref=main&prefix=src&format=zip`,
    );
    expect(zipResp.status).toBe(200);
    const zipBytes = new Uint8Array(await zipResp.arrayBuffer());
    expect(zipBytes[0]).toBe(0x50);
    expect(zipBytes[1]).toBe(0x4b); // PK zip magic

    // listLanguages
    const langsResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.listLanguages?repo=${encodeURIComponent(repoDid)}&ref=main`,
    );
    expect(langsResp.status).toBe(200);
    const langsJson = (await langsResp.json()) as { languages: { name: string }[] };
    expect(langsJson.languages.some((l) => l.name === "Rust")).toBe(true);

    // listRefs
    const refsResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.listRefs?repo=${encodeURIComponent(repoDid)}`,
    );
    expect(refsResp.status).toBe(200);
    const refsJson = (await refsResp.json()) as { refs: { ref: string; sha: string }[] };
    expect(refsJson.refs.map((r) => r.ref).sort()).toEqual(["refs/heads/dev", "refs/heads/main"]);

    // 6. ATProto PDS + Social: uploadBlob + zero-copy R2 sync.getBlob + Edge Cache
    const pngBytes = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
      0x52, 0x70, 0x72, 0x75, 0x73, 0x69, 0x6b,
    ]);
    const uploadTok = await alice.mintJwt(repoDid, "com.atproto.repo.uploadBlob");
    const uploadResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.repo.uploadBlob`, {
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

    // Zero-copy R2 stream via sync.getBlob
    const syncBlobResp = await SELF.fetch(
      `${BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(blobCid)}`,
    );
    expect(syncBlobResp.status).toBe(200);
    expect(syncBlobResp.headers.get("Content-Type")).toBe("image/png");
    expect(syncBlobResp.headers.get("Content-Length")).toBe(String(pngBytes.byteLength));
    expect(syncBlobResp.headers.get("Cache-Control")).toContain("public");
    expect(syncBlobResp.headers.get("Cache-Control")).toContain("immutable");
    expect(new Uint8Array(await syncBlobResp.arrayBuffer())).toEqual(pngBytes);

    // Ticket (as bob, ContributionPolicy::Anyone)
    const ticketTok = await bob.mintJwt(repoDid, "com.atproto.repo.createRecord");
    const ticketResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ticketTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repo: repoDid,
        collection: "org.tangled.track.ticket",
        record: {
          $type: "org.tangled.track.ticket",
          title: "Improve answer()",
          state: "open",
        },
      }),
    });
    expect(ticketResp.status).toBe(200);
    const ticket = (await ticketResp.json()) as { uri: string; cid: string };
    const ticketRkey = ticket.uri.split("/").pop()!;

    // Stale swapRecord returns 409 InvalidSwap
    const stalePutTok = await bob.mintJwt(repoDid, "com.atproto.repo.putRecord");
    const stalePutResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.repo.putRecord`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${stalePutTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repo: repoDid,
        collection: "org.tangled.track.ticket",
        rkey: ticketRkey,
        swapRecord: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        record: {
          $type: "org.tangled.track.ticket",
          title: "Stale edit",
          state: "open",
        },
      }),
    });
    expect(stalePutResp.status).toBe(409);
    const staleErr = (await stalePutResp.json()) as { error: string; cid?: string };
    expect(staleErr.error).toBe("InvalidSwap");
    expect(staleErr.cid).toBe(ticket.cid);

    // Comment on ticket
    const commentTok = await alice.mintJwt(repoDid, "com.atproto.repo.createRecord");
    const commentResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${commentTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repo: repoDid,
        collection: "org.tangled.feed.comment",
        record: {
          $type: "org.tangled.feed.comment",
          subject: { uri: ticket.uri, cid: ticket.cid },
          body: { $type: "org.tangled.markup.markdown", text: "Looks great!" },
        },
      }),
    });
    expect(commentResp.status).toBe(200);
    const comment = (await commentResp.json()) as { uri: string; cid: string };

    // Reaction on comment
    const reactTok = await bob.mintJwt(repoDid, "com.atproto.repo.createRecord");
    const reactResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${reactTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repo: repoDid,
        collection: "org.tangled.feed.reaction",
        record: {
          $type: "org.tangled.feed.reaction",
          subject: { uri: comment.uri, cid: comment.cid },
          reaction: "👍",
        },
      }),
    });
    expect(reactResp.status).toBe(200);

    // Label definition (owner only, slug rkey via createRecord)
    const labelTok = await alice.mintJwt(repoDid, "com.atproto.repo.createRecord");
    const labelResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${labelTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repo: repoDid,
        collection: "org.tangled.label.definition",
        rkey: "bug",
        record: {
          $type: "org.tangled.label.definition",
          name: "Bug",
          color: "#FF0000",
        },
      }),
    });
    expect(labelResp.status).toBe(200);

    // Artifact referencing uploaded blob (owner only)
    const artTok = await alice.mintJwt(repoDid, "com.atproto.repo.createRecord");
    const artResp = await SELF.fetch(`${BASE}/xrpc/com.atproto.repo.createRecord`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${artTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repo: repoDid,
        collection: "org.tangled.repo.artifact",
        record: {
          $type: "org.tangled.repo.artifact",
          subject: { $type: "org.tangled.git.oid", oid: commit2.oidHex },
          name: "logo.png",
          artifact: uploaded.blob,
        },
      }),
    });
    expect(artResp.status).toBe(200);

    // submitPatch pinning base & head under refs/tngl/keep/*
    const patchTok = await bob.mintJwt(repoDid, "org.tangled.review.submitPatch");
    const patchResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.review.submitPatch`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${patchTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repo: repoDid,
        patch: {
          ticket: ticketRkey,
          base: { oid: commit1.oidHex },
          head: { oid: commit2.oidHex },
          sourceRepo: repoDid,
          sourceBranch: "main",
        },
      }),
    });
    expect(patchResp.status).toBe(200);

    // Confirm refs/tngl/keep/* exist inside RepoDO SQLite while hidden from public listRefs
    const repoStub = env.REPO_DO.getByName(repoDid);
    const snapEnv = JSON.parse(await repoStub.rpc("listRefs", "{}")) as RpcEnvelope<RefSnapshotDto>;
    expect("ok" in snapEnv).toBe(true);
    if ("ok" in snapEnv) {
      const keepRefs = Object.keys(snapEnv.ok.refs).filter((r) => r.startsWith("refs/tngl/keep/"));
      expect(keepRefs.length).toBe(2);
    }

    // sync.getRepo & sync.getRecord CAR v1 export (delegated by RepoDO to WASM `build_car`)
    const carRepoResp = await SELF.fetch(
      `${BASE}/xrpc/com.atproto.sync.getRepo?did=${encodeURIComponent(repoDid)}`,
    );
    expect(carRepoResp.status).toBe(200);
    expect(carRepoResp.headers.get("Content-Type")).toBe("application/vnd.ipld.car");
    const fullCar = inspectCarV1(new Uint8Array(await carRepoResp.arrayBuffer()));
    expect(fullCar.version).toBe(1);
    expect(fullCar.rootCount).toBe(1);
    expect(fullCar.blockCount).toBeGreaterThanOrEqual(8);

    const carRecordResp = await SELF.fetch(
      `${BASE}/xrpc/com.atproto.sync.getRecord?did=${encodeURIComponent(repoDid)}&collection=org.tangled.track.ticket&rkey=${encodeURIComponent(ticketRkey)}`,
    );
    expect(carRecordResp.status).toBe(200);
    const proofCar = inspectCarV1(new Uint8Array(await carRecordResp.arrayBuffer()));
    expect(proofCar.version).toBe(1);
    expect(proofCar.rootCount).toBe(1);
    expect(proofCar.blockCount).toBeLessThan(fullCar.blockCount);

    // 7. Repo lifecycle: setDefaultBranch -> deleteBranch -> deleteRepo + tombstone
    const setDefTok = await alice.mintJwt(repoDid, "org.tangled.git.setDefaultBranch");
    const setDefResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.git.setDefaultBranch`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${setDefTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ repo: repoDid, branch: "dev" }),
    });
    expect(setDefResp.status).toBe(200);

    const delBranchTok = await alice.mintJwt(repoDid, "org.tangled.git.deleteBranch");
    const delBranchResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.git.deleteBranch`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${delBranchTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ repo: repoDid, branch: "main" }),
    });
    expect(delBranchResp.status).toBe(200);

    const delRepoTok = await alice.mintJwt(repoDid, "org.tangled.repo.deleteRepo");
    const delRepoResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.deleteRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${delRepoTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ repo: repoDid }),
    });
    expect(delRepoResp.status).toBe(200);

    // Deleted tombstone persists in FirehoseDO and prevents DID reuse
    const statusResp = await SELF.fetch(
      `${BASE}/xrpc/com.atproto.sync.getRepoStatus?did=${encodeURIComponent(repoDid)}`,
    );
    expect(statusResp.status).toBe(200);
    expect(await statusResp.json()).toEqual({
      did: repoDid,
      active: false,
      status: "deleted",
    });

    const reuseTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const reuseResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${reuseTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "reused", did: repoDid }),
    });
    expect(reuseResp.status).toBe(409);
  });

  it("supports SHA-1 Git repositories end-to-end (push + v2 fetch + getBlob)", async () => {
    const sha1Env: Env = {
      ...env,
      KNOT_OBJECT_FORMAT: "sha1",
    };

    const createTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${createTok}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ name: "legacy-sha1" }),
      }),
      sha1Env,
    );
    expect(createResp.status).toBe(200);
    const { did: repoDid } = (await createResp.json()) as { did: string };

    const blob = await hashGitObject("sha1", "blob", TEXT_ENCODER.encode("hello sha1\n"));
    const tree = await hashGitObject(
      "sha1",
      "tree",
      buildTreePayload([{ mode: "100644", name: "hello.txt", oidBytes: blob.oidBytes }]),
    );
    const commit = await hashGitObject(
      "sha1",
      "commit",
      buildCommitPayload({ treeHex: tree.oidHex, message: "sha1 init" }),
    );
    const pack = await buildPackfile("sha1", [
      { kind: "object", obj: blob },
      { kind: "object", obj: tree },
      { kind: "object", obj: commit },
    ]);

    const pushTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
    const pushResp = await fetchWithEnv(
      new Request(`${BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${pushTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
        },
        body: buildReceivePackBody(
          [`${nullOidHex("sha1")} ${commit.oidHex} refs/heads/main`],
          pack,
        ),
      }),
      sha1Env,
    );
    expect(pushResp.status).toBe(200);
    expect(await pushResp.text()).toContain("ok refs/heads/main");

    const fetchResp = await fetchWithEnv(
      new Request(`${BASE}/${repoDid}/git-upload-pack`, {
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
    expect(fetchedPack.magic).toBe("PACK");
    expect(fetchedPack.count).toBe(3);

    const blobResp = await fetchWithEnv(
      new Request(
        `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=hello.txt`,
      ),
      sha1Env,
    );
    expect(blobResp.status).toBe(200);
    expect(await blobResp.text()).toBe("hello sha1\n");
  });
});
