import { SELF, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  PKT_FLUSH,
  basicAuth,
  buildCommitPayload,
  buildPackfile,
  buildReceivePackBody,
  buildTreePayload,
  concatBytes,
  createTestAccount,
  fetchWithEnv,
  getHeaderValue,
  hashGitObject,
  installMockPlc,
  nullOidHex,
  pktLine,
  requestBodyToText,
} from "./helpers.js";

const BASE = "https://knot.test.local";
const KNOT_DID = "did:web:knot.test.local";
const ADMIN_DID = "did:plc:admin000000000000000000000";
const TEXT_ENCODER = new TextEncoder();

describe("Fork, External Import, and Handover/Foster", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("supports Local Fork (sourceTangled), External Import (sourceExternal), and getImportStatus", async () => {
    const alice = await createTestAccount("did:plc:m3importalice00000000001", "import-alice.test");

    // Prepare a real SHA-256 packfile served by a mocked external Git smart-HTTP remote
    const extBlob = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode("imported from remote\n"),
    );
    const extTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "REMOTE.md", oidBytes: extBlob.oidBytes }]),
    );
    const extCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: extTree.oidHex, message: "external commit" }),
    );
    const extPack = await buildPackfile("sha256", [
      { kind: "object", obj: extBlob },
      { kind: "object", obj: extTree },
      { kind: "object", obj: extCommit },
    ]);

    const seenExternalAuth: (string | null)[] = [];
    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://git-remote.example.test") {
            return null;
          }
          seenExternalAuth.push(getHeaderValue(init, "Authorization"));
          if (
            url.pathname.endsWith("/info/refs") &&
            url.searchParams.get("service") === "git-upload-pack"
          ) {
            const caps = `multi_ack_detailed side-band-64k symref=HEAD:refs/heads/main object-format=sha256`;
            const body = concatBytes(
              pktLine("# service=git-upload-pack\n"),
              PKT_FLUSH,
              pktLine(`${extCommit.oidHex} HEAD\0${caps}\n`),
              pktLine(`${extCommit.oidHex} refs/heads/main\n`),
              PKT_FLUSH,
            );
            return new Response(body, {
              status: 200,
              headers: { "content-type": "application/x-git-upload-pack-advertisement" },
            });
          }
          if (url.pathname.endsWith("/git-upload-pack")) {
            const bandPack = concatBytes(new Uint8Array([1]), extPack);
            const body = concatBytes(pktLine("NAK\n"), pktLine(bandPack), PKT_FLUSH);
            return new Response(body, {
              status: 200,
              headers: { "content-type": "application/x-git-upload-pack-result" },
            });
          }
          return null;
        },
      ],
    });

    // 1. Create source repo and push commit
    const createSrcTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createSrcResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createSrcTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "upstream-m3" }),
    });
    expect(createSrcResp.status).toBe(200);
    const { did: upstreamDid } = (await createSrcResp.json()) as { did: string };

    const srcBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("upstream content\n"));
    const srcTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "README.md", oidBytes: srcBlob.oidBytes }]),
    );
    const srcCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({ treeHex: srcTree.oidHex, message: "upstream commit" }),
    );
    const srcPack = await buildPackfile("sha256", [
      { kind: "object", obj: srcBlob },
      { kind: "object", obj: srcTree },
      { kind: "object", obj: srcCommit },
    ]);
    const pushTok = await alice.mintJwt(upstreamDid, "org.tangled.git.receivePack");
    const pushResp = await SELF.fetch(`${BASE}/${upstreamDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${pushTok}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [`${nullOidHex("sha256")} ${srcCommit.oidHex} refs/heads/main`],
        srcPack,
      ),
    });
    expect(pushResp.status).toBe(200);

    // 2. Local Fork (`sourceTangled`)
    const forkTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const forkResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${forkTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "forked-m3",
        source: {
          $type: "org.tangled.repo.defs#sourceTangled",
          did: upstreamDid,
        },
      }),
    });
    expect(forkResp.status).toBe(200);
    const { did: forkDid } = (await forkResp.json()) as { did: string };

    const forkStatus = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.repo.getImportStatus?repo=${encodeURIComponent(forkDid)}`,
    );
    expect(forkStatus.status).toBe(200);
    expect(await forkStatus.json()).toEqual({ status: "present" });

    const forkBlob = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(forkDid)}&ref=main&path=README.md`,
    );
    expect(forkBlob.status).toBe(200);
    expect(await forkBlob.text()).toBe("upstream content\n");

    // 3. External Import (`sourceExternal`) with authenticated URL (must be private)
    const badPubExtTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const badPubExt = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${badPubExtTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "bad-auth-public",
        private: false,
        source: {
          $type: "org.tangled.repo.defs#sourceExternal",
          uri: "https://gituser:secretpass@git-remote.example.test/org/demo.git",
        },
      }),
    });
    expect(badPubExt.status).toBe(400);

    const extTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const extResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${extTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "imported-ext-m3",
        private: true,
        source: {
          $type: "org.tangled.repo.defs#sourceExternal",
          uri: "https://gituser:secretpass@git-remote.example.test/org/demo.git",
        },
      }),
    });
    expect(extResp.status).toBe(200);
    const { did: importedDid } = (await extResp.json()) as { did: string };
    expect(seenExternalAuth.some((h) => h === basicAuth("gituser", "secretpass"))).toBe(true);

    const extStatusTok = await alice.mintJwt(importedDid, "org.tangled.repo.getImportStatus");
    const extStatus = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.repo.getImportStatus?repo=${encodeURIComponent(importedDid)}`,
      { headers: { Authorization: `Bearer ${extStatusTok}` } },
    );
    expect(extStatus.status).toBe(200);
    expect(await extStatus.json()).toEqual({ status: "present" });

    const extBlobTok = await alice.mintJwt(importedDid, "org.tangled.git.getBlob");
    const extBlobResp = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(importedDid)}&ref=main&path=REMOTE.md`,
      { headers: { Authorization: `Bearer ${extBlobTok}` } },
    );
    expect(extBlobResp.status).toBe(200);
    expect(await extBlobResp.text()).toBe("imported from remote\n");
  });

  it("completes Handover (handoverRepo -> signed ackHandover verification & tampered 403 rejection)", async () => {
    const admin = await createTestAccount(ADMIN_DID, "admin.test");
    let capturedAck: Record<string, unknown> | null = null;

    // Fetch our knot's real secp256k1 DID document so foster ackHandover can verify our origin signature
    const knotDidResp = await SELF.fetch(`${BASE}/.well-known/did.json`);
    expect(knotDidResp.status).toBe(200);
    const knotDidDoc = (await knotDidResp.json()) as {
      verificationMethod: { publicKeyMultibase: string }[];
    };
    const knotMultikey = knotDidDoc.verificationMethod[0]!.publicKeyMultibase;

    const extraDidDocs: Record<string, Record<string, unknown>> = {
      [KNOT_DID]: knotDidDoc as unknown as Record<string, unknown>,
    };

    installMockPlc([admin], {
      extraDidDocs,
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://foster.example.test") {
            return null;
          }
          if (url.pathname === "/xrpc/org.tangled.knot.describeKnot") {
            return Response.json({
              did: "did:web:foster.example.test",
              version: "1.0.0",
              capabilities: ["tangled1.0", "knot-foster"],
            });
          }
          if (url.pathname === "/xrpc/com.atproto.sync.getRepo") {
            return new Response(null, { status: 404 });
          }
          if (url.pathname === "/xrpc/org.tangled.temp.server.ackHandover") {
            capturedAck = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
            return Response.json({});
          }
          return null;
        },
      ],
    });

    // 1. Create a public repo on origin
    const createTok = await admin.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
    const createResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name: "handover-demo" }),
    });
    expect(createResp.status).toBe(200);
    const { did: repoDid } = (await createResp.json()) as { did: string };

    // 2. Origin triggers `handoverRepo` -> signs DAG-CBOR `ackHandover` and sends to foster
    const hoTok = await admin.mintJwt(KNOT_DID, "org.tangled.temp.server.handoverRepo");
    const hoResp = await SELF.fetch(`${BASE}/xrpc/org.tangled.temp.server.handoverRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${hoTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repoDid,
        fosterUrl: "https://foster.example.test",
      }),
    });
    expect(hoResp.status).toBe(200);
    expect(await hoResp.json()).toEqual({ repoDid, state: "done" });
    expect(capturedAck).not.toBeNull();
    expect(capturedAck!.context).toBe("org.tangled.temp.handover.ack.v1");
    expect(capturedAck!.repoDid).toBe(repoDid);

    // 3. Verify Foster `ackHandover` on our real WASM node using a freshly seeded shadow repo
    const shadowDid = "did:plc:m3shadowhandover0000000001";
    const fosterEnv: Env = {
      ...env,
      KNOT_LEGACY_ADMIN_SECRET: "foster-admin-secret",
    };

    const seedResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.seedRepo`, {
        method: "POST",
        headers: {
          Authorization: basicAuth("admin", "foster-admin-secret"),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repoDid: shadowDid,
          manifest: { owner: admin.did, name: "shadow-demo" },
          records: [],
        }),
      }),
      fosterEnv,
    );
    expect(seedResp.status).toBe(200);

    // Register `repoDid` DID document with origin knot's secp256k1 key so ackHandover verifies it cleanly
    extraDidDocs[repoDid] = {
      id: repoDid,
      verificationMethod: [
        {
          id: `${repoDid}#atproto`,
          type: "Multikey",
          controller: repoDid,
          publicKeyMultibase: knotMultikey,
        },
      ],
      service: [
        {
          id: "#atproto_pds",
          type: "AtprotoPersonalDataServer",
          serviceEndpoint: BASE,
        },
        {
          id: "#tangled_knot",
          type: "TangledKnot",
          serviceEndpoint: BASE,
        },
      ],
    };

    // Reset handover state on `repoDid` to simulate foster receiving origin's signed ackHandover
    const repoStub = env.REPO_DO.getByName(repoDid);
    await runInDurableObject(repoStub, (_instance, state) => {
      state.storage.sql.exec("DELETE FROM handover_state");
    });

    // Tampered payload (modified `records`) MUST be rejected with 403 Forbidden
    const tamperedResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...capturedAck!,
          records: 999,
        }),
      }),
      fosterEnv,
    );
    expect(tamperedResp.status).toBe(403);

    // Valid knot-signed `ackHandover` succeeds (200 {}) and retires shadow
    const validAckResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(capturedAck!),
      }),
      fosterEnv,
    );
    expect(validAckResp.status).toBe(200);

    // Idempotent replay succeeds (200 {})
    const replayAckResp = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(capturedAck!),
      }),
      fosterEnv,
    );
    expect(replayAckResp.status).toBe(200);

    // Retired shadow rejects further `seedRepo` with 409 HandoverConflict
    const retiredSeed = await fetchWithEnv(
      new Request(`${BASE}/xrpc/org.tangled.temp.server.seedRepo`, {
        method: "POST",
        headers: {
          Authorization: basicAuth("admin", "foster-admin-secret"),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repoDid,
          manifest: { owner: admin.did, name: "handover-demo" },
          records: [],
        }),
      }),
      fosterEnv,
    );
    expect(retiredSeed.status).toBe(409);
  });
});
