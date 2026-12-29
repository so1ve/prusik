import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  PKT_FLUSH,
  TEST_ADMIN_DID,
  TEST_BASE,
  TEST_KNOT_DID,
  basicAuth,
  buildSimpleCommitPack,
  concatBytes,
  createIsolatedKnotEnv,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  fetchWithEnv,
  getHeaderValue,
  installMockPlc,
  pktLine,
  postSignedXrpc,
  requestBodyToText,
} from "./helpers.js";

const FOSTER_BASE = "https://foster.example.test";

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
    const { commit: extCommit, pack: extPack } = await buildSimpleCommitPack({
      files: { "REMOTE.md": "imported from remote\n" },
      message: "external commit",
    });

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
    const { repoDid: upstreamDid } = await createRepoAndPush(alice, {
      name: "upstream-m3",
      files: { "README.md": "upstream content\n" },
      message: "upstream commit",
    });

    // 2. Local Fork (`sourceTangled`)
    const { did: forkDid } = await createRepo(alice, {
      name: "forked-m3",
      source: {
        $type: "org.tangled.repo.defs#sourceTangled",
        did: upstreamDid,
      },
    });

    const forkStatus = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.repo.getImportStatus?repo=${encodeURIComponent(forkDid)}`,
    );
    expect(forkStatus.status).toBe(200);
    expect(await forkStatus.json()).toEqual({ status: "present" });

    const forkBlob = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(forkDid)}&ref=main&path=README.md`,
    );
    expect(forkBlob.status).toBe(200);
    expect(await forkBlob.text()).toBe("upstream content\n");

    // 3. External Import (`sourceExternal`) with authenticated URL (must be private)
    const badPubExt = await postSignedXrpc(alice, "org.tangled.repo.createRepo", {
      name: "bad-auth-public",
      private: false,
      source: {
        $type: "org.tangled.repo.defs#sourceExternal",
        uri: "https://gituser:secretpass@git-remote.example.test/org/demo.git",
      },
    });
    expect(badPubExt.status).toBe(400);

    const { did: importedDid } = await createRepo(alice, {
      name: "imported-ext-m3",
      private: true,
      source: {
        $type: "org.tangled.repo.defs#sourceExternal",
        uri: "https://gituser:secretpass@git-remote.example.test/org/demo.git",
      },
    });
    expect(seenExternalAuth.some((h) => h === basicAuth("gituser", "secretpass"))).toBe(true);

    const extStatusTok = await alice.mintJwt(importedDid, "org.tangled.repo.getImportStatus");
    const extStatus = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.repo.getImportStatus?repo=${encodeURIComponent(importedDid)}`,
      { headers: { Authorization: `Bearer ${extStatusTok}` } },
    );
    expect(extStatus.status).toBe(200);
    expect(await extStatus.json()).toEqual({ status: "present" });

    const extBlobTok = await alice.mintJwt(importedDid, "org.tangled.git.getBlob");
    const extBlobResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(importedDid)}&ref=main&path=REMOTE.md`,
      { headers: { Authorization: `Bearer ${extBlobTok}` } },
    );
    expect(extBlobResp.status).toBe(200);
    expect(await extBlobResp.text()).toBe("imported from remote\n");
  });

  it("completes Handover (origin handoverRepo -> isolated foster seedRepo + signed ackHandover verification & tampered 403 rejection)", async () => {
    const admin = await createTestAccount(TEST_ADMIN_DID, "admin.test");
    let capturedAck: Record<string, unknown> | null = null;

    // Fetch origin knot's real secp256k1 DID document so foster ackHandover verifies our signature
    const knotDidResp = await SELF.fetch(`${TEST_BASE}/.well-known/did.json`);
    expect(knotDidResp.status).toBe(200);
    const knotDidDoc = (await knotDidResp.json()) as {
      verificationMethod: { publicKeyMultibase: string }[];
    };
    const knotMultikey = knotDidDoc.verificationMethod[0]!.publicKeyMultibase;

    const extraDidDocs: Record<string, Record<string, unknown>> = {
      [TEST_KNOT_DID]: knotDidDoc as unknown as Record<string, unknown>,
    };

    installMockPlc([admin], {
      extraDidDocs,
      interceptors: [
        async (url, init) => {
          if (url.origin !== FOSTER_BASE) {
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

    // 1. Create a public repo on origin knot
    const { did: repoDid } = await createRepo(admin, { name: "handover-demo" });

    // 2. Origin triggers `handoverRepo` -> signs DAG-CBOR `ackHandover` and sends to foster
    const hoResp = await postSignedXrpc(admin, "org.tangled.temp.server.handoverRepo", {
      repoDid,
      fosterUrl: FOSTER_BASE,
    });
    expect(hoResp.status).toBe(200);
    expect(await hoResp.json()).toEqual({ repoDid, state: "done" });
    expect(capturedAck).not.toBeNull();
    expect(capturedAck!.context).toBe("org.tangled.temp.handover.ack.v1");
    expect(capturedAck!.repoDid).toBe(repoDid);

    // 3. Spin up an isolated foster knot (separate RepoDO/RegistryDO instances, zero raw SQL)
    const fosterEnv = createIsolatedKnotEnv(env, "foster-knot", {
      PRUSIK_HOSTNAME: "foster.example.test",
      PRUSIK_SERVICE_URL: FOSTER_BASE,
      PRUSIK_LEGACY_ADMIN_SECRET: "foster-admin-secret",
    });

    // Seed shadow repository for `repoDid` on the isolated foster knot
    const seedResp = await fetchWithEnv(
      new Request(`${FOSTER_BASE}/xrpc/org.tangled.temp.server.seedRepo`, {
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
    expect(seedResp.status).toBe(200);

    // Publish `repoDid` DID document with origin knot's secp256k1 key so foster verifies it cleanly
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
          serviceEndpoint: TEST_BASE,
        },
        {
          id: "#tangled_knot",
          type: "TangledKnot",
          serviceEndpoint: TEST_BASE,
        },
      ],
    };

    // Tampered payload (modified `records`) MUST be rejected with 403 Forbidden
    const tamperedResp = await fetchWithEnv(
      new Request(`${FOSTER_BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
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

    // Valid knot-signed `ackHandover` succeeds (200 {}) and retires the foster shadow
    const validAckResp = await fetchWithEnv(
      new Request(`${FOSTER_BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(capturedAck!),
      }),
      fosterEnv,
    );
    expect(validAckResp.status).toBe(200);

    // Idempotent replay succeeds (200 {})
    const replayAckResp = await fetchWithEnv(
      new Request(`${FOSTER_BASE}/xrpc/org.tangled.temp.server.ackHandover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(capturedAck!),
      }),
      fosterEnv,
    );
    expect(replayAckResp.status).toBe(200);

    // Retired shadow rejects further `seedRepo` with 409 HandoverConflict
    const retiredSeed = await fetchWithEnv(
      new Request(`${FOSTER_BASE}/xrpc/org.tangled.temp.server.seedRepo`, {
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
