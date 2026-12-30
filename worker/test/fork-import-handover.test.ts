import { SELF } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  PKT_FLUSH,
  TEST_BASE,
  basicAuth,
  buildSimpleCommitPack,
  concatBytes,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  getHeaderValue,
  installMockPlc,
  pktLine,
  postSignedXrpc,
} from "./helpers.js";

describe("Fork and External Import", () => {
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
});
