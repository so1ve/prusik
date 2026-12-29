import { SELF, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHostBridge } from "../src/bridge.js";
import { buildKnotConfig } from "../src/config.js";
import { base64ToBytes, bytesToBase64 } from "../src/encoding.js";
import type { RpcEnvelope } from "../src/errors.js";
import { handleComputeRpc } from "../src/offload.js";
import { handleNotifyQueue, type NotifyWriteQueueMessage } from "../src/queue.js";
import type {
  PackLocationDto,
  PackMetaDto,
  RefSnapshotDto,
  RepoGitSnapshotDto,
} from "../src/repo/git-store.js";
import { wasmRunRepoCompaction, type CompactionSummaryDto } from "../src/wasm-runtime.js";
import {
  buildCommitPayload,
  buildPackfile,
  buildReceivePackBody,
  buildTreePayload,
  createTestAccount,
  fetchWithEnv,
  hashGitObject,
  installMockPlc,
  nullOidHex,
  requestBodyToText,
  type BuiltGitObject,
  type TestAccount,
} from "./helpers.js";

const BASE = "https://knot.test.local";
const KNOT_DID = "did:web:knot.test.local";
const OFFLOAD_SECRET = "offload-bearer-secret-999";
const TEXT_ENCODER = new TextEncoder();

interface SeededRepoFixture {
  repoDid: string;
  baseBlob: BuiltGitObject;
  orphanBlob: BuiltGitObject;
  baseTree: BuiltGitObject;
  baseCommit: BuiltGitObject;
}

async function seedRepoWithBasePack(
  alice: TestAccount,
  name: string,
): Promise<SeededRepoFixture> {
  const baseBlob = await hashGitObject("sha256", "blob", TEXT_ENCODER.encode("base inline content\n"));
  const orphanBlob = await hashGitObject(
    "sha256",
    "blob",
    TEXT_ENCODER.encode("unreachable orphan\n"),
  );
  const baseTree = await hashGitObject(
    "sha256",
    "tree",
    buildTreePayload([{ mode: "100644", name: "base.txt", oidBytes: baseBlob.oidBytes }]),
  );
  const baseCommit = await hashGitObject(
    "sha256",
    "commit",
    buildCommitPayload({ treeHex: baseTree.oidHex, message: "base inline push" }),
  );
  const basePack = await buildPackfile("sha256", [
    { kind: "object", obj: baseBlob },
    { kind: "object", obj: orphanBlob },
    { kind: "object", obj: baseTree },
    { kind: "object", obj: baseCommit },
  ]);

  const createTok = await alice.mintJwt(KNOT_DID, "org.tangled.repo.createRepo");
  const createResp = await fetchWithEnv(
    new Request(`${BASE}/xrpc/org.tangled.repo.createRepo`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${createTok}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name }),
    }),
    env,
  );
  expect(createResp.status).toBe(200);
  const { did: repoDid } = (await createResp.json()) as { did: string };

  const pushTok = await alice.mintJwt(repoDid, "org.tangled.git.receivePack");
  const pushResp = await fetchWithEnv(
    new Request(`${BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${pushTok}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: buildReceivePackBody(
        [`${nullOidHex("sha256")} ${baseCommit.oidHex} refs/heads/main`],
        basePack,
      ),
    }),
    env,
  );
  expect(pushResp.status).toBe(200);
  expect(await pushResp.text()).toContain("ok refs/heads/main");

  const stub = env.REPO_DO.getByName(repoDid);
  const pinKeepRes = JSON.parse(
    await stub.rpc(
      "commitPush",
      JSON.stringify({
        ref_updates: [
          {
            name: "refs/tngl/keep/pr-offload",
            transition: { kind: "create", new: baseCommit.oidHex },
          },
        ],
        new_default_branch: null,
        pack: null,
        objects: [],
        commits: [],
        record_writes: [],
        at_commit: null,
        outbox: null,
      }),
    ),
  ) as RpcEnvelope<unknown>;
  expect("ok" in pinKeepRes).toBe(true);

  return { repoDid, baseBlob, orphanBlob, baseTree, baseCommit };
}

function makeOffloadEnv(): Env {
  return {
    ...env,
    COMPUTE_OFFLOAD_URL: "https://compute.example.test",
    COMPUTE_OFFLOAD_SECRET: OFFLOAD_SECRET,
    COMPUTE_OFFLOAD_THRESHOLD_BYTES: "32",
  };
}

function encodeFirstPackHeaderByte(type: "commit" | "tree" | "blob" | "tag", size: number): number {
  const typeNum = type === "commit" ? 1 : type === "tree" ? 2 : type === "blob" ? 3 : 4;
  let first = ((typeNum & 0x07) << 4) | (size & 0x0f);
  if (size >>> 4 > 0) {
    first |= 0x80;
  }
  return first;
}

/**
 * Computes exact byte offsets and compressed lengths for non-delta PACK v2
 * entries built by `buildPackfile` so `PackObjectReader` reads offloaded R2 packs.
 */
function locatePackEntriesForTest(
  pack: Uint8Array,
  packId: string,
  objs: readonly { type: "commit" | "tree" | "blob" | "tag"; oidHex: string; payload: Uint8Array }[],
): PackLocationDto[] {
  const bodyEnd = pack.byteLength - 32;
  const starts: number[] = [];
  let pos = 12;

  for (let i = 0; i < objs.length; i++) {
    starts.push(pos);
    while (pos < bodyEnd && (pack[pos]! & 0x80) !== 0) {
      pos++;
    }
    pos++;
    if (i + 1 < objs.length) {
      const nextObj = objs[i + 1]!;
      const expectedFirstByte = encodeFirstPackHeaderByte(nextObj.type, nextObj.payload.byteLength);
      let found = -1;
      for (let scan = pos + 6; scan < bodyEnd - 2; scan++) {
        if (pack[scan] !== expectedFirstByte) {
          continue;
        }
        let hPos = scan;
        while (hPos < bodyEnd && (pack[hPos]! & 0x80) !== 0) {
          hPos++;
        }
        hPos++;
        if (
          hPos + 1 < bodyEnd &&
          pack[hPos] === 0x78 &&
          (pack[hPos]! * 256 + pack[hPos + 1]!) % 31 === 0
        ) {
          found = scan;
          break;
        }
      }
      if (found === -1) {
        throw new Error(`failed to locate pack entry ${i + 1}`);
      }
      pos = found;
    } else {
      pos = bodyEnd;
    }
  }

  return objs.map((obj, idx) => {
    const offset = starts[idx]!;
    const end = idx + 1 < starts.length ? starts[idx + 1]! : bodyEnd;
    return {
      oid: obj.oidHex,
      kind: obj.type,
      pack_id: packId,
      pack_offset: offset,
      compressed_len: end - offset,
      uncompressed_len: obj.payload.byteLength,
      delta_base: null,
    };
  });
}

describe("Stateless Compute Offload, Streaming Receive-Pack, and Notify Queue", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("exports RepoGitSnapshot and offloads heavy ingest-pack with R2 staging cleanup", async () => {
    const alice = await createTestAccount("did:plc:m3offloadingest000000001", "offload-ingest.test");
    const computeCalls: { path: string; auth: string | null; body: Record<string, unknown> }[] = [];
    let capturedStagingKey: string | null = null;

    const offloadBlob = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode("offloaded pack content\n"),
    );

    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-ingest-repo");

    const offloadTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([
        { mode: "100644", name: "base.txt", oidBytes: seeded.baseBlob.oidBytes },
        { mode: "100644", name: "offload.txt", oidBytes: offloadBlob.oidBytes },
      ]),
    );
    const offloadCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({
        treeHex: offloadTree.oidHex,
        parentsHex: [seeded.baseCommit.oidHex],
        timestampSecs: 1_700_000_100,
        message: "offloaded push",
      }),
    );
    const offloadPack = await buildPackfile("sha256", [
      { kind: "object", obj: offloadBlob },
      { kind: "object", obj: offloadTree },
      { kind: "object", obj: offloadCommit },
    ]);

    // Verify RepoDO exportGitSnapshot before offload
    const stub = env.REPO_DO.getByName(seeded.repoDid);
    const snapshotRpc = JSON.parse(
      await stub.rpc("exportGitSnapshot", "{}"),
    ) as RpcEnvelope<RepoGitSnapshotDto>;
    expect("ok" in snapshotRpc).toBe(true);
    if ("ok" in snapshotRpc) {
      expect(snapshotRpc.ok.object_format).toBe("sha256");
      expect(snapshotRpc.ok.default_branch).toBe("main");
      expect(snapshotRpc.ok.refs["refs/heads/main"]).toBe(seeded.baseCommit.oidHex);
      expect(snapshotRpc.ok.refs["refs/tngl/keep/pr-offload"]).toBe(seeded.baseCommit.oidHex);
      expect(snapshotRpc.ok.packs).toHaveLength(1);
      expect(snapshotRpc.ok.packs[0]?.state).toBe("Active");
      expect(snapshotRpc.ok.packs[0]?.inline_bytes).toBeTypeOf("string");
      expect(snapshotRpc.ok.objects).toHaveLength(4);
      expect(snapshotRpc.ok.commits.map((c) => c.oid)).toEqual([seeded.baseCommit.oidHex]);
    }

    vi.restoreAllMocks();
    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://compute.example.test") {
            return null;
          }
          const reqHeaders = new Headers(init?.headers);
          const auth = reqHeaders.get("Authorization");
          const parsed = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          computeCalls.push({ path: url.pathname, auth, body: parsed });

          if (url.pathname !== "/_internal/compute/ingest-pack") {
            return null;
          }
          const packId = "offload-pack-1";
          const repoDid = parsed.repo_did as string;
          const packKey = `packs/${repoDid}/${packId}.pack`;
          capturedStagingKey = parsed.staging_key as string;
          const staged = await env.OBJECTS.get(capturedStagingKey);
          if (!staged) {
            return Response.json({ error: "NotFound", message: "missing staged pack" }, { status: 404 });
          }
          const rawPack = new Uint8Array(await staged.arrayBuffer());
          await env.OBJECTS.put(packKey, rawPack);
          const objects = locatePackEntriesForTest(rawPack, packId, [
            offloadBlob,
            offloadTree,
            offloadCommit,
          ]);
          return Response.json({
            pack_id: packId,
            byte_size: rawPack.byteLength,
            object_count: 3,
            pack_key: packKey,
            objects,
            commits: [
              {
                oid: offloadCommit.oidHex,
                tree_oid: offloadTree.oidHex,
                parents: [seeded.baseCommit.oidHex],
                author_time: 1_700_000_100,
                committer_time: 1_700_000_100,
                author_line: "Alice <alice@example.test>",
                summary: "offloaded push",
              },
            ],
          });
        },
      ],
    });

    const pushTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const pushResp = await fetchWithEnv(
      new Request(`${BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${pushTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
        },
        body: buildReceivePackBody(
          [`${seeded.baseCommit.oidHex} ${offloadCommit.oidHex} refs/heads/main`],
          offloadPack,
        ),
      }),
      makeOffloadEnv(),
    );
    expect(pushResp.status).toBe(200);
    expect(await pushResp.text()).toContain("ok refs/heads/main");

    const ingestCall = computeCalls.find((c) => c.path === "/_internal/compute/ingest-pack");
    expect(ingestCall?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    const ingestBody = ingestCall?.body as {
      staging_key?: string;
      pack_bytes?: string;
      limits?: { max_pack_bytes: number };
      git_snapshot?: RepoGitSnapshotDto;
    };
    expect(ingestBody.staging_key).toMatch(
      new RegExp(`^staging/packs/${seeded.repoDid}/.+\\.pack$`),
    );
    expect(ingestBody.pack_bytes).toBeUndefined();
    expect(ingestBody.limits?.max_pack_bytes).toBeGreaterThan(64 * 1024 * 1024);
    expect(ingestBody.git_snapshot?.refs["refs/heads/main"]).toBe(seeded.baseCommit.oidHex);
    expect(ingestBody.git_snapshot?.packs[0]?.inline_bytes).toBeTypeOf("string");
    expect(ingestBody.git_snapshot?.objects).toHaveLength(4);
    expect(capturedStagingKey).toBe(ingestBody.staging_key);
    expect(await env.OBJECTS.head(capturedStagingKey!)).toBeNull();

    const readOffloaded = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=offload.txt`,
    );
    expect(readOffloaded.status).toBe(200);
    expect(await readOffloaded.text()).toBe("offloaded pack content\n");
  });

  it("offloads stateless compaction returning swap_tx and atomically swaps RepoDO packs", async () => {
    const alice = await createTestAccount("did:plc:m3offloadcompact00000001", "offload-compact.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-compact-repo");

    const compactedL1Pack = await buildPackfile("sha256", [
      { kind: "object", obj: seeded.baseBlob },
      { kind: "object", obj: seeded.baseTree },
      { kind: "object", obj: seeded.baseCommit },
    ]);

    const compactCalls: { auth: string | null; body: Record<string, unknown> }[] = [];
    vi.restoreAllMocks();
    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (
            url.origin !== "https://compute.example.test" ||
            url.pathname !== "/_internal/compute/compact"
          ) {
            return null;
          }
          const reqHeaders = new Headers(init?.headers);
          const parsed = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          compactCalls.push({ auth: reqHeaders.get("Authorization"), body: parsed });

          const repoDid = parsed.repo_did as string;
          const snap = parsed.git_snapshot as RepoGitSnapshotDto;
          const l1PackId = "l1-offload-1";
          const l1Key = `packs/${repoDid}/${l1PackId}.pack`;
          await env.OBJECTS.put(l1Key, compactedL1Pack);

          const l1Objects = locatePackEntriesForTest(compactedL1Pack, l1PackId, [
            seeded.baseBlob,
            seeded.baseTree,
            seeded.baseCommit,
          ]);
          const retirePackIds = snap.packs
            .filter((p) => p.state === "Active")
            .map((p) => p.pack_id);
          const retiringAt = Math.floor(Date.now() / 1000) + 900;

          return Response.json({
            new_pack_id: l1PackId,
            packs_merged: retirePackIds.length,
            packs_retired: retirePackIds.length,
            objects_kept: l1Objects.length,
            objects_pruned: 1,
            bytes_written: compactedL1Pack.byteLength,
            bytes_reclaimed: 64,
            swap_tx: {
              new_pack: {
                pack_id: l1PackId,
                level: 1,
                byte_size: compactedL1Pack.byteLength,
                object_count: l1Objects.length,
                state: "Active",
                created_at_secs: Math.floor(Date.now() / 1000),
              },
              new_objects: l1Objects,
              retire_pack_ids: retirePackIds,
              retiring_at: retiringAt,
            },
          } satisfies CompactionSummaryDto);
        },
      ],
    });

    const offloadEnv = makeOffloadEnv();
    const configJson = JSON.stringify(buildKnotConfig(offloadEnv));
    const bridge = createHostBridge(offloadEnv);
    const compactSummary = await wasmRunRepoCompaction(
      seeded.repoDid,
      configJson,
      offloadEnv.KNOT_SIGNING_KEY_HEX!,
      bridge,
    );
    expect(compactSummary.new_pack_id).toBe("l1-offload-1");
    expect(compactSummary.objects_pruned).toBe(1);
    expect(compactSummary.swap_tx).toBeUndefined();

    expect(compactCalls).toHaveLength(1);
    expect(compactCalls[0]?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    const compactReqBody = compactCalls[0]?.body as {
      repo_did: string;
      git_snapshot?: RepoGitSnapshotDto;
    };
    expect(compactReqBody.repo_did).toBe(seeded.repoDid);
    expect(compactReqBody.git_snapshot?.refs["refs/tngl/keep/pr-offload"]).toBe(
      seeded.baseCommit.oidHex,
    );

    const stub = env.REPO_DO.getByName(seeded.repoDid);
    const packsAfter = JSON.parse(await stub.rpc("listPacks", "{}")) as RpcEnvelope<PackMetaDto[]>;
    expect("ok" in packsAfter).toBe(true);
    if ("ok" in packsAfter) {
      expect(
        packsAfter.ok.filter((p) => p.state === "Active" && p.level === 1).map((p) => p.pack_id),
      ).toEqual(["l1-offload-1"]);
      expect(
        packsAfter.ok.filter((p) => typeof p.state === "object" && "Retiring" in p.state),
      ).toHaveLength(1);
    }

    const lookupAfter = JSON.parse(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [seeded.baseBlob.oidHex, seeded.orphanBlob.oidHex] }),
      ),
    ) as RpcEnvelope<(PackLocationDto | null)[]>;
    expect("ok" in lookupAfter).toBe(true);
    if ("ok" in lookupAfter) {
      expect(lookupAfter.ok[0]?.pack_id).toBe("l1-offload-1");
      expect(lookupAfter.ok[1]).toBeNull();
    }

    const readCompacted = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=base.txt`,
    );
    expect(readCompacted.status).toBe(200);
    expect(await readCompacted.text()).toBe("base inline content\n");
  });

  it("handleComputeRpc handles runHeavyRead, max_response_bytes too_large, and 401 unauthorized", async () => {
    installMockPlc([], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://compute.example.test") {
            return null;
          }
          const auth = new Headers(init?.headers).get("Authorization");
          if (auth !== `Bearer ${OFFLOAD_SECRET}`) {
            return Response.json(
              { error: "AuthenticationRequired", message: "bad compute bearer" },
              { status: 401 },
            );
          }
          if (url.pathname === "/_internal/compute/read") {
            return new Response(new Uint8Array([0xde, 0xad, 0xbe, 0xef]), {
              status: 200,
              headers: { "content-type": "application/octet-stream" },
            });
          }
          return null;
        },
      ],
    });

    const offloadEnv = makeOffloadEnv();
    const repoDid = "did:plc:m3computeread00000000001";

    const readRes = JSON.parse(
      await handleComputeRpc(
        offloadEnv,
        "runHeavyRead",
        JSON.stringify({ repo_did: repoDid, max_response_bytes: 16 }),
      ),
    ) as RpcEnvelope<{ body_b64: string }>;
    expect(readRes).toEqual({
      ok: { body_b64: bytesToBase64(new Uint8Array([0xde, 0xad, 0xbe, 0xef])) },
    });

    const tooLargeRes = JSON.parse(
      await handleComputeRpc(
        offloadEnv,
        "runHeavyRead",
        JSON.stringify({ repo_did: repoDid, max_response_bytes: 2 }),
      ),
    ) as RpcEnvelope<unknown>;
    expect("err" in tooLargeRes && tooLargeRes.err.code).toBe("too_large");

    const badSecretRes = JSON.parse(
      await handleComputeRpc(
        { ...offloadEnv, COMPUTE_OFFLOAD_SECRET: "wrong-secret" },
        "runCompaction",
        JSON.stringify({ repo_did: repoDid }),
      ),
    ) as RpcEnvelope<unknown>;
    expect("err" in badSecretRes && badSecretRes.err.code).toBe("unauthorized");
  });

  it("streaming giant git-receive-pack enforces pre-compute auth, secret fail-closed, snapshot cleanup on error, and atomic commit", async () => {
    const alice = await createTestAccount("did:plc:m3offloadstream000000001", "offload-stream.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-stream-repo");

    const streamBlob = await hashGitObject(
      "sha256",
      "blob",
      TEXT_ENCODER.encode("giant streamed pack content\n"),
    );
    const streamTree = await hashGitObject(
      "sha256",
      "tree",
      buildTreePayload([{ mode: "100644", name: "streamed.txt", oidBytes: streamBlob.oidBytes }]),
    );
    const streamCommit = await hashGitObject(
      "sha256",
      "commit",
      buildCommitPayload({
        treeHex: streamTree.oidHex,
        parentsHex: [seeded.baseCommit.oidHex],
        timestampSecs: 1_700_000_200,
        message: "giant streamed push",
      }),
    );
    const streamPack = await buildPackfile("sha256", [
      { kind: "object", obj: streamBlob },
      { kind: "object", obj: streamTree },
      { kind: "object", obj: streamCommit },
    ]);

    const computeCalls: { auth: string | null; headers: Record<string, string>; bytes: number }[] =
      [];
    let capturedSnapshotKey: string | null = null;
    let capturedSnapshotInReceivePack: RepoGitSnapshotDto | null = null;
    let failNextReceivePack = false;

    vi.restoreAllMocks();
    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (
            url.origin !== "https://compute.example.test" ||
            url.pathname !== "/_internal/compute/receive-pack"
          ) {
            return null;
          }
          const reqHeaders = new Headers(init?.headers);
          const headerObj: Record<string, string> = {};
          reqHeaders.forEach((v, k) => {
            headerObj[k.toLowerCase()] = v;
          });
          const auth = reqHeaders.get("Authorization");
          const snapshotKey = reqHeaders.get("X-Prusik-Snapshot-Key");
          capturedSnapshotKey = snapshotKey;
          if (snapshotKey) {
            const snapObj = await env.OBJECTS.get(snapshotKey);
            if (snapObj) {
              capturedSnapshotInReceivePack = (await snapObj.json()) as RepoGitSnapshotDto;
            }
          }

          let bodyBytes = 0;
          if (init?.body instanceof ReadableStream) {
            bodyBytes = (await new Response(init.body).arrayBuffer()).byteLength;
          } else if (init?.body instanceof Uint8Array) {
            bodyBytes = init.body.byteLength;
          }
          computeCalls.push({ auth, headers: headerObj, bytes: bodyBytes });

          if (failNextReceivePack) {
            failNextReceivePack = false;
            return Response.json(
              { error: "InternalError", message: "simulated compute crash" },
              { status: 500 },
            );
          }

          const repoDid = reqHeaders.get("X-Prusik-Repo-Did")!;
          const packId = "stream-pack-1";
          const packKey = `packs/${repoDid}/${packId}.pack`;
          await env.OBJECTS.put(packKey, streamPack);
          const objects = locatePackEntriesForTest(streamPack, packId, [
            streamBlob,
            streamTree,
            streamCommit,
          ]);

          return Response.json({
            ref_updates: [
              {
                name: "refs/heads/stream-branch",
                transition: { kind: "create", new: streamCommit.oidHex },
              },
            ],
            rejected_commands: [],
            caps: {
              report_status: true,
              report_status_v2: false,
              side_band: false,
              side_band_64k: false,
              quiet: false,
              atomic: false,
              push_options: false,
              delete_refs: false,
              ofs_delta: true,
              object_format: "sha256",
            },
            push_options: [],
            pack: {
              pack_id: packId,
              byte_size: streamPack.byteLength,
              object_count: 3,
              pack_key: packKey,
              objects,
              commits: [
                {
                  oid: streamCommit.oidHex,
                  tree_oid: streamTree.oidHex,
                  parents: [seeded.baseCommit.oidHex],
                  author_time: 1_700_000_200,
                  committer_time: 1_700_000_200,
                  author_line: "Alice <alice@example.test>",
                  summary: "giant streamed push",
                },
              ],
            },
          });
        },
      ],
    });

    const offloadEnv = makeOffloadEnv();

    // 1. Unauthenticated rejected with 401 BEFORE waking compute or staging snapshot in R2
    const giantUnauth = await fetchWithEnv(
      new Request(`${BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: new Uint8Array([1, 2, 3]),
      }),
      offloadEnv,
    );
    expect(giantUnauth.status).toBe(401);
    expect(computeCalls).toHaveLength(0);
    expect(
      (await env.OBJECTS.list({ prefix: `staging/snapshots/${seeded.repoDid}/` })).objects,
    ).toHaveLength(0);

    // 2. Missing COMPUTE_OFFLOAD_SECRET fails closed (503) & cleans R2 snapshot
    const giantNoSecretTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const giantNoSecret = await fetchWithEnv(
      new Request(`${BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantNoSecretTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: new Uint8Array([1, 2, 3]),
      }),
      { ...offloadEnv, COMPUTE_OFFLOAD_SECRET: undefined },
    );
    expect(giantNoSecret.status).toBe(503);
    expect(computeCalls).toHaveLength(0);
    expect(
      (await env.OBJECTS.list({ prefix: `staging/snapshots/${seeded.repoDid}/` })).objects,
    ).toHaveLength(0);

    // 3. Compute failure (HTTP 500) returns 502 AND deletes staged snapshot in `finally`
    failNextReceivePack = true;
    const giantFailTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const giantFail = await fetchWithEnv(
      new Request(`${BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantFailTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: new Uint8Array([4, 5, 6]),
      }),
      offloadEnv,
    );
    expect(giantFail.status).toBe(502);
    expect(capturedSnapshotKey).toMatch(
      new RegExp(`^staging/snapshots/${seeded.repoDid}/.+\\.json$`),
    );
    expect(await env.OBJECTS.head(capturedSnapshotKey!)).toBeNull();

    // 4. Authorized giant streaming push succeeds & commits atomically to RepoDO + FirehoseDO
    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBeforeStream = (
      JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }
    ).ok;

    capturedSnapshotKey = null;
    capturedSnapshotInReceivePack = null;

    const giantStreamBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${streamCommit.oidHex} refs/heads/stream-branch`],
      streamPack,
    );
    const giantAuthTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const giantAuth = await fetchWithEnv(
      new Request(`${BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantAuthTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Encoding": "gzip",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: giantStreamBody,
      }),
      offloadEnv,
    );
    expect(giantAuth.status).toBe(200);
    expect(giantAuth.headers.get("Content-Type")).toBe("application/x-git-receive-pack-result");
    const giantReport = await giantAuth.text();
    expect(giantReport).toContain("unpack ok");
    expect(giantReport).toContain("ok refs/heads/stream-branch");

    const lastCall = computeCalls.at(-1);
    expect(lastCall?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    expect(lastCall?.headers["x-prusik-repo-did"]).toBe(seeded.repoDid);
    expect(lastCall?.headers["x-prusik-object-format"]).toBe("sha256");
    expect(lastCall?.headers["x-prusik-snapshot-key"]).toBe(capturedSnapshotKey);
    expect(lastCall?.headers["content-encoding"]).toBe("gzip");
    const forwardedLimits = JSON.parse(lastCall?.headers["x-prusik-limits"] ?? "{}") as {
      max_pack_bytes?: number;
    };
    expect(forwardedLimits.max_pack_bytes).toBeGreaterThan(64 * 1024 * 1024);
    expect(lastCall?.bytes).toBe(giantStreamBody.byteLength);

    expect(capturedSnapshotInReceivePack).not.toBeNull();
    expect(capturedSnapshotInReceivePack!.object_format).toBe("sha256");
    expect(capturedSnapshotInReceivePack!.refs["refs/heads/main"]).toBe(seeded.baseCommit.oidHex);
    expect(await env.OBJECTS.head(capturedSnapshotKey!)).toBeNull();

    const stub = env.REPO_DO.getByName(seeded.repoDid);
    const refsAfter = JSON.parse(await stub.rpc("listRefs", "{}")) as RpcEnvelope<RefSnapshotDto>;
    expect("ok" in refsAfter && refsAfter.ok.refs["refs/heads/stream-branch"]).toBe(
      streamCommit.oidHex,
    );
    const readStreamed = await SELF.fetch(
      `${BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=stream-branch&path=streamed.txt`,
    );
    expect(readStreamed.status).toBe(200);
    expect(await readStreamed.text()).toBe("giant streamed pack content\n");

    const seqAfterStream = (
      JSON.parse(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }
    ).ok;
    expect(seqAfterStream).toBeGreaterThan(seqBeforeStream);
  });

  it("handleNotifyQueue acknowledges 200 and SSRF-blocked hosts and retries transient 503 with backoff", async () => {
    const queueActions: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const u = new URL(
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
      );
      if (u.hostname === "ok-hook.example.test") {
        return new Response(null, { status: 200 });
      }
      if (u.hostname === "flaky-hook.example.test") {
        return new Response("try again", { status: 503 });
      }
      return new Response("bad", { status: 400 });
    });

    const mkMsg = (
      id: string,
      body: NotifyWriteQueueMessage,
      attempts = 1,
    ): Message<NotifyWriteQueueMessage> => ({
      id,
      timestamp: new Date(),
      body,
      attempts,
      ack: () => queueActions.push(`ack:${id}`),
      retry: (opts) => queueActions.push(`retry:${id}:${opts?.delaySeconds ?? 0}`),
    });

    const batch: MessageBatch<NotifyWriteQueueMessage> = {
      queue: "prusik-notify-retries",
      metadata: { metrics: { backlogCount: 0, backlogBytes: 0 } },
      messages: [
        mkMsg("m-ok", {
          kind: "notify_write",
          url: "https://ok-hook.example.test/xrpc/org.tangled.space.notifyWrite",
          headers: [["content-type", "application/json"]],
          body: "{}",
        }),
        mkMsg(
          "m-flaky",
          {
            kind: "notify_write",
            url: "https://flaky-hook.example.test/xrpc/org.tangled.space.notifyWrite",
            headers: [["content-type", "application/json"]],
            body: "{}",
          },
          2,
        ),
        mkMsg("m-ssrf", {
          kind: "notify_write",
          url: "http://169.254.169.254/xrpc/org.tangled.space.notifyWrite",
          headers: [["content-type", "application/json"]],
          body: "{}",
        }),
      ],
      ackAll: () => {},
      retryAll: () => {},
    };

    const qCtx = createExecutionContext();
    await handleNotifyQueue(batch, env, qCtx);
    await waitOnExecutionContext(qCtx);
    expect(queueActions).toEqual(["ack:m-ok", "retry:m-flaky:10", "ack:m-ssrf"]);
  });
});
