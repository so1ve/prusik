import { SELF, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildKnotConfig } from "../src/config.js";
import type {
  PackLocationDto,
  PackMetaDto,
  RefSnapshotDto,
  RepoGitSnapshotDto,
} from "../src/do/repo/git-store.js";
import { MAX_LARGE_BODY_BYTES } from "../src/index.js";
import { bytesToBase64 } from "../src/lib/encoding.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import {
  computePoolShardName,
  dispatchStreamingReceivePack,
  handleComputeRpc,
  mapComputeHttpStatus,
  type StreamingReceivePackPlanDto,
} from "../src/runtime/offload.js";
import { handleNotifyQueue, type SpaceNotifyQueueMessage } from "../src/runtime/queue.js";
import { wasmRunRepoCompaction, type CompactionSummaryDto } from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  buildReceivePackBody,
  buildSimpleCommitPack,
  createRepoAndPush,
  createTestAccount,
  fetchWithEnv,
  installMockPlc,
  nullOidHex,
  parseEnvelope,
  requestBodyToText,
  type BuiltGitObject,
  type TestAccount,
} from "./helpers.js";

const OFFLOAD_SECRET = "offload-bearer-secret-999";
const TEXT_ENCODER = new TextEncoder();

interface SeededRepoFixture {
  repoDid: string;
  baseBlob: BuiltGitObject;
  orphanBlob: BuiltGitObject;
  baseTree: BuiltGitObject;
  baseCommit: BuiltGitObject;
}

async function seedRepoWithBasePack(alice: TestAccount, name: string): Promise<SeededRepoFixture> {
  const pushed = await createRepoAndPush(alice, {
    name,
    files: { "base.txt": "base inline content\n" },
    extraBlobs: ["unreachable orphan\n"],
    message: "base inline push",
    env,
  });

  const stub = env.REPO_DO.getByName(pushed.repoDid);
  const pinKeepRes = parseEnvelope(
    await stub.rpc(
      "commitPush",
      JSON.stringify({
        ref_updates: [
          {
            name: "refs/tngl/keep/pr-offload",
            transition: { kind: "create", new: pushed.commit.oidHex },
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
  );
  expect("ok" in pinKeepRes).toBe(true);

  return {
    repoDid: pushed.repoDid,
    baseBlob: pushed.blobs["base.txt"]!,
    orphanBlob: pushed.extraBlobs[0]!,
    baseTree: pushed.tree,
    baseCommit: pushed.commit,
  };
}

function makeOffloadEnv(): Env {
  return {
    ...env,
    PRUSIK_COMPUTE_OFFLOAD_URL: "https://compute.example.test",
    PRUSIK_COMPUTE_SECRET: OFFLOAD_SECRET,
    PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "32",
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

function buildOffloadedReceivePackPayload(params: {
  packId: string;
  packKey: string;
  pack: Uint8Array;
  branchRef: string;
  blob: BuiltGitObject;
  tree: BuiltGitObject;
  commit: BuiltGitObject;
  parentOid: string;
  timestampSecs: number;
  summary: string;
}): Record<string, unknown> {
  return {
    ref_updates: [
      {
        name: params.branchRef,
        transition: { kind: "create", new: params.commit.oidHex },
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
      pack_id: params.packId,
      byte_size: params.pack.byteLength,
      object_count: 3,
      pack_key: params.packKey,
      objects: locatePackEntriesForTest(params.pack, params.packId, [
        params.blob,
        params.tree,
        params.commit,
      ]),
      commits: [
        {
          oid: params.commit.oidHex,
          tree_oid: params.tree.oidHex,
          parents: [params.parentOid],
          author_time: params.timestampSecs,
          committer_time: params.timestampSecs,
          author_line: "Alice <alice@example.test>",
          summary: params.summary,
        },
      ],
    },
  };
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
    let capturedSnapshotKey: string | null = null;
    let capturedSnapshot: RepoGitSnapshotDto | null = null;

    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-ingest-repo");

    const builtOffload = await buildSimpleCommitPack({
      files: { "offload.txt": "offloaded pack content\n" },
      reusedTreeEntries: [
        { mode: "100644", name: "base.txt", oidBytes: seeded.baseBlob.oidBytes },
      ],
      parentsHex: [seeded.baseCommit.oidHex],
      timestampSecs: 1_700_000_100,
      message: "offloaded push",
    });
    const offloadBlob = builtOffload.blobs["offload.txt"]!;

    // Verify RepoDO exportGitSnapshot before offload
    const stub = env.REPO_DO.getByName(seeded.repoDid);
    const snapshotRpc = parseEnvelope<RepoGitSnapshotDto>(
      await stub.rpc("exportGitSnapshot", "{}"),
    );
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
          const parsed = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          computeCalls.push({ path: url.pathname, auth: reqHeaders.get("Authorization"), body: parsed });

          if (url.pathname !== "/_internal/compute/ingest-pack") {
            return null;
          }
          const packId = "offload-pack-1";
          const repoDid = parsed.repo_did as string;
          const packKey = `packs/${repoDid}/${packId}.pack`;
          capturedStagingKey = parsed.staging_key as string;
          capturedSnapshotKey = (parsed.snapshot_key as string | undefined) ?? null;
          if (!capturedSnapshotKey) {
            return Response.json(
              { error: "InvalidRequest", message: "missing snapshot_key" },
              { status: 400 },
            );
          }
          const stagedSnap = await env.OBJECTS.get(capturedSnapshotKey);
          if (!stagedSnap) {
            return Response.json(
              { error: "NotFound", message: "missing staged snapshot" },
              { status: 404 },
            );
          }
          capturedSnapshot = (await stagedSnap.json()) as RepoGitSnapshotDto;
          const staged = await env.OBJECTS.get(capturedStagingKey);
          if (!staged) {
            return Response.json({ error: "NotFound", message: "missing staged pack" }, { status: 404 });
          }
          const rawPack = new Uint8Array(await staged.arrayBuffer());
          await env.OBJECTS.put(packKey, rawPack);
          const objects = locatePackEntriesForTest(rawPack, packId, [
            offloadBlob,
            builtOffload.tree,
            builtOffload.commit,
          ]);
          return Response.json({
            pack_id: packId,
            byte_size: rawPack.byteLength,
            object_count: 3,
            pack_key: packKey,
            objects,
            commits: [
              {
                oid: builtOffload.commit.oidHex,
                tree_oid: builtOffload.tree.oidHex,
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
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${pushTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
        },
        body: buildReceivePackBody(
          [`${seeded.baseCommit.oidHex} ${builtOffload.commit.oidHex} refs/heads/main`],
          builtOffload.pack,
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
      snapshot_key?: string;
      pack_bytes?: string;
      limits?: { max_pack_bytes: number };
      git_snapshot?: RepoGitSnapshotDto;
    };
    expect(ingestBody.staging_key).toMatch(
      new RegExp(`^staging/packs/${seeded.repoDid}/.+\\.pack$`),
    );
    expect(ingestBody.snapshot_key).toMatch(
      new RegExp(`^staging/snapshots/${seeded.repoDid}/.+\\.json$`),
    );
    expect(ingestBody.pack_bytes).toBeUndefined();
    expect(ingestBody.git_snapshot).toBeUndefined();
    expect(ingestBody.limits?.max_pack_bytes).toBeGreaterThan(64 * 1024 * 1024);
    expect(capturedSnapshot).not.toBeNull();
    expect(capturedSnapshot!.refs["refs/heads/main"]).toBe(seeded.baseCommit.oidHex);
    expect(capturedSnapshot!.packs[0]?.inline_bytes).toBeTypeOf("string");
    expect(capturedSnapshot!.objects).toHaveLength(4);
    expect(capturedStagingKey).toBe(ingestBody.staging_key);
    expect(capturedSnapshotKey).toBe(ingestBody.snapshot_key);
    expect(await env.OBJECTS.head(capturedStagingKey!)).toBeNull();
    expect(await env.OBJECTS.head(capturedSnapshotKey!)).toBeNull();

    const readOffloaded = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=offload.txt`,
    );
    expect(readOffloaded.status).toBe(200);
    expect(await readOffloaded.text()).toBe("offloaded pack content\n");
  });

  it("offloads stateless compaction returning swap_tx and atomically swaps RepoDO packs", async () => {
    const alice = await createTestAccount("did:plc:m3offloadcompact00000001", "offload-compact.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-compact-repo");

    const compacted = await buildSimpleCommitPack({
      files: { "base.txt": "base inline content\n" },
      message: "base inline push",
    });

    const compactCalls: { auth: string | null; body: Record<string, unknown> }[] = [];
    let capturedCompactSnapshotKey: string | null = null;
    let capturedCompactSnapshot: RepoGitSnapshotDto | null = null;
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
          capturedCompactSnapshotKey = (parsed.snapshot_key as string | undefined) ?? null;
          if (!capturedCompactSnapshotKey) {
            return Response.json(
              { error: "InvalidRequest", message: "missing snapshot_key" },
              { status: 400 },
            );
          }
          const stagedSnap = await env.OBJECTS.get(capturedCompactSnapshotKey);
          if (!stagedSnap) {
            return Response.json(
              { error: "NotFound", message: "missing staged snapshot" },
              { status: 404 },
            );
          }
          const snap = (await stagedSnap.json()) as RepoGitSnapshotDto;
          capturedCompactSnapshot = snap;
          const l1PackId = "l1-offload-1";
          const l1Key = `packs/${repoDid}/${l1PackId}.pack`;
          await env.OBJECTS.put(l1Key, compacted.pack);

          const l1Objects = locatePackEntriesForTest(compacted.pack, l1PackId, [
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
            bytes_written: compacted.pack.byteLength,
            bytes_reclaimed: 64,
            swap_tx: {
              new_pack: {
                pack_id: l1PackId,
                level: 1,
                byte_size: compacted.pack.byteLength,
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
      offloadEnv.PRUSIK_SIGNING_KEY_HEX!,
      bridge,
    );
    expect(compactSummary.new_pack_id).toBe("l1-offload-1");
    expect(compactSummary.objects_pruned).toBe(1);
    expect(compactSummary.swap_tx).toBeUndefined();

    expect(compactCalls).toHaveLength(1);
    expect(compactCalls[0]?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    const compactReqBody = compactCalls[0]?.body as {
      repo_did: string;
      snapshot_key?: string;
      git_snapshot?: RepoGitSnapshotDto;
    };
    expect(compactReqBody.repo_did).toBe(seeded.repoDid);
    expect(compactReqBody.git_snapshot).toBeUndefined();
    expect(compactReqBody.snapshot_key).toMatch(
      new RegExp(`^staging/snapshots/${seeded.repoDid}/.+\\.json$`),
    );
    const stagedCompactSnap = capturedCompactSnapshot as RepoGitSnapshotDto | null;
    expect(stagedCompactSnap).not.toBeNull();
    expect(stagedCompactSnap!.refs["refs/tngl/keep/pr-offload"]).toBe(seeded.baseCommit.oidHex);
    expect(await env.OBJECTS.head(capturedCompactSnapshotKey!)).toBeNull();

    const stub = env.REPO_DO.getByName(seeded.repoDid);
    const packsAfter = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsAfter).toBe(true);
    if ("ok" in packsAfter) {
      expect(
        packsAfter.ok.filter((p) => p.state === "Active" && p.level === 1).map((p) => p.pack_id),
      ).toEqual(["l1-offload-1"]);
      expect(
        packsAfter.ok.filter((p) => typeof p.state === "object" && "Retiring" in p.state),
      ).toHaveLength(1);
    }

    const lookupAfter = parseEnvelope<(PackLocationDto | null)[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [seeded.baseBlob.oidHex, seeded.orphanBlob.oidHex] }),
      ),
    );
    expect("ok" in lookupAfter).toBe(true);
    if ("ok" in lookupAfter) {
      expect(lookupAfter.ok[0]?.pack_id).toBe("l1-offload-1");
      expect(lookupAfter.ok[1]).toBeNull();
    }

    const readCompacted = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=base.txt`,
    );
    expect(readCompacted.status).toBe(200);
    expect(await readCompacted.text()).toBe("base inline content\n");
  });

  it("handleComputeRpc handles runHeavyRead, runRemoteSync roundtrip, error mapping, and unknown methods", async () => {
    const seenRequests: { path: string; auth: string | null; body: Record<string, unknown> }[] = [];
    const expectedSyncSummary = {
      object_format: "sha256",
      default_branch: "main",
      pack: {
        pack_id: "remote-sync-pack-1",
        byte_size: 512,
        object_count: 3,
        pack_key: "packs/did:plc:m3remotesync000000000001/remote-sync-pack-1.pack",
        objects: [],
        commits: [],
      },
      refs: {
        "refs/heads/main": "ab".repeat(32),
      },
    };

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
          const body = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          seenRequests.push({ path: url.pathname, auth, body });

          if (url.pathname === "/_internal/compute/read") {
            return new Response(new Uint8Array([0xde, 0xad, 0xbe, 0xef]), {
              status: 200,
              headers: { "content-type": "application/octet-stream" },
            });
          }
          if (url.pathname === "/_internal/compute/remote-sync") {
            if (body.source_url === "https://invalid.example.test/bad.git") {
              return Response.json(
                { error: "InvalidRequest", message: "bad remote URL" },
                { status: 400 },
              );
            }
            if (body.source_url === "https://flaky.example.test/down.git") {
              return Response.json(
                { error: "UpstreamUnavailable", message: "remote timeout" },
                { status: 503 },
              );
            }
            return Response.json(expectedSyncSummary);
          }
          return null;
        },
      ],
    });

    const offloadEnv = makeOffloadEnv();
    const repoDid = "did:plc:m3remotesync000000000001";

    // runHeavyRead success + max_response_bytes too_large + bad secret unauthorized
    const readRes = parseEnvelope<{ body_b64: string }>(
      await handleComputeRpc(
        offloadEnv,
        "runHeavyRead",
        JSON.stringify({ repo_did: repoDid, max_response_bytes: 16 }),
      ),
    );
    expect(readRes).toEqual({
      ok: { body_b64: bytesToBase64(new Uint8Array([0xde, 0xad, 0xbe, 0xef])) },
    });

    const tooLargeRes = parseEnvelope(
      await handleComputeRpc(
        offloadEnv,
        "runHeavyRead",
        JSON.stringify({ repo_did: repoDid, max_response_bytes: 2 }),
      ),
    );
    expect("err" in tooLargeRes && tooLargeRes.err.code).toBe("too_large");

    const badSecretRes = parseEnvelope(
      await handleComputeRpc(
        { ...offloadEnv, PRUSIK_COMPUTE_SECRET: "wrong-secret" },
        "runCompaction",
        JSON.stringify({ repo_did: repoDid }),
      ),
    );
    expect("err" in badSecretRes && badSecretRes.err.code).toBe("unauthorized");

    // runRemoteSync roundtrip over external HTTP compute
    const syncReq = {
      repo_did: repoDid,
      source_url: "https://git-remote.example.test/org/demo.git",
      kind: "import",
      object_format: "sha256",
      auth: { scheme: "basic", username: "git", password: "secret" },
      ref_prefixes: ["refs/heads/", "refs/tags/"],
      limits: {
        max_object_bytes: 16 * 1024 * 1024,
        max_total_inflated_bytes: 64 * 1024 * 1024,
        max_objects: 100_000,
        max_pack_bytes: 64 * 1024 * 1024,
        max_delta_depth: 50,
      },
    };
    const syncRes = parseEnvelope<typeof expectedSyncSummary>(
      await handleComputeRpc(offloadEnv, "runRemoteSync", JSON.stringify(syncReq)),
    );
    expect(syncRes).toEqual({ ok: expectedSyncSummary });
    const syncCall = seenRequests.find((r) => r.path === "/_internal/compute/remote-sync");
    expect(syncCall?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    expect(syncCall?.body.source_url).toBe(syncReq.source_url);
    expect(syncCall?.body.kind).toBe("import");

    // Error status mapping + unknown compute method
    const sync400 = parseEnvelope(
      await handleComputeRpc(
        offloadEnv,
        "runRemoteSync",
        JSON.stringify({ ...syncReq, source_url: "https://invalid.example.test/bad.git" }),
      ),
    );
    expect("err" in sync400 && sync400.err.code).toBe("invalid_input");

    const sync503 = parseEnvelope(
      await handleComputeRpc(
        offloadEnv,
        "runRemoteSync",
        JSON.stringify({ ...syncReq, source_url: "https://flaky.example.test/down.git" }),
      ),
    );
    expect("err" in sync503 && sync503.err.code).toBe("unavailable");

    const unknownMethod = parseEnvelope(
      await handleComputeRpc(offloadEnv, "nonExistentMethod", JSON.stringify({ repo_did: repoDid })),
    );
    expect("err" in unknownMethod && unknownMethod.err.code).toBe("unsupported");
  });

  it("streaming git-receive-pack rejects unauthenticated requests, missing compute secret, and cleans staged R2 snapshot on upstream 500", async () => {
    const alice = await createTestAccount("did:plc:m3offloaderr000000000001", "offload-err.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-stream-errors");

    const computeCalls: string[] = [];
    let capturedSnapshotKey: string | null = null;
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
          capturedSnapshotKey = reqHeaders.get("X-Prusik-Snapshot-Key");
          computeCalls.push(url.pathname);
          return Response.json(
            { error: "InternalError", message: "simulated compute crash" },
            { status: 500 },
          );
        },
      ],
    });

    const offloadEnv = makeOffloadEnv();

    // 1. Unauthenticated rejected with 401 BEFORE waking compute or staging snapshot in R2
    const giantUnauth = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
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

    // 2. Missing PRUSIK_COMPUTE_SECRET fails closed (503) & cleans R2 snapshot
    const giantNoSecretTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const giantNoSecret = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantNoSecretTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: new Uint8Array([1, 2, 3]),
      }),
      { ...offloadEnv, PRUSIK_COMPUTE_SECRET: undefined },
    );
    expect(giantNoSecret.status).toBe(503);
    expect(((await giantNoSecret.json()) as { error: string }).error).toBe("UpstreamUnavailable");
    expect(computeCalls).toHaveLength(0);
    expect(
      (await env.OBJECTS.list({ prefix: `staging/snapshots/${seeded.repoDid}/` })).objects,
    ).toHaveLength(0);

    // 3. Compute failure (HTTP 500) returns 502 UpstreamFailure AND deletes staged snapshot in `finally`
    const giantFailTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const giantFail = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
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
    expect(((await giantFail.json()) as { error: string }).error).toBe("UpstreamFailure");
    expect(capturedSnapshotKey).toMatch(
      new RegExp(`^staging/snapshots/${seeded.repoDid}/.+\\.json$`),
    );
    expect(await env.OBJECTS.head(capturedSnapshotKey!)).toBeNull();
  });

  it("streaming git-receive-pack with Content-Length > 64 MiB forwards body and commits atomically to RepoDO and FirehoseDO", async () => {
    const alice = await createTestAccount("did:plc:m3offloadstream000000001", "offload-stream.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-stream-repo");

    const built = await buildSimpleCommitPack({
      files: { "streamed.txt": "giant streamed pack content\n" },
      parentsHex: [seeded.baseCommit.oidHex],
      timestampSecs: 1_700_000_200,
      message: "giant streamed push",
    });

    const computeCalls: { auth: string | null; headers: Record<string, string>; bytes: number }[] =
      [];
    let capturedSnapshotKey: string | null = null;
    let capturedSnapshotInReceivePack: RepoGitSnapshotDto | null = null;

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
          capturedSnapshotKey = reqHeaders.get("X-Prusik-Snapshot-Key");
          if (capturedSnapshotKey) {
            const snapObj = await env.OBJECTS.get(capturedSnapshotKey);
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
          computeCalls.push({
            auth: reqHeaders.get("Authorization"),
            headers: headerObj,
            bytes: bodyBytes,
          });

          const repoDid = reqHeaders.get("X-Prusik-Repo-Did")!;
          const packId = "stream-pack-1";
          const packKey = `packs/${repoDid}/${packId}.pack`;
          await env.OBJECTS.put(packKey, built.pack);
          return Response.json(
            buildOffloadedReceivePackPayload({
              packId,
              packKey,
              pack: built.pack,
              branchRef: "refs/heads/stream-branch",
              blob: built.blobs["streamed.txt"]!,
              tree: built.tree,
              commit: built.commit,
              parentOid: seeded.baseCommit.oidHex,
              timestampSecs: 1_700_000_200,
              summary: "giant streamed push",
            }),
          );
        },
      ],
    });

    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBeforeStream = (
      parseEnvelope<number>(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }
    ).ok;

    const giantStreamBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${built.commit.oidHex} refs/heads/stream-branch`],
      built.pack,
    );
    const giantAuthTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const giantAuth = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantAuthTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Encoding": "gzip",
          "Content-Length": String(70 * 1024 * 1024),
        },
        body: giantStreamBody,
      }),
      makeOffloadEnv(),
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
    const refsAfter = parseEnvelope<RefSnapshotDto>(await stub.rpc("listRefs", "{}"));
    expect("ok" in refsAfter && refsAfter.ok.refs["refs/heads/stream-branch"]).toBe(
      built.commit.oidHex,
    );
    const readStreamed = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=stream-branch&path=streamed.txt`,
    );
    expect(readStreamed.status).toBe(200);
    expect(await readStreamed.text()).toBe("giant streamed pack content\n");

    const seqAfterStream = (
      parseEnvelope<number>(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }
    ).ok;
    expect(seqAfterStream).toBeGreaterThan(seqBeforeStream);
  });

  it("spills chunked git-receive-pack without Content-Length over MAX_LARGE_BODY_BYTES to compute offload and commits into RepoDO", async () => {
    const alice = await createTestAccount("did:plc:m3chunkedspill0000000001", "chunked-spill.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "chunked-spill-repo");

    // 1. Small chunked push WITHOUT Content-Length stays on the WASM fast path (zero streaming compute calls)
    const smallBuilt = await buildSimpleCommitPack({
      files: { "small-chunked.txt": "small chunked body\n" },
      parentsHex: [seeded.baseCommit.oidHex],
      timestampSecs: 1_700_000_150,
      message: "small chunked push",
    });
    const smallWireBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${smallBuilt.commit.oidHex} refs/heads/small-chunked`],
      smallBuilt.pack,
    );
    let receivePackComputeCalls = 0;
    let streamedTotalBytes = 0;
    let streamedPrefix: Uint8Array | null = null;
    let capturedSnapshotKey: string | null = null;

    const spilledBuilt = await buildSimpleCommitPack({
      files: { "spilled.txt": "chunked spill committed\n" },
      parentsHex: [seeded.baseCommit.oidHex],
      timestampSecs: 1_700_000_250,
      message: "chunked spill push",
    });
    const spilledPrefixBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${spilledBuilt.commit.oidHex} refs/heads/chunked-spill`],
      spilledBuilt.pack,
    );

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
          receivePackComputeCalls++;
          const reqHeaders = new Headers(init?.headers);
          capturedSnapshotKey = reqHeaders.get("X-Prusik-Snapshot-Key");

          // Drain the spilled ReadableStream chunk-by-chunk without buffering 64+ MiB in one array
          if (init?.body instanceof ReadableStream) {
            const reader = (init.body as ReadableStream<Uint8Array>).getReader();
            let firstChunk = true;
            while (true) {
              const { done, value } = await reader.read();
              if (done) {
                break;
              }
              if (value) {
                if (firstChunk) {
                  streamedPrefix = value.slice(0, spilledPrefixBody.byteLength);
                  firstChunk = false;
                }
                streamedTotalBytes += value.byteLength;
              }
            }
          }

          const repoDid = reqHeaders.get("X-Prusik-Repo-Did")!;
          const packId = "chunked-spill-pack-1";
          const packKey = `packs/${repoDid}/${packId}.pack`;
          await env.OBJECTS.put(packKey, spilledBuilt.pack);
          return Response.json(
            buildOffloadedReceivePackPayload({
              packId,
              packKey,
              pack: spilledBuilt.pack,
              branchRef: "refs/heads/chunked-spill",
              blob: spilledBuilt.blobs["spilled.txt"]!,
              tree: spilledBuilt.tree,
              commit: spilledBuilt.commit,
              parentOid: seeded.baseCommit.oidHex,
              timestampSecs: 1_700_000_250,
              summary: "chunked spill push",
            }),
          );
        },
      ],
    });

    const highThresholdOffloadEnv: Env = {
      ...makeOffloadEnv(),
      PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: String(16 * 1024 * 1024),
    };

    const smallStream = new ReadableStream<Uint8Array>({
      start(controller) {
        const mid = Math.floor(smallWireBody.byteLength / 2);
        controller.enqueue(smallWireBody.subarray(0, mid));
        controller.enqueue(smallWireBody.subarray(mid));
        controller.close();
      },
    });
    const smallReq = new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack")}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: smallStream,
    });
    expect(smallReq.headers.get("Content-Length")).toBeNull();
    const smallResp = await fetchWithEnv(smallReq, highThresholdOffloadEnv);
    expect(smallResp.status).toBe(200);
    expect(await smallResp.text()).toContain("ok refs/heads/small-chunked");
    expect(receivePackComputeCalls).toBe(0);

    // 2. Oversized chunked push WITHOUT Content-Length (> 64 MiB) spills seamlessly to streaming compute
    const padChunk = new Uint8Array(4 * 1024 * 1024);
    const padChunkCount = Math.ceil(MAX_LARGE_BODY_BYTES / padChunk.byteLength) + 1; // 17 * 4 MiB = 68 MiB
    let emitted = 0;
    const spillingStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (emitted === 0) {
          emitted++;
          controller.enqueue(spilledPrefixBody);
          return;
        }
        if (emitted <= padChunkCount) {
          emitted++;
          controller.enqueue(padChunk);
          return;
        }
        controller.close();
      },
    });

    const spillReq = new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack")}`,
        "Content-Type": "application/x-git-receive-pack-request",
      },
      body: spillingStream,
    });
    expect(spillReq.headers.get("Content-Length")).toBeNull();

    const spillResp = await fetchWithEnv(spillReq, highThresholdOffloadEnv);
    expect(spillResp.status).toBe(200);
    const spillReport = await spillResp.text();
    expect(spillReport).toContain("unpack ok");
    expect(spillReport).toContain("ok refs/heads/chunked-spill");

    expect(receivePackComputeCalls).toBe(1);
    expect(streamedTotalBytes).toBe(spilledPrefixBody.byteLength + padChunkCount * padChunk.byteLength);
    expect(streamedTotalBytes).toBeGreaterThan(MAX_LARGE_BODY_BYTES);
    expect(streamedPrefix).toEqual(spilledPrefixBody);
    expect(capturedSnapshotKey).not.toBeNull();
    expect(await env.OBJECTS.head(capturedSnapshotKey!)).toBeNull();

    const readSpilled = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=chunked-spill&path=spilled.txt`,
    );
    expect(readSpilled.status).toBe(200);
    expect(await readSpilled.text()).toBe("chunked spill committed\n");
  });

  it("handleNotifyQueue acknowledges 200 and SSRF-blocked hosts and retries transient 503 with backoff", async () => {
    const queueActions: string[] = [];
    const seenAuthHeaders: (string | null)[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const u = new URL(
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
      );
      seenAuthHeaders.push(new Headers(init?.headers).get("Authorization"));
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
      body: SpaceNotifyQueueMessage,
      attempts = 1,
    ): Message<SpaceNotifyQueueMessage> => ({
      id,
      timestamp: new Date(),
      body,
      attempts,
      ack: () => queueActions.push(`ack:${id}`),
      retry: (opts) => queueActions.push(`retry:${id}:${opts?.delaySeconds ?? 0}`),
    });

    const batch: MessageBatch<SpaceNotifyQueueMessage> = {
      queue: "prusik-notify-retries",
      metadata: { metrics: { backlogCount: 0, backlogBytes: 0 } },
      messages: [
        mkMsg("m-ok", {
          kind: "space_notify",
          audience: "did:web:ok-hook.example.test",
          url: "https://ok-hook.example.test/xrpc/org.tangled.space.notifyWrite",
          lxm: "org.tangled.space.notifyWrite",
          body: "{}",
        }),
        mkMsg(
          "m-flaky",
          {
            kind: "space_notify",
            audience: "did:web:flaky-hook.example.test",
            url: "https://flaky-hook.example.test/xrpc/org.tangled.space.notifyWrite",
            lxm: "org.tangled.space.notifyWrite",
            body: "{}",
          },
          2,
        ),
        mkMsg("m-ssrf", {
          kind: "space_notify",
          audience: "did:web:ssrf.example.test",
          url: "http://169.254.169.254/xrpc/org.tangled.space.notifyWrite",
          lxm: "org.tangled.space.notifyWrite",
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
    expect(seenAuthHeaders).toHaveLength(2);
    expect(seenAuthHeaders[0]).toMatch(/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    expect(seenAuthHeaders[1]).toMatch(/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    expect(seenAuthHeaders[0]).not.toBe(seenAuthHeaders[1]);
  });

  it("maps 413 -> too_large and 507 -> quota_exceeded and dispatches runCompaction, runRemoteSync, and streaming receive-pack across bounded COMPUTE_CONTAINER pool", async () => {
    // 1. mapComputeHttpStatus & handleComputeRpc 413/507 status alignment
    const err413 = mapComputeHttpStatus(
      413,
      TEXT_ENCODER.encode(
        JSON.stringify({ error: "RequestTooLarge", message: "pack exceeds limit", limit: 2048 }),
      ),
    );
    expect(err413).toMatchObject({ code: "too_large", limit: 2048 });
    expect(err413.message).toContain("pack exceeds limit");

    const err507 = mapComputeHttpStatus(
      507,
      TEXT_ENCODER.encode(
        JSON.stringify({ error: "QuotaExceeded", message: "repository quota exceeded" }),
      ),
    );
    expect(err507).toMatchObject({ code: "quota_exceeded" });
    expect(err507.message).toContain("repository quota exceeded");

    installMockPlc([], {
      interceptors: [
        async (url) => {
          if (url.origin !== "https://compute.example.test") {
            return null;
          }
          if (url.pathname === "/_internal/compute/ingest-pack") {
            return Response.json(
              { error: "RequestTooLarge", message: "too large", limit: 4096 },
              { status: 413 },
            );
          }
          if (url.pathname === "/_internal/compute/compact") {
            return Response.json(
              { error: "QuotaExceeded", message: "storage full" },
              { status: 507 },
            );
          }
          return null;
        },
      ],
    });

    const offloadEnv = makeOffloadEnv();
    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "ingestHeavyPack",
          JSON.stringify({ repo_did: "did:plc:status413000000000000001" }),
        ),
      ),
    ).toEqual({ err: { code: "too_large", limit: 4096 } });

    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "runCompaction",
          JSON.stringify({ repo_did: "did:plc:status507000000000000001" }),
        ),
      ),
    ).toEqual({
      err: { code: "quota_exceeded", message: "QuotaExceeded: storage full" },
    });

    // 2. Bounded ComputeContainer sharding across compute-pool-0..3 for runCompaction, runRemoteSync, and streaming receive-pack
    const containerCalls: {
      shard: string;
      url: string;
      auth: string | null;
      repoHeader: string | null;
    }[] = [];
    const mockContainerNs = {
      getByName(name: string) {
        return {
          async fetch(req: Request) {
            containerCalls.push({
              shard: name,
              url: req.url,
              auth: req.headers.get("Authorization"),
              repoHeader: req.headers.get("X-Prusik-Repo-Did"),
            });
            if (req.url.endsWith("/_internal/compute/remote-sync")) {
              return Response.json({
                object_format: "sha256",
                default_branch: "main",
                pack: null,
                refs: { "refs/heads/main": "cd".repeat(32) },
              });
            }
            if (req.url.endsWith("/_internal/compute/receive-pack")) {
              return Response.json({ ref_updates: [], rejected_commands: [], push_options: [] });
            }
            return Response.json({
              new_pack_id: null,
              packs_merged: 0,
              packs_retired: 0,
              objects_kept: 0,
              objects_pruned: 0,
              bytes_written: 0,
              bytes_reclaimed: 0,
            });
          },
        };
      },
    } as unknown as Env["COMPUTE_CONTAINER"];

    const containerEnv: Env = {
      ...env,
      PRUSIK_COMPUTE_OFFLOAD_URL: "",
      PRUSIK_COMPUTE_SECRET: OFFLOAD_SECRET,
      COMPUTE_CONTAINER: mockContainerNs,
    };

    const tenRepoDids = Array.from(
      { length: 10 },
      (_, i) => `did:plc:poolrepo000000000000000${i}`,
    );
    for (const did of tenRepoDids) {
      const shardA = computePoolShardName(did, 4);
      const shardB = computePoolShardName(did, 4);
      expect(shardA).toBe(shardB);
      expect(shardA).toMatch(/^compute-pool-[0-3]$/);

      const res = parseEnvelope(
        await handleComputeRpc(containerEnv, "runCompaction", JSON.stringify({ repo_did: did })),
      );
      expect("ok" in res).toBe(true);
    }

    expect(containerCalls).toHaveLength(10);
    for (const call of containerCalls) {
      expect(call.shard).toMatch(/^compute-pool-[0-3]$/);
      expect(call.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    }
    expect(new Set(containerCalls.map((c) => c.shard)).size).toBeLessThanOrEqual(4);

    // runRemoteSync via COMPUTE_CONTAINER dispatches to deterministic shard + Bearer header
    const syncRepoDid = tenRepoDids[0]!;
    const expectedShard = computePoolShardName(syncRepoDid, 4);
    const containerSyncRes = parseEnvelope<{ refs: Record<string, string> }>(
      await handleComputeRpc(
        containerEnv,
        "runRemoteSync",
        JSON.stringify({
          repo_did: syncRepoDid,
          source_url: "https://git.example.test/org/repo.git",
          kind: "fork",
          auth: { scheme: "none" },
          ref_prefixes: [],
        }),
      ),
    );
    expect("ok" in containerSyncRes && containerSyncRes.ok.refs["refs/heads/main"]).toBe(
      "cd".repeat(32),
    );
    const lastSyncCall = containerCalls.at(-1);
    expect(lastSyncCall?.shard).toBe(expectedShard);
    expect(lastSyncCall?.url).toBe("http://container/_internal/compute/remote-sync");
    expect(lastSyncCall?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);

    // dispatchStreamingReceivePack via COMPUTE_CONTAINER uses the same deterministic shard + headers
    const streamPlan: StreamingReceivePackPlanDto = {
      repo_did: syncRepoDid,
      object_format: "sha256",
      snapshot_key: `staging/snapshots/${syncRepoDid}/snap.json`,
      limits: {
        max_object_bytes: 16 * 1024 * 1024,
        max_total_inflated_bytes: 64 * 1024 * 1024,
        max_objects: 100_000,
        max_pack_bytes: 64 * 1024 * 1024,
        max_delta_depth: 50,
      },
      max_body_bytes: 128 * 1024 * 1024,
    };
    const streamResp = await dispatchStreamingReceivePack(containerEnv, streamPlan, null, null);
    expect(streamResp.status).toBe(200);
    const lastStreamCall = containerCalls.at(-1);
    expect(lastStreamCall?.shard).toBe(expectedShard);
    expect(lastStreamCall?.url).toBe("http://container/_internal/compute/receive-pack");
    expect(lastStreamCall?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    expect(lastStreamCall?.repoHeader).toBe(syncRepoDid);

    // 3. Missing PRUSIK_COMPUTE_SECRET fails closed on COMPUTE_CONTAINER branch too
    const noSecretContainerRes = parseEnvelope(
      await handleComputeRpc(
        { ...containerEnv, PRUSIK_COMPUTE_SECRET: undefined },
        "runCompaction",
        JSON.stringify({ repo_did: syncRepoDid }),
      ),
    );
    expect("err" in noSecretContainerRes && noSecretContainerRes.err.code).toBe("unauthorized");

    // 4. PRUSIK_COMPUTE_POOL_SIZE override bounds shard slots to custom pool size
    containerCalls.length = 0;
    const customPoolRes = parseEnvelope(
      await handleComputeRpc(
        { ...containerEnv, PRUSIK_COMPUTE_POOL_SIZE: "2" },
        "runCompaction",
        JSON.stringify({ repo_did: syncRepoDid }),
      ),
    );
    expect("ok" in customPoolRes).toBe(true);
    expect(containerCalls[0]?.shard).toMatch(/^compute-pool-[0-1]$/);
  });
});
