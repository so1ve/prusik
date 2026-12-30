import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
  buildKnotConfig,
} from "../src/config.js";
import type {
  PackLocationDto,
  PackMetaDto,
  RefSnapshotDto,
  RepoGitSnapshotDto,
} from "../src/do/repo/git-store.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import {
  computePoolShardName,
  dispatchStreamingReceivePack,
  handleComputeRpc,
  mapComputeHttpStatus,
  type StreamingReceivePackPlanDto,
} from "../src/runtime/offload.js";
import { handleHttp, runRepoCompaction, type CompactionSummaryDto } from "../src/runtime/wasm.js";
import {
  PKT_FLUSH,
  TEST_BASE,
  buildReceivePackBody,
  buildSimpleCommitPack,
  buildV2FetchBody,
  concatBytes,
  createRepoAndPush,
  createTestAccount,
  fetchWithEnv,
  firehoseLatestSeq,
  installMockPlc,
  nullOidHex,
  parseEnvelope,
  pktLine,
  requestBodyToText,
  rpcCommitPush,
  type BuiltGitObject,
  type TestAccount,
} from "./helpers.js";

const OFFLOAD_SECRET = "offload-bearer-secret-999";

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
  const pinKeepRes = await rpcCommitPush(stub, {
    ref_updates: [
      {
        name: "refs/tngl/keep/pr-offload",
        transition: { kind: "create", new: pushed.commit.oidHex },
      },
    ],
  });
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
      report_status: "v1",
      side_band: "none",
      quiet: false,
      atomic: false,
      push_options: false,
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

describe("Stateless Compute Offload and Streaming Receive-Pack", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("exports RepoGitSnapshot (including Retiring packs and delta_base) and offloads heavy ingest-pack with R2 staging cleanup", async () => {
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

    // Seed a Retiring pack + delta_base row to verify exportGitSnapshot preserves both
    const stub = env.REPO_DO.getByName(seeded.repoDid);
    const deltaOid = "dd".repeat(32);
    const retiringAt = Math.floor(Date.now() / 1000) + 3600;
    expect(
      await rpcCommitPush(stub, {
        pack: {
          pack_id: "p-retiring-snap",
          level: 0,
          byte_size: 64,
          object_count: 1,
          state: { Retiring: { retiring_at_secs: retiringAt } },
          created_at_secs: 1_700_000_050,
        },
        objects: [
          {
            oid: deltaOid,
            kind: "blob",
            pack_id: "p-retiring-snap",
            pack_offset: 12,
            compressed_len: 16,
            uncompressed_len: 32,
            delta_base: seeded.baseBlob.oidHex,
          },
        ],
      }),
    ).toHaveProperty("ok");

    const snapshotRpc = parseEnvelope<RepoGitSnapshotDto>(
      await stub.rpc("exportGitSnapshot", "{}"),
    );
    expect("ok" in snapshotRpc).toBe(true);
    if ("ok" in snapshotRpc) {
      expect(snapshotRpc.ok.object_format).toBe("sha256");
      expect(snapshotRpc.ok.default_branch).toBe("main");
      expect(snapshotRpc.ok.refs["refs/heads/main"]).toBe(seeded.baseCommit.oidHex);
      expect(snapshotRpc.ok.refs["refs/tngl/keep/pr-offload"]).toBe(seeded.baseCommit.oidHex);
      expect(snapshotRpc.ok.packs).toHaveLength(2);
      expect(snapshotRpc.ok.packs.find((p) => p.pack_id === "p-retiring-snap")?.state).toEqual({
        Retiring: { retiring_at_secs: retiringAt },
      });
      expect(snapshotRpc.ok.objects.find((o) => o.oid === deltaOid)?.delta_base).toBe(
        seeded.baseBlob.oidHex,
      );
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

    const offloadEnv = makeOffloadEnv();
    const pushTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const pushBody = buildReceivePackBody(
      [`${seeded.baseCommit.oidHex} ${builtOffload.commit.oidHex} refs/heads/main`],
      builtOffload.pack,
    );
    const pushOutcome = await handleHttp(
      JSON.stringify({
        method: "POST",
        path: `/${seeded.repoDid}/git-receive-pack`,
        query: null,
        headers: [
          ["authorization", `Bearer ${pushTok}`],
          ["content-type", "application/x-git-receive-pack-request"],
        ],
      }),
      pushBody,
      JSON.stringify(buildKnotConfig(offloadEnv)),
      offloadEnv.PRUSIK_SIGNING_KEY_HEX!,
      createHostBridge(offloadEnv),
    );
    expect(pushOutcome.status).toBe(200);
    expect(new TextDecoder().decode(pushOutcome.body)).toContain("ok refs/heads/main");

    const ingestCall = computeCalls.find((c) => c.path === "/_internal/compute/ingest-pack");
    expect(ingestCall?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    const ingestBody = ingestCall?.body as {
      staging_key?: string;
      snapshot_key?: string;
      limits?: unknown;
    };
    expect(ingestBody.staging_key).toMatch(
      new RegExp(`^staging/packs/${seeded.repoDid}/.+\\.pack$`),
    );
    expect(ingestBody.snapshot_key).toMatch(
      new RegExp(`^staging/snapshots/${seeded.repoDid}/.+\\.json$`),
    );
    expect(ingestBody.limits).toBeUndefined();
    expect(capturedSnapshot).not.toBeNull();
    expect(capturedSnapshot!.refs["refs/heads/main"]).toBe(seeded.baseCommit.oidHex);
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
    const compactSummary = await runRepoCompaction(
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
    };
    expect(compactReqBody.repo_did).toBe(seeded.repoDid);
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

    const lookupAfter = parseEnvelope<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({
          oids: [seeded.baseBlob.oidHex, seeded.orphanBlob.oidHex],
          max_delta_depth: 0,
        }),
      ),
    );
    expect("ok" in lookupAfter).toBe(true);
    if ("ok" in lookupAfter) {
      expect(lookupAfter.ok).toHaveLength(1);
      expect(lookupAfter.ok[0]?.oid).toBe(seeded.baseBlob.oidHex);
      expect(lookupAfter.ok[0]?.pack_id).toBe("l1-offload-1");
    }

    const readCompacted = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=base.txt`,
    );
    expect(readCompacted.status).toBe(200);
    expect(await readCompacted.text()).toBe("base inline content\n");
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

  it("streaming git-receive-pack with Content-Length > 8 MiB default threshold omits X-Prusik-Limits and commits atomically to RepoDO and FirehoseDO", async () => {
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

    const seqBeforeStream = await firehoseLatestSeq();

    const giantStreamBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${built.commit.oidHex} refs/heads/stream-branch`],
      built.pack,
    );
    const defaultThresholdEnv: Env = {
      ...makeOffloadEnv(),
      PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "",
    };
    const giantAuthTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    // 9 MiB exceeds the unified 8 MiB default offload threshold without needing 64 MiB!
    const giantAuth = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${giantAuthTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Encoding": "gzip",
          "Content-Length": String(9 * 1024 * 1024),
        },
        body: giantStreamBody,
      }),
      defaultThresholdEnv,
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
    expect(lastCall?.headers["x-prusik-limits"]).toBeUndefined();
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

    expect(await firehoseLatestSeq()).toBeGreaterThan(seqBeforeStream);
  });

  it("spills chunked git-receive-pack without Content-Length over default 8 MiB threshold to compute offload and commits into RepoDO", async () => {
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

    const defaultThresholdOffloadEnv: Env = {
      ...makeOffloadEnv(),
      PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "",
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
    const smallResp = await fetchWithEnv(smallReq, defaultThresholdOffloadEnv);
    expect(smallResp.status).toBe(200);
    expect(await smallResp.text()).toContain("ok refs/heads/small-chunked");
    expect(receivePackComputeCalls).toBe(0);

    // 2. Chunked push WITHOUT Content-Length exceeding default 8 MiB threshold (9 MiB) spills seamlessly to streaming compute
    const padChunk = new Uint8Array(1024 * 1024);
    const padChunkCount = Math.ceil(DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES / padChunk.byteLength) + 1; // 9 MiB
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

    const spillResp = await fetchWithEnv(spillReq, defaultThresholdOffloadEnv);
    expect(spillResp.status).toBe(200);
    const spillReport = await spillResp.text();
    expect(spillReport).toContain("unpack ok");
    expect(spillReport).toContain("ok refs/heads/chunked-spill");

    expect(receivePackComputeCalls).toBe(1);
    expect(streamedTotalBytes).toBe(spilledPrefixBody.byteLength + padChunkCount * padChunk.byteLength);
    expect(streamedTotalBytes).toBeGreaterThan(DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES);
    expect(streamedPrefix).toEqual(spilledPrefixBody);
    expect(capturedSnapshotKey).not.toBeNull();
    expect(await env.OBJECTS.head(capturedSnapshotKey!)).toBeNull();

    const readSpilled = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=chunked-spill&path=spilled.txt`,
    );
    expect(readSpilled.status).toBe(200);
    expect(await readSpilled.text()).toBe("chunked spill committed\n");
  });

  it("handles handleComputeRpc (runRemoteSync, runLocalFork, 413 X-Prusik-Size-Limit header/JSON fallback, 400/401/503/507 mapping) and bounded COMPUTE_CONTAINER pool dispatch", async () => {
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
    const expectedLocalForkSummary = {
      object_format: "sha256",
      default_branch: "main",
      pack: {
        pack_id: "local-fork-pack-1",
        byte_size: 256,
        object_count: 3,
        pack_key: "packs/did:plc:m3localforkdst0000000001/local-fork-pack-1.pack",
        objects: [],
        commits: [],
      },
      refs: {
        "refs/heads/main": "ef".repeat(32),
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
          if (url.pathname === "/_internal/compute/ingest-pack") {
            if (body.repo_did === "did:plc:status413hdr000000000001") {
              return Response.json(
                { error: "RequestTooLarge", message: "body exceeds limit" },
                { status: 413, headers: { "X-Prusik-Size-Limit": "131072" } },
              );
            }
            if (body.repo_did === "did:plc:status413both00000000001") {
              return Response.json(
                { error: "RequestTooLarge", message: "header overrides body", limit: 4096 },
                { status: 413, headers: { "X-Prusik-Size-Limit": "65536" } },
              );
            }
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
          if (url.pathname === "/_internal/compute/local-fork") {
            return Response.json(expectedLocalForkSummary);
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

    // 1. runRemoteSync + runLocalFork + error status mapping (400/401/413 header+fallback/503/507) + unknown method
    const syncReq = {
      repo_did: repoDid,
      source_url: "https://git-remote.example.test/org/demo.git",
      object_format: "sha256",
      auth: { scheme: "basic", username: "git", password: "secret" },
      ref_prefixes: ["refs/heads/", "refs/tags/"],
    };
    expect(
      parseEnvelope(await handleComputeRpc(offloadEnv, "runRemoteSync", JSON.stringify(syncReq))),
    ).toEqual({ ok: expectedSyncSummary });

    const localForkReq = {
      source_repo_did: repoDid,
      dest_repo_did: "did:plc:m3localforkdst0000000001",
      object_format: "sha256",
      snapshot_key: `staging/snapshots/${repoDid}/snap.json`,
    };
    expect(
      parseEnvelope(
        await handleComputeRpc(offloadEnv, "runLocalFork", JSON.stringify(localForkReq)),
      ),
    ).toEqual({ ok: expectedLocalForkSummary });

    expect(
      parseEnvelope(
        await handleComputeRpc(
          { ...offloadEnv, PRUSIK_COMPUTE_SECRET: "wrong-secret" },
          "runCompaction",
          JSON.stringify({ repo_did: repoDid }),
        ),
      ),
    ).toMatchObject({ err: { code: "unauthorized" } });

    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "runRemoteSync",
          JSON.stringify({ ...syncReq, source_url: "https://invalid.example.test/bad.git" }),
        ),
      ),
    ).toMatchObject({ err: { code: "invalid_input" } });

    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "runRemoteSync",
          JSON.stringify({ ...syncReq, source_url: "https://flaky.example.test/down.git" }),
        ),
      ),
    ).toMatchObject({ err: { code: "unavailable" } });

    // 413 X-Prusik-Size-Limit header takes priority over JSON body; JSON fallback works when header absent
    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "ingestHeavyPack",
          JSON.stringify({ repo_did: "did:plc:status413hdr000000000001" }),
        ),
      ),
    ).toEqual({ err: { code: "too_large", limit: 131072 } });

    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "ingestHeavyPack",
          JSON.stringify({ repo_did: "did:plc:status413both00000000001" }),
        ),
      ),
    ).toEqual({ err: { code: "too_large", limit: 65536 } });

    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "ingestHeavyPack",
          JSON.stringify({ repo_did: "did:plc:status413000000000000001" }),
        ),
      ),
    ).toEqual({ err: { code: "too_large", limit: 4096 } });

    // Invalid X-Prusik-Size-Limit header falls back cleanly to JSON limit or 0
    const badHeaderErr = mapComputeHttpStatus(
      413,
      new TextEncoder().encode(JSON.stringify({ error: "RequestTooLarge", message: "big", limit: 2048 })),
      new Headers({ "X-Prusik-Size-Limit": "-10" }),
    );
    expect(badHeaderErr.toDto()).toEqual({ code: "too_large", limit: 2048 });
    const zeroHeaderErr = mapComputeHttpStatus(
      413,
      new TextEncoder().encode(JSON.stringify({ error: "RequestTooLarge", message: "zero", limit: 999 })),
      new Headers({ "X-Prusik-Size-Limit": "0" }),
    );
    expect(zeroHeaderErr.toDto()).toEqual({ code: "too_large", limit: 0 });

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

    expect(
      parseEnvelope(
        await handleComputeRpc(offloadEnv, "nonExistentMethod", JSON.stringify({ repo_did: repoDid })),
      ),
    ).toMatchObject({ err: { code: "unsupported" } });

    // 2. Bounded ComputeContainer sharding across compute-pool-0..3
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
            if (req.url.endsWith("/_internal/compute/local-fork")) {
              return Response.json(expectedLocalForkSummary);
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
      expect(shardA).toBe(computePoolShardName(did, 4));
      expect(shardA).toMatch(/^compute-pool-[0-3]$/);
      expect(
        parseEnvelope(
          await handleComputeRpc(containerEnv, "runCompaction", JSON.stringify({ repo_did: did })),
        ),
      ).toHaveProperty("ok");
    }

    expect(containerCalls).toHaveLength(10);
    for (const call of containerCalls) {
      expect(call.shard).toMatch(/^compute-pool-[0-3]$/);
      expect(call.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    }
    expect(new Set(containerCalls.map((c) => c.shard)).size).toBeLessThanOrEqual(4);

    // runRemoteSync + dispatchStreamingReceivePack use deterministic shard + Bearer auth
    const syncRepoDid = tenRepoDids[0]!;
    const expectedShard = computePoolShardName(syncRepoDid, 4);
    const containerSyncRes = parseEnvelope<{ refs: Record<string, string> }>(
      await handleComputeRpc(
        containerEnv,
        "runRemoteSync",
        JSON.stringify({
          repo_did: syncRepoDid,
          source_url: "https://git.example.test/org/repo.git",
          auth: { scheme: "none" },
          ref_prefixes: [],
        }),
      ),
    );
    expect("ok" in containerSyncRes && containerSyncRes.ok.refs["refs/heads/main"]).toBe(
      "cd".repeat(32),
    );
    expect(containerCalls.at(-1)?.shard).toBe(expectedShard);
    expect(containerCalls.at(-1)?.url).toBe("http://container/_internal/compute/remote-sync");

    const containerForkRes = parseEnvelope<{ refs: Record<string, string> }>(
      await handleComputeRpc(containerEnv, "runLocalFork", JSON.stringify(localForkReq)),
    );
    expect("ok" in containerForkRes && containerForkRes.ok.refs["refs/heads/main"]).toBe(
      "ef".repeat(32),
    );
    expect(containerCalls.at(-1)?.shard).toBe(
      computePoolShardName(localForkReq.dest_repo_did, 4),
    );
    expect(containerCalls.at(-1)?.url).toBe("http://container/_internal/compute/local-fork");

    const streamPlan: StreamingReceivePackPlanDto = {
      repo_did: syncRepoDid,
      object_format: "sha256",
      snapshot_key: `staging/snapshots/${syncRepoDid}/snap.json`,
    };
    const streamResp = await dispatchStreamingReceivePack(containerEnv, streamPlan, null, null);
    expect(streamResp.status).toBe(200);
    expect(containerCalls.at(-1)?.shard).toBe(expectedShard);
    expect(containerCalls.at(-1)?.url).toBe("http://container/_internal/compute/receive-pack");
    expect(containerCalls.at(-1)?.repoHeader).toBe(syncRepoDid);

    // Missing secret fails closed; PRUSIK_COMPUTE_POOL_SIZE bounds shard slots
    expect(
      parseEnvelope(
        await handleComputeRpc(
          { ...containerEnv, PRUSIK_COMPUTE_SECRET: undefined },
          "runCompaction",
          JSON.stringify({ repo_did: syncRepoDid }),
        ),
      ),
    ).toMatchObject({ err: { code: "unauthorized" } });

    containerCalls.length = 0;
    expect(
      parseEnvelope(
        await handleComputeRpc(
          { ...containerEnv, PRUSIK_COMPUTE_POOL_SIZE: "2" },
          "runCompaction",
          JSON.stringify({ repo_did: syncRepoDid }),
        ),
      ),
    ).toHaveProperty("ok");
    expect(containerCalls[0]?.shard).toMatch(/^compute-pool-[0-1]$/);
  });

  it("streams offloaded git-upload-pack, XRPC getArchive, and git-upload-archive responses with header merging and guaranteed snapshot cleanup", async () => {
    const alice = await createTestAccount("did:plc:m3streamread000000000001", "stream-read.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "stream-read-repo");

    const uploadPackCalls: {
      headers: Record<string, string>;
      body: Uint8Array;
    }[] = [];
    const archiveCalls: {
      headers: Record<string, string>;
      body: Record<string, unknown>;
    }[] = [];
    const seenSnapshotKeys: string[] = [];
    let failUploadPack = false;

    const fakeUploadPackReply = concatBytes(pktLine("packfile\n"), pktLine(new Uint8Array([1, 0x50, 0x41, 0x43, 0x4b])), PKT_FLUSH);
    const fakeArchiveBytes = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]);
    const fakeGitArchiveReply = concatBytes(pktLine("ACK\n"), PKT_FLUSH, pktLine(new Uint8Array([1, 0xaa, 0xbb])), PKT_FLUSH);

    vi.restoreAllMocks();
    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://compute.example.test") {
            return null;
          }
          const reqHeaders = new Headers(init?.headers);
          const headerObj: Record<string, string> = {};
          reqHeaders.forEach((v, k) => {
            headerObj[k.toLowerCase()] = v;
          });

          if (url.pathname === "/_internal/compute/upload-pack") {
            const snapKey = reqHeaders.get("X-Prusik-Snapshot-Key")!;
            seenSnapshotKeys.push(snapKey);
            expect(await env.OBJECTS.head(snapKey)).not.toBeNull();
            const rawBody =
              init?.body instanceof Uint8Array
                ? init.body
                : new Uint8Array(await new Response(init?.body).arrayBuffer());
            uploadPackCalls.push({ headers: headerObj, body: rawBody });
            if (failUploadPack) {
              return Response.json(
                { error: "RequestTooLarge", message: "pack too big" },
                { status: 413, headers: { "X-Prusik-Size-Limit": "524288" } },
              );
            }
            return new Response(fakeUploadPackReply, {
              status: 200,
              headers: {
                "Content-Type": "application/x-git-upload-pack-result",
                "Cache-Control": "no-store",
              },
            });
          }

          if (url.pathname === "/_internal/compute/archive") {
            const parsed = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
            archiveCalls.push({ headers: headerObj, body: parsed });
            const snapKey = parsed.snapshot_key as string;
            seenSnapshotKeys.push(snapKey);
            expect(await env.OBJECTS.head(snapKey)).not.toBeNull();
            expect("kind" in parsed).toBe(false);

            if (parsed.git_wire === true) {
              return new Response(fakeGitArchiveReply, {
                status: 200,
                headers: {
                  "Content-Type": "application/x-git-upload-archive-result",
                  "Cache-Control": "no-store",
                },
              });
            }
            if (parsed.if_none_match === '"etag-archive-1"') {
              return new Response(null, {
                status: 304,
                headers: {
                  ETag: '"etag-archive-1"',
                  "Cache-Control": "public, max-age=300",
                },
              });
            }
            return new Response(fakeArchiveBytes, {
              status: 200,
              headers: {
                "Content-Type": "application/gzip",
                ETag: '"etag-archive-1"',
                "Last-Modified": "Tue, 14 Nov 2023 22:13:20 GMT",
                "Content-Disposition": 'attachment; filename="stream-read-repo-main.tar.gz"',
                Link: `<${TEST_BASE}/xrpc/org.tangled.git.getArchive?ref=${seeded.baseCommit.oidHex}>; rel="immutable"`,
                "Cache-Control": "public, max-age=300",
              },
            });
          }

          return null;
        },
      ],
    });

    const offloadEnv = makeOffloadEnv();

    // 1. Offloaded POST /{repo}/git-upload-pack
    const fetchBody = buildV2FetchBody({ wants: [seeded.baseCommit.oidHex] });
    const upResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-upload-pack`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-git-upload-pack-request",
          "Git-Protocol": "version=2",
        },
        body: fetchBody,
      }),
      offloadEnv,
    );
    expect(upResp.status).toBe(200);
    expect(upResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(upResp.headers.get("Content-Type")).toBe("application/x-git-upload-pack-result");
    expect(upResp.headers.get("Cache-Control")).toBe("no-store");
    expect(new Uint8Array(await upResp.arrayBuffer())).toEqual(fakeUploadPackReply);
    expect(uploadPackCalls).toHaveLength(1);
    expect(uploadPackCalls[0]?.headers["x-prusik-repo-did"]).toBe(seeded.repoDid);
    expect(uploadPackCalls[0]?.headers["x-prusik-object-format"]).toBe("sha256");
    expect(uploadPackCalls[0]?.headers["content-type"]).toBe("application/x-git-upload-pack-request");
    expect(uploadPackCalls[0]?.body).toEqual(fetchBody);

    // 2. Offloaded GET /xrpc/org.tangled.git.getArchive (200 + merged entity/CORS headers)
    const archResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&format=tar.gz`,
      ),
      offloadEnv,
    );
    expect(archResp.status).toBe(200);
    expect(archResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(archResp.headers.get("Content-Type")).toBe("application/gzip");
    expect(archResp.headers.get("ETag")).toBe('"etag-archive-1"');
    expect(archResp.headers.get("Last-Modified")).toBe("Tue, 14 Nov 2023 22:13:20 GMT");
    expect(archResp.headers.get("Content-Disposition")).toBe(
      'attachment; filename="stream-read-repo-main.tar.gz"',
    );
    expect(archResp.headers.get("Link")).toContain('rel="immutable"');
    expect(archResp.headers.get("Cache-Control")).toBe("public, max-age=300");
    expect(new Uint8Array(await archResp.arrayBuffer())).toEqual(fakeArchiveBytes);
    expect(archiveCalls[0]?.body.git_wire).toBe(false);
    expect(archiveCalls[0]?.body.format).toBe("tar.gz");

    // 3. Conditional 304 Not Modified passes through cleanly
    const notModResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&format=tar.gz`,
        { headers: { "If-None-Match": '"etag-archive-1"' } },
      ),
      offloadEnv,
    );
    expect(notModResp.status).toBe(304);
    expect(notModResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(notModResp.headers.get("ETag")).toBe('"etag-archive-1"');
    expect((await notModResp.arrayBuffer()).byteLength).toBe(0);

    // 4. Offloaded POST /{repo}/git-upload-archive (`git_wire: true`)
    const gitArchBody = concatBytes(
      pktLine("argument --format=tar.gz\n"),
      pktLine("argument main\n"),
      PKT_FLUSH,
    );
    const gitArchResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-upload-archive`, {
        method: "POST",
        headers: { "Content-Type": "application/x-git-upload-archive-request" },
        body: gitArchBody,
      }),
      offloadEnv,
    );
    expect(gitArchResp.status).toBe(200);
    expect(gitArchResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(gitArchResp.headers.get("Content-Type")).toBe("application/x-git-upload-archive-result");
    expect(new Uint8Array(await gitArchResp.arrayBuffer())).toEqual(fakeGitArchiveReply);
    expect(archiveCalls.at(-1)?.body.git_wire).toBe(true);

    // 5. Upstream 413 maps cleanly AND still deletes staged snapshot in `finally`
    failUploadPack = true;
    const errUpResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-upload-pack`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-git-upload-pack-request",
          "Git-Protocol": "version=2",
        },
        body: fetchBody,
      }),
      offloadEnv,
    );
    expect(errUpResp.status).toBe(413);
    expect(((await errUpResp.json()) as { error: string }).error).toBe("RequestTooLarge");

    // Every staged snapshot key across all 5 requests was cleaned up from R2
    expect(seenSnapshotKeys).toHaveLength(5);
    for (const snapKey of seenSnapshotKeys) {
      expect(await env.OBJECTS.head(snapKey)).toBeNull();
    }
  });
});
