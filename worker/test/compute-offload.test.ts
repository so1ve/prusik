import { SELF, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
  buildKnotConfig,
} from "../src/config.js";
import { commitPushWithBucket } from "../src/do/repo/index.js";
import { PortBridgeError } from "../src/lib/errors.js";
import { R2ChunkedWriter, type R2ChunkedWriterBucket } from "../src/lib/r2-chunked-writer.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import {
  computePoolShardName,
  dispatchStreamingReceivePack,
  handleComputeRpc,
  mapComputeHttpStatus,
  type StreamingReceivePackPlanDto,
} from "../src/runtime/offload.js";
import { runRepoCompaction } from "../src/runtime/wasm.js";
import {
  PKT_FLUSH,
  TEST_BASE,
  buildReceivePackBody,
  buildSimpleCommitPack,
  buildV1UploadPackBody,
  buildV2FetchBody,
  concatBytes,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  extractPackFromV2Fetch,
  fetchWithEnv,
  firehoseLatestSeq,
  incompressibleBytes,
  installMockPlc,
  nullOidHex,
  parseEnvelope,
  parseSidebandPackResponse,
  pktLine,
  pushSimpleCommit,
  readPackHeader,
  requestBodyToText,
  rpcCommitPush,
  type BuiltGitObject,
  type CommitGraphPageDto,
  type CommitRowDto,
  type PackLocationDto,
  type PackMetaDto,
  type RefSnapshotDto,
  type TestAccount,
} from "./helpers.js";

const OFFLOAD_SECRET = "offload-bearer-secret-999";

interface TestRepoGitSnapshot {
  object_format: "sha1" | "sha256";
  default_branch?: string | null;
  refs: Record<string, string>;
  packs: PackMetaDto[];
  objects: PackLocationDto[];
  commits: CommitRowDto[];
}

function objectKindFromU8(kind: number): PackLocationDto["kind"] {
  switch (kind) {
    case 1:
      return "commit";
    case 2:
      return "tree";
    case 3:
      return "blob";
    case 4:
      return "tag";
    default:
      throw new Error(`unexpected object kind u8: ${kind}`);
  }
}

async function decodeStagedSnapshotGz(obj: R2ObjectBody): Promise<{
  snapshot: TestRepoGitSnapshot;
  rawLines: unknown[][];
}> {
  expect(obj.httpMetadata?.contentType).toBe("application/gzip");
  const compressed = new Uint8Array(await obj.arrayBuffer());
  expect(compressed.byteLength).toBeGreaterThanOrEqual(2);
  expect(compressed[0]).toBe(0x1f);
  expect(compressed[1]).toBe(0x8b);

  const decompressedStream = new Response(compressed).body!.pipeThrough(
    new DecompressionStream("gzip"),
  );
  const text = await new Response(decompressedStream).text();
  expect(text.endsWith("\n")).toBe(true);

  const lines = text.slice(0, -1).split("\n");
  expect(lines.length).toBeGreaterThanOrEqual(1);
  const rawLines = lines.map((line) => JSON.parse(line) as unknown[]);

  const header = rawLines[0]!;
  expect(header).toHaveLength(5);
  expect(header[0]).toBe("h");

  const objects: PackLocationDto[] = [];
  const commits: CommitRowDto[] = [];
  for (let i = 1; i < rawLines.length; i++) {
    const row = rawLines[i]!;
    if (row[0] === "o") {
      expect(row).toHaveLength(8);
      expect(typeof row[2]).toBe("number");
      objects.push({
        oid: row[1] as string,
        kind: objectKindFromU8(row[2] as number),
        pack_id: row[3] as string,
        pack_offset: row[4] as number,
        compressed_len: row[5] as number,
        uncompressed_len: row[6] as number,
        delta_base: row[7] as string | null,
      });
    } else if (row[0] === "c") {
      expect(row).toHaveLength(8);
      commits.push({
        oid: row[1] as string,
        tree_oid: row[2] as string,
        parents: row[3] as string[],
        author_time: row[4] as number,
        committer_time: row[5] as number,
        author_line: row[6] as string,
        summary: row[7] as string,
      });
    } else {
      throw new Error(`unexpected snapshot row tag: ${String(row[0])}`);
    }
  }

  return {
    snapshot: {
      object_format: header[1] as "sha1" | "sha256",
      default_branch: header[2] as string | null,
      refs: header[3] as Record<string, string>,
      packs: header[4] as PackMetaDto[],
      objects,
      commits,
    },
    rawLines,
  };
}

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
  pack: Uint8Array;
  branchRef: string;
  blob: BuiltGitObject;
  tree: BuiltGitObject;
  commit: BuiltGitObject;
  parentOid: string;
  timestampSecs: number;
  summary: string;
  oldOid?: string;
}): Record<string, unknown> {
  return {
    ref_updates: [
      {
        name: params.branchRef,
        transition:
          params.oldOid !== undefined
            ? { kind: "advance", old: params.oldOid, new: params.commit.oidHex }
            : { kind: "create", new: params.commit.oidHex },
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
      index: {
        kind: "inline",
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

  it("stages RepoGitSnapshot (preserving Retiring packs & delta_base), removes exportGitSnapshot, streams gzip receive-pack directly to compute, and clamps threshold to 8 MiB", async () => {
    const alice = await createTestAccount("did:plc:m3offloadgzip00000000001", "offload-gzip.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-gzip-repo");

    // Seed a Retiring pack + delta_base row to verify stageGitSnapshot preserves both
    const stub = env.REPO_DO.getByName(seeded.repoDid);
    const deltaOid = "dd".repeat(32);
    const retiringAt = Math.floor(Date.now() / 1000) + 3600;
    expect(
      await rpcCommitPush(stub, {
        pack: {
          meta: {
            pack_id: "p-retiring-snap",
            level: 0,
            byte_size: 64,
            object_count: 1,
            state: { Retiring: { retiring_at_secs: retiringAt } },
            created_at_secs: 1_700_000_050,
          },
          index: {
            kind: "inline",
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
            commits: [],
          },
        },
      }),
    ).toEqual({ ok: null });

    // Removed exportGitSnapshot RPC returns unsupported
    expect(parseEnvelope(await stub.rpc("exportGitSnapshot", "{}"))).toMatchObject({
      err: { code: "unsupported" },
    });

    // stageGitSnapshot preserves Retiring packs and delta_base directly into R2 as gzipped compact NDJSON
    const directSnapKey = `staging/snapshots/${seeded.repoDid}/retiring-check.ndjson.gz`;
    expect(
      parseEnvelope(
        await stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: directSnapKey })),
      ),
    ).toEqual({ ok: null });
    const directSnapObj = await env.OBJECTS.get(directSnapKey);
    expect(directSnapObj).not.toBeNull();
    const { snapshot: directSnap, rawLines: directRawLines } = await decodeStagedSnapshotGz(
      directSnapObj!,
    );
    expect(directRawLines[0]![0]).toBe("h");
    expect(directRawLines.some((r) => r[0] === "o" && r[1] === deltaOid && r[2] === 3)).toBe(true);
    expect(
      directRawLines.some((r) => r[0] === "c" && r[1] === seeded.baseCommit.oidHex),
    ).toBe(true);
    expect(directSnap.object_format).toBe("sha256");
    expect(directSnap.default_branch).toBe("main");
    expect(directSnap.refs["refs/heads/main"]).toBe(seeded.baseCommit.oidHex);
    expect(directSnap.refs["refs/tngl/keep/pr-offload"]).toBe(seeded.baseCommit.oidHex);
    expect(directSnap.packs).toHaveLength(2);
    expect(directSnap.packs.find((p) => p.pack_id === "p-retiring-snap")?.state).toEqual({
      Retiring: { retiring_at_secs: retiringAt },
    });
    expect(directSnap.objects.find((o) => o.oid === deltaOid)?.delta_base).toBe(
      seeded.baseBlob.oidHex,
    );
    expect(directSnap.commits.map((c) => c.oid)).toEqual([seeded.baseCommit.oidHex]);
    await env.OBJECTS.delete(directSnapKey);

    const builtGzip = await buildSimpleCommitPack({
      files: { "gzipped.txt": "gzipped receive-pack content\n" },
      reusedTreeEntries: [
        { mode: "100644", name: "base.txt", oidBytes: seeded.baseBlob.oidBytes },
      ],
      parentsHex: [seeded.baseCommit.oidHex],
      timestampSecs: 1_700_000_100,
      message: "gzipped push",
    });
    const builtClamped = await buildSimpleCommitPack({
      files: { "clamped.txt": "clamped threshold content\n" },
      parentsHex: [builtGzip.commit.oidHex],
      timestampSecs: 1_700_000_150,
      message: "clamped push",
    });

    const receivePackCalls: {
      auth: string | null;
      contentEncoding: string | null;
      snapshotKey: string | null;
    }[] = [];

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
          const snapKey = reqHeaders.get("X-Prusik-Snapshot-Key");
          const repoDid = reqHeaders.get("X-Prusik-Repo-Did")!;
          const contentEncoding = reqHeaders.get("Content-Encoding");
          receivePackCalls.push({
            auth: reqHeaders.get("Authorization"),
            contentEncoding,
            snapshotKey: snapKey,
          });
          if (!snapKey || (await env.OBJECTS.head(snapKey)) === null) {
            return Response.json({ error: "NotFound", message: "missing snapshot" }, { status: 404 });
          }
          if (init?.body instanceof ReadableStream) {
            await init.body.cancel();
          }

          if (contentEncoding?.toLowerCase() === "gzip") {
            const packId = "gzip-offload-pack-1";
            await env.OBJECTS.put(`packs/${repoDid}/${packId}.pack`, builtGzip.pack);
            return Response.json(
              buildOffloadedReceivePackPayload({
                packId,
                pack: builtGzip.pack,
                branchRef: "refs/heads/main",
                oldOid: seeded.baseCommit.oidHex,
                blob: builtGzip.blobs["gzipped.txt"]!,
                tree: builtGzip.tree,
                commit: builtGzip.commit,
                parentOid: seeded.baseCommit.oidHex,
                timestampSecs: 1_700_000_100,
                summary: "gzipped push",
              }),
            );
          }

          const packId = "clamped-offload-pack-1";
          await env.OBJECTS.put(`packs/${repoDid}/${packId}.pack`, builtClamped.pack);
          return Response.json(
            buildOffloadedReceivePackPayload({
              packId,
              pack: builtClamped.pack,
              branchRef: "refs/heads/clamped-branch",
              blob: builtClamped.blobs["clamped.txt"]!,
              tree: builtClamped.tree,
              commit: builtClamped.commit,
              parentOid: builtGzip.commit.oidHex,
              timestampSecs: 1_700_000_150,
              summary: "clamped push",
            }),
          );
        },
      ],
    });

    // 1. Small Content-Encoding: gzip receive-pack (well below 8 MiB threshold!) streams
    //    straight to `/_internal/compute/receive-pack` without entering WASM gunzip.
    const defaultOffloadEnv: Env = {
      ...makeOffloadEnv(),
      PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "",
    };
    const gzipTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const smallGzipPayload = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02, 0x03]);
    const gzipResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${gzipTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Encoding": " GZIP ",
          "Content-Length": String(smallGzipPayload.byteLength),
        },
        body: smallGzipPayload,
      }),
      defaultOffloadEnv,
    );
    expect(gzipResp.status).toBe(200);
    expect(await gzipResp.text()).toContain("ok refs/heads/main");
    expect(receivePackCalls).toHaveLength(1);
    expect(receivePackCalls[0]?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    expect(receivePackCalls[0]?.contentEncoding).toBe("GZIP");
    expect(await env.OBJECTS.head(receivePackCalls[0]!.snapshotKey!)).toBeNull();

    const readGzipped = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=gzipped.txt`,
    );
    expect(readGzipped.status).toBe(200);
    expect(await readGzipped.text()).toBe("gzipped receive-pack content\n");

    // 2. Threshold > 8 MiB is clamped to DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES (8 MiB),
    //    so a 9 MiB push still streams to compute offload even when configured at 64 MiB.
    const highThresholdEnv: Env = {
      ...makeOffloadEnv(),
      PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: String(64 * 1024 * 1024),
    };
    const clampTok = await alice.mintJwt(seeded.repoDid, "org.tangled.git.receivePack");
    const clampResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${clampTok}`,
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(9 * 1024 * 1024),
        },
        body: new Uint8Array([0x30, 0x30, 0x30, 0x30]),
      }),
      highThresholdEnv,
    );
    expect(clampResp.status).toBe(200);
    expect(await clampResp.text()).toContain("ok refs/heads/clamped-branch");
    expect(receivePackCalls).toHaveLength(2);
    expect(await env.OBJECTS.head(receivePackCalls[1]!.snapshotKey!)).toBeNull();
  });

  it("offloads stateless compaction returning plan and atomically swaps RepoDO packs", async () => {
    const alice = await createTestAccount("did:plc:m3offloadcompact00000001", "offload-compact.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "offload-compact-repo");

    const compacted = await buildSimpleCommitPack({
      files: { "base.txt": "base inline content\n" },
      message: "base inline push",
    });

    const compactCalls: { auth: string | null; body: Record<string, unknown> }[] = [];
    let capturedCompactSnapshotKey: string | null = null;
    let capturedCompactSnapshot: TestRepoGitSnapshot | null = null;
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
          const { snapshot: snap } = await decodeStagedSnapshotGz(stagedSnap);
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

          return Response.json({
            summary: {
              new_pack_id: l1PackId,
              packs_retired: retirePackIds.length,
              objects_kept: l1Objects.length,
              objects_pruned: 1,
              bytes_written: compacted.pack.byteLength,
              bytes_reclaimed: 64,
            },
            plan: {
              new_pack: {
                pack_id: l1PackId,
                level: 1,
                byte_size: compacted.pack.byteLength,
                object_count: l1Objects.length,
                state: "Active",
                created_at_secs: Math.floor(Date.now() / 1000),
              },
              objects: {
                kind: "inline",
                objects: l1Objects,
              },
              retire_pack_ids: retirePackIds,
            },
          });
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
    expect(compactSummary.packs_retired).toBe(1);
    expect(compactSummary.objects_pruned).toBe(1);
    expect("swap_tx" in compactSummary).toBe(false);
    expect("packs_merged" in compactSummary).toBe(false);

    expect(compactCalls).toHaveLength(1);
    expect(compactCalls[0]?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    const compactReqBody = compactCalls[0]?.body as {
      repo_did: string;
      snapshot_key?: string;
    };
    expect(compactReqBody.repo_did).toBe(seeded.repoDid);
    expect(compactReqBody.snapshot_key).toMatch(
      new RegExp(`^staging/snapshots/${seeded.repoDid}/.+\\.ndjson\\.gz$`),
    );
    const stagedCompactSnap = capturedCompactSnapshot as TestRepoGitSnapshot | null;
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
      new RegExp(`^staging/snapshots/${seeded.repoDid}/.+\\.ndjson\\.gz$`),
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
    let capturedSnapshotInReceivePack: TestRepoGitSnapshot | null = null;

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
              capturedSnapshotInReceivePack = (await decodeStagedSnapshotGz(snapObj)).snapshot;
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
    expect(capturedSnapshotInReceivePack!.commits).toEqual([]);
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
        index: { kind: "inline", objects: [], commits: [] },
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
        index: { kind: "inline", objects: [], commits: [] },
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
            if (body.repo_did === "did:plc:status413000000000000001") {
              return Response.json(
                { error: "RequestTooLarge", message: "too large", limit: 4096 },
                { status: 413 },
              );
            }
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

    // 1. runRemoteSync + runLocalFork + error status mapping (400/401/413 header+fallback/503/507) + unknown/removed methods
    const syncReq = {
      repo_did: repoDid,
      source_url: "https://git-remote.example.test/org/demo.git",
      object_format: "sha256",
      auth: { scheme: "basic", username: "git", password: "secret" },
    };
    expect(
      parseEnvelope(await handleComputeRpc(offloadEnv, "runRemoteSync", JSON.stringify(syncReq))),
    ).toEqual({ ok: expectedSyncSummary });

    const localForkReq = {
      source_repo_did: repoDid,
      dest_repo_did: "did:plc:m3localforkdst0000000001",
      object_format: "sha256",
      snapshot_key: `staging/snapshots/${repoDid}/snap.ndjson.gz`,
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
          "runRemoteSync",
          JSON.stringify({ ...syncReq, repo_did: "did:plc:status413hdr000000000001" }),
        ),
      ),
    ).toEqual({ err: { code: "too_large", limit: 131072 } });

    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "runRemoteSync",
          JSON.stringify({ ...syncReq, repo_did: "did:plc:status413both00000000001" }),
        ),
      ),
    ).toEqual({ err: { code: "too_large", limit: 65536 } });

    expect(
      parseEnvelope(
        await handleComputeRpc(
          offloadEnv,
          "runRemoteSync",
          JSON.stringify({ ...syncReq, repo_did: "did:plc:status413000000000000001" }),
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

    // Removed ingestHeavyPack & unknown methods both return unsupported
    expect(
      parseEnvelope(
        await handleComputeRpc(offloadEnv, "ingestHeavyPack", JSON.stringify({ repo_did: repoDid })),
      ),
    ).toMatchObject({ err: { code: "unsupported" } });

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
              summary: {
                new_pack_id: null,
                packs_retired: 0,
                objects_kept: 0,
                objects_pruned: 0,
                bytes_written: 0,
                bytes_reclaimed: 0,
              },
              plan: null,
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
      snapshot_key: `staging/snapshots/${syncRepoDid}/snap.ndjson.gz`,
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
            expect("git_wire" in parsed).toBe(false);

            if (parsed.mode === "git_upload_archive") {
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
    expect(archiveCalls[0]?.body.mode).toBe("xrpc");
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

    // 4. Offloaded POST /{repo}/git-upload-archive (`mode: "git_upload_archive"`)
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
    expect(archiveCalls.at(-1)?.body.mode).toBe("git_upload_archive");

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

  it("commitPush streams R2-spilled NDJSON index (>2,000 objects + 100 commits) in batched SQL inserts and cleans up on corrupt stream", async () => {
    const alice = await createTestAccount("did:plc:m3spilledpush00000000001", "spilled-push.test");
    installMockPlc([alice]);
    const created = await createRepo(alice, { name: "spilled-push-repo" });
    const repoDid = created.did;
    const stub = env.REPO_DO.getByName(repoDid);

    const built = await buildSimpleCommitPack({
      files: { "spilled.txt": "spilled index blob content\n" },
      timestampSecs: 1_700_005_000,
      message: "real spilled head",
    });
    const realBlob = built.blobs["spilled.txt"]!;
    const packId = "spilled-pack-2500";
    const packKey = `packs/${repoDid}/${packId}.pack`;
    await env.OBJECTS.put(packKey, built.pack);

    const realObjects = locatePackEntriesForTest(built.pack, packId, [
      realBlob,
      built.tree,
      built.commit,
    ]);
    const syntheticOid = (prefix: number, idx: number): string =>
      `${prefix.toString(16).padStart(2, "0")}${idx.toString(16).padStart(62, "0")}`;
    const kindInt = (kind: PackLocationDto["kind"]): number =>
      kind === "commit" ? 1 : kind === "tree" ? 2 : kind === "blob" ? 3 : 4;

    const kinds: PackLocationDto["kind"][] = ["commit", "tree", "blob", "tag"];
    const syntheticObjects: PackLocationDto[] = [];
    for (let i = 0; i < 2_497; i++) {
      const oid = syntheticOid(0x10, i);
      const deltaBase = i > 0 && i % 5 === 0 ? syntheticOid(0x10, i - 1) : null;
      syntheticObjects.push({
        oid,
        kind: kinds[i % 4]!,
        pack_id: packId,
        pack_offset: 128 + i * 32,
        compressed_len: 20,
        uncompressed_len: 40,
        delta_base: deltaBase,
      });
    }
    const allObjects = [...realObjects, ...syntheticObjects];
    expect(allObjects).toHaveLength(2_500);

    const syntheticCommits: CommitRowDto[] = [];
    for (let i = 0; i < 99; i++) {
      const oid = syntheticOid(0x20, i);
      const parents =
        i === 0
          ? []
          : i === 50
            ? [syntheticOid(0x20, i - 1), syntheticOid(0x20, i - 2)]
            : [syntheticOid(0x20, i - 1)];
      syntheticCommits.push({
        oid,
        tree_oid: built.tree.oidHex,
        parents,
        author_time: i === 0 ? -3_600 : 1_700_000_000 + i * 10,
        committer_time: 1_700_000_000 + i * 10,
        author_line: `Author ${i} <author${i}@example.test>`,
        summary: i === 50 ? "merge commit 🦀\twith tabs" : `synthetic commit ${i}`,
      });
    }
    const headCommitRow: CommitRowDto = {
      oid: built.commit.oidHex,
      tree_oid: built.tree.oidHex,
      parents: [syntheticOid(0x20, 98)],
      author_time: 1_700_005_000,
      committer_time: 1_700_005_000,
      author_line: "Alice <alice@example.test>",
      summary: "real spilled head",
    };
    const allCommits = [...syntheticCommits, headCommitRow];
    expect(allCommits).toHaveLength(100);

    const ndjsonLines: string[] = [];
    for (const o of allObjects) {
      ndjsonLines.push(
        JSON.stringify([
          "o",
          o.oid,
          kindInt(o.kind),
          o.pack_offset,
          o.compressed_len,
          o.uncompressed_len,
          o.delta_base,
        ]),
      );
    }
    for (const c of allCommits) {
      ndjsonLines.push(
        JSON.stringify([
          "c",
          c.oid,
          c.tree_oid,
          c.parents,
          c.author_time,
          c.committer_time,
          c.author_line,
          c.summary,
        ]),
      );
    }
    const indexKey = `staging/indexes/${repoDid}/${packId}.ndjson`;
    await env.OBJECTS.put(indexKey, `${ndjsonLines.join("\n")}\n`, {
      httpMetadata: { contentType: "application/x-ndjson" },
    });

    const pushRes = await rpcCommitPush(stub, {
      ref_updates: [
        { name: "refs/heads/main", transition: { kind: "create", new: built.commit.oidHex } },
      ],
      pack: {
        meta: {
          pack_id: packId,
          level: 0,
          byte_size: built.pack.byteLength,
          object_count: 2_500,
          state: "Active",
          created_at_secs: 1_700_005_000,
        },
        index: { kind: "staged", index_key: indexKey },
      },
    });
    expect(pushRes).toEqual({ ok: null });
    const refsAfterSpill = parseEnvelope<RefSnapshotDto>(await stub.rpc("listRefs", "{}"));
    expect("ok" in refsAfterSpill && refsAfterSpill.ok.refs["refs/heads/main"]).toBe(
      built.commit.oidHex,
    );

    // Verify objects across both flush batches (batch 1: 0..1999, batch 2: 2000..2499)
    const sampleOids = [
      realBlob.oidHex,
      built.tree.oidHex,
      built.commit.oidHex,
      syntheticOid(0x10, 0),
      syntheticOid(0x10, 2_000),
      syntheticOid(0x10, 2_495),
      syntheticOid(0x10, 2_496),
    ];
    const lookedUp = parseEnvelope<PackLocationDto[]>(
      await stub.rpc("lookupObjects", JSON.stringify({ oids: sampleOids, max_delta_depth: 0 })),
    );
    expect("ok" in lookedUp).toBe(true);
    if ("ok" in lookedUp) {
      expect(lookedUp.ok).toHaveLength(sampleOids.length);
      const deltaEntry = lookedUp.ok.find((o) => o.oid === syntheticOid(0x10, 2_495));
      expect(deltaEntry?.delta_base).toBe(syntheticOid(0x10, 2_494));
      expect(deltaEntry?.pack_id).toBe(packId);
    }

    // Verify all 100 commits + multi-parent BLOB round-trip + tip traversal
    const allCommitPage = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: null, limit: 150 })),
    );
    expect("ok" in allCommitPage).toBe(true);
    if ("ok" in allCommitPage) {
      expect(allCommitPage.ok.commits).toHaveLength(100);
      expect(allCommitPage.ok.next_cursor).toBeNull();
      const mergeRow = allCommitPage.ok.commits.find((c) => c.oid === syntheticOid(0x20, 50));
      expect(mergeRow?.parents).toEqual([syntheticOid(0x20, 49), syntheticOid(0x20, 48)]);
      expect(mergeRow?.summary).toBe("merge commit 🦀\twith tabs");
    }

    const tipPage = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc(
        "queryCommits",
        JSON.stringify({ tip: built.commit.oidHex, cursor: null, limit: 5 }),
      ),
    );
    expect("ok" in tipPage).toBe(true);
    if ("ok" in tipPage) {
      expect(tipPage.ok.commits.map((c) => c.oid)).toEqual([
        built.commit.oidHex,
        syntheticOid(0x20, 98),
        syntheticOid(0x20, 97),
        syntheticOid(0x20, 96),
        syntheticOid(0x20, 95),
      ]);
      expect(tipPage.ok.next_cursor).toBe(syntheticOid(0x20, 95));
    }

    // Verify real getBlob read through the spilled pack index
    const blobResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=spilled.txt`,
    );
    expect(blobResp.status).toBe(200);
    expect(await blobResp.text()).toBe("spilled index blob content\n");

    // Verify corrupt NDJSON AFTER the first 2,000-object flush rolls back staged git_objects
    const badPackId = "corrupt-after-flush-pack";
    const badIndexKey = `staging/indexes/${repoDid}/${badPackId}.ndjson`;
    const badLines: string[] = [];
    for (let i = 0; i < 2_005; i++) {
      badLines.push(JSON.stringify(["o", syntheticOid(0x30, i), 3, 12 + i, 10, 20, null]));
    }
    badLines.push(JSON.stringify(["o", syntheticOid(0x30, 9_999), 9, 12, 10, 20, null]));
    await env.OBJECTS.put(badIndexKey, `${badLines.join("\n")}\n`);

    const badRes = await rpcCommitPush(stub, {
      pack: {
        meta: {
          pack_id: badPackId,
          level: 0,
          byte_size: 1024,
          object_count: 2_006,
          state: "Active",
          created_at_secs: 1_700_005_100,
        },
        index: { kind: "staged", index_key: badIndexKey },
      },
    });
    expect(badRes).toMatchObject({ err: { code: "corrupt" } });
    const badLookup = parseEnvelope<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [syntheticOid(0x30, 0), syntheticOid(0x30, 1_999)], max_delta_depth: 0 }),
      ),
    );
    expect(badLookup).toEqual({ ok: [] });

    const stagedLeftovers = await runInDurableObject(stub, async (_instance, state) => ({
      objects:
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_objects")
          .toArray()[0]?.cnt ?? -1,
      commits:
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_commits")
          .toArray()[0]?.cnt ?? -1,
    }));
    expect(stagedLeftovers).toEqual({ objects: 0, commits: 0 });
  });

  it("commitPush with index_key hitting Ref CAS conflict (preflight and concurrent) preserves existing delta objects and cleans up staging tables", async () => {
    const alice = await createTestAccount("did:plc:m3spilledcas000000000001", "spilled-cas.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "spilled-cas-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    const syntheticOid = (prefix: number, idx: number): string =>
      `${prefix.toString(16).padStart(2, "0")}${idx.toString(16).padStart(62, "0")}`;

    // Pre-seed an existing delta object in basePackId so we can prove a racing push
    // carrying that same OID as a full object does not corrupt or delete it on CAS conflict.
    const basePackId = "cas-base-delta-pack";
    const existingDeltaOid = syntheticOid(0x40, 1);
    expect(
      await rpcCommitPush(stub, {
        pack: {
          meta: {
            pack_id: basePackId,
            level: 0,
            byte_size: 512,
            object_count: 1,
            state: "Active",
            created_at_secs: 1_700_005_900,
          },
          index: {
            kind: "inline",
            objects: [
              {
                oid: existingDeltaOid,
                kind: "blob",
                pack_id: basePackId,
                pack_offset: 777,
                compressed_len: 16,
                uncompressed_len: 32,
                delta_base: seeded.baseBlob.oidHex,
              },
            ],
            commits: [],
          },
        },
      }),
    ).toEqual({ ok: null });

    // 1. Preflight CAS conflict fails fast without inserting any staged objects
    const preflightPackId = "cas-preflight-pack";
    const preflightIndexKey = `staging/indexes/${seeded.repoDid}/${preflightPackId}.ndjson`;
    const preflightLines = Array.from({ length: 50 }, (_, i) =>
      JSON.stringify(["o", syntheticOid(0x41, i), 3, 12 + i, 10, 20, null]),
    );
    await env.OBJECTS.put(preflightIndexKey, `${preflightLines.join("\n")}\n`);

    const preflightRes = await rpcCommitPush(stub, {
      ref_updates: [
        {
          name: "refs/heads/main",
          transition: { kind: "advance", old: "00".repeat(32), new: "11".repeat(32) },
        },
      ],
      pack: {
        meta: {
          pack_id: preflightPackId,
          level: 0,
          byte_size: 256,
          object_count: 50,
          state: "Active",
          created_at_secs: 1_700_006_000,
        },
        index: { kind: "staged", index_key: preflightIndexKey },
      },
    });
    expect(preflightRes).toMatchObject({ err: { code: "cas_conflict" } });
    expect(
      parseEnvelope<PackLocationDto[]>(
        await stub.rpc(
          "lookupObjects",
          JSON.stringify({ oids: [syntheticOid(0x41, 0), syntheticOid(0x41, 49)], max_delta_depth: 0 }),
        ),
      ),
    ).toEqual({ ok: [] });

    // 2. Concurrent Ref CAS conflict landing AFTER flushing >2,000 staged objects (including
    //    a full object superseding existingDeltaOid) + commits preserves existingDeltaOid in
    //    basePackId, exposes zero partial state mid-stream, and clears staging tables.
    const racePackId = "cas-concurrent-pack";
    const raceIndexKey = `staging/indexes/${seeded.repoDid}/${racePackId}.ndjson`;
    const raceLines = [
      JSON.stringify(["o", existingDeltaOid, 3, 999, 25, 32, null]),
      ...Array.from({ length: 2_100 }, (_, i) =>
        JSON.stringify(["o", syntheticOid(0x42, i), 3, 12 + i, 10, 20, null]),
      ),
      ...Array.from({ length: 20 }, (_, i) =>
        JSON.stringify([
          "c",
          syntheticOid(0x43, i),
          seeded.baseTree.oidHex,
          [seeded.baseCommit.oidHex],
          1_700_006_100 + i,
          1_700_006_100 + i,
          `Race Author ${i} <race${i}@example.test>`,
          `racing commit ${i}`,
        ]),
      ),
    ];
    const raceChunk1Text = `${raceLines.slice(0, 2_050).join("\n")}\n`;
    const raceChunk2Text = `${raceLines.slice(2_050).join("\n")}\n`;
    await env.OBJECTS.put(raceIndexKey, `${raceChunk1Text}${raceChunk2Text}`);

    const concurrentWinnerOid = "99".repeat(32);
    const raceResult = await runInDurableObject(stub, async (_instance, state) => {
      const enc = new TextEncoder();
      const existingDeltaBlob = Uint8Array.fromHex(existingDeltaOid);
      let midStreamStagedObjects = -1;
      let midStreamLiveRaceObjects = -1;
      let midStreamExistingDeltaPackId: string | null = null;

      const racingBucket: Pick<R2Bucket, "get"> = {
        get: (async (key: string) => {
          const obj = await env.OBJECTS.get(key);
          if (!obj) {
            return null;
          }
          // Cancel unused body and serve the same NDJSON in two chunks so we can inspect
          // SQLite state right after the first 2,000-object staging flush.
          await obj.body.cancel();
          // Simulate a concurrent push advancing refs/heads/main while R2 streams
          state.storage.sql.exec(
            "UPDATE git_refs SET oid = ? WHERE name = ?",
            Uint8Array.fromHex(concurrentWinnerOid),
            "refs/heads/main",
          );
          let step = 0;
          const chunkedBody = new ReadableStream<Uint8Array>({
            pull(controller) {
              if (step === 0) {
                step++;
                controller.enqueue(enc.encode(raceChunk1Text));
                return;
              }
              if (step === 1) {
                step++;
                midStreamStagedObjects =
                  state.storage.sql
                    .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_objects")
                    .toArray()[0]?.cnt ?? -1;
                midStreamLiveRaceObjects =
                  state.storage.sql
                    .exec<{ cnt: number }>(
                      "SELECT COUNT(*) AS cnt FROM git_objects WHERE pack_id = ?",
                      racePackId,
                    )
                    .toArray()[0]?.cnt ?? -1;
                midStreamExistingDeltaPackId =
                  state.storage.sql
                    .exec<{ pack_id: string }>(
                      "SELECT pack_id FROM git_objects WHERE oid = ?",
                      existingDeltaBlob,
                    )
                    .toArray()[0]?.pack_id ?? null;
                controller.enqueue(enc.encode(raceChunk2Text));
                return;
              }
              controller.close();
            },
          });
          return { body: chunkedBody } as unknown as R2ObjectBody;
        }) as R2Bucket["get"],
      };

      const raceEnvelope = parseEnvelope(
        await commitPushWithBucket(
          state.storage,
          racingBucket,
          JSON.stringify({
            ref_updates: [
              {
                name: "refs/heads/main",
                transition: {
                  kind: "advance",
                  old: seeded.baseCommit.oidHex,
                  new: "22".repeat(32),
                },
              },
            ],
            new_default_branch: null,
            pack: {
              meta: {
                pack_id: racePackId,
                level: 0,
                byte_size: 4096,
                object_count: 2_101,
                state: "Active",
                created_at_secs: 1_700_006_100,
              },
              index: { kind: "staged", index_key: raceIndexKey },
            },
            record_writes: [],
            at_commit: null,
            outbox: null,
          }),
        ),
      );
      const caughtCode = "err" in raceEnvelope ? raceEnvelope.err.code : null;

      const remainingObjects =
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_objects WHERE pack_id = ?", racePackId)
          .toArray()[0]?.cnt ?? -1;
      const remainingPacks =
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_packs WHERE pack_id = ?", racePackId)
          .toArray()[0]?.cnt ?? -1;
      const remainingRaceCommits =
        state.storage.sql
          .exec<{ cnt: number }>(
            "SELECT COUNT(*) AS cnt FROM git_commits WHERE oid = ?",
            Uint8Array.fromHex(syntheticOid(0x43, 0)),
          )
          .toArray()[0]?.cnt ?? -1;
      const existingDeltaRow = state.storage.sql
        .exec<{ pack_id: string; pack_offset: number; delta_base: ArrayBuffer | null }>(
          "SELECT pack_id, pack_offset, delta_base FROM git_objects WHERE oid = ?",
          existingDeltaBlob,
        )
        .toArray()[0];
      const stagedObjects =
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_objects")
          .toArray()[0]?.cnt ?? -1;
      const stagedCommits =
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_commits")
          .toArray()[0]?.cnt ?? -1;

      return {
        caughtCode,
        midStreamStagedObjects,
        midStreamLiveRaceObjects,
        midStreamExistingDeltaPackId,
        remainingObjects,
        remainingPacks,
        remainingRaceCommits,
        existingDelta: existingDeltaRow
          ? {
              pack_id: existingDeltaRow.pack_id,
              pack_offset: existingDeltaRow.pack_offset,
              delta_base:
                existingDeltaRow.delta_base !== null
                  ? new Uint8Array(existingDeltaRow.delta_base).toHex()
                  : null,
            }
          : null,
        stagedObjects,
        stagedCommits,
      };
    });

    expect(raceResult).toEqual({
      caughtCode: "cas_conflict",
      midStreamStagedObjects: 2_000,
      midStreamLiveRaceObjects: 0,
      midStreamExistingDeltaPackId: basePackId,
      remainingObjects: 0,
      remainingPacks: 0,
      remainingRaceCommits: 0,
      existingDelta: {
        pack_id: basePackId,
        pack_offset: 777,
        delta_base: seeded.baseBlob.oidHex,
      },
      stagedObjects: 0,
      stagedCommits: 0,
    });
  });

  it("applyCompaction with R2-spilled index_key updates git_objects, retires old packs, ignores commit rows, and rolls back on error", async () => {
    const alice = await createTestAccount("did:plc:m3spilledcmpct0000000001", "spilled-cmpct.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "spilled-compact-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    const syntheticOid = (prefix: number, idx: number): string =>
      `${prefix.toString(16).padStart(2, "0")}${idx.toString(16).padStart(62, "0")}`;

    // Seed an extra L0 pack with 2,050 surviving objects + 1 unreachable orphan
    const extraPackId = "l0-extra-for-compact";
    const extraIndexKey = `staging/indexes/${seeded.repoDid}/${extraPackId}.ndjson`;
    const orphan2Oid = syntheticOid(0x55, 99_999);
    const extraLines = [
      ...Array.from({ length: 2_050 }, (_, i) =>
        JSON.stringify(["o", syntheticOid(0x51, i), 3, 12 + i * 20, 12, 24, null]),
      ),
      JSON.stringify(["o", orphan2Oid, 3, 99_000, 12, 24, null]),
    ];
    await env.OBJECTS.put(extraIndexKey, `${extraLines.join("\n")}\n`);
    expect(
      await rpcCommitPush(stub, {
        pack: {
          meta: {
            pack_id: extraPackId,
            level: 0,
            byte_size: 8192,
            object_count: 2_051,
            state: "Active",
            created_at_secs: 1_700_007_000,
          },
          index: { kind: "staged", index_key: extraIndexKey },
        },
      }),
    ).toEqual({ ok: null });

    const packsBefore = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsBefore).toBe(true);
    const retirePackIds = "ok" in packsBefore ? packsBefore.ok.map((p) => p.pack_id) : [];
    expect(retirePackIds.length).toBeGreaterThanOrEqual(2);

    // Build real compacted L1 pack containing base.txt
    const compacted = await buildSimpleCommitPack({
      files: { "base.txt": "base inline content\n" },
      message: "base inline push",
    });
    const l1PackId = "l1-spilled-compacted";
    await env.OBJECTS.put(`packs/${seeded.repoDid}/${l1PackId}.pack`, compacted.pack);
    const l1RealObjs = locatePackEntriesForTest(compacted.pack, l1PackId, [
      seeded.baseBlob,
      seeded.baseTree,
      seeded.baseCommit,
    ]);
    const kindInt = (kind: PackLocationDto["kind"]): number =>
      kind === "commit" ? 1 : kind === "tree" ? 2 : kind === "blob" ? 3 : 4;

    const ignoredCommitOid = syntheticOid(0x59, 1);
    const compactLines: string[] = [
      ...l1RealObjs.map((o) =>
        JSON.stringify([
          "o",
          o.oid,
          kindInt(o.kind),
          o.pack_offset,
          o.compressed_len,
          o.uncompressed_len,
          o.delta_base,
        ]),
      ),
      ...Array.from({ length: 2_050 }, (_, i) =>
        JSON.stringify(["o", syntheticOid(0x51, i), 3, 500 + i * 16, 10, 20, null]),
      ),
      // Compaction (`replace === true`) must validate but ignore `"c"` rows
      JSON.stringify([
        "c",
        ignoredCommitOid,
        seeded.baseTree.oidHex,
        [],
        1_700_007_100,
        1_700_007_100,
        "Ignored <ignored@example.test>",
        "should not be inserted by compaction",
      ]),
    ];
    const compactIndexKey = `staging/indexes/${seeded.repoDid}/${l1PackId}.ndjson`;
    await env.OBJECTS.put(compactIndexKey, `${compactLines.join("\n")}\n`, {
      httpMetadata: { contentType: "application/x-ndjson" },
    });

    const retiringAt = Math.floor(Date.now() / 1000) + 1_800;
    const compactRes = parseEnvelope<null>(
      await stub.rpc(
        "applyCompaction",
        JSON.stringify({
          new_pack: {
            pack_id: l1PackId,
            level: 1,
            byte_size: compacted.pack.byteLength,
            object_count: 2_053,
            state: "Active",
            created_at_secs: 1_700_007_200,
          },
          objects: { kind: "staged", index_key: compactIndexKey },
          retire_pack_ids: retirePackIds,
          retiring_at: retiringAt,
        }),
      ),
    );
    expect(compactRes).toEqual({ ok: null });

    const packsAfter = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsAfter).toBe(true);
    if ("ok" in packsAfter) {
      expect(
        packsAfter.ok.filter((p) => p.state === "Active").map((p) => p.pack_id),
      ).toEqual([l1PackId]);
      const retiredIds = packsAfter.ok
        .filter((p) => typeof p.state === "object" && "Retiring" in p.state)
        .map((p) => p.pack_id)
        .sort();
      expect(retiredIds).toEqual([...retirePackIds].sort());
    }

    const lookupAfter = parseEnvelope<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({
          oids: [
            seeded.baseBlob.oidHex,
            syntheticOid(0x51, 0),
            syntheticOid(0x51, 2_049),
            seeded.orphanBlob.oidHex,
            orphan2Oid,
          ],
          max_delta_depth: 0,
        }),
      ),
    );
    expect("ok" in lookupAfter).toBe(true);
    if ("ok" in lookupAfter) {
      expect(lookupAfter.ok.map((o) => o.oid).sort()).toEqual(
        [seeded.baseBlob.oidHex, syntheticOid(0x51, 0), syntheticOid(0x51, 2_049)].sort(),
      );
      for (const loc of lookupAfter.ok) {
        expect(loc.pack_id).toBe(l1PackId);
      }
    }

    // Verify `"c"` row was NOT inserted during compaction
    const commitsAfter = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: null, limit: 20 })),
    );
    expect("ok" in commitsAfter).toBe(true);
    if ("ok" in commitsAfter) {
      expect(commitsAfter.ok.commits.map((c) => c.oid)).not.toContain(ignoredCommitOid);
    }

    // Verify compacted L1 pack serves getBlob cleanly
    const readCompacted = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=base.txt`,
    );
    expect(readCompacted.status).toBe(200);
    expect(await readCompacted.text()).toBe("base inline content\n");

    // Verify missing index_key does not mutate git_packs or leak staging rows
    const missingPackId = "l1-missing-index-pack";
    const missingRes = parseEnvelope<null>(
      await stub.rpc(
        "applyCompaction",
        JSON.stringify({
          new_pack: {
            pack_id: missingPackId,
            level: 1,
            byte_size: 100,
            object_count: 1,
            state: "Active",
            created_at_secs: 1_700_007_300,
          },
          objects: {
            kind: "staged",
            index_key: `staging/indexes/${seeded.repoDid}/does-not-exist.ndjson`,
          },
          retire_pack_ids: [],
          retiring_at: retiringAt,
        }),
      ),
    );
    expect(missingRes).toMatchObject({ err: { code: "not_found" } });
    const packsAfterErr = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsAfterErr).toBe(true);
    if ("ok" in packsAfterErr) {
      expect(packsAfterErr.ok.map((p) => p.pack_id)).not.toContain(missingPackId);
    }

    // Verify mid-stream corrupt compaction NDJSON failing AFTER flushing >2,000 existing OIDs
    // leaves ALL existing objects intact pointing to l1PackId, keeps getBlob working, and
    // leaves 0 rows in _staged_git_objects.
    const corruptCompactPackId = "l1-corrupt-midstream-pack";
    const corruptCompactIndexKey = `staging/indexes/${seeded.repoDid}/${corruptCompactPackId}.ndjson`;
    const corruptCompactLines: string[] = [
      ...l1RealObjs.map((o) =>
        JSON.stringify([
          "o",
          o.oid,
          kindInt(o.kind),
          o.pack_offset + 64,
          o.compressed_len,
          o.uncompressed_len,
          o.delta_base,
        ]),
      ),
      ...Array.from({ length: 2_010 }, (_, i) =>
        JSON.stringify(["o", syntheticOid(0x51, i), 3, 9_000 + i * 16, 10, 20, null]),
      ),
      // Corrupt entry after the first 2,000-object staging flush
      JSON.stringify(["o", syntheticOid(0x51, 2_010), 99, 12, 10, 20, null]),
    ];
    await env.OBJECTS.put(corruptCompactIndexKey, `${corruptCompactLines.join("\n")}\n`, {
      httpMetadata: { contentType: "application/x-ndjson" },
    });

    const corruptCompactRes = parseEnvelope<null>(
      await stub.rpc(
        "applyCompaction",
        JSON.stringify({
          new_pack: {
            pack_id: corruptCompactPackId,
            level: 1,
            byte_size: compacted.pack.byteLength,
            object_count: 2_014,
            state: "Active",
            created_at_secs: 1_700_007_400,
          },
          objects: { kind: "staged", index_key: corruptCompactIndexKey },
          retire_pack_ids: [l1PackId],
          retiring_at: retiringAt + 60,
        }),
      ),
    );
    expect(corruptCompactRes).toMatchObject({ err: { code: "corrupt" } });

    const packsAfterCorrupt = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsAfterCorrupt).toBe(true);
    if ("ok" in packsAfterCorrupt) {
      expect(
        packsAfterCorrupt.ok.filter((p) => p.state === "Active").map((p) => p.pack_id),
      ).toEqual([l1PackId]);
      expect(packsAfterCorrupt.ok.map((p) => p.pack_id)).not.toContain(corruptCompactPackId);
    }

    const compactRecoveryState = await runInDurableObject(stub, async (_instance, state) => ({
      totalObjects:
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_objects")
          .toArray()[0]?.cnt ?? -1,
      l1PackObjects:
        state.storage.sql
          .exec<{ cnt: number }>(
            "SELECT COUNT(*) AS cnt FROM git_objects WHERE pack_id = ?",
            l1PackId,
          )
          .toArray()[0]?.cnt ?? -1,
      corruptPackObjects:
        state.storage.sql
          .exec<{ cnt: number }>(
            "SELECT COUNT(*) AS cnt FROM git_objects WHERE pack_id = ?",
            corruptCompactPackId,
          )
          .toArray()[0]?.cnt ?? -1,
      stagedObjects:
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_objects")
          .toArray()[0]?.cnt ?? -1,
      stagedCommits:
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_commits")
          .toArray()[0]?.cnt ?? -1,
    }));
    expect(compactRecoveryState).toEqual({
      totalObjects: 2_053,
      l1PackObjects: 2_053,
      corruptPackObjects: 0,
      stagedObjects: 0,
      stagedCommits: 0,
    });

    const lookupAfterCorrupt = parseEnvelope<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({
          oids: [
            seeded.baseBlob.oidHex,
            seeded.baseTree.oidHex,
            seeded.baseCommit.oidHex,
            syntheticOid(0x51, 0),
            syntheticOid(0x51, 1_999),
            syntheticOid(0x51, 2_009),
          ],
          max_delta_depth: 0,
        }),
      ),
    );
    expect("ok" in lookupAfterCorrupt).toBe(true);
    if ("ok" in lookupAfterCorrupt) {
      expect(lookupAfterCorrupt.ok).toHaveLength(6);
      for (const loc of lookupAfterCorrupt.ok) {
        expect(loc.pack_id).toBe(l1PackId);
      }
      const baseBlobLoc = lookupAfterCorrupt.ok.find((o) => o.oid === seeded.baseBlob.oidHex);
      expect(baseBlobLoc?.pack_offset).toBe(l1RealObjs[0]!.pack_offset);
    }

    const readAfterCorrupt = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=base.txt`,
    );
    expect(readAfterCorrupt.status).toBe(200);
    expect(await readAfterCorrupt.text()).toBe("base inline content\n");
  });

  it("stageGitSnapshot paginates >2,000 objects directly into R2 and R2ChunkedWriter handles single-put, multipart, and abort", async () => {
    const alice = await createTestAccount("did:plc:m3stagesnap0000000000001", "stage-snap.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "stage-snap-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    const syntheticOid = (prefix: number, idx: number): string =>
      `${prefix.toString(16).padStart(2, "0")}${idx.toString(16).padStart(62, "0")}`;

    // Populate >2,000 objects + 25 commits via spilled index
    const packId = "snap-bulk-pack";
    const indexKey = `staging/indexes/${seeded.repoDid}/${packId}.ndjson`;
    const lines: string[] = [];
    for (let i = 0; i < 2_250; i++) {
      lines.push(JSON.stringify(["o", syntheticOid(0x61, i), 3, 12 + i * 8, 6, 12, null]));
    }
    for (let i = 0; i < 25; i++) {
      lines.push(
        JSON.stringify([
          "c",
          syntheticOid(0x62, i),
          seeded.baseTree.oidHex,
          i === 0 ? [seeded.baseCommit.oidHex] : [syntheticOid(0x62, i - 1)],
          1_700_008_000 + i,
          1_700_008_000 + i,
          `Snap Author ${i} <snap${i}@example.test>`,
          `snapshot commit ${i}`,
        ]),
      );
    }
    await env.OBJECTS.put(indexKey, `${lines.join("\n")}\n`);
    expect(
      await rpcCommitPush(stub, {
        pack: {
          meta: {
            pack_id: packId,
            level: 0,
            byte_size: 4096,
            object_count: 2_250,
            state: "Active",
            created_at_secs: 1_700_008_100,
          },
          index: { kind: "staged", index_key: indexKey },
        },
      }),
    ).toEqual({ ok: null });

    // Stage snapshot directly from RepoDO SQLite to R2 as gzipped compact NDJSON
    const snapshotKey = `staging/snapshots/${seeded.repoDid}/direct-2250.ndjson.gz`;
    const stageRes = parseEnvelope<null>(
      await stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: snapshotKey })),
    );
    expect(stageRes).toEqual({ ok: null });

    const stagedObj = await env.OBJECTS.get(snapshotKey);
    expect(stagedObj).not.toBeNull();
    const { snapshot: stagedSnap, rawLines } = await decodeStagedSnapshotGz(stagedObj!);

    const refsRpc = parseEnvelope<RefSnapshotDto>(await stub.rpc("listRefs", "{}"));
    const packsRpc = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    const commitsRpc = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: null, limit: 100 })),
    );
    // Exact NDJSON line layout: 1 header + 2,254 object rows + 26 commit rows
    expect(rawLines).toHaveLength(1 + 2_254 + 26);
    expect(rawLines[0]).toEqual([
      "h",
      "sha256",
      "main",
      "ok" in refsRpc ? refsRpc.ok.refs : null,
      "ok" in packsRpc ? packsRpc.ok : null,
    ]);
    const rawObjectRows = rawLines.filter((r) => r[0] === "o");
    const rawCommitRows = rawLines.filter((r) => r[0] === "c");
    expect(rawObjectRows).toHaveLength(2_254);
    expect(rawCommitRows).toHaveLength(26);
    for (const objRow of rawObjectRows.slice(0, 10)) {
      expect(objRow).toHaveLength(8);
      expect(Number.isInteger(objRow[2])).toBe(true);
      expect((objRow[2] as number) >= 1 && (objRow[2] as number) <= 4).toBe(true);
    }

    expect(stagedSnap.object_format).toBe("sha256");
    expect(stagedSnap.default_branch).toBe("main");
    expect("ok" in refsRpc && stagedSnap.refs).toEqual("ok" in refsRpc ? refsRpc.ok.refs : null);
    expect("ok" in packsRpc && stagedSnap.packs).toEqual("ok" in packsRpc ? packsRpc.ok : null);
    expect(stagedSnap.objects).toHaveLength(2_254);
    expect(stagedSnap.objects.some((o) => o.oid === seeded.baseBlob.oidHex)).toBe(true);
    expect(stagedSnap.objects.some((o) => o.oid === syntheticOid(0x61, 0))).toBe(true);
    expect(stagedSnap.objects.some((o) => o.oid === syntheticOid(0x61, 2_249))).toBe(true);
    expect(stagedSnap.commits).toHaveLength(26);
    if ("ok" in commitsRpc) {
      const sortByOid = <T extends { oid: string }>(arr: readonly T[]): T[] =>
        [...arr].sort((a, b) => (a.oid < b.oid ? -1 : a.oid > b.oid ? 1 : 0));
      expect(sortByOid(stagedSnap.commits)).toEqual(sortByOid(commitsRpc.ok.commits));
    }

    // Unit-test R2ChunkedWriter directly (single-put, bounded concurrent multipart with out-of-order completion, exact-multiple, uploadPart abort, complete abort)
    const makeMockBucket = (
      opts: {
        failOnPart?: number;
        failOnComplete?: boolean;
        delayMsByPart?: (partNumber: number) => number;
      } = {},
    ) => {
      const puts: { key: string; bytes: Uint8Array; contentType?: string }[] = [];
      const multipartCalls: { key: string; contentType?: string }[] = [];
      const parts: { partNumber: number; bytes: Uint8Array }[] = [];
      let completedParts: R2UploadedPart[] | null = null;
      let abortCount = 0;
      let activeUploads = 0;
      let maxObservedConcurrency = 0;

      const bucket: R2ChunkedWriterBucket = {
        async put(key, value, putOpts) {
          const bytes =
            value instanceof Uint8Array
              ? value.slice()
              : typeof value === "string"
                ? new TextEncoder().encode(value)
                : new Uint8Array(0);
          puts.push({
            key,
            bytes,
            contentType:
              putOpts?.httpMetadata && "contentType" in putOpts.httpMetadata
                ? putOpts.httpMetadata.contentType
                : undefined,
          });
          return null;
        },
        async createMultipartUpload(key, mpOpts) {
          multipartCalls.push({
            key,
            contentType:
              mpOpts?.httpMetadata && "contentType" in mpOpts.httpMetadata
                ? mpOpts.httpMetadata.contentType
                : undefined,
          });
          return {
            async uploadPart(partNumber, value) {
              activeUploads++;
              if (activeUploads > maxObservedConcurrency) {
                maxObservedConcurrency = activeUploads;
              }
              try {
                const delayMs = opts.delayMsByPart?.(partNumber) ?? 0;
                if (delayMs > 0) {
                  await new Promise((resolve) => setTimeout(resolve, delayMs));
                } else {
                  await Promise.resolve();
                }
                if (opts.failOnPart === partNumber) {
                  throw new Error(`injected uploadPart failure on part ${partNumber}`);
                }
                const bytes =
                  value instanceof Uint8Array
                    ? value.slice()
                    : new Uint8Array(value as ArrayBuffer);
                parts.push({ partNumber, bytes });
                return { partNumber, etag: `etag-${partNumber}` };
              } finally {
                activeUploads--;
              }
            },
            async complete(uploadedParts) {
              if (opts.failOnComplete) {
                throw new Error("injected complete failure");
              }
              completedParts = [...uploadedParts];
              return {} as R2Object;
            },
            async abort() {
              abortCount++;
            },
          };
        },
      };

      return {
        bucket,
        puts,
        multipartCalls,
        parts,
        getCompletedParts: () => completedParts,
        getAbortCount: () => abortCount,
        getMaxObservedConcurrency: () => maxObservedConcurrency,
        getActiveUploads: () => activeUploads,
      };
    };

    // (a) Single-put path (< partSizeBytes) with default application/gzip and writeBytes
    const smallMock = makeMockBucket();
    const smallWriter = new R2ChunkedWriter(smallMock.bucket, "k/small.ndjson.gz", 32);
    await smallWriter.writeBytes(new Uint8Array([0x1f, 0x8b, 0x08]));
    await smallWriter.write("tail");
    await smallWriter.finish();
    expect(smallMock.puts).toHaveLength(1);
    expect(smallMock.multipartCalls).toHaveLength(0);
    expect(smallMock.puts[0]?.contentType).toBe("application/gzip");
    expect(smallMock.puts[0]?.bytes).toEqual(
      new Uint8Array([0x1f, 0x8b, 0x08, 0x74, 0x61, 0x69, 0x6c]),
    );

    // (b) Bounded concurrent multipart path (maxConcurrency=4) with out-of-order completion sorted before complete()
    const mpMock = makeMockBucket({
      // Reverse delays so later parts finish before earlier parts
      delayMsByPart: (n) => ((5 - (n % 4)) % 4 + 1) * 5,
    });
    const mpWriter = new R2ChunkedWriter(mpMock.bucket, "k/mp.ndjson.gz", 16, "application/gzip", 4);
    const mpPayload = new Uint8Array(16 * 7 + 9);
    for (let i = 0; i < mpPayload.byteLength; i++) {
      mpPayload[i] = (i * 31) & 0xff;
    }
    // Feed in uneven chunks to exercise cross-boundary slicing
    for (let off = 0; off < mpPayload.byteLength; off += 23) {
      await mpWriter.writeBytes(mpPayload.subarray(off, Math.min(off + 23, mpPayload.byteLength)));
    }
    await mpWriter.finish();
    expect(mpMock.puts).toHaveLength(0);
    expect(mpMock.multipartCalls).toEqual([
      { key: "k/mp.ndjson.gz", contentType: "application/gzip" },
    ]);
    expect(mpMock.parts).toHaveLength(8);
    expect(mpMock.getMaxObservedConcurrency()).toBe(4);
    expect(mpMock.getActiveUploads()).toBe(0);
    const completed = mpMock.getCompletedParts()!;
    expect(completed).toEqual(
      Array.from({ length: 8 }, (_, idx) => ({
        partNumber: idx + 1,
        etag: `etag-${idx + 1}`,
      })),
    );
    expect(mpMock.getAbortCount()).toBe(0);
    const sortedUploadedBytes = [...mpMock.parts]
      .sort((a, b) => a.partNumber - b.partNumber)
      .map((p) => p.bytes);
    expect(concatBytes(...sortedUploadedBytes)).toEqual(mpPayload);

    // (c) Exact multiple of partSizeBytes uploads no trailing empty part
    const exactMock = makeMockBucket();
    const exactWriter = new R2ChunkedWriter(exactMock.bucket, "k/exact.ndjson.gz", 16);
    await exactWriter.write("0123456789abcdef");
    await exactWriter.write("fedcba9876543210");
    await exactWriter.finish();
    expect(exactMock.parts).toHaveLength(2);
    expect(exactMock.parts.map((p) => p.bytes.byteLength)).toEqual([16, 16]);
    expect(exactMock.getCompletedParts()).toHaveLength(2);

    // (d) Error during concurrent uploadPart (backpressure during writeBytes) drains in-flight and aborts once
    const failBackpressureMock = makeMockBucket({
      failOnPart: 2,
      delayMsByPart: (n) => (n === 2 ? 2 : 10),
    });
    const failBackpressureWriter = new R2ChunkedWriter(
      failBackpressureMock.bucket,
      "k/fail-backpressure.ndjson.gz",
      16,
      "application/gzip",
      4,
    );
    await expect(failBackpressureWriter.write("a".repeat(16 * 6))).rejects.toThrow(
      "injected uploadPart failure on part 2",
    );
    expect(failBackpressureMock.getActiveUploads()).toBe(0);
    expect(failBackpressureMock.getAbortCount()).toBe(1);

    // (e) Error during in-flight uploadPart surfaced at finish() drains in-flight and aborts once
    const failPartFinishMock = makeMockBucket({ failOnPart: 2 });
    const failPartFinishWriter = new R2ChunkedWriter(
      failPartFinishMock.bucket,
      "k/fail-part-finish.ndjson.gz",
      16,
    );
    await failPartFinishWriter.write("a".repeat(40));
    await expect(failPartFinishWriter.finish()).rejects.toThrow(
      "injected uploadPart failure on part 2",
    );
    expect(failPartFinishMock.getActiveUploads()).toBe(0);
    expect(failPartFinishMock.getAbortCount()).toBe(1);

    // (f) Error during complete aborts multipart upload cleanly
    const failCompleteMock = makeMockBucket({ failOnComplete: true });
    const failCompleteWriter = new R2ChunkedWriter(
      failCompleteMock.bucket,
      "k/fail-complete.ndjson.gz",
      16,
    );
    await failCompleteWriter.write("b".repeat(20));
    await expect(failCompleteWriter.finish()).rejects.toThrow("injected complete failure");
    expect(failCompleteMock.getAbortCount()).toBe(1);
  });

  it("stageGitSnapshot respects include_commits=false/true, defaults omitted to true, and rejects non-boolean values", async () => {
    const alice = await createTestAccount("did:plc:m3snapcommits00000000001", "snap-commits.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "snap-commits-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    const noCommitsKey = `staging/snapshots/${seeded.repoDid}/no-commits.ndjson.gz`;
    expect(
      parseEnvelope(
        await stub.rpc(
          "stageGitSnapshot",
          JSON.stringify({ snapshot_key: noCommitsKey, include_commits: false }),
        ),
      ),
    ).toEqual({ ok: null });
    const noCommitsObj = await env.OBJECTS.get(noCommitsKey);
    expect(noCommitsObj).not.toBeNull();
    const { snapshot: noCommitsSnap, rawLines: noCommitsLines } = await decodeStagedSnapshotGz(
      noCommitsObj!,
    );
    expect(noCommitsLines[0]![0]).toBe("h");
    expect(noCommitsLines.some((r) => r[0] === "o" && r[1] === seeded.baseBlob.oidHex)).toBe(true);
    expect(noCommitsLines.filter((r) => r[0] === "c")).toHaveLength(0);
    expect(noCommitsSnap.object_format).toBe("sha256");
    expect(noCommitsSnap.packs.length).toBeGreaterThanOrEqual(1);
    expect(noCommitsSnap.objects.some((o) => o.oid === seeded.baseBlob.oidHex)).toBe(true);
    expect(noCommitsSnap.commits).toEqual([]);
    await env.OBJECTS.delete(noCommitsKey);

    const withCommitsKey = `staging/snapshots/${seeded.repoDid}/with-commits.ndjson.gz`;
    expect(
      parseEnvelope(
        await stub.rpc(
          "stageGitSnapshot",
          JSON.stringify({ snapshot_key: withCommitsKey, include_commits: true }),
        ),
      ),
    ).toEqual({ ok: null });
    const withCommitsObj = await env.OBJECTS.get(withCommitsKey);
    expect(withCommitsObj).not.toBeNull();
    const { snapshot: withCommitsSnap, rawLines: withCommitsLines } = await decodeStagedSnapshotGz(
      withCommitsObj!,
    );
    expect(withCommitsLines.filter((r) => r[0] === "c")).toHaveLength(1);
    expect(withCommitsSnap.commits.map((c) => c.oid)).toEqual([seeded.baseCommit.oidHex]);
    expect(withCommitsSnap.objects.length).toBe(noCommitsSnap.objects.length);
    await env.OBJECTS.delete(withCommitsKey);

    for (const invalidValue of ["false", 0, null, {}]) {
      const badRes = parseEnvelope(
        await stub.rpc(
          "stageGitSnapshot",
          JSON.stringify({ snapshot_key: noCommitsKey, include_commits: invalidValue }),
        ),
      );
      expect(badRes, `include_commits=${JSON.stringify(invalidValue)}`).toMatchObject({
        err: { code: "invalid_input" },
      });
    }
  });

  it("streams clean single-pack clones directly from R2 (v2 plain/sideband-all + v1 64k/995B) with 0 compute fetches or snapshots, and falls back on incremental have or dirty push", async () => {
    const enc = new TextEncoder();
    const alice = await createTestAccount("did:plc:m3passthrough00000000001", "passthrough.test");
    installMockPlc([alice]);

    // Push a >64 KiB incompressible blob so inline compaction writes a clean L1 pack to R2
    // exceeding both 65,515 B (64k sideband) and 995 B (standard sideband) chunk limits.
    const initial = await createRepoAndPush(alice, {
      name: "passthrough-repo",
      files: {
        "README.md": "# Zero-compute passthrough\n",
        "payload.bin": incompressibleBytes(70 * 1024, 0x9001),
      },
      timestampSecs: 1_700_010_000,
      message: "initial large commit",
      env,
    });
    const repoDid = initial.repoDid;
    const stub = env.REPO_DO.getByName(repoDid);

    const compactSummary = await runRepoCompaction(
      repoDid,
      JSON.stringify(buildKnotConfig(env)),
      env.PRUSIK_SIGNING_KEY_HEX!,
      createHostBridge(env),
    );
    expect(compactSummary.new_pack_id).toBeTruthy();
    expect(compactSummary.bytes_written).toBeGreaterThan(65_515);

    const headersAfterCompact = parseEnvelope<PackMetaDto[]>(
      await stub.rpc("listPackHeaders", "{}"),
    );
    expect("ok" in headersAfterCompact).toBe(true);
    const activeCleanPacks =
      "ok" in headersAfterCompact
        ? headersAfterCompact.ok.filter((p) => p.state === "Active")
        : [];
    expect(activeCleanPacks).toHaveLength(1);
    expect(activeCleanPacks[0]!.pack_id).toBe(compactSummary.new_pack_id);
    expect(activeCleanPacks[0]!.clean).toBe(true);

    const cleanPackKey = `packs/${repoDid}/${compactSummary.new_pack_id!}.pack`;
    const cleanPackObj = await env.OBJECTS.get(cleanPackKey);
    expect(cleanPackObj).not.toBeNull();
    const rawCleanPack = new Uint8Array(await cleanPackObj!.arrayBuffer());
    expect(rawCleanPack.byteLength).toBeGreaterThan(65_515);
    expect(readPackHeader(rawCleanPack)).toEqual({ magic: "PACK", version: 2, count: 4 });

    const uploadPackComputeCalls: { snapshotKey: string; body: Uint8Array }[] = [];
    const fakeOffloadReply = concatBytes(
      pktLine("packfile\n"),
      pktLine(new Uint8Array([1, 0x50, 0x41, 0x43, 0x4b])),
      PKT_FLUSH,
    );

    vi.restoreAllMocks();
    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://compute.example.test") {
            return null;
          }
          if (url.pathname === "/_internal/compute/upload-pack") {
            const reqHeaders = new Headers(init?.headers);
            const snapKey = reqHeaders.get("X-Prusik-Snapshot-Key")!;
            expect(await env.OBJECTS.head(snapKey)).not.toBeNull();
            const rawBody =
              init?.body instanceof Uint8Array
                ? init.body
                : new Uint8Array(await new Response(init?.body).arrayBuffer());
            uploadPackComputeCalls.push({ snapshotKey: snapKey, body: rawBody });
            return new Response(fakeOffloadReply, {
              status: 200,
              headers: {
                "Content-Type": "application/x-git-upload-pack-result",
                "Cache-Control": "no-store",
              },
            });
          }
          return null;
        },
      ],
    });

    // Spy on RepoDO.rpc("stageGitSnapshot") to prove 0 snapshots are ever staged on passthrough.
    let stageSnapshotRpcCount = 0;
    const baseOffloadEnv = makeOffloadEnv();
    const trackedOffloadEnv: Env = {
      ...baseOffloadEnv,
      REPO_DO: {
        getByName(name: string) {
          const inner = baseOffloadEnv.REPO_DO.getByName(name);
          return new Proxy(inner, {
            get(target, prop, receiver) {
              if (prop === "rpc") {
                return (method: string, payloadJson: string) => {
                  if (method === "stageGitSnapshot") {
                    stageSnapshotRpcCount++;
                  }
                  return target.rpc(method, payloadJson);
                };
              }
              const value = Reflect.get(target, prop, receiver);
              return typeof value === "function" ? value.bind(target) : value;
            },
          });
        },
      } as unknown as Env["REPO_DO"],
    };

    const passthroughCases: {
      label: string;
      headers: Record<string, string>;
      body: Uint8Array;
      prefix: Uint8Array;
      maxChunk: number;
      minChunks: number;
    }[] = [
      {
        label: "v2 sideband_all=false",
        headers: {
          "Git-Protocol": "version=2",
          "Content-Type": "application/x-git-upload-pack-request",
        },
        body: buildV2FetchBody({
          wants: [initial.commit.oidHex],
          ofsDelta: true,
          sidebandAll: false,
        }),
        prefix: enc.encode("000dpackfile\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v2 sideband_all=true",
        headers: {
          "Git-Protocol": "version=2",
          "Content-Type": "application/x-git-upload-pack-request",
        },
        body: buildV2FetchBody({
          wants: [initial.commit.oidHex],
          ofsDelta: true,
          sidebandAll: true,
        }),
        prefix: enc.encode("000e\x01packfile\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v1 side-band-64k",
        headers: { "Content-Type": "application/x-git-upload-pack-request" },
        body: buildV1UploadPackBody({
          wants: [initial.commit.oidHex],
          caps: "ofs-delta side-band-64k",
        }),
        prefix: enc.encode("0008NAK\n"),
        maxChunk: 65_515,
        minChunks: 2,
      },
      {
        label: "v1 standard side-band (995 B)",
        headers: { "Content-Type": "application/x-git-upload-pack-request" },
        body: buildV1UploadPackBody({
          wants: [initial.commit.oidHex],
          caps: "ofs-delta side-band",
        }),
        prefix: enc.encode("0008NAK\n"),
        maxChunk: 995,
        minChunks: Math.ceil(rawCleanPack.byteLength / 995),
      },
    ];

    for (const tc of passthroughCases) {
      const resp = await fetchWithEnv(
        new Request(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
          method: "POST",
          headers: tc.headers,
          body: tc.body,
        }),
        trackedOffloadEnv,
      );
      expect(resp.status, tc.label).toBe(200);
      expect(resp.headers.get("Content-Type"), tc.label).toBe(
        "application/x-git-upload-pack-result",
      );
      expect(resp.headers.get("Cache-Control"), tc.label).toBe("no-store");
      const wire = new Uint8Array(await resp.arrayBuffer());
      const parsed = parseSidebandPackResponse(wire, tc.prefix, tc.maxChunk);
      expect(parsed.chunkSizes.length, tc.label).toBeGreaterThanOrEqual(tc.minChunks);
      expect(parsed.packBytes, tc.label).toEqual(rawCleanPack);
    }

    // Zero compute offload fetches and zero staged snapshots across all 4 passthrough clones!
    expect(uploadPackComputeCalls).toHaveLength(0);
    expect(stageSnapshotRpcCount).toBe(0);
    const listedSnaps = await env.OBJECTS.list({ prefix: `staging/snapshots/${repoDid}/` });
    expect(listedSnaps.objects).toHaveLength(0);

    // Fallback 1: incremental `have` on the clean single-pack repo bypasses passthrough
    const haveBody = buildV2FetchBody({
      wants: [initial.commit.oidHex],
      haves: [initial.commit.oidHex],
      ofsDelta: true,
    });
    const haveOffloadResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
        method: "POST",
        headers: {
          "Git-Protocol": "version=2",
          "Content-Type": "application/x-git-upload-pack-request",
        },
        body: haveBody,
      }),
      trackedOffloadEnv,
    );
    expect(haveOffloadResp.status).toBe(200);
    expect(new Uint8Array(await haveOffloadResp.arrayBuffer())).toEqual(fakeOffloadReply);
    expect(uploadPackComputeCalls).toHaveLength(1);
    expect(stageSnapshotRpcCount).toBe(1);
    expect(await env.OBJECTS.head(uploadPackComputeCalls[0]!.snapshotKey)).toBeNull();

    // Local build fallback (without compute offload) also serves incremental `have` cleanly
    const haveLocalResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
        method: "POST",
        headers: {
          "Git-Protocol": "version=2",
          "Content-Type": "application/x-git-upload-pack-request",
        },
        body: haveBody,
      }),
      env,
    );
    expect(haveLocalResp.status).toBe(200);
    const haveLocalPack = readPackHeader(
      extractPackFromV2Fetch(new Uint8Array(await haveLocalResp.arrayBuffer())),
    );
    expect(haveLocalPack).toEqual({ magic: "PACK", version: 2, count: 0 });

    // Fallback 2: a second push marks packs dirty (`clean = false`), disabling passthrough
    const second = await pushSimpleCommit(alice, repoDid, {
      files: { "README.md": "# Updated after compaction\n" },
      reusedTreeEntries: [
        { mode: "100644", name: "payload.bin", oidBytes: initial.blobs["payload.bin"]!.oidBytes },
      ],
      oldOid: initial.commit.oidHex,
      parentsHex: [initial.commit.oidHex],
      timestampSecs: 1_700_010_100,
      message: "second push marks pack dirty",
      env,
    });

    const headersAfterDirty = parseEnvelope<PackMetaDto[]>(
      await stub.rpc("listPackHeaders", "{}"),
    );
    expect("ok" in headersAfterDirty).toBe(true);
    if ("ok" in headersAfterDirty) {
      const activeDirty = headersAfterDirty.ok.filter((p) => p.state === "Active");
      expect(activeDirty).toHaveLength(2);
      expect(activeDirty.every((p) => p.clean === false)).toBe(true);
    }

    const dirtyCloneBody = buildV2FetchBody({
      wants: [second.commit.oidHex],
      ofsDelta: true,
    });
    const dirtyOffloadResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
        method: "POST",
        headers: {
          "Git-Protocol": "version=2",
          "Content-Type": "application/x-git-upload-pack-request",
        },
        body: dirtyCloneBody,
      }),
      trackedOffloadEnv,
    );
    expect(dirtyOffloadResp.status).toBe(200);
    expect(new Uint8Array(await dirtyOffloadResp.arrayBuffer())).toEqual(fakeOffloadReply);
    expect(uploadPackComputeCalls).toHaveLength(2);
    expect(stageSnapshotRpcCount).toBe(2);
    expect(await env.OBJECTS.head(uploadPackComputeCalls[1]!.snapshotKey)).toBeNull();

    // Local build without compute offload also builds the full 2-commit pack cleanly
    const dirtyLocalResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
        method: "POST",
        headers: {
          "Git-Protocol": "version=2",
          "Content-Type": "application/x-git-upload-pack-request",
        },
        body: dirtyCloneBody,
      }),
      env,
    );
    expect(dirtyLocalResp.status).toBe(200);
    const dirtyLocalPack = readPackHeader(
      extractPackFromV2Fetch(new Uint8Array(await dirtyLocalResp.arrayBuffer())),
    );
    expect(dirtyLocalPack).toEqual({ magic: "PACK", version: 2, count: 7 });
  });
});
