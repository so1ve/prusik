import { SELF, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildKnotConfigJson } from "../src/config.js";
import { stageGitSnapshot } from "../src/do/repo/snapshot.js";
import { createSqlHost } from "../src/do/sql-host.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import { computePoolShardName, handleComputeRpc, mapComputeHttpStatus } from "../src/runtime/offload.js";
import { runRepoMaintenanceTick } from "../src/runtime/wasm.js";
import {
  PKT_FLUSH,
  TEST_BASE,
  buildReceivePackBody,
  buildSimpleCommitPack,
  buildV2FetchBody,
  concatBytes,
  createRepo,
  createRepoAndPush,
  createTestAccount,
  expectErr,
  expectOk,
  failingStreamResponse,
  fetchWithEnv,
  firehoseLatestSeq,
  incompressibleBytes,
  installMockCompute,
  installMockPlc,
  makeFakeComputeContainer,
  makeMockComputeContainerNs,
  nullOidHex,
  parseSidebandPackResponse,
  pktLine,
  presignEnv,
  readPackHeader,
  requestBodyToText,
  rpcCommitPush,
  syntheticOid,
  type BuiltGitObject,
  type CommitRowDto,
  type PackLocationDto,
  type PackMetaDto,
  type RefSnapshotDto,
  type TestAccount,
} from "./helpers.js";

const OFFLOAD_SECRET = "offload-bearer-secret-999";

async function parseStagedSnapshotGz(compressed: Uint8Array): Promise<{
  refs: Record<string, string>;
  packs: PackMetaDto[];
  objectRows: unknown[][];
  commitRows: unknown[][];
}> {
  const text = await new Response(
    new Response(compressed).body!.pipeThrough(new DecompressionStream("gzip")),
  ).text();
  const rows = text.trimEnd().split("\n").map((l) => JSON.parse(l) as unknown[]);
  const header = rows[0]!;
  expect(header[0]).toBe("h");

  return {
    refs: header[3] as Record<string, string>,
    packs: header[4] as PackMetaDto[],
    objectRows: rows.filter((r) => r[0] === "o"),
    commitRows: rows.filter((r) => r[0] === "c"),
  };
}

function makeOffloadEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...env,
    PRUSIK_COMPUTE_OFFLOAD_URL: "https://compute.example.test",
    PRUSIK_COMPUTE_SECRET: OFFLOAD_SECRET,
    PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "32",
    ...overrides,
  };
}

async function seedRepo(alice: TestAccount, name: string) {
  const pushed = await createRepoAndPush(alice, {
    name,
    files: { "base.txt": "base inline content\n" },
    extraBlobs: ["unreachable orphan\n"],
    message: "base inline push",
    env,
  });

  const stub = env.REPO_DO.getByName(pushed.repoDid);
  expectOk(
    await rpcCommitPush(stub, {
      ref_updates: [{ name: "refs/tngl/keep/pr-offload", transition: { kind: "create", new: pushed.commit.oidHex } }],
    }),
  );

  return pushed;
}

function offloadedReceivePackJson(params: {
  packId: string;
  pack: Uint8Array;
  objects: PackLocationDto[];
  branchRef: string;
  oldOid?: string;
  tree: BuiltGitObject;
  commit: BuiltGitObject;
  parentOid: string;
  ts: number;
  summary: string;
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
    caps: { report_status: "v1", side_band: "none", quiet: false, atomic: false, push_options: false, object_format: "sha256" },
    push_options: [],
    pack: {
      pack_id: params.packId,
      byte_size: params.pack.byteLength,
      object_count: params.objects.length,
      index: {
        kind: "inline",
        objects: params.objects,
        commits: [{ oid: params.commit.oidHex, tree_oid: params.tree.oidHex, parents: [params.parentOid], author_time: params.ts, committer_time: params.ts, author_line: "Alice <alice@example.test>", summary: params.summary }],
      },
    },
  };
}

async function postReceivePack(
  repoDid: string,
  targetEnv: Env,
  opts: { account?: TestAccount; body: BodyInit; headers?: Record<string, string> },
): Promise<Response> {
  const headers: Record<string, string> = { "Content-Type": "application/x-git-receive-pack-request", ...opts.headers };
  if (opts.account) {
    headers.Authorization = `Bearer ${await opts.account.mintJwt(repoDid, "org.tangled.git.receivePack")}`;
  }

  return fetchWithEnv(new Request(`${TEST_BASE}/${repoDid}/git-receive-pack`, { method: "POST", headers, body: opts.body }), targetEnv);
}

const postUploadPack = (repoDid: string, body: Uint8Array, targetEnv: Env) =>
  fetchWithEnv(
    new Request(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
      method: "POST",
      headers: { "Content-Type": "application/x-git-upload-pack-request", "Git-Protocol": "version=2" },
      body,
    }),
    targetEnv,
  );

const KIND_INT: Record<PackLocationDto["kind"], number> = { commit: 1, tree: 2, blob: 3, tag: 4 };

const fmtObjLine = (o: PackLocationDto) =>
  JSON.stringify(["o", o.oid, KIND_INT[o.kind], o.pack_offset, o.compressed_len, o.uncompressed_len, o.delta_base]);

const fmtCommitLine = (c: CommitRowDto) =>
  JSON.stringify(["c", c.oid, c.tree_oid, c.parents, c.author_time, c.committer_time, c.author_line, c.summary]);

async function putStagedNdjson(repoDid: string, packId: string, lines: readonly string[]): Promise<string> {
  const key = `staging/indexes/${repoDid}/${packId}.ndjson`;
  await env.OBJECTS.put(key, `${lines.join("\n")}\n`, { httpMetadata: { contentType: "application/x-ndjson" } });

  return key;
}

describe("Stateless Compute Offload and Streaming Receive-Pack", () => {
  beforeEach(() => vi.restoreAllMocks());
  afterEach(() => vi.restoreAllMocks());

  it("streams git-receive-pack offload (gzip fast-path, >8 MiB clamp & Firehose, and chunked spill without Content-Length)", async () => {
    const alice = await createTestAccount("did:plc:m3offloadstream000000001", "offload-stream.test");
    const scenarios: (Parameters<typeof offloadedReceivePackJson>[0] & { capturePrefixLen?: number })[] = [];
    const calls: { auth: string | null; headers: Headers; snapKey: string; totalBytes: number; prefix: Uint8Array | null }[] = [];

    installMockCompute([alice], async (pathname, init) => {
      if (pathname !== "/_internal/compute/receive-pack") return null;

      const sc = scenarios.shift()!;
      const headers = new Headers(init?.headers);
      const snapKey = headers.get("X-Prusik-Snapshot-Key")!;
      const snapObj = await env.OBJECTS.get(snapKey);
      expect(snapObj).not.toBeNull();
      expect((await parseStagedSnapshotGz(new Uint8Array(await snapObj!.arrayBuffer()))).commitRows).toEqual([]);

      let totalBytes = 0;
      let prefix: Uint8Array | null = null;
      if (init?.body instanceof ReadableStream) {
        for await (const chunk of init.body as ReadableStream<Uint8Array>) {
          if (prefix === null && sc.capturePrefixLen !== undefined) prefix = chunk.slice(0, sc.capturePrefixLen);
          totalBytes += chunk.byteLength;
        }
      } else if (init?.body instanceof Uint8Array) {
        totalBytes = init.body.byteLength;
      }

      calls.push({ auth: headers.get("Authorization"), headers, snapKey, totalBytes, prefix });
      await env.OBJECTS.put(`packs/${headers.get("X-Prusik-Repo-Did")!}/${sc.packId}.pack`, sc.pack);

      return Response.json(offloadedReceivePackJson(sc));
    });

    const seeded = await seedRepo(alice, "offload-stream-repo");
    const defaultEnv = makeOffloadEnv({ PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "" });

    // 1. Gzip fast-path streams directly without WASM gunzip
    const builtGzip = await buildSimpleCommitPack({
      files: { "gzipped.txt": "gzipped receive-pack content\n" },
      reusedTreeEntries: [{ mode: "100644", name: "base.txt", oidBytes: seeded.blobs["base.txt"]!.oidBytes }],
      parentsHex: [seeded.commit.oidHex],
      timestampSecs: 1_700_000_100,
      message: "gzipped push",
    });
    scenarios.push({
      packId: "gzip-pack-1",
      pack: builtGzip.pack,
      objects: builtGzip.locationsForPack("gzip-pack-1"),
      branchRef: "refs/heads/main",
      oldOid: seeded.commit.oidHex,
      tree: builtGzip.tree,
      commit: builtGzip.commit,
      parentOid: seeded.commit.oidHex,
      ts: 1_700_000_100,
      summary: "gzipped push",
    });

    const gzPayload = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 1, 2, 3]);
    const gzResp = await postReceivePack(seeded.repoDid, defaultEnv, {
      account: alice,
      headers: { "Content-Encoding": " GZIP ", "Content-Length": String(gzPayload.byteLength) },
      body: gzPayload,
    });

    expect(gzResp.status).toBe(200);
    expect(calls[0]?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    expect(calls[0]?.headers.get("Content-Encoding")).toBe("GZIP");
    expect(await env.OBJECTS.head(calls[0]!.snapKey)).toBeNull();

    // 2. Threshold >8 MiB clamps to 8 MiB; 9 MiB Content-Length streams & emits Firehose
    const builtClamped = await buildSimpleCommitPack({
      files: { "streamed.txt": "giant streamed\n" },
      parentsHex: [builtGzip.commit.oidHex],
      timestampSecs: 1_700_000_200,
      message: "clamped giant push",
    });
    scenarios.push({
      packId: "stream-pack-1",
      pack: builtClamped.pack,
      objects: builtClamped.locationsForPack("stream-pack-1"),
      branchRef: "refs/heads/stream-branch",
      tree: builtClamped.tree,
      commit: builtClamped.commit,
      parentOid: builtGzip.commit.oidHex,
      ts: 1_700_000_200,
      summary: "clamped giant push",
    });

    const seqBefore = await firehoseLatestSeq();
    const clampBody = buildReceivePackBody([`${nullOidHex("sha256")} ${builtClamped.commit.oidHex} refs/heads/stream-branch`], builtClamped.pack);
    const clampResp = await postReceivePack(
      seeded.repoDid,
      makeOffloadEnv({ PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: String(64 * 1024 * 1024) }),
      { account: alice, headers: { "Content-Length": String(9 * 1024 * 1024) }, body: clampBody },
    );

    expect(clampResp.status).toBe(200);
    expect(await firehoseLatestSeq()).toBeGreaterThan(seqBefore);
    expect(await env.OBJECTS.head(calls[1]!.snapKey)).toBeNull();

    // 3. Chunked push without Content-Length: small stays in WASM; >8 MiB spills to compute
    const smallBuilt = await buildSimpleCommitPack({ files: { "small.txt": "small\n" }, parentsHex: [builtGzip.commit.oidHex] });
    const smallWire = buildReceivePackBody([`${nullOidHex("sha256")} ${smallBuilt.commit.oidHex} refs/heads/small-chunked`], smallBuilt.pack);
    const smallResp = await postReceivePack(seeded.repoDid, defaultEnv, {
      account: alice,
      body: new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(smallWire);
          c.close();
        },
      }),
    });

    expect(smallResp.status).toBe(200);
    expect(calls).toHaveLength(2);

    const spilledBuilt = await buildSimpleCommitPack({ files: { "spilled.txt": "chunked spill committed\n" }, parentsHex: [builtGzip.commit.oidHex] });
    const spilledPrefix = buildReceivePackBody([`${nullOidHex("sha256")} ${spilledBuilt.commit.oidHex} refs/heads/chunked-spill`], spilledBuilt.pack);
    scenarios.push({
      packId: "chunked-spill-pack-1",
      pack: spilledBuilt.pack,
      objects: spilledBuilt.locationsForPack("chunked-spill-pack-1"),
      branchRef: "refs/heads/chunked-spill",
      tree: spilledBuilt.tree,
      commit: spilledBuilt.commit,
      parentOid: builtGzip.commit.oidHex,
      ts: 1_700_000_300,
      summary: "chunked spill push",
      capturePrefixLen: spilledPrefix.byteLength,
    });

    const padChunk = new Uint8Array(1024 * 1024);
    let emitted = 0;
    const spillingStream = new ReadableStream<Uint8Array>({
      pull(c) {
        if (emitted === 0) {
          emitted++;
          c.enqueue(spilledPrefix);
        } else if (emitted <= 9) {
          emitted++;
          c.enqueue(padChunk);
        } else {
          c.close();
        }
      },
    });

    const spillResp = await postReceivePack(seeded.repoDid, defaultEnv, { account: alice, body: spillingStream });

    expect(spillResp.status).toBe(200);
    expect(calls[2]?.prefix).toEqual(spilledPrefix);
    expect(await env.OBJECTS.head(calls[2]!.snapKey)).toBeNull();
    expect(
      await (
        await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=chunked-spill&path=spilled.txt`)
      ).text(),
    ).toBe("chunked spill committed\n");
  });

  it("streaming git-receive-pack enforces 401/503/502/504 errors and cleans staged snapshots", async () => {
    const alice = await createTestAccount("did:plc:m3offloaderr000000000001", "offload-err.test");
    let mode: "500" | "timeout" = "500";
    const seenSnaps: string[] = [];

    installMockCompute([alice], (pathname, init) => {
      if (pathname !== "/_internal/compute/receive-pack") return null;
      seenSnaps.push(new Headers(init?.headers).get("X-Prusik-Snapshot-Key")!);

      return mode === "timeout"
        ? failingStreamResponse(new DOMException("timed out", "TimeoutError"))
        : Response.json({ error: "InternalError", message: "crash" }, { status: 500 });
    });

    const seeded = await seedRepo(alice, "offload-stream-errors");
    const giantHeaders = { "Content-Length": String(70 * 1024 * 1024) };

    // Unauth rejected BEFORE waking compute or staging snapshot
    const unauth = await postReceivePack(seeded.repoDid, makeOffloadEnv(), { headers: giantHeaders, body: new Uint8Array([1, 2]) });
    expect(unauth.status).toBe(401);
    expect(seenSnaps).toHaveLength(0);

    for (const [label, targetEnv, m, expectedStatus, expectedErr] of [
      ["missing secret", makeOffloadEnv({ PRUSIK_COMPUTE_SECRET: undefined }), "500", 503, "UpstreamUnavailable"],
      ["upstream 500", makeOffloadEnv(), "500", 502, "UpstreamFailure"],
      ["mid-body timeout", makeOffloadEnv(), "timeout", 504, "UpstreamUnavailable"],
    ] as const) {
      mode = m;
      const resp = await postReceivePack(seeded.repoDid, targetEnv, { account: alice, headers: giantHeaders, body: new Uint8Array([3, 4]) });
      expect(resp.status, label).toBe(expectedStatus);
      expect(((await resp.json()) as { error: string }).error, label).toBe(expectedErr);
    }

    expect(seenSnaps).toHaveLength(2);
    for (const k of seenSnaps) expect(await env.OBJECTS.head(k)).toBeNull();
  });

  it("offloads stateless compaction returning plan and atomically swaps RepoDO packs", async () => {
    const alice = await createTestAccount("did:plc:m3offloadcompact00000001", "offload-compact.test");
    const compacted = await buildSimpleCommitPack({ files: { "base.txt": "base inline content\n" }, message: "base inline push" });
    let capturedSnapKey = "";

    installMockCompute([alice], async (pathname, init) => {
      if (pathname !== "/_internal/compute/compact") return null;

      const body = JSON.parse(requestBodyToText(init)) as { repo_did: string; snapshot_key: string };
      capturedSnapKey = body.snapshot_key;
      const snap = await parseStagedSnapshotGz(new Uint8Array(await (await env.OBJECTS.get(capturedSnapKey))!.arrayBuffer()));
      expect(snap.refs["refs/tngl/keep/pr-offload"]).toBeDefined();

      const l1PackId = "l1-offload-1";
      await env.OBJECTS.put(`packs/${body.repo_did}/${l1PackId}.pack`, compacted.pack);
      const l1Objects = compacted.locationsForPack(l1PackId);
      const retireIds = snap.packs.filter((p) => p.state === "Active").map((p) => p.pack_id);

      return Response.json({
        summary: { new_pack_id: l1PackId, packs_retired: retireIds.length, objects_kept: l1Objects.length, objects_pruned: 1, bytes_written: compacted.pack.byteLength, bytes_reclaimed: 64 },
        plan: {
          new_pack: { pack_id: l1PackId, level: 1, byte_size: compacted.pack.byteLength, object_count: l1Objects.length, state: "Active", created_at_secs: Math.floor(Date.now() / 1000) },
          objects: { kind: "inline", objects: l1Objects },
          retire_pack_ids: retireIds,
        },
      });
    });

    const seeded = await seedRepo(alice, "offload-compact-repo");
    const offloadEnv = makeOffloadEnv();
    const stub = env.REPO_DO.getByName(seeded.repoDid);
    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));

    const tick = await runRepoMaintenanceTick(seeded.repoDid, buildKnotConfigJson(offloadEnv), offloadEnv.PRUSIK_SIGNING_KEY_HEX!, createHostBridge(offloadEnv));

    expect(tick.compaction_ran).toBe(true);
    expect(await env.OBJECTS.head(capturedSnapKey)).toBeNull();
    expect(
      expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}")).filter((p) => p.state === "Active" && p.level === 1).map((p) => p.pack_id),
    ).toEqual(["l1-offload-1"]);
    expect(
      await (await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=base.txt`)).text(),
    ).toBe("base inline content\n");
  });

  it("handles handleComputeRpc, mapComputeHttpStatus table, and bounded COMPUTE_CONTAINER pool dispatch", async () => {
    const expectedSync = { object_format: "sha256", default_branch: "main", pack: null, refs: { "refs/heads/main": "ab".repeat(32) } };

    installMockCompute([], (pathname, init) => {
      if (new Headers(init?.headers).get("Authorization") !== `Bearer ${OFFLOAD_SECRET}`) {
        return Response.json({ error: "AuthenticationRequired", message: "bad" }, { status: 401 });
      }

      return pathname === "/_internal/compute/remote-sync" ? Response.json(expectedSync) : null;
    });

    expect(
      JSON.parse(await handleComputeRpc(makeOffloadEnv(), "/_internal/compute/remote-sync", "did:plc:sync1", JSON.stringify({ repo_did: "did:plc:sync1" }))),
    ).toEqual(expectedSync);

    const enc = new TextEncoder();
    for (const [status, body, hdrs, expected] of [
      [401, { error: "Auth", message: "bad" }, undefined, { code: "unavailable" }],
      [403, { error: "Auth", message: "bad" }, undefined, { code: "unavailable" }],
      [400, { error: "Invalid", message: "bad" }, undefined, { code: "invalid_input" }],
      [404, { error: "NotFound", message: "miss" }, undefined, { code: "not_found" }],
      [409, { error: "Conflict", message: "stale" }, undefined, { code: "cas_conflict" }],
      [413, { error: "TooLarge", message: "big" }, { "X-Prusik-Size-Limit": "131072" }, { code: "too_large", limit: 131072 }],
      [413, { error: "TooLarge", message: "big" }, { "X-Prusik-Size-Limit": "-10" }, { code: "too_large", limit: 0 }],
      [503, { error: "Down", message: "down" }, undefined, { code: "unavailable" }],
      [507, { error: "Quota", message: "full" }, undefined, { code: "quota_exceeded" }],
      [500, { error: "Oops", message: "err" }, undefined, { code: "internal" }],
    ] as const) {
      expect(
        mapComputeHttpStatus(status, enc.encode(JSON.stringify(body)), hdrs ? new Headers(hdrs) : undefined).toJSON(),
        String(status),
      ).toMatchObject(expected);
    }

    // Deterministic shard hashing + bounded COMPUTE_CONTAINER dispatch & missing secret check
    const seenShards: string[] = [];
    const containerEnv: Env = {
      ...env,
      PRUSIK_COMPUTE_OFFLOAD_URL: "",
      PRUSIK_COMPUTE_SECRET: OFFLOAD_SECRET,
      PRUSIK_COMPUTE_POOL_SIZE: "2",
      COMPUTE_CONTAINER: makeMockComputeContainerNs((shard, req) => {
        expect(req.headers.get("Authorization")).toBe(`Bearer ${OFFLOAD_SECRET}`);
        seenShards.push(shard);

        return Response.json({ summary: {}, plan: null });
      }),
    };

    const did = "did:plc:poolrepo0000000000000001";
    expect(computePoolShardName(did, 4)).toBe(computePoolShardName(did, 4));
    expect(computePoolShardName(did, 4)).toMatch(/^compute-pool-[0-3]$/);
    expect(JSON.parse(await handleComputeRpc(containerEnv, "/_internal/compute/compact", did, "{}"))).toHaveProperty("summary");
    expect(seenShards[0]).toMatch(/^compute-pool-[0-1]$/);

    await expect(
      handleComputeRpc({ ...containerEnv, PRUSIK_COMPUTE_SECRET: undefined }, "/_internal/compute/compact", did, "{}"),
    ).rejects.toMatchObject({ code: "unavailable" });
  });

  it("streams offloaded git-upload-pack, getArchive (200/304/412), and git-upload-archive, maps errors, and cleans snapshots", async () => {
    const alice = await createTestAccount("did:plc:m3streamread000000000001", "stream-read.test");
    const seenSnaps: string[] = [];
    let upMode: "ok" | "413" | "401" | "400_plain" | "timeout" = "ok";
    const fakePackReply = concatBytes(pktLine("packfile\n"), pktLine(new Uint8Array([1, 0x50, 0x41, 0x43, 0x4b])), PKT_FLUSH);
    const fakeArch = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]);
    const fakeGitArch = concatBytes(pktLine("ACK\n"), PKT_FLUSH, pktLine(new Uint8Array([1, 0xaa, 0xbb])), PKT_FLUSH);

    installMockCompute([alice], async (pathname, init) => {
      if (pathname === "/_internal/compute/upload-pack") {
        const snapKey = new Headers(init?.headers).get("X-Prusik-Snapshot-Key")!;
        expect(await env.OBJECTS.head(snapKey)).not.toBeNull();
        seenSnaps.push(snapKey);
        if (upMode === "413") return Response.json({ error: "RequestTooLarge", message: "big" }, { status: 413 });
        if (upMode === "401") return Response.json({ error: "Auth", message: "bad" }, { status: 401 });
        if (upMode === "400_plain") return new Response("plain err", { status: 400 });
        if (upMode === "timeout") return failingStreamResponse(new DOMException("timeout", "TimeoutError"), 502);

        return new Response(fakePackReply, { status: 200, headers: { "Content-Type": "application/x-git-upload-pack-result", "Cache-Control": "no-store" } });
      }

      if (pathname === "/_internal/compute/archive") {
        const body = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
        const snapKey = body.snapshot_key as string;
        expect(await env.OBJECTS.head(snapKey)).not.toBeNull();
        seenSnaps.push(snapKey);
        if (body.mode === "git_upload_archive") return new Response(fakeGitArch, { status: 200 });
        if (body.if_match && body.if_match !== '"etag-1"') return new Response(null, { status: 412, headers: { ETag: '"etag-1"' } });
        if (body.if_none_match === '"etag-1"') return new Response(null, { status: 304, headers: { ETag: '"etag-1"' } });

        return new Response(fakeArch, { status: 200, headers: { "Content-Type": "application/gzip", ETag: '"etag-1"', "Cache-Control": "public, max-age=300" } });
      }

      return null;
    });

    const seeded = await seedRepo(alice, "stream-read-repo");
    const offloadEnv = makeOffloadEnv();
    const fetchBody = buildV2FetchBody({ wants: [seeded.commit.oidHex] });

    expect(new Uint8Array(await (await postUploadPack(seeded.repoDid, fetchBody, offloadEnv)).arrayBuffer())).toEqual(fakePackReply);

    const archUrl = `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&format=tar.gz`;
    const arch200 = await fetchWithEnv(new Request(archUrl), offloadEnv);
    expect(arch200.status).toBe(200);
    expect(arch200.headers.get("ETag")).toBe('"etag-1"');
    expect(new Uint8Array(await arch200.arrayBuffer())).toEqual(fakeArch);
    expect((await fetchWithEnv(new Request(archUrl, { headers: { "If-None-Match": '"etag-1"' } }), offloadEnv)).status).toBe(304);
    expect((await fetchWithEnv(new Request(archUrl, { headers: { "If-Match": '"stale"' } }), offloadEnv)).status).toBe(412);

    const gitArch = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-upload-archive`, {
        method: "POST",
        headers: { "Content-Type": "application/x-git-upload-archive-request" },
        body: concatBytes(pktLine("argument --format=tar.gz\n"), pktLine("argument main\n"), PKT_FLUSH),
      }),
      offloadEnv,
    );
    expect(new Uint8Array(await gitArch.arrayBuffer())).toEqual(fakeGitArch);

    for (const [m, status, errName] of [
      ["413", 413, "RequestTooLarge"],
      ["401", 503, "UpstreamUnavailable"],
      ["400_plain", 502, "UpstreamFailure"],
      ["timeout", 504, "UpstreamUnavailable"],
    ] as const) {
      upMode = m;
      const resp = await postUploadPack(seeded.repoDid, fetchBody, offloadEnv);
      expect(resp.status, m).toBe(status);
      expect(((await resp.json()) as { error: string }).error, m).toBe(errName);
    }

    for (const k of seenSnaps) expect(await env.OBJECTS.head(k)).toBeNull();
  });

  it("commitPush and applyCompaction stream R2-spilled NDJSON indexes (>2,000 lines), reject missing index_key, and clean up on corrupt stream", async () => {
    const alice = await createTestAccount("did:plc:m3spilledpush00000000001", "spilled-push.test");
    installMockPlc([alice]);
    const { did: repoDid } = await createRepo(alice, { name: "spilled-push-repo" });
    const stub = env.REPO_DO.getByName(repoDid);

    const built = await buildSimpleCommitPack({ files: { "spilled.txt": "spilled index content\n" }, timestampSecs: 1_700_005_000, message: "head" });
    const packId = "spilled-pack-2200";
    await env.OBJECTS.put(`packs/${repoDid}/${packId}.pack`, built.pack);
    const indexKey = await putStagedNdjson(repoDid, packId, [
      ...built.locationsForPack(packId).map(fmtObjLine),
      ...Array.from({ length: 2_197 }, (_, i) => JSON.stringify(["o", syntheticOid(0x10, i), 3, 128 + i * 16, 12, 24, null])),
      fmtCommitLine({ oid: built.commit.oidHex, tree_oid: built.tree.oidHex, parents: [], author_time: 1_700_005_000, committer_time: 1_700_005_000, author_line: "Alice <a@e>", summary: "head" }),
    ]);

    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: built.commit.oidHex } }],
        pack: { meta: { pack_id: packId, level: 0, byte_size: built.pack.byteLength, object_count: 2_200, state: "Active", created_at_secs: 1_700_005_000 }, index: { kind: "staged", index_key: indexKey } },
      }),
    );
    expect(expectOk<RefSnapshotDto>(await stub.rpc("listRefs", "{}")).refs["refs/heads/main"]).toBe(built.commit.oidHex);
    expect(
      await (await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=spilled.txt`)).text(),
    ).toBe("spilled index content\n");

    // Missing index_key -> not_found; corrupt NDJSON after >2,000-line flush -> corrupt & cleans staging
    expect(
      expectErr(
        await stub.rpc(
          "applyCompaction",
          JSON.stringify({
            new_pack: { pack_id: "l1-miss", level: 1, byte_size: 100, object_count: 1, state: "Active", created_at_secs: 1_700_005_100 },
            objects: { kind: "staged", index_key: `staging/indexes/${repoDid}/missing.ndjson` },
            retire_pack_ids: [],
            retiring_at: 1_700_006_000,
          }),
        ),
      ).code,
    ).toBe("not_found");

    const badKey = await putStagedNdjson(repoDid, "corrupt-pack", [
      ...Array.from({ length: 2_005 }, (_, i) => JSON.stringify(["o", syntheticOid(0x30, i), 3, 12 + i, 10, 20, null])),
      JSON.stringify(["o", syntheticOid(0x30, 9_999), 99, 12, 10, 20, null]),
    ]);

    expect(
      expectErr(
        await rpcCommitPush(stub, {
          pack: { meta: { pack_id: "corrupt-pack", level: 0, byte_size: 1024, object_count: 2_006, state: "Active", created_at_secs: 1_700_005_200 }, index: { kind: "staged", index_key: badKey } },
        }),
      ).code,
    ).toBe("corrupt");
    expect(
      await runInDurableObject(stub, (_i, state) => ({
        stagedObj: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_objects").one().cnt,
        corruptLive: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_objects WHERE pack_id = 'corrupt-pack'").one().cnt,
      })),
    ).toEqual({ stagedObj: 0, corruptLive: 0 });
  });

  it("stageGitSnapshot paginates >2,000 objects, respects include_commits, retries on gitWriteGen bump, and fails with cas_conflict", async () => {
    const alice = await createTestAccount("did:plc:m3stagesnap0000000000001", "stage-snap.test");
    installMockPlc([alice]);
    const seeded = await seedRepo(alice, "stage-snap-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    const bulkKey = await putStagedNdjson(
      seeded.repoDid,
      "snap-bulk",
      Array.from({ length: 2_250 }, (_, i) => JSON.stringify(["o", syntheticOid(0x61, i), 3, 12 + i * 8, 6, 12, null])),
    );
    expectOk(
      await rpcCommitPush(stub, {
        pack: { meta: { pack_id: "snap-bulk", level: 0, byte_size: 4096, object_count: 2_250, state: "Active", created_at_secs: 1_700_008_100 }, index: { kind: "staged", index_key: bulkKey } },
      }),
    );

    const fullKey = `staging/snapshots/${seeded.repoDid}/full.ndjson.gz`;
    expectOk(await stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: fullKey })));

    const fullSnap = await parseStagedSnapshotGz(new Uint8Array(await (await env.OBJECTS.get(fullKey))!.arrayBuffer()));
    expect(fullSnap.objectRows).toHaveLength(2_254);
    expect(fullSnap.commitRows).toHaveLength(1);
    await env.OBJECTS.delete(fullKey);

    const noCommitsKey = `staging/snapshots/${seeded.repoDid}/no-commits.ndjson.gz`;
    expectOk(await stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: noCommitsKey, include_commits: false })));

    const noCommitsSnap = await parseStagedSnapshotGz(new Uint8Array(await (await env.OBJECTS.get(noCommitsKey))!.arrayBuffer()));
    expect(noCommitsSnap.commitRows).toHaveLength(0);
    await env.OBJECTS.delete(noCommitsKey);

    // Mid-snapshot gitWriteGen bump retries cleanly once; repeated bumps fail with cas_conflict
    const retryKey = `staging/snapshots/${seeded.repoDid}/retry.ndjson.gz`;
    const retryBranchOid = syntheticOid(0x73, 1);
    await runInDurableObject(stub, async (_i, state) => {
      let gen = 0;
      let reads = 0;
      await stageGitSnapshot(createSqlHost(state.storage), env.OBJECTS, retryKey, true, () => {
        if (++reads === 3 && gen === 0) {
          state.storage.sql.exec("INSERT INTO git_refs (name, oid, updated_at) VALUES (?, ?, 1700009100)", "refs/heads/retry-seen", Uint8Array.fromHex(retryBranchOid));
          gen = 1;
        }

        return gen;
      });
    });
    expect((await parseStagedSnapshotGz(new Uint8Array(await (await env.OBJECTS.get(retryKey))!.arrayBuffer()))).refs["refs/heads/retry-seen"]).toBe(retryBranchOid);
    await env.OBJECTS.delete(retryKey);

    const conflictKey = `staging/snapshots/${seeded.repoDid}/conflict.ndjson.gz`;
    const conflictCode = await runInDurableObject(stub, async (_i, state) => {
      let gen = 0;
      let reads = 0;

      try {
        await stageGitSnapshot(createSqlHost(state.storage), env.OBJECTS, conflictKey, true, () => {
          reads++;
          if (reads === 3 || reads === 6) gen += 1;

          return gen;
        });

        return null;
      } catch (err) {
        return (err as { code?: string }).code ?? "unknown";
      }
    });

    expect(conflictCode).toBe("cas_conflict");
    expect(await env.OBJECTS.head(conflictKey)).toBeNull();
  });

  it("ComputeContainer.ensureReady re-probes /xrpc/_health after cold-start timeout even when container.running === true", async () => {
    vi.spyOn(scheduler, "wait").mockResolvedValue(undefined);
    let healthChecks = 0;
    let workloadCalls = 0;
    let healthy = false;

    const { computeDo, getStartCount, isRunning } = makeFakeComputeContainer(
      (url) => {
        if (url.endsWith("/xrpc/_health")) {
          healthChecks += 1;
          return new Response(healthy ? "ok" : "starting", { status: healthy ? 200 : 503 });
        }

        workloadCalls += 1;

        return new Response("workload-ok", { status: 200 });
      },
      presignEnv(env, { PRUSIK_COMPUTE_SECRET: OFFLOAD_SECRET }),
    );

    expect((await computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }))).status).toBe(503);
    expect({ starts: getStartCount(), running: isRunning(), healthChecks, workloadCalls }).toEqual({
      starts: 1,
      running: true,
      healthChecks: 40,
      workloadCalls: 0,
    });

    healthy = true;
    const ok = await computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }));

    expect(ok.status).toBe(200);
    expect(await ok.text()).toBe("workload-ok");
    expect({ healthChecks, workloadCalls }).toEqual({ healthChecks: 41, workloadCalls: 1 });
  });

  it("streams clean single-pack clones directly from R2 with 0 compute calls and falls back on incremental have", async () => {
    const alice = await createTestAccount("did:plc:m3passthrough00000000001", "passthrough.test");
    const computeCalls: string[] = [];
    const fakeReply = concatBytes(pktLine("packfile\n"), pktLine(new Uint8Array([1, 0x50, 0x41, 0x43, 0x4b])), PKT_FLUSH);

    installMockCompute([alice], (pathname, init) => {
      if (pathname !== "/_internal/compute/upload-pack") return null;
      computeCalls.push(new Headers(init?.headers).get("X-Prusik-Snapshot-Key")!);

      return new Response(fakeReply, { status: 200, headers: { "Content-Type": "application/x-git-upload-pack-result", "Cache-Control": "no-store" } });
    });

    const initial = await createRepoAndPush(alice, {
      name: "passthrough-repo",
      files: { "README.md": "# Zero-compute passthrough\n", "payload.bin": incompressibleBytes(70 * 1024, 0x9001) },
      timestampSecs: 1_700_010_000,
      message: "initial large commit",
      env,
    });
    const repoDid = initial.repoDid;
    const stub = env.REPO_DO.getByName(repoDid);

    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));
    expect((await runRepoMaintenanceTick(repoDid, buildKnotConfigJson(env), env.PRUSIK_SIGNING_KEY_HEX!, createHostBridge(env))).compaction_ran).toBe(true);

    const active = expectOk<PackMetaDto[]>(await stub.rpc("listPackHeaders", "{}")).filter((p) => p.state === "Active");
    expect(active).toHaveLength(1);
    expect(active[0]!.clean).toBe(true);

    const rawPack = new Uint8Array(await (await env.OBJECTS.get(`packs/${repoDid}/${active[0]!.pack_id}.pack`))!.arrayBuffer());
    expect(readPackHeader(rawPack)).toEqual({ magic: "PACK", version: 2, count: 4 });

    // Clean full clone streams straight from R2 with 0 compute fetches
    const offloadEnv = makeOffloadEnv();
    const cloneResp = await postUploadPack(repoDid, buildV2FetchBody({ wants: [initial.commit.oidHex], ofsDelta: true, sidebandAll: true }), offloadEnv);
    expect(cloneResp.status).toBe(200);

    const parsed = parseSidebandPackResponse(new Uint8Array(await cloneResp.arrayBuffer()), new TextEncoder().encode("000e\x01packfile\n"), 65_515);
    expect(parsed.chunkSizes.length).toBeGreaterThanOrEqual(2);
    expect(parsed.packBytes).toEqual(rawPack);
    expect(computeCalls).toHaveLength(0);

    // Incremental `have` bypasses passthrough and offloads to compute
    const haveResp = await postUploadPack(repoDid, buildV2FetchBody({ wants: [initial.commit.oidHex], haves: [initial.commit.oidHex], ofsDelta: true }), offloadEnv);
    expect(new Uint8Array(await haveResp.arrayBuffer())).toEqual(fakeReply);
    expect(computeCalls).toHaveLength(1);
    expect(await env.OBJECTS.head(computeCalls[0]!)).toBeNull();
  });
});
