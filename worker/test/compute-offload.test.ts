import { SELF, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildKnotConfigJson } from "../src/config.js";
import { ComputeContainer } from "../src/do/compute-container.js";
import { RepoDO } from "../src/do/repo/index.js";
import { stageGitSnapshot } from "../src/do/repo/snapshot.js";
import { createSqlHost } from "../src/do/sql-host.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import {
  computePoolShardName,
  handleComputeRpc,
  mapComputeHttpStatus,
  postCompute,
} from "../src/runtime/offload.js";
import { runRepoMaintenanceTick } from "../src/runtime/wasm.js";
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
  expectErr,
  expectOk,
  extractPackFromV2Fetch,
  fetchWithEnv,
  firehoseLatestSeq,
  incompressibleBytes,
  installMockPlc,
  nullOidHex,
  parseSidebandPackResponse,
  pktLine,
  presignEnv,
  pushSimpleCommit,
  readPackHeader,
  requestBodyToText,
  rpcCommitPush,
  syntheticOid,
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
  const map = [, "commit", "tree", "blob", "tag"] as const;
  const resolved = map[kind];
  if (!resolved) throw new Error(`unexpected object kind u8: ${kind}`);
  return resolved;
}

function objectKindInt(kind: PackLocationDto["kind"]): number {
  return kind === "commit" ? 1 : kind === "tree" ? 2 : kind === "blob" ? 3 : 4;
}

async function parseStagedSnapshotGz(compressed: Uint8Array): Promise<{
  snapshot: TestRepoGitSnapshot;
  rawLines: unknown[][];
}> {
  if (compressed.byteLength < 2 || compressed[0] !== 0x1f || compressed[1] !== 0x8b) {
    throw new Error("invalid gzip header");
  }
  const text = await new Response(
    new Response(compressed).body!.pipeThrough(new DecompressionStream("gzip")),
  ).text();
  if (!text.endsWith("\n")) {
    throw new Error("staged snapshot NDJSON missing trailing newline");
  }
  const rawLines = text
    .slice(0, -1)
    .split("\n")
    .map((line) => JSON.parse(line) as unknown[]);
  const header = rawLines[0];
  if (!header || header.length !== 5 || header[0] !== "h") {
    throw new Error("invalid staged snapshot header row");
  }

  const objects: PackLocationDto[] = [];
  const commits: CommitRowDto[] = [];
  for (let i = 1; i < rawLines.length; i++) {
    const row = rawLines[i]!;
    if (row[0] === "o") {
      if (row.length !== 8) throw new Error(`invalid object row len ${row.length}`);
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
      if (row.length !== 8) throw new Error(`invalid commit row len ${row.length}`);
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

async function decodeStagedSnapshotGz(obj: R2ObjectBody): Promise<{
  snapshot: TestRepoGitSnapshot;
  rawLines: unknown[][];
}> {
  expect(obj.httpMetadata?.contentType).toBe("application/gzip");
  return parseStagedSnapshotGz(new Uint8Array(await obj.arrayBuffer()));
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
  expectOk(
    await rpcCommitPush(stub, {
      ref_updates: [
        { name: "refs/tngl/keep/pr-offload", transition: { kind: "create", new: pushed.commit.oidHex } },
      ],
    }),
  );
  return {
    repoDid: pushed.repoDid,
    baseBlob: pushed.blobs["base.txt"]!,
    orphanBlob: pushed.extraBlobs[0]!,
    baseTree: pushed.tree,
    baseCommit: pushed.commit,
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

function buildOffloadedReceivePackPayload(params: {
  packId: string;
  pack: Uint8Array;
  objects: PackLocationDto[];
  branchRef: string;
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
      object_count: params.objects.length,
      index: {
        kind: "inline",
        objects: params.objects,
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

function failingStreamResponse(err: unknown, status = 200): Response {
  return new Response(
    new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([0x7b]));
        controller.error(err);
      },
    }),
    { status },
  );
}

async function postReceivePack(
  repoDid: string,
  targetEnv: Env,
  opts: {
    account?: TestAccount;
    body: BodyInit;
    headers?: Record<string, string>;
  },
): Promise<Response> {
  const headers: Record<string, string> = {
    "Content-Type": "application/x-git-receive-pack-request",
    ...opts.headers,
  };
  if (opts.account) {
    headers.Authorization = `Bearer ${await opts.account.mintJwt(repoDid, "org.tangled.git.receivePack")}`;
  }
  return fetchWithEnv(
    new Request(`${TEST_BASE}/${repoDid}/git-receive-pack`, {
      method: "POST",
      headers,
      body: opts.body,
    }),
    targetEnv,
  );
}

function postUploadPack(
  repoDid: string,
  body: Uint8Array,
  targetEnv: Env,
  extraHeaders: Record<string, string> = { "Git-Protocol": "version=2" },
): Promise<Response> {
  return fetchWithEnv(
    new Request(`${TEST_BASE}/${repoDid}/git-upload-pack`, {
      method: "POST",
      headers: { "Content-Type": "application/x-git-upload-pack-request", ...extraHeaders },
      body,
    }),
    targetEnv,
  );
}

function formatStagedObjectLine(o: PackLocationDto): string {
  return JSON.stringify([
    "o",
    o.oid,
    objectKindInt(o.kind),
    o.pack_offset,
    o.compressed_len,
    o.uncompressed_len,
    o.delta_base,
  ]);
}

function formatStagedCommitLine(c: CommitRowDto): string {
  return JSON.stringify([
    "c",
    c.oid,
    c.tree_oid,
    c.parents,
    c.author_time,
    c.committer_time,
    c.author_line,
    c.summary,
  ]);
}

async function putStagedNdjson(repoDid: string, packId: string, lines: readonly string[]): Promise<string> {
  const key = `staging/indexes/${repoDid}/${packId}.ndjson`;
  await env.OBJECTS.put(key, `${lines.join("\n")}\n`, {
    httpMetadata: { contentType: "application/x-ndjson" },
  });
  return key;
}

function readStagedCounts(stub: DurableObjectStub<RepoDO>) {
  return runInDurableObject(stub, (_instance, state) => ({
    objects: state.storage.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_objects")
      .one().cnt,
    commits: state.storage.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_commits")
      .one().cnt,
  }));
}

describe("Stateless Compute Offload and Streaming Receive-Pack", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("streams git-receive-pack offload (gzip fast-path, >8 MiB clamp & Firehose commit, and chunked spill without Content-Length)", async () => {
    const alice = await createTestAccount("did:plc:m3offloadstream000000001", "offload-stream.test");

    interface ReceivePackScenario {
      packId: string;
      pack: Uint8Array;
      objects: PackLocationDto[];
      branchRef: string;
      oldOid?: string;
      tree: BuiltGitObject;
      commit: BuiltGitObject;
      parentOid: string;
      timestampSecs: number;
      summary: string;
      capturePrefixLen?: number;
    }

    const scenarios: ReceivePackScenario[] = [];
    const computeCalls: {
      auth: string | null;
      headers: Record<string, string>;
      snapshotKey: string | null;
      snapshot: TestRepoGitSnapshot | null;
      totalBytes: number;
      prefix: Uint8Array | null;
    }[] = [];

    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (
            url.origin !== "https://compute.example.test" ||
            url.pathname !== "/_internal/compute/receive-pack"
          ) {
            return null;
          }
          const scenario = scenarios.shift();
          if (!scenario) {
            return Response.json({ error: "InternalError", message: "unexpected call" }, { status: 500 });
          }

          const reqHeaders = new Headers(init?.headers);
          const headerObj: Record<string, string> = {};
          reqHeaders.forEach((v, k) => {
            headerObj[k.toLowerCase()] = v;
          });
          const snapKey = reqHeaders.get("X-Prusik-Snapshot-Key");
          let snap: TestRepoGitSnapshot | null = null;
          if (snapKey) {
            const snapObj = await env.OBJECTS.get(snapKey);
            if (!snapObj) {
              return Response.json({ error: "NotFound", message: "missing snapshot" }, { status: 404 });
            }
            snap = (await parseStagedSnapshotGz(new Uint8Array(await snapObj.arrayBuffer()))).snapshot;
          }

          let totalBytes = 0;
          let prefix: Uint8Array | null = null;
          if (init?.body instanceof ReadableStream) {
            const reader = (init.body as ReadableStream<Uint8Array>).getReader();
            let firstChunk = true;
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              if (value) {
                if (firstChunk && scenario.capturePrefixLen !== undefined) {
                  prefix = value.slice(0, scenario.capturePrefixLen);
                  firstChunk = false;
                }
                totalBytes += value.byteLength;
              }
            }
          } else if (init?.body instanceof Uint8Array) {
            totalBytes = init.body.byteLength;
          }

          computeCalls.push({
            auth: reqHeaders.get("Authorization"),
            headers: headerObj,
            snapshotKey: snapKey,
            snapshot: snap,
            totalBytes,
            prefix,
          });

          const repoDid = reqHeaders.get("X-Prusik-Repo-Did")!;
          await env.OBJECTS.put(`packs/${repoDid}/${scenario.packId}.pack`, scenario.pack);
          return Response.json(buildOffloadedReceivePackPayload(scenario));
        },
      ],
    });

    const seeded = await seedRepoWithBasePack(alice, "offload-stream-repo");
    const defaultOffloadEnv = makeOffloadEnv({ PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "" });

    // 1. Small Content-Encoding: gzip push streams directly to compute without WASM gunzip
    const builtGzip = await buildSimpleCommitPack({
      files: { "gzipped.txt": "gzipped receive-pack content\n" },
      reusedTreeEntries: [{ mode: "100644", name: "base.txt", oidBytes: seeded.baseBlob.oidBytes }],
      parentsHex: [seeded.baseCommit.oidHex],
      timestampSecs: 1_700_000_100,
      message: "gzipped push",
    });
    scenarios.push({
      packId: "gzip-offload-pack-1",
      pack: builtGzip.pack,
      objects: builtGzip.locationsForPack("gzip-offload-pack-1"),
      branchRef: "refs/heads/main",
      oldOid: seeded.baseCommit.oidHex,
      tree: builtGzip.tree,
      commit: builtGzip.commit,
      parentOid: seeded.baseCommit.oidHex,
      timestampSecs: 1_700_000_100,
      summary: "gzipped push",
    });

    const smallGzipPayload = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02, 0x03]);
    const gzipResp = await postReceivePack(seeded.repoDid, defaultOffloadEnv, {
      account: alice,
      headers: {
        "Content-Encoding": " GZIP ",
        "Content-Length": String(smallGzipPayload.byteLength),
      },
      body: smallGzipPayload,
    });
    expect(gzipResp.status).toBe(200);
    expect(await gzipResp.text()).toContain("ok refs/heads/main");
    expect(computeCalls).toHaveLength(1);
    expect(computeCalls[0]?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    expect(computeCalls[0]?.headers["content-encoding"]).toBe("GZIP");
    expect(computeCalls[0]?.headers["x-prusik-limits"]).toBeUndefined();
    expect(computeCalls[0]?.snapshot?.commits).toEqual([]);
    expect(await env.OBJECTS.head(computeCalls[0]!.snapshotKey!)).toBeNull();

    const readGzipped = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=gzipped.txt`,
    );
    expect(readGzipped.status).toBe(200);
    expect(await readGzipped.text()).toBe("gzipped receive-pack content\n");

    // 2. Threshold > 8 MiB is clamped to 8 MiB; 9 MiB Content-Length streams to compute & emits Firehose
    const builtClamped = await buildSimpleCommitPack({
      files: { "streamed.txt": "giant streamed pack content\n" },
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
      timestampSecs: 1_700_000_200,
      summary: "clamped giant push",
    });

    const seqBeforeStream = await firehoseLatestSeq();
    const giantStreamBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${builtClamped.commit.oidHex} refs/heads/stream-branch`],
      builtClamped.pack,
    );
    const clampResp = await postReceivePack(
      seeded.repoDid,
      makeOffloadEnv({ PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: String(64 * 1024 * 1024) }),
      {
        account: alice,
        headers: { "Content-Length": String(9 * 1024 * 1024) },
        body: giantStreamBody,
      },
    );
    expect(clampResp.status).toBe(200);
    expect(clampResp.headers.get("Content-Type")).toBe("application/x-git-receive-pack-result");
    expect(await clampResp.text()).toContain("ok refs/heads/stream-branch");
    expect(computeCalls).toHaveLength(2);
    expect(computeCalls[1]?.headers["x-prusik-repo-did"]).toBe(seeded.repoDid);
    expect(computeCalls[1]?.headers["x-prusik-object-format"]).toBe("sha256");
    expect(computeCalls[1]?.totalBytes).toBe(giantStreamBody.byteLength);
    expect(await env.OBJECTS.head(computeCalls[1]!.snapshotKey!)).toBeNull();
    expect(await firehoseLatestSeq()).toBeGreaterThan(seqBeforeStream);

    const stub = env.REPO_DO.getByName(seeded.repoDid);
    expect(
      expectOk<RefSnapshotDto>(await stub.rpc("listRefs", "{}")).refs["refs/heads/stream-branch"],
    ).toBe(builtClamped.commit.oidHex);

    // 3. Chunked push without Content-Length: small stays in WASM (0 compute calls); >8 MiB spills to compute
    const smallBuilt = await buildSimpleCommitPack({
      files: { "small-chunked.txt": "small chunked body\n" },
      parentsHex: [builtGzip.commit.oidHex],
      timestampSecs: 1_700_000_250,
      message: "small chunked push",
    });
    const smallWireBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${smallBuilt.commit.oidHex} refs/heads/small-chunked`],
      smallBuilt.pack,
    );
    const smallStream = new ReadableStream<Uint8Array>({
      start(controller) {
        const mid = Math.floor(smallWireBody.byteLength / 2);
        controller.enqueue(smallWireBody.subarray(0, mid));
        controller.enqueue(smallWireBody.subarray(mid));
        controller.close();
      },
    });
    const smallResp = await postReceivePack(seeded.repoDid, defaultOffloadEnv, {
      account: alice,
      body: smallStream,
    });
    expect(smallResp.status).toBe(200);
    expect(await smallResp.text()).toContain("ok refs/heads/small-chunked");
    expect(computeCalls).toHaveLength(2);

    const spilledBuilt = await buildSimpleCommitPack({
      files: { "spilled.txt": "chunked spill committed\n" },
      parentsHex: [builtGzip.commit.oidHex],
      timestampSecs: 1_700_000_300,
      message: "chunked spill push",
    });
    const spilledPrefixBody = buildReceivePackBody(
      [`${nullOidHex("sha256")} ${spilledBuilt.commit.oidHex} refs/heads/chunked-spill`],
      spilledBuilt.pack,
    );
    scenarios.push({
      packId: "chunked-spill-pack-1",
      pack: spilledBuilt.pack,
      objects: spilledBuilt.locationsForPack("chunked-spill-pack-1"),
      branchRef: "refs/heads/chunked-spill",
      tree: spilledBuilt.tree,
      commit: spilledBuilt.commit,
      parentOid: builtGzip.commit.oidHex,
      timestampSecs: 1_700_000_300,
      summary: "chunked spill push",
      capturePrefixLen: spilledPrefixBody.byteLength,
    });

    const padChunk = new Uint8Array(1024 * 1024);
    const padChunkCount = Math.ceil((8 * 1024 * 1024) / padChunk.byteLength) + 1;
    let emitted = 0;
    const spillingStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (emitted === 0) {
          emitted++;
          controller.enqueue(spilledPrefixBody);
        } else if (emitted <= padChunkCount) {
          emitted++;
          controller.enqueue(padChunk);
        } else {
          controller.close();
        }
      },
    });
    const spillResp = await postReceivePack(seeded.repoDid, defaultOffloadEnv, {
      account: alice,
      body: spillingStream,
    });
    expect(spillResp.status).toBe(200);
    expect(await spillResp.text()).toContain("ok refs/heads/chunked-spill");
    expect(computeCalls).toHaveLength(3);
    expect(computeCalls[2]?.totalBytes).toBe(
      spilledPrefixBody.byteLength + padChunkCount * padChunk.byteLength,
    );
    expect(computeCalls[2]?.prefix).toEqual(spilledPrefixBody);
    expect(await env.OBJECTS.head(computeCalls[2]!.snapshotKey!)).toBeNull();

    const readSpilled = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=chunked-spill&path=spilled.txt`,
    );
    expect(readSpilled.status).toBe(200);
    expect(await readSpilled.text()).toBe("chunked spill committed\n");
  });

  it("streaming git-receive-pack enforces 401/503/502, maps mid-body TimeoutError to 504, and cleans staged snapshots", async () => {
    const alice = await createTestAccount("did:plc:m3offloaderr000000000001", "offload-err.test");
    let computeMode: "500" | "mid_body_timeout" = "500";
    const computeCalls: { snapshotKey: string | null }[] = [];

    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (
            url.origin !== "https://compute.example.test" ||
            url.pathname !== "/_internal/compute/receive-pack"
          ) {
            return null;
          }
          computeCalls.push({ snapshotKey: new Headers(init?.headers).get("X-Prusik-Snapshot-Key") });
          if (computeMode === "mid_body_timeout") {
            return failingStreamResponse(new DOMException("receive-pack timed out", "TimeoutError"));
          }
          return Response.json(
            { error: "InternalError", message: "simulated compute crash" },
            { status: 500 },
          );
        },
      ],
    });

    const seeded = await seedRepoWithBasePack(alice, "offload-stream-errors");
    const offloadEnv = makeOffloadEnv();
    const giantHeaders = { "Content-Length": String(70 * 1024 * 1024) };

    // 1. Unauthenticated rejected with 401 BEFORE waking compute or staging snapshot
    const giantUnauth = await postReceivePack(seeded.repoDid, offloadEnv, {
      headers: giantHeaders,
      body: new Uint8Array([1, 2, 3]),
    });
    expect(giantUnauth.status).toBe(401);
    expect(computeCalls).toHaveLength(0);
    expect(
      (await env.OBJECTS.list({ prefix: `staging/snapshots/${seeded.repoDid}/` })).objects,
    ).toHaveLength(0);

    // 2. Missing PRUSIK_COMPUTE_SECRET fails closed (503) & cleans snapshot
    const giantNoSecret = await postReceivePack(
      seeded.repoDid,
      makeOffloadEnv({ PRUSIK_COMPUTE_SECRET: undefined }),
      { account: alice, headers: giantHeaders, body: new Uint8Array([1, 2, 3]) },
    );
    expect(giantNoSecret.status).toBe(503);
    expect(((await giantNoSecret.json()) as { error: string }).error).toBe("UpstreamUnavailable");
    expect(computeCalls).toHaveLength(0);

    // 3. Upstream 500 returns 502 UpstreamFailure & deletes staged snapshot in `finally`
    const giantFail = await postReceivePack(seeded.repoDid, offloadEnv, {
      account: alice,
      headers: giantHeaders,
      body: new Uint8Array([4, 5, 6]),
    });
    expect(giantFail.status).toBe(502);
    expect(((await giantFail.json()) as { error: string }).error).toBe("UpstreamFailure");
    expect(computeCalls[0]?.snapshotKey).toMatch(
      new RegExp(`^staging/snapshots/${seeded.repoDid}/.+\\.ndjson\\.gz$`),
    );
    expect(await env.OBJECTS.head(computeCalls[0]!.snapshotKey!)).toBeNull();

    // 4. Mid-body TimeoutError maps cleanly to 504 (not 500) & deletes staged snapshot
    computeMode = "mid_body_timeout";
    const giantTimeout = await postReceivePack(seeded.repoDid, offloadEnv, {
      account: alice,
      headers: giantHeaders,
      body: new Uint8Array([7, 8, 9]),
    });
    expect(giantTimeout.status).toBe(504);
    expect(((await giantTimeout.json()) as { error: string }).error).toBe("UpstreamUnavailable");
    expect(await env.OBJECTS.head(computeCalls[1]!.snapshotKey!)).toBeNull();
  });

  it("offloads stateless compaction returning plan and atomically swaps RepoDO packs", async () => {
    const alice = await createTestAccount("did:plc:m3offloadcompact00000001", "offload-compact.test");
    const compacted = await buildSimpleCommitPack({
      files: { "base.txt": "base inline content\n" },
      message: "base inline push",
    });

    const compactCalls: { auth: string | null; body: Record<string, unknown> }[] = [];
    let capturedCompactSnapshotKey: string | null = null;
    let capturedCompactSnapshot: TestRepoGitSnapshot | null = null;

    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (
            url.origin !== "https://compute.example.test" ||
            url.pathname !== "/_internal/compute/compact"
          ) {
            return null;
          }
          const parsed = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          compactCalls.push({ auth: new Headers(init?.headers).get("Authorization"), body: parsed });

          const repoDid = parsed.repo_did as string;
          capturedCompactSnapshotKey = (parsed.snapshot_key as string | undefined) ?? null;
          const stagedSnap = capturedCompactSnapshotKey
            ? await env.OBJECTS.get(capturedCompactSnapshotKey)
            : null;
          if (!stagedSnap) {
            return Response.json({ error: "NotFound", message: "missing staged snapshot" }, { status: 404 });
          }
          const { snapshot: snap } = await parseStagedSnapshotGz(
            new Uint8Array(await stagedSnap.arrayBuffer()),
          );
          capturedCompactSnapshot = snap;

          const l1PackId = "l1-offload-1";
          await env.OBJECTS.put(`packs/${repoDid}/${l1PackId}.pack`, compacted.pack);
          const l1Objects = compacted.locationsForPack(l1PackId);
          const retirePackIds = snap.packs.filter((p) => p.state === "Active").map((p) => p.pack_id);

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
              objects: { kind: "inline", objects: l1Objects },
              retire_pack_ids: retirePackIds,
            },
          });
        },
      ],
    });

    const seeded = await seedRepoWithBasePack(alice, "offload-compact-repo");
    const offloadEnv = makeOffloadEnv();
    const stub = env.REPO_DO.getByName(seeded.repoDid);
    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));
    const tickOutcome = await runRepoMaintenanceTick(
      seeded.repoDid,
      buildKnotConfigJson(offloadEnv),
      offloadEnv.PRUSIK_SIGNING_KEY_HEX!,
      createHostBridge(offloadEnv),
    );
    expect(tickOutcome.compaction_ran).toBe(true);
    expect(compactCalls).toHaveLength(1);
    expect(compactCalls[0]?.auth).toBe(`Bearer ${OFFLOAD_SECRET}`);
    expect((capturedCompactSnapshot as TestRepoGitSnapshot | null)?.refs["refs/tngl/keep/pr-offload"]).toBe(
      seeded.baseCommit.oidHex,
    );
    expect(await env.OBJECTS.head(capturedCompactSnapshotKey!)).toBeNull();

    const packsAfter = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect(
      packsAfter.filter((p) => p.state === "Active" && p.level === 1).map((p) => p.pack_id),
    ).toEqual(["l1-offload-1"]);
    expect(
      packsAfter.filter((p) => typeof p.state === "object" && "Retiring" in p.state),
    ).toHaveLength(1);

    const lookupAfter = expectOk<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [seeded.baseBlob.oidHex, seeded.orphanBlob.oidHex], max_delta_depth: 0 }),
      ),
    );
    expect(lookupAfter.map((o) => ({ oid: o.oid, pack_id: o.pack_id }))).toEqual([
      { oid: seeded.baseBlob.oidHex, pack_id: "l1-offload-1" },
    ]);

    const readCompacted = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=base.txt`,
    );
    expect(readCompacted.status).toBe(200);
    expect(await readCompacted.text()).toBe("base inline content\n");
  });

  it("handles handleComputeRpc (runRemoteSync, runLocalFork, status/timeout mapping) and bounded COMPUTE_CONTAINER pool dispatch", async () => {
    const expectedSyncSummary = {
      object_format: "sha256",
      default_branch: "main",
      pack: {
        pack_id: "remote-sync-pack-1",
        byte_size: 512,
        object_count: 3,
        index: { kind: "inline", objects: [], commits: [] },
      },
      refs: { "refs/heads/main": "ab".repeat(32) },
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
      refs: { "refs/heads/main": "ef".repeat(32) },
    };

    installMockPlc([], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://compute.example.test") return null;
          if (new Headers(init?.headers).get("Authorization") !== `Bearer ${OFFLOAD_SECRET}`) {
            return Response.json({ error: "AuthenticationRequired", message: "bad bearer" }, { status: 401 });
          }
          const body = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
          if (url.pathname === "/_internal/compute/compact") {
            if (body.repo_did === "did:plc:status404") {
              return Response.json({ error: "NotFound", message: "snapshot missing" }, { status: 404 });
            }
            if (body.repo_did === "did:plc:status409") {
              return Response.json({ error: "Conflict", message: "stale snapshot" }, { status: 409 });
            }
            if (body.repo_did === "did:plc:statustimeout") {
              return failingStreamResponse(new DOMException("rpc body timed out", "TimeoutError"));
            }
            return Response.json({ error: "QuotaExceeded", message: "storage full" }, { status: 507 });
          }
          if (url.pathname === "/_internal/compute/local-fork") {
            return Response.json(expectedLocalForkSummary);
          }
          if (url.pathname === "/_internal/compute/remote-sync") {
            if (body.repo_did === "did:plc:status413hdr") {
              return Response.json(
                { error: "RequestTooLarge", message: "exceeds limit" },
                { status: 413, headers: { "X-Prusik-Size-Limit": "131072" } },
              );
            }
            if (body.repo_did === "did:plc:status413nohdr") {
              return Response.json({ error: "RequestTooLarge", message: "big" }, { status: 413 });
            }
            if (body.source_url === "https://invalid.example.test/bad.git") {
              return Response.json({ error: "InvalidRequest", message: "bad URL" }, { status: 400 });
            }
            if (body.source_url === "https://flaky.example.test/down.git") {
              return Response.json({ error: "UpstreamUnavailable", message: "down" }, { status: 503 });
            }
            return Response.json(expectedSyncSummary);
          }
          return null;
        },
      ],
    });

    const offloadEnv = makeOffloadEnv();
    const repoDid = "did:plc:m3remotesync000000000001";
    const syncReq = {
      repo_did: repoDid,
      source_url: "https://git-remote.example.test/org/demo.git",
      object_format: "sha256",
      auth: { scheme: "basic", username: "git", password: "secret" },
    };
    const localForkReq = {
      source_repo_did: repoDid,
      dest_repo_did: "did:plc:m3localforkdst0000000001",
      object_format: "sha256",
      snapshot_key: `staging/snapshots/${repoDid}/snap.ndjson.gz`,
    };

    expect(
      JSON.parse(
        await handleComputeRpc(offloadEnv, "/_internal/compute/remote-sync", repoDid, JSON.stringify(syncReq)),
      ),
    ).toEqual(expectedSyncSummary);
    expect(
      JSON.parse(
        await handleComputeRpc(
          offloadEnv,
          "/_internal/compute/local-fork",
          localForkReq.dest_repo_did,
          JSON.stringify(localForkReq),
        ),
      ),
    ).toEqual(expectedLocalForkSummary);

    const errCases: [string, string, string, Record<string, unknown>, Env, Record<string, unknown>][] = [
      ["401", "/_internal/compute/compact", repoDid, { repo_did: repoDid }, makeOffloadEnv({ PRUSIK_COMPUTE_SECRET: "wrong" }), { code: "unavailable" }],
      ["400", "/_internal/compute/remote-sync", repoDid, { ...syncReq, source_url: "https://invalid.example.test/bad.git" }, offloadEnv, { code: "invalid_input" }],
      ["404", "/_internal/compute/compact", "did:plc:status404", { repo_did: "did:plc:status404" }, offloadEnv, { code: "not_found" }],
      ["409", "/_internal/compute/compact", "did:plc:status409", { repo_did: "did:plc:status409" }, offloadEnv, { code: "cas_conflict" }],
      ["timeout", "/_internal/compute/compact", "did:plc:statustimeout", { repo_did: "did:plc:statustimeout" }, offloadEnv, { code: "timeout" }],
      ["503", "/_internal/compute/remote-sync", repoDid, { ...syncReq, source_url: "https://flaky.example.test/down.git" }, offloadEnv, { code: "unavailable" }],
      ["413 hdr", "/_internal/compute/remote-sync", "did:plc:status413hdr", { ...syncReq, repo_did: "did:plc:status413hdr" }, offloadEnv, { code: "too_large", limit: 131072 }],
      ["413 nohdr", "/_internal/compute/remote-sync", "did:plc:status413nohdr", { ...syncReq, repo_did: "did:plc:status413nohdr" }, offloadEnv, { code: "too_large", limit: 0 }],
      ["507", "/_internal/compute/compact", "did:plc:status507", { repo_did: "did:plc:status507" }, offloadEnv, { code: "quota_exceeded", message: "QuotaExceeded: storage full" }],
    ];
    for (const [label, endpoint, shard, payload, targetEnv, expected] of errCases) {
      await expect(
        handleComputeRpc(targetEnv, endpoint, shard, JSON.stringify(payload)),
        label,
      ).rejects.toMatchObject(expected);
    }

    expect(
      mapComputeHttpStatus(
        413,
        new TextEncoder().encode(JSON.stringify({ error: "RequestTooLarge", message: "big" })),
        new Headers({ "X-Prusik-Size-Limit": "-10" }),
      ).toDto(),
    ).toEqual({ code: "too_large", limit: 0 });
    expect(
      mapComputeHttpStatus(
        413,
        new TextEncoder().encode(JSON.stringify({ error: "RequestTooLarge", message: "zero" })),
        new Headers({ "X-Prusik-Size-Limit": "0" }),
      ).toDto(),
    ).toEqual({ code: "too_large", limit: 0 });

    // Bounded ComputeContainer sharding across compute-pool-0..3
    const containerCalls: { shard: string; url: string; auth: string | null; repoHeader: string | null }[] = [];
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
              summary: { new_pack_id: null, packs_retired: 0, objects_kept: 0, objects_pruned: 0, bytes_written: 0, bytes_reclaimed: 0 },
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

    const tenRepoDids = Array.from({ length: 10 }, (_, i) => `did:plc:poolrepo000000000000000${i}`);
    for (const did of tenRepoDids) {
      const shardA = computePoolShardName(did, 4);
      expect(shardA).toBe(computePoolShardName(did, 4));
      expect(shardA).toMatch(/^compute-pool-[0-3]$/);
      expect(
        JSON.parse(
          await handleComputeRpc(containerEnv, "/_internal/compute/compact", did, JSON.stringify({ repo_did: did })),
        ),
      ).toHaveProperty("summary");
    }
    expect(containerCalls).toHaveLength(10);
    expect(containerCalls.every((c) => /^compute-pool-[0-3]$/.test(c.shard) && c.auth === `Bearer ${OFFLOAD_SECRET}`)).toBe(true);
    expect(new Set(containerCalls.map((c) => c.shard)).size).toBeLessThanOrEqual(4);

    const syncRepoDid = tenRepoDids[0]!;
    const expectedShard = computePoolShardName(syncRepoDid, 4);
    expect(
      (
        JSON.parse(
          await handleComputeRpc(
            containerEnv,
            "/_internal/compute/remote-sync",
            syncRepoDid,
            JSON.stringify({ repo_did: syncRepoDid, source_url: "https://git.example.test/org/repo.git", auth: { scheme: "none" } }),
          ),
        ) as { refs: Record<string, string> }
      ).refs["refs/heads/main"],
    ).toBe("cd".repeat(32));
    expect(containerCalls.at(-1)?.shard).toBe(expectedShard);

    expect(
      (
        JSON.parse(
          await handleComputeRpc(
            containerEnv,
            "/_internal/compute/local-fork",
            localForkReq.dest_repo_did,
            JSON.stringify(localForkReq),
          ),
        ) as { refs: Record<string, string> }
      ).refs["refs/heads/main"],
    ).toBe("ef".repeat(32));
    expect(containerCalls.at(-1)?.shard).toBe(computePoolShardName(localForkReq.dest_repo_did, 4));

    expect(
      (
        await postCompute(
          containerEnv,
          "/_internal/compute/receive-pack",
          syncRepoDid,
          new Headers({
            "Content-Type": "application/x-git-receive-pack-request",
            "X-Prusik-Repo-Did": syncRepoDid,
            "X-Prusik-Object-Format": "sha256",
            "X-Prusik-Snapshot-Key": `staging/snapshots/${syncRepoDid}/snap.ndjson.gz`,
          }),
          new Uint8Array(0),
        )
      ).status,
    ).toBe(200);
    expect(containerCalls.at(-1)?.shard).toBe(expectedShard);
    expect(containerCalls.at(-1)?.repoHeader).toBe(syncRepoDid);

    await expect(
      handleComputeRpc(
        { ...containerEnv, PRUSIK_COMPUTE_SECRET: undefined },
        "/_internal/compute/compact",
        syncRepoDid,
        JSON.stringify({ repo_did: syncRepoDid }),
      ),
    ).rejects.toMatchObject({ code: "unavailable" });

    containerCalls.length = 0;
    expect(
      JSON.parse(
        await handleComputeRpc(
          { ...containerEnv, PRUSIK_COMPUTE_POOL_SIZE: "2" },
          "/_internal/compute/compact",
          syncRepoDid,
          JSON.stringify({ repo_did: syncRepoDid }),
        ),
      ),
    ).toHaveProperty("summary");
    expect(containerCalls[0]?.shard).toMatch(/^compute-pool-[0-1]$/);
  });

  it("streams offloaded git-upload-pack, getArchive (200/304/412 If-Match), and git-upload-archive, maps 404/409/413/504, and cleans snapshots", async () => {
    const alice = await createTestAccount("did:plc:m3streamread000000000001", "stream-read.test");

    const uploadPackCalls: {
      headers: Record<string, string>;
      body: Uint8Array;
      snapshotKey: string;
      snapshotExisted: boolean;
    }[] = [];
    const archiveCalls: {
      body: Record<string, unknown>;
      snapshotKey: string;
      snapshotExisted: boolean;
    }[] = [];
    let uploadPackMode: "ok" | "413" | "404" | "409" | "422" | "401" | "400_plain" | "timeout_body" = "ok";
    let archiveMode: "ok" | "413_archive_too_large" = "ok";

    const fakeUploadPackReply = concatBytes(
      pktLine("packfile\n"),
      pktLine(new Uint8Array([1, 0x50, 0x41, 0x43, 0x4b])),
      PKT_FLUSH,
    );
    const fakeArchiveBytes = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]);
    const fakeGitArchiveReply = concatBytes(
      pktLine("ACK\n"),
      PKT_FLUSH,
      pktLine(new Uint8Array([1, 0xaa, 0xbb])),
      PKT_FLUSH,
    );

    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://compute.example.test") return null;
          const reqHeaders = new Headers(init?.headers);
          const headerObj: Record<string, string> = {};
          reqHeaders.forEach((v, k) => {
            headerObj[k.toLowerCase()] = v;
          });

          if (url.pathname === "/_internal/compute/upload-pack") {
            const snapKey = reqHeaders.get("X-Prusik-Snapshot-Key")!;
            const snapshotExisted = (await env.OBJECTS.head(snapKey)) !== null;
            const rawBody =
              init?.body instanceof Uint8Array
                ? init.body
                : new Uint8Array(await new Response(init?.body).arrayBuffer());
            uploadPackCalls.push({ headers: headerObj, body: rawBody, snapshotKey: snapKey, snapshotExisted });

            if (uploadPackMode === "413") {
              return Response.json(
                { error: "RequestTooLarge", message: "pack too big" },
                { status: 413, headers: { "X-Prusik-Size-Limit": "524288" } },
              );
            }
            if (uploadPackMode === "404") {
              return Response.json({ error: "NotFound", message: "object missing" }, { status: 404 });
            }
            if (uploadPackMode === "409") {
              return Response.json({ error: "Conflict", message: "concurrent write" }, { status: 409 });
            }
            if (uploadPackMode === "422") {
              return Response.json({ error: "UnprocessableWant", message: "invalid shallow request" }, { status: 422 });
            }
            if (uploadPackMode === "401") {
              return Response.json({ error: "AuthenticationRequired", message: "bad internal secret" }, { status: 401 });
            }
            if (uploadPackMode === "400_plain") {
              return new Response("malformed gateway response", { status: 400 });
            }
            if (uploadPackMode === "timeout_body") {
              return failingStreamResponse(
                new DOMException("upload-pack error body timed out", "TimeoutError"),
                502,
              );
            }
            return new Response(fakeUploadPackReply, {
              status: 200,
              headers: { "Content-Type": "application/x-git-upload-pack-result", "Cache-Control": "no-store" },
            });
          }

          if (url.pathname === "/_internal/compute/archive") {
            const parsed = JSON.parse(requestBodyToText(init)) as Record<string, unknown>;
            const snapKey = parsed.snapshot_key as string;
            const snapshotExisted = (await env.OBJECTS.head(snapKey)) !== null;
            archiveCalls.push({ body: parsed, snapshotKey: snapKey, snapshotExisted });

            if (archiveMode === "413_archive_too_large") {
              return Response.json({ error: "ArchiveTooLarge", message: "exceeds budget" }, { status: 413 });
            }
            if (parsed.mode === "git_upload_archive") {
              return new Response(fakeGitArchiveReply, {
                status: 200,
                headers: { "Content-Type": "application/x-git-upload-archive-result", "Cache-Control": "no-store" },
              });
            }
            if (parsed.if_match && parsed.if_match !== '"etag-archive-1"') {
              return new Response(null, {
                status: 412,
                headers: { ETag: '"etag-archive-1"', "Cache-Control": "public, max-age=300" },
              });
            }
            if (parsed.if_none_match === '"etag-archive-1"') {
              return new Response(null, {
                status: 304,
                headers: { ETag: '"etag-archive-1"', "Cache-Control": "public, max-age=300" },
              });
            }
            return new Response(fakeArchiveBytes, {
              status: 200,
              headers: {
                "Content-Type": "application/gzip",
                ETag: '"etag-archive-1"',
                "Last-Modified": "Tue, 14 Nov 2023 22:13:20 GMT",
                "Content-Disposition": 'attachment; filename="stream-read-repo-main.tar.gz"',
                Link: `<${TEST_BASE}/xrpc/org.tangled.git.getArchive?ref=main>; rel="immutable"`,
                "Cache-Control": "public, max-age=300",
              },
            });
          }
          return null;
        },
      ],
    });

    const seeded = await seedRepoWithBasePack(alice, "stream-read-repo");
    const offloadEnv = makeOffloadEnv();
    const fetchBody = buildV2FetchBody({ wants: [seeded.baseCommit.oidHex] });

    // 1. Offloaded git-upload-pack
    const upResp = await postUploadPack(seeded.repoDid, fetchBody, offloadEnv);
    expect(upResp.status).toBe(200);
    expect(upResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(upResp.headers.get("Content-Type")).toBe("application/x-git-upload-pack-result");
    expect(new Uint8Array(await upResp.arrayBuffer())).toEqual(fakeUploadPackReply);
    expect(uploadPackCalls[0]?.headers["x-prusik-repo-did"]).toBe(seeded.repoDid);
    expect(uploadPackCalls[0]?.body).toEqual(fetchBody);

    // 2. Offloaded getArchive (200 merged headers, 304, 412 If-Match, 413 ArchiveTooLarge)
    const archiveUrl = `${TEST_BASE}/xrpc/org.tangled.git.getArchive?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&format=tar.gz`;
    const archResp = await fetchWithEnv(new Request(archiveUrl), offloadEnv);
    expect(archResp.status).toBe(200);
    expect(archResp.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(archResp.headers.get("ETag")).toBe('"etag-archive-1"');
    expect(archResp.headers.get("Link")).toContain('rel="immutable"');
    expect(new Uint8Array(await archResp.arrayBuffer())).toEqual(fakeArchiveBytes);
    expect(archiveCalls[0]?.body.mode).toBe("xrpc");

    const notModResp = await fetchWithEnv(
      new Request(archiveUrl, { headers: { "If-None-Match": '"etag-archive-1"' } }),
      offloadEnv,
    );
    expect(notModResp.status).toBe(304);
    expect((await notModResp.arrayBuffer()).byteLength).toBe(0);

    const precondFailResp = await fetchWithEnv(
      new Request(archiveUrl, { headers: { "If-Match": '"stale-etag"' } }),
      offloadEnv,
    );
    expect(precondFailResp.status).toBe(412);
    expect(precondFailResp.headers.get("ETag")).toBe('"etag-archive-1"');
    expect(precondFailResp.body).toBeNull();
    expect(archiveCalls.at(-1)?.body.if_match).toBe('"stale-etag"');

    archiveMode = "413_archive_too_large";
    const archTooLargeResp = await fetchWithEnv(new Request(`${archiveUrl}&prefix=big`), offloadEnv);
    expect(archTooLargeResp.status).toBe(413);
    expect(((await archTooLargeResp.json()) as { error: string }).error).toBe("ArchiveTooLarge");
    archiveMode = "ok";

    // 3. Offloaded git-upload-archive
    const gitArchResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/${seeded.repoDid}/git-upload-archive`, {
        method: "POST",
        headers: { "Content-Type": "application/x-git-upload-archive-request" },
        body: concatBytes(pktLine("argument --format=tar.gz\n"), pktLine("argument main\n"), PKT_FLUSH),
      }),
      offloadEnv,
    );
    expect(gitArchResp.status).toBe(200);
    expect(new Uint8Array(await gitArchResp.arrayBuffer())).toEqual(fakeGitArchiveReply);
    expect(archiveCalls.at(-1)?.body.mode).toBe("git_upload_archive");

    // 4. Direct 4xx WireError passthrough (413/404/409/422), internal 401 -> 503, non-JSON 400 -> 502, and mid-body TimeoutError (504)
    for (const [mode, expectedStatus, expectedError] of [
      ["413", 413, "RequestTooLarge"],
      ["404", 404, "NotFound"],
      ["409", 409, "Conflict"],
      ["422", 422, "UnprocessableWant"],
      ["401", 503, "UpstreamUnavailable"],
      ["400_plain", 502, "UpstreamFailure"],
      ["timeout_body", 504, "UpstreamUnavailable"],
    ] as const) {
      uploadPackMode = mode;
      const resp = await postUploadPack(seeded.repoDid, fetchBody, offloadEnv);
      expect(resp.status, mode).toBe(expectedStatus);
      expect(((await resp.json()) as { error: string }).error, mode).toBe(expectedError);
    }

    const allCalls = [...uploadPackCalls, ...archiveCalls];
    expect(allCalls).toHaveLength(13);
    for (const call of allCalls) {
      expect(call.snapshotExisted, call.snapshotKey).toBe(true);
      expect(await env.OBJECTS.head(call.snapshotKey), call.snapshotKey).toBeNull();
    }
  });

  it("commitPush streams R2-spilled NDJSON index (>2,000 objects + 100 commits) in batched SQL inserts and cleans up on corrupt stream", async () => {
    const alice = await createTestAccount("did:plc:m3spilledpush00000000001", "spilled-push.test");
    installMockPlc([alice]);
    const { did: repoDid } = await createRepo(alice, { name: "spilled-push-repo" });
    const stub = env.REPO_DO.getByName(repoDid);

    const built = await buildSimpleCommitPack({
      files: { "spilled.txt": "spilled index blob content\n" },
      timestampSecs: 1_700_005_000,
      message: "real spilled head",
    });
    const realBlob = built.blobs["spilled.txt"]!;
    const packId = "spilled-pack-2500";
    await env.OBJECTS.put(`packs/${repoDid}/${packId}.pack`, built.pack);

    const kinds: PackLocationDto["kind"][] = ["commit", "tree", "blob", "tag"];
    const allObjects: PackLocationDto[] = [
      ...built.locationsForPack(packId),
      ...Array.from({ length: 2_497 }, (_, i) => ({
        oid: syntheticOid(0x10, i),
        kind: kinds[i % 4]!,
        pack_id: packId,
        pack_offset: 128 + i * 32,
        compressed_len: 20,
        uncompressed_len: 40,
        delta_base: i > 0 && i % 5 === 0 ? syntheticOid(0x10, i - 1) : null,
      })),
    ];
    const allCommits: CommitRowDto[] = [
      ...Array.from({ length: 99 }, (_, i) => ({
        oid: syntheticOid(0x20, i),
        tree_oid: built.tree.oidHex,
        parents:
          i === 0
            ? []
            : i === 50
              ? [syntheticOid(0x20, i - 1), syntheticOid(0x20, i - 2)]
              : [syntheticOid(0x20, i - 1)],
        author_time: i === 0 ? -3_600 : 1_700_000_000 + i * 10,
        committer_time: 1_700_000_000 + i * 10,
        author_line: `Author ${i} <author${i}@example.test>`,
        summary: i === 50 ? "merge commit 🦀\twith tabs" : `synthetic commit ${i}`,
      })),
      {
        oid: built.commit.oidHex,
        tree_oid: built.tree.oidHex,
        parents: [syntheticOid(0x20, 98)],
        author_time: 1_700_005_000,
        committer_time: 1_700_005_000,
        author_line: "Alice <alice@example.test>",
        summary: "real spilled head",
      },
    ];

    const indexKey = await putStagedNdjson(repoDid, packId, [
      ...allObjects.map(formatStagedObjectLine),
      ...allCommits.map(formatStagedCommitLine),
    ]);

    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: built.commit.oidHex } }],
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
      }),
    );
    expect(expectOk<RefSnapshotDto>(await stub.rpc("listRefs", "{}")).refs["refs/heads/main"]).toBe(
      built.commit.oidHex,
    );

    const sampleOids = [
      realBlob.oidHex,
      built.tree.oidHex,
      built.commit.oidHex,
      syntheticOid(0x10, 0),
      syntheticOid(0x10, 2_000),
      syntheticOid(0x10, 2_495),
      syntheticOid(0x10, 2_496),
    ];
    const lookedUp = expectOk<PackLocationDto[]>(
      await stub.rpc("lookupObjects", JSON.stringify({ oids: sampleOids, max_delta_depth: 0 })),
    );
    expect(lookedUp).toHaveLength(sampleOids.length);
    expect(lookedUp.find((o) => o.oid === syntheticOid(0x10, 2_495))?.delta_base).toBe(
      syntheticOid(0x10, 2_494),
    );

    const allCommitPage = expectOk<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: null, limit: 150 })),
    );
    expect(allCommitPage.commits).toHaveLength(100);
    expect(allCommitPage.commits.find((c) => c.oid === syntheticOid(0x20, 50))).toMatchObject({
      parents: [syntheticOid(0x20, 49), syntheticOid(0x20, 48)],
      summary: "merge commit 🦀\twith tabs",
    });

    const tipPage = expectOk<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: built.commit.oidHex, cursor: null, limit: 5 })),
    );
    expect(tipPage.commits.map((c) => c.oid)).toEqual([
      built.commit.oidHex,
      syntheticOid(0x20, 98),
      syntheticOid(0x20, 97),
      syntheticOid(0x20, 96),
      syntheticOid(0x20, 95),
    ]);
    expect(tipPage.next_cursor).toBe(syntheticOid(0x20, 95));

    const blobResp = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=spilled.txt`,
    );
    expect(blobResp.status).toBe(200);
    expect(await blobResp.text()).toBe("spilled index blob content\n");

    // Corrupt NDJSON after first 2,000-object flush rolls back cleanly
    const badPackId = "corrupt-after-flush-pack";
    const badIndexKey = await putStagedNdjson(repoDid, badPackId, [
      ...Array.from({ length: 2_005 }, (_, i) => JSON.stringify(["o", syntheticOid(0x30, i), 3, 12 + i, 10, 20, null])),
      JSON.stringify(["o", syntheticOid(0x30, 9_999), 9, 12, 10, 20, null]),
    ]);
    expect(
      expectErr(
        await rpcCommitPush(stub, {
          pack: {
            meta: { pack_id: badPackId, level: 0, byte_size: 1024, object_count: 2_006, state: "Active", created_at_secs: 1_700_005_100 },
            index: { kind: "staged", index_key: badIndexKey },
          },
        }),
      ).code,
    ).toBe("corrupt");
    expect(
      expectOk<PackLocationDto[]>(
        await stub.rpc("lookupObjects", JSON.stringify({ oids: [syntheticOid(0x30, 0), syntheticOid(0x30, 1_999)], max_delta_depth: 0 })),
      ),
    ).toEqual([]);
    expect(await readStagedCounts(stub)).toEqual({ objects: 0, commits: 0 });
  });

  it("commitPush with index_key hitting Ref CAS conflict (preflight and concurrent) preserves existing delta objects and cleans up staging tables", async () => {
    const alice = await createTestAccount("did:plc:m3spilledcas000000000001", "spilled-cas.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "spilled-cas-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    const basePackId = "cas-base-delta-pack";
    const existingDeltaOid = syntheticOid(0x40, 1);
    expectOk(
      await rpcCommitPush(stub, {
        pack: {
          meta: { pack_id: basePackId, level: 0, byte_size: 512, object_count: 1, state: "Active", created_at_secs: 1_700_005_900 },
          index: {
            kind: "inline",
            objects: [{ oid: existingDeltaOid, kind: "blob", pack_id: basePackId, pack_offset: 777, compressed_len: 16, uncompressed_len: 32, delta_base: seeded.baseBlob.oidHex }],
            commits: [],
          },
        },
      }),
    );

    // 1. Preflight CAS conflict fails fast without inserting staged objects
    const preflightPackId = "cas-preflight-pack";
    const preflightIndexKey = await putStagedNdjson(
      seeded.repoDid,
      preflightPackId,
      Array.from({ length: 50 }, (_, i) => JSON.stringify(["o", syntheticOid(0x41, i), 3, 12 + i, 10, 20, null])),
    );
    expect(
      expectErr(
        await rpcCommitPush(stub, {
          ref_updates: [{ name: "refs/heads/main", transition: { kind: "advance", old: "00".repeat(32), new: "11".repeat(32) } }],
          pack: {
            meta: { pack_id: preflightPackId, level: 0, byte_size: 256, object_count: 50, state: "Active", created_at_secs: 1_700_006_000 },
            index: { kind: "staged", index_key: preflightIndexKey },
          },
        }),
      ).code,
    ).toBe("cas_conflict");
    expect(
      expectOk<PackLocationDto[]>(
        await stub.rpc("lookupObjects", JSON.stringify({ oids: [syntheticOid(0x41, 0), syntheticOid(0x41, 49)], max_delta_depth: 0 })),
      ),
    ).toEqual([]);

    // 2. Concurrent Ref CAS conflict after flushing >2,000 staged objects preserves existingDeltaOid
    const racePackId = "cas-concurrent-pack";
    const raceLines = [
      JSON.stringify(["o", existingDeltaOid, 3, 999, 25, 32, null]),
      ...Array.from({ length: 2_100 }, (_, i) => JSON.stringify(["o", syntheticOid(0x42, i), 3, 12 + i, 10, 20, null])),
      ...Array.from({ length: 20 }, (_, i) =>
        JSON.stringify(["c", syntheticOid(0x43, i), seeded.baseTree.oidHex, [seeded.baseCommit.oidHex], 1_700_006_100 + i, 1_700_006_100 + i, `Race ${i} <r@e.test>`, `race ${i}`]),
      ),
    ];
    const raceChunk1Text = `${raceLines.slice(0, 2_050).join("\n")}\n`;
    const raceChunk2Text = `${raceLines.slice(2_050).join("\n")}\n`;
    const raceIndexKey = `staging/indexes/${seeded.repoDid}/${racePackId}.ndjson`;
    await env.OBJECTS.put(raceIndexKey, `${raceChunk1Text}${raceChunk2Text}`);

    const raceResult = await runInDurableObject(stub, async (_instance, state) => {
      const enc = new TextEncoder();
      const existingDeltaBlob = Uint8Array.fromHex(existingDeltaOid);
      let midStreamStagedObjects = -1;
      let midStreamLiveRaceObjects = -1;
      let midStreamExistingDeltaPackId: string | null = null;

      const racingBucket: Pick<R2Bucket, "get"> = {
        get: (async (key: string) => {
          const obj = await env.OBJECTS.get(key);
          if (!obj) return null;
          await obj.body.cancel();
          state.storage.sql.exec("UPDATE git_refs SET oid = ? WHERE name = ?", Uint8Array.fromHex("99".repeat(32)), "refs/heads/main");
          let step = 0;
          const chunkedBody = new ReadableStream<Uint8Array>({
            pull(controller) {
              if (step === 0) {
                step++;
                controller.enqueue(enc.encode(raceChunk1Text));
              } else if (step === 1) {
                step++;
                midStreamStagedObjects = state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_objects").one().cnt;
                midStreamLiveRaceObjects = state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_objects WHERE pack_id = ?", racePackId).one().cnt;
                midStreamExistingDeltaPackId = state.storage.sql.exec<{ pack_id: string }>("SELECT pack_id FROM git_objects WHERE oid = ?", existingDeltaBlob).toArray()[0]?.pack_id ?? null;
                controller.enqueue(enc.encode(raceChunk2Text));
              } else {
                controller.close();
              }
            },
          });
          return { body: chunkedBody } as unknown as R2ObjectBody;
        }) as R2Bucket["get"],
      };

      const racingRepo = new RepoDO(state, { ...env, OBJECTS: racingBucket as unknown as R2Bucket });
      const caughtCode = expectErr(
        await racingRepo.rpc(
          "commitPush",
          JSON.stringify({
            ref_updates: [{ name: "refs/heads/main", transition: { kind: "advance", old: seeded.baseCommit.oidHex, new: "22".repeat(32) } }],
            new_default_branch: null,
            pack: {
              meta: { pack_id: racePackId, level: 0, byte_size: 4096, object_count: 2_101, state: "Active", created_at_secs: 1_700_006_100 },
              index: { kind: "staged", index_key: raceIndexKey },
            },
            record_writes: [],
            at_commit: null,
            outbox: null,
          }),
        ),
      ).code;

      const deltaRow = state.storage.sql
        .exec<{ pack_id: string; pack_offset: number; delta_base: ArrayBuffer | null }>(
          "SELECT pack_id, pack_offset, delta_base FROM git_objects WHERE oid = ?",
          existingDeltaBlob,
        )
        .one();

      return {
        caughtCode,
        midStreamStagedObjects,
        midStreamLiveRaceObjects,
        midStreamExistingDeltaPackId,
        remainingObjects: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_objects WHERE pack_id = ?", racePackId).one().cnt,
        remainingPacks: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_packs WHERE pack_id = ?", racePackId).one().cnt,
        remainingRaceCommits: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_commits WHERE oid = ?", Uint8Array.fromHex(syntheticOid(0x43, 0))).one().cnt,
        existingDelta: {
          pack_id: deltaRow.pack_id,
          pack_offset: deltaRow.pack_offset,
          delta_base: deltaRow.delta_base !== null ? new Uint8Array(deltaRow.delta_base).toHex() : null,
        },
        stagedObjects: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_objects").one().cnt,
        stagedCommits: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM _staged_git_commits").one().cnt,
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
      existingDelta: { pack_id: basePackId, pack_offset: 777, delta_base: seeded.baseBlob.oidHex },
      stagedObjects: 0,
      stagedCommits: 0,
    });
  });

  it("applyCompaction with R2-spilled index_key updates git_objects, retires old packs, ignores commit rows, and rolls back on error", async () => {
    const alice = await createTestAccount("did:plc:m3spilledcmpct0000000001", "spilled-cmpct.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "spilled-compact-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    const extraPackId = "l0-extra-for-compact";
    const orphan2Oid = syntheticOid(0x55, 99_999);
    const extraIndexKey = await putStagedNdjson(seeded.repoDid, extraPackId, [
      ...Array.from({ length: 2_050 }, (_, i) => JSON.stringify(["o", syntheticOid(0x51, i), 3, 12 + i * 20, 12, 24, null])),
      JSON.stringify(["o", orphan2Oid, 3, 99_000, 12, 24, null]),
    ]);
    expectOk(
      await rpcCommitPush(stub, {
        pack: {
          meta: { pack_id: extraPackId, level: 0, byte_size: 8192, object_count: 2_051, state: "Active", created_at_secs: 1_700_007_000 },
          index: { kind: "staged", index_key: extraIndexKey },
        },
      }),
    );

    const retirePackIds = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}")).map((p) => p.pack_id);
    const compacted = await buildSimpleCommitPack({
      files: { "base.txt": "base inline content\n" },
      message: "base inline push",
    });
    const l1PackId = "l1-spilled-compacted";
    await env.OBJECTS.put(`packs/${seeded.repoDid}/${l1PackId}.pack`, compacted.pack);
    const l1RealObjs = compacted.locationsForPack(l1PackId);

    const ignoredCommitOid = syntheticOid(0x59, 1);
    const compactIndexKey = await putStagedNdjson(seeded.repoDid, l1PackId, [
      ...l1RealObjs.map(formatStagedObjectLine),
      ...Array.from({ length: 2_050 }, (_, i) => JSON.stringify(["o", syntheticOid(0x51, i), 3, 500 + i * 16, 10, 20, null])),
      JSON.stringify(["c", ignoredCommitOid, seeded.baseTree.oidHex, [], 1_700_007_100, 1_700_007_100, "Ignored <i@e.test>", "ignored"]),
    ]);

    const retiringAt = Math.floor(Date.now() / 1000) + 1_800;
    expectOk(
      await stub.rpc(
        "applyCompaction",
        JSON.stringify({
          new_pack: { pack_id: l1PackId, level: 1, byte_size: compacted.pack.byteLength, object_count: 2_053, state: "Active", created_at_secs: 1_700_007_200 },
          objects: { kind: "staged", index_key: compactIndexKey },
          retire_pack_ids: retirePackIds,
          retiring_at: retiringAt,
        }),
      ),
    );

    const packsAfter = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect(packsAfter.filter((p) => p.state === "Active").map((p) => p.pack_id)).toEqual([l1PackId]);
    expect(
      packsAfter.filter((p) => typeof p.state === "object" && "Retiring" in p.state).map((p) => p.pack_id).sort(),
    ).toEqual([...retirePackIds].sort());

    const lookupAfter = expectOk<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [seeded.baseBlob.oidHex, syntheticOid(0x51, 0), syntheticOid(0x51, 2_049), seeded.orphanBlob.oidHex, orphan2Oid], max_delta_depth: 0 }),
      ),
    );
    expect(lookupAfter.map((o) => o.oid).sort()).toEqual(
      [seeded.baseBlob.oidHex, syntheticOid(0x51, 0), syntheticOid(0x51, 2_049)].sort(),
    );
    expect(lookupAfter.every((loc) => loc.pack_id === l1PackId)).toBe(true);
    expect(
      expectOk<CommitGraphPageDto>(await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: null, limit: 20 }))).commits.map((c) => c.oid),
    ).not.toContain(ignoredCommitOid);

    const readCompacted = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(seeded.repoDid)}&ref=main&path=base.txt`,
    );
    expect(readCompacted.status).toBe(200);
    expect(await readCompacted.text()).toBe("base inline content\n");

    // Missing index_key and mid-stream corrupt NDJSON both roll back cleanly
    expect(
      expectErr(
        await stub.rpc(
          "applyCompaction",
          JSON.stringify({
            new_pack: { pack_id: "l1-missing", level: 1, byte_size: 100, object_count: 1, state: "Active", created_at_secs: 1_700_007_300 },
            objects: { kind: "staged", index_key: `staging/indexes/${seeded.repoDid}/missing.ndjson` },
            retire_pack_ids: [],
            retiring_at: retiringAt,
          }),
        ),
      ).code,
    ).toBe("not_found");

    const corruptPackId = "l1-corrupt-midstream-pack";
    const corruptIndexKey = await putStagedNdjson(seeded.repoDid, corruptPackId, [
      ...l1RealObjs.map((o) => formatStagedObjectLine({ ...o, pack_offset: o.pack_offset + 64 })),
      ...Array.from({ length: 2_010 }, (_, i) => JSON.stringify(["o", syntheticOid(0x51, i), 3, 9_000 + i * 16, 10, 20, null])),
      JSON.stringify(["o", syntheticOid(0x51, 2_010), 99, 12, 10, 20, null]),
    ]);
    expect(
      expectErr(
        await stub.rpc(
          "applyCompaction",
          JSON.stringify({
            new_pack: { pack_id: corruptPackId, level: 1, byte_size: compacted.pack.byteLength, object_count: 2_014, state: "Active", created_at_secs: 1_700_007_400 },
            objects: { kind: "staged", index_key: corruptIndexKey },
            retire_pack_ids: [l1PackId],
            retiring_at: retiringAt + 60,
          }),
        ),
      ).code,
    ).toBe("corrupt");

    expect(
      expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}")).filter((p) => p.state === "Active").map((p) => p.pack_id),
    ).toEqual([l1PackId]);
    expect(await readStagedCounts(stub)).toEqual({ objects: 0, commits: 0 });
    expect(
      await runInDurableObject(stub, (_i, state) => ({
        total: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_objects").one().cnt,
        l1: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_objects WHERE pack_id = ?", l1PackId).one().cnt,
      })),
    ).toEqual({ total: 2_053, l1: 2_053 });
  });

  it("stageGitSnapshot preserves Retiring packs + delta_base, paginates >2,000 objects, and validates include_commits", async () => {
    const alice = await createTestAccount("did:plc:m3stagesnap0000000000001", "stage-snap.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "stage-snap-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    const deltaOid = "dd".repeat(32);
    const retiringAt = Math.floor(Date.now() / 1000) + 3600;
    expectOk(
      await rpcCommitPush(stub, {
        pack: {
          meta: { pack_id: "p-retiring-snap", level: 0, byte_size: 64, object_count: 1, state: { Retiring: { retiring_at_secs: retiringAt } }, created_at_secs: 1_700_000_050 },
          index: {
            kind: "inline",
            objects: [{ oid: deltaOid, kind: "blob", pack_id: "p-retiring-snap", pack_offset: 12, compressed_len: 16, uncompressed_len: 32, delta_base: seeded.baseBlob.oidHex }],
            commits: [],
          },
        },
      }),
    );

    const packId = "snap-bulk-pack";
    const indexKey = await putStagedNdjson(seeded.repoDid, packId, [
      ...Array.from({ length: 2_250 }, (_, i) => JSON.stringify(["o", syntheticOid(0x61, i), 3, 12 + i * 8, 6, 12, null])),
      ...Array.from({ length: 25 }, (_, i) =>
        JSON.stringify([
          "c",
          syntheticOid(0x62, i),
          seeded.baseTree.oidHex,
          i === 0 ? [seeded.baseCommit.oidHex] : [syntheticOid(0x62, i - 1)],
          1_700_008_000 + i,
          1_700_008_000 + i,
          `Snap ${i} <s@e.test>`,
          `snapshot commit ${i}`,
        ]),
      ),
    ]);
    expectOk(
      await rpcCommitPush(stub, {
        pack: {
          meta: { pack_id: packId, level: 0, byte_size: 4096, object_count: 2_250, state: "Active", created_at_secs: 1_700_008_100 },
          index: { kind: "staged", index_key: indexKey },
        },
      }),
    );

    const snapshotKey = `staging/snapshots/${seeded.repoDid}/direct-2250.ndjson.gz`;
    expectOk(await stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: snapshotKey })));
    const { snapshot: stagedSnap, rawLines } = await decodeStagedSnapshotGz((await env.OBJECTS.get(snapshotKey))!);

    const refsRpc = expectOk<RefSnapshotDto>(await stub.rpc("listRefs", "{}"));
    const packsRpc = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    const commitsRpc = expectOk<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: null, limit: 100 })),
    );

    expect(rawLines).toHaveLength(1 + 2_255 + 26);
    expect(rawLines[0]).toEqual(["h", "sha256", "main", refsRpc.refs, packsRpc]);
    expect(stagedSnap.packs.find((p) => p.pack_id === "p-retiring-snap")?.state).toEqual({
      Retiring: { retiring_at_secs: retiringAt },
    });
    expect(stagedSnap.objects.find((o) => o.oid === deltaOid)?.delta_base).toBe(seeded.baseBlob.oidHex);
    expect(stagedSnap.objects).toHaveLength(2_255);
    const sortByOid = <T extends { oid: string }>(arr: readonly T[]): T[] =>
      [...arr].sort((a, b) => (a.oid < b.oid ? -1 : a.oid > b.oid ? 1 : 0));
    expect(sortByOid(stagedSnap.commits)).toEqual(sortByOid(commitsRpc.commits));
    await env.OBJECTS.delete(snapshotKey);

    // include_commits=false/true & non-boolean validation
    const noCommitsKey = `staging/snapshots/${seeded.repoDid}/no-commits.ndjson.gz`;
    expectOk(await stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: noCommitsKey, include_commits: false })));
    const { snapshot: noCommitsSnap, rawLines: noCommitsLines } = await decodeStagedSnapshotGz((await env.OBJECTS.get(noCommitsKey))!);
    expect(noCommitsLines.filter((r) => r[0] === "c")).toHaveLength(0);
    expect(noCommitsSnap.objects).toHaveLength(2_255);
    await env.OBJECTS.delete(noCommitsKey);

    const withCommitsKey = `staging/snapshots/${seeded.repoDid}/with-commits.ndjson.gz`;
    expectOk(await stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: withCommitsKey, include_commits: true })));
    expect((await decodeStagedSnapshotGz((await env.OBJECTS.get(withCommitsKey))!)).snapshot.commits).toHaveLength(26);
    await env.OBJECTS.delete(withCommitsKey);

    for (const invalidValue of ["false", 0, null, {}]) {
      expect(
        expectErr(await stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: noCommitsKey, include_commits: invalidValue }))).code,
      ).toBe("invalid_input");
    }
  });

  it("stageGitSnapshot retries cleanly on concurrent gitWriteGen bump and fails with cas_conflict when mutated repeatedly", async () => {
    const alice = await createTestAccount("did:plc:m3snapgen000000000000001", "snap-gen.test");
    installMockPlc([alice]);
    const seeded = await seedRepoWithBasePack(alice, "snap-gen-repo");
    const stub = env.REPO_DO.getByName(seeded.repoDid);

    // 1. Concurrent RepoDO.rpc("stageGitSnapshot") + RepoDO.rpc("commitPush") never writes a torn snapshot
    const concurrentRefOid = syntheticOid(0x71, 1);
    const concurrentBlobOid = syntheticOid(0x72, 1);
    const concurrentSnapKey = `staging/snapshots/${seeded.repoDid}/concurrent-rpc.ndjson.gz`;
    const [stageRaw, pushRaw] = await Promise.all([
      stub.rpc("stageGitSnapshot", JSON.stringify({ snapshot_key: concurrentSnapKey })),
      rpcCommitPush(stub, {
        ref_updates: [{ name: "refs/heads/concurrent-branch", transition: { kind: "create", new: concurrentRefOid } }],
        pack: {
          meta: { pack_id: "concurrent-pack", level: 0, byte_size: 64, object_count: 1, state: "Active", created_at_secs: 1_700_009_000 },
          index: {
            kind: "inline",
            objects: [{ oid: concurrentBlobOid, kind: "blob", pack_id: "concurrent-pack", pack_offset: 12, compressed_len: 16, uncompressed_len: 32, delta_base: null }],
            commits: [],
          },
        },
      }),
    ]);
    expectOk(stageRaw);
    expectOk(pushRaw);
    const { snapshot: concurrentSnap } = await decodeStagedSnapshotGz((await env.OBJECTS.get(concurrentSnapKey))!);
    expect(concurrentSnap.refs["refs/heads/concurrent-branch"] === concurrentRefOid).toBe(
      concurrentSnap.objects.some((o) => o.oid === concurrentBlobOid),
    );
    await env.OBJECTS.delete(concurrentSnapKey);

    // 2. Deterministic single mid-snapshot gitWriteGen bump aborts attempt 1 and succeeds on attempt 2 with updated state
    const retrySnapKey = `staging/snapshots/${seeded.repoDid}/retry-ok.ndjson.gz`;
    const retryBranchOid = syntheticOid(0x73, 1);
    await runInDurableObject(stub, async (_instance, state) => {
      let gen = 0;
      let reads = 0;
      await stageGitSnapshot(createSqlHost(state.storage), env.OBJECTS, retrySnapKey, true, () => {
        reads++;
        if (reads === 3 && gen === 0) {
          state.storage.sql.exec(
            "INSERT INTO git_refs (name, oid, updated_at) VALUES (?, ?, 1700009100)",
            "refs/heads/retry-seen",
            Uint8Array.fromHex(retryBranchOid),
          );
          gen = 1;
        }
        return gen;
      });
    });
    expect((await decodeStagedSnapshotGz((await env.OBJECTS.get(retrySnapKey))!)).snapshot.refs["refs/heads/retry-seen"]).toBe(
      retryBranchOid,
    );
    await env.OBJECTS.delete(retrySnapKey);

    // 3. Repeated mutation across both attempts fails with cas_conflict and publishes zero snapshot to R2
    const conflictSnapKey = `staging/snapshots/${seeded.repoDid}/conflict.ndjson.gz`;
    const conflictCode = await runInDurableObject(stub, async (_instance, state) => {
      let gen = 0;
      let reads = 0;
      try {
        await stageGitSnapshot(createSqlHost(state.storage), env.OBJECTS, conflictSnapKey, true, () => {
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
    expect(await env.OBJECTS.head(conflictSnapKey)).toBeNull();
  });

  it("ComputeContainer.ensureReady re-probes /xrpc/_health after cold-start timeout even when container.running === true", async () => {
    vi.spyOn(scheduler, "wait").mockResolvedValue(undefined);
    let startCount = 0;
    let healthChecks = 0;
    let workloadCalls = 0;
    let running = false;
    let healthy = false;

    const fakeContainer = {
      get running() {
        return running;
      },
      getTcpPort() {
        return {
          async fetch(input: RequestInfo | URL) {
            const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
            if (url.endsWith("/xrpc/_health")) {
              healthChecks += 1;
              return new Response(healthy ? "ok" : "starting", { status: healthy ? 200 : 503 });
            }
            workloadCalls += 1;
            return new Response("workload-ok", { status: 200 });
          },
        } as unknown as Fetcher;
      },
      start() {
        startCount += 1;
        running = true;
      },
      async setInactivityTimeout() {},
    } as unknown as Container;

    const computeDo = Object.defineProperties(Object.create(ComputeContainer.prototype), {
      ctx: { value: { container: fakeContainer } },
      env: { value: presignEnv(env, { PRUSIK_COMPUTE_SECRET: OFFLOAD_SECRET }) },
      readyPromise: { value: null, writable: true },
      isReady: { value: false, writable: true },
    }) as ComputeContainer;

    const req1 = await computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }));
    expect(req1.status).toBe(503);
    expect({ startCount, running, healthChecks, workloadCalls }).toEqual({
      startCount: 1,
      running: true,
      healthChecks: 40,
      workloadCalls: 0,
    });

    healthy = true;
    const req2 = await computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }));
    expect(req2.status).toBe(200);
    expect(await req2.text()).toBe("workload-ok");
    expect({ startCount, healthChecks, workloadCalls }).toEqual({
      startCount: 1,
      healthChecks: 41,
      workloadCalls: 1,
    });

    const req3 = await computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }));
    expect(req3.status).toBe(200);
    expect({ healthChecks, workloadCalls }).toEqual({ healthChecks: 41, workloadCalls: 2 });
  });

  it("streams clean single-pack clones directly from R2 (v2 plain/sideband-all + v1 64k/995B) with 0 compute fetches or snapshots, and falls back on incremental have or dirty push", async () => {
    const enc = new TextEncoder();
    const alice = await createTestAccount("did:plc:m3passthrough00000000001", "passthrough.test");
    const uploadPackComputeCalls: { snapshotKey: string; snapshotExisted: boolean; body: Uint8Array }[] = [];
    const fakeOffloadReply = concatBytes(
      pktLine("packfile\n"),
      pktLine(new Uint8Array([1, 0x50, 0x41, 0x43, 0x4b])),
      PKT_FLUSH,
    );

    installMockPlc([alice], {
      interceptors: [
        async (url, init) => {
          if (url.origin !== "https://compute.example.test" || url.pathname !== "/_internal/compute/upload-pack") {
            return null;
          }
          const snapKey = new Headers(init?.headers).get("X-Prusik-Snapshot-Key")!;
          const snapshotExisted = (await env.OBJECTS.head(snapKey)) !== null;
          const rawBody =
            init?.body instanceof Uint8Array
              ? init.body
              : new Uint8Array(await new Response(init?.body).arrayBuffer());
          uploadPackComputeCalls.push({ snapshotKey: snapKey, snapshotExisted, body: rawBody });
          return new Response(fakeOffloadReply, {
            status: 200,
            headers: { "Content-Type": "application/x-git-upload-pack-result", "Cache-Control": "no-store" },
          });
        },
      ],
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
    const tickOutcome = await runRepoMaintenanceTick(
      repoDid,
      buildKnotConfigJson(env),
      env.PRUSIK_SIGNING_KEY_HEX!,
      createHostBridge(env),
    );
    expect(tickOutcome.compaction_ran).toBe(true);

    const activeCleanPacks = expectOk<PackMetaDto[]>(await stub.rpc("listPackHeaders", "{}")).filter((p) => p.state === "Active");
    expect(activeCleanPacks).toHaveLength(1);
    expect(activeCleanPacks[0]!.clean).toBe(true);
    expect(activeCleanPacks[0]!.byte_size).toBeGreaterThan(65_515);

    const rawCleanPack = new Uint8Array(
      await (await env.OBJECTS.get(`packs/${repoDid}/${activeCleanPacks[0]!.pack_id}.pack`))!.arrayBuffer(),
    );
    expect(readPackHeader(rawCleanPack)).toEqual({ magic: "PACK", version: 2, count: 4 });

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
                  if (method === "stageGitSnapshot") stageSnapshotRpcCount++;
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

    for (const tc of [
      { label: "v2 plain", headers: { "Git-Protocol": "version=2" } as Record<string, string>, body: buildV2FetchBody({ wants: [initial.commit.oidHex], ofsDelta: true, sidebandAll: false }), prefix: enc.encode("000dpackfile\n"), maxChunk: 65_515, minChunks: 2 },
      { label: "v2 sideband-all", headers: { "Git-Protocol": "version=2" } as Record<string, string>, body: buildV2FetchBody({ wants: [initial.commit.oidHex], ofsDelta: true, sidebandAll: true }), prefix: enc.encode("000e\x01packfile\n"), maxChunk: 65_515, minChunks: 2 },
      { label: "v1 64k", headers: {} as Record<string, string>, body: buildV1UploadPackBody({ wants: [initial.commit.oidHex], caps: "ofs-delta side-band-64k" }), prefix: enc.encode("0008NAK\n"), maxChunk: 65_515, minChunks: 2 },
      { label: "v1 995B", headers: {} as Record<string, string>, body: buildV1UploadPackBody({ wants: [initial.commit.oidHex], caps: "ofs-delta side-band" }), prefix: enc.encode("0008NAK\n"), maxChunk: 995, minChunks: Math.ceil(rawCleanPack.byteLength / 995) },
    ]) {
      const resp = await postUploadPack(repoDid, tc.body, trackedOffloadEnv, tc.headers);
      expect(resp.status, tc.label).toBe(200);
      expect(resp.headers.get("Cache-Control"), tc.label).toBe("no-store");
      const parsed = parseSidebandPackResponse(new Uint8Array(await resp.arrayBuffer()), tc.prefix, tc.maxChunk);
      expect(parsed.chunkSizes.length, tc.label).toBeGreaterThanOrEqual(tc.minChunks);
      expect(parsed.packBytes, tc.label).toEqual(rawCleanPack);
    }

    expect(uploadPackComputeCalls).toHaveLength(0);
    expect(stageSnapshotRpcCount).toBe(0);

    // Fallback 1: incremental `have` bypasses passthrough
    const haveBody = buildV2FetchBody({ wants: [initial.commit.oidHex], haves: [initial.commit.oidHex], ofsDelta: true });
    const haveOffloadResp = await postUploadPack(repoDid, haveBody, trackedOffloadEnv);
    expect(haveOffloadResp.status).toBe(200);
    expect(new Uint8Array(await haveOffloadResp.arrayBuffer())).toEqual(fakeOffloadReply);
    expect(uploadPackComputeCalls).toHaveLength(1);
    expect(uploadPackComputeCalls[0]?.snapshotExisted).toBe(true);
    expect(stageSnapshotRpcCount).toBe(1);
    expect(await env.OBJECTS.head(uploadPackComputeCalls[0]!.snapshotKey)).toBeNull();

    const haveLocalResp = await postUploadPack(repoDid, haveBody, env);
    expect(readPackHeader(extractPackFromV2Fetch(new Uint8Array(await haveLocalResp.arrayBuffer())))).toEqual({
      magic: "PACK",
      version: 2,
      count: 0,
    });

    // Fallback 2: a second push marks packs dirty (`clean = false`), disabling passthrough
    const second = await pushSimpleCommit(alice, repoDid, {
      files: { "README.md": "# Updated after compaction\n" },
      reusedTreeEntries: [{ mode: "100644", name: "payload.bin", oidBytes: initial.blobs["payload.bin"]!.oidBytes }],
      oldOid: initial.commit.oidHex,
      parentsHex: [initial.commit.oidHex],
      timestampSecs: 1_700_010_100,
      message: "second push marks pack dirty",
      env,
    });

    const activeDirty = expectOk<PackMetaDto[]>(await stub.rpc("listPackHeaders", "{}")).filter((p) => p.state === "Active");
    expect(activeDirty).toHaveLength(2);
    expect(activeDirty.every((p) => p.clean === false)).toBe(true);

    const dirtyCloneBody = buildV2FetchBody({ wants: [second.commit.oidHex], ofsDelta: true });
    const dirtyOffloadResp = await postUploadPack(repoDid, dirtyCloneBody, trackedOffloadEnv);
    expect(dirtyOffloadResp.status).toBe(200);
    expect(new Uint8Array(await dirtyOffloadResp.arrayBuffer())).toEqual(fakeOffloadReply);
    expect(uploadPackComputeCalls).toHaveLength(2);
    expect(uploadPackComputeCalls[1]?.snapshotExisted).toBe(true);
    expect(stageSnapshotRpcCount).toBe(2);
    expect(await env.OBJECTS.head(uploadPackComputeCalls[1]!.snapshotKey)).toBeNull();

    const dirtyLocalResp = await postUploadPack(repoDid, dirtyCloneBody, env);
    expect(readPackHeader(extractPackFromV2Fetch(new Uint8Array(await dirtyLocalResp.arrayBuffer())))).toEqual({
      magic: "PACK",
      version: 2,
      count: 7,
    });
  });
});
