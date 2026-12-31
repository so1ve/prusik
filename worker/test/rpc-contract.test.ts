import { runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import firehoseInitSql from "../../sql/firehose/0001_init.sql?raw";
import registryInitSql from "../../sql/registry/0001_init.sql?raw";
import repoInitSql from "../../sql/repo/0001_init.sql?raw";
import {
  buildKnotConfigJson,
  resolveComputePoolSize,
  resolveHttpRequestTimeoutSecs,
  resolveMaxBodyBytes,
} from "../src/config.js";
import { ComputeContainer, buildContainerEnv } from "../src/do/compute-container.js";
import { createSqlHost } from "../src/do/sql-host.js";
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  MAX_WORKER_RESPONSE_BYTES,
  resolveMaxResponseBytes,
} from "../src/lib/ssrf.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import {
  classifyHttpRoute,
  doMigrateFirehose,
  doMigrateRegistry,
  doMigrateRepo,
} from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  createRepo,
  createTestAccount,
  expectErr,
  expectOk,
  fetchWithEnv,
  installMockPlc,
  rpcCommitPush,
  sampleHostedRepo,
  syntheticOid,
  testRecordCid,
  testTid,
  type CommitGraphPageDto,
  type HostedRepoDto,
  type PackLocationDto,
  type StoredRecordDto,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();

function contractRepo(did: string): HostedRepoDto {
  return sampleHostedRepo(did, {
    owner: "did:plc:contractowner00000000001",
    rkey: "contract-repo",
    name: "contract-repo",
    description: "contract test repo",
  });
}

function resetToV1Schema(sql: SqlStorage, initSql: string): void {
  const tables = sql
    .exec<{ name: string }>(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
    )
    .toArray();
  for (const { name } of tables) {
    sql.exec(`DROP TABLE "${name.replace(/"/g, '""')}"`);
  }
  sql.exec(
    "CREATE TABLE IF NOT EXISTS _schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
  );
  sql.exec(initSql);
  sql.exec("INSERT INTO _schema_migrations (version, applied_at) VALUES (1, 1700000000)");
}

describe("Rust<->TS RPC Contract, Schema Migrations, Config & Boundaries", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("handles >100-item json_each batches on live DO SQLite and preserves _schema_migrations on deleteRepo", async () => {
    const repoDid = "did:plc:batchcontractrepo00000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expectOk(await stub.rpc("createRepo", JSON.stringify(contractRepo(repoDid))));

    // 150 SHA-256 objects (> Cloudflare DO SQLite's 100 bind-parameter cap)
    const objects = Array.from({ length: 150 }, (_, idx) => ({
      oid: syntheticOid(0x10, idx),
      kind: "blob" as const,
      pack_id: "pack-batch",
      pack_offset: 12 + idx * 16,
      compressed_len: 16,
      uncompressed_len: 12,
      delta_base: null,
    }));
    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [
          { name: "refs/heads/main", transition: { kind: "create", new: objects[0]!.oid } },
        ],
        pack: {
          meta: {
            pack_id: "pack-batch",
            level: 0,
            byte_size: 4096,
            object_count: 150,
            state: "Active",
            created_at_secs: 1_700_000_100,
          },
          index: { kind: "inline", objects, commits: [] },
        },
      }),
    );

    const lookedUp = expectOk<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [...objects.map((o) => o.oid), syntheticOid(0x99, 1)], max_delta_depth: 0 }),
      ),
    );
    expect(lookedUp).toHaveLength(150);

    // 110 LFS OIDs deleted in one json_each batch (> 100 bind-parameter cap)
    const lfsOids = Array.from({ length: 111 }, (_, idx) => syntheticOid(0x20, idx));
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.transactionSync(() => {
        for (let i = 0; i < lfsOids.length; i++) {
          state.storage.sql.exec(
            "INSERT INTO lfs_objects (oid, size, created_at) VALUES (?, ?, 1700000000)",
            lfsOids[i]!,
            100 + i,
          );
        }
      });
    });
    expect(
      expectOk<number>(
        await stub.rpc("deleteLfsObjects", JSON.stringify({ oids: lfsOids.slice(0, 110) })),
      ),
    ).toBe(110);
    expect(
      expectOk<Record<string, number>>(
        await stub.rpc("lookupLfsObjects", JSON.stringify({ oids: [lfsOids[0]!, lfsOids[110]!] })),
      ),
    ).toEqual({ [lfsOids[110]!]: 210 });

    // deleteRepo clears user tables while keeping _schema_migrations intact
    const migrationsBefore = await runInDurableObject(stub, (_instance, state) =>
      state.storage.sql
        .exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC")
        .toArray(),
    );
    expectOk(await stub.rpc("deleteRepo", "{}"));
    const postDelete = await runInDurableObject(stub, (_instance, state) => ({
      refs: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_refs").one().cnt,
      lfs: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM lfs_objects").one().cnt,
      migrations: state.storage.sql
        .exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC")
        .toArray(),
    }));
    expect(postDelete).toEqual({ refs: 0, lfs: 0, migrations: migrationsBefore });
  });

  it("exercises live RegistryDO SQLite uniqueness, deleted tombstones, and JTI replay protection", async () => {
    const reg = env.REGISTRY_DO.getByName("registry-smoke-test");
    const r1 = sampleHostedRepo("did:plc:reg00000000000000000000001");
    expectOk(await reg.registryRpc("registerRepo", JSON.stringify(r1)));

    const dup = sampleHostedRepo("did:plc:reg00000000000000000000002");
    expect(expectErr(await reg.registryRpc("registerRepo", JSON.stringify(dup))).code).toBe(
      "already_exists",
    );

    const byName = expectOk<HostedRepoDto | null>(
      await reg.registryRpc(
        "getRepoByName",
        JSON.stringify({ owner: r1.owner, name_or_rkey: "PRUSIK" }),
      ),
    );
    expect(byName?.did).toBe(r1.did);

    expectOk(await reg.registryRpc("deleteRepo", JSON.stringify({ did: r1.did })));
    expect(expectOk<boolean>(await reg.registryRpc("isDeleted", JSON.stringify({ did: r1.did })))).toBe(
      true,
    );
    expect(expectErr(await reg.registryRpc("registerRepo", JSON.stringify(r1))).code).toBe(
      "already_exists",
    );

    const farFuture = Date.now() * 1000 + 60_000_000;
    const jtiPayload = JSON.stringify({ issuer: r1.owner, jti: "jti-reg-smoke", expires_micros: farFuture });
    expect(expectOk<boolean>(await reg.registryRpc("admitKnotJti", jtiPayload))).toBe(true);
    expect(expectOk<boolean>(await reg.registryRpc("admitKnotJti", jtiPayload))).toBe(false);
  });

  it("upgrades live v1 SQLite Durable Objects in place without data loss (RepoDO, RegistryDO, FirehoseDO)", async () => {
    // 1. RepoDO live v1 -> latest upgrade
    const repoDid = "did:plc:migraterepov1v2000000001";
    const repoStub = env.REPO_DO.getByName(repoDid);
    const v1Cid = testRecordCid(101);
    await runInDurableObject(repoStub, (_instance, state) => {
      const sql = state.storage.sql;
      resetToV1Schema(sql, repoInitSql);
      sql.exec(
        "INSERT INTO repo_meta (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (1, ?, 'did:plc:v1owner', 'v1', 'v1', 'sha256', 'public', 'anyone', 'main', 'from v1', 1700000000)",
        repoDid,
      );
      sql.exec(
        "INSERT INTO at_records (collection, rkey, cid, body) VALUES ('org.tangled.track.ticket', 't1', ?, ?)",
        v1Cid,
        new Uint8Array([0x01, 0x02]),
      );

      const host = createSqlHost(state.storage);
      doMigrateRepo(host, 1_700_000_001);
      doMigrateRepo(host, 1_700_000_002);
      expect(
        sql
          .exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC")
          .toArray(),
      ).toEqual([
        { version: 1 },
        { version: 2 },
        { version: 3 },
        { version: 4 },
        { version: 5 },
        { version: 6 },
      ]);
    });
    expect(expectOk(await repoStub.rpc("getMaintenanceState", "{}"))).toEqual({
      compaction_retry_count: 0,
      retired_packs_retry_count: 0,
    });

    const existingRec = expectOk<StoredRecordDto | null>(
      await repoStub.rpc(
        "getRecord",
        JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "t1" }),
      ),
    );
    expect(existingRec?.cid).toBe(v1Cid);

    const headCid = testRecordCid(102);
    const v2Cid = testRecordCid(103);
    expectOk(
      await repoStub.rpc(
        "commitRecords",
        JSON.stringify({
          writes: [
            {
              collection: "org.tangled.track.ticket",
              rkey: "t1",
              swap: { kind: "matches", cid: v1Cid },
              write: { kind: "put", cid: v2Cid, body_b64: TEXT_ENCODER.encode("v2").toBase64() },
              social: null,
              version: {
                change_id: "c".repeat(40),
                editor: "did:plc:v1owner",
                created_at: "2026-12-30T10:00:00Z",
              },
            },
          ],
          at_commit: {
            head: { cid: headCid, rev: testTid(20), data_cid: headCid },
            commit_bytes_b64: new Uint8Array([0xa0]).toBase64(),
          },
          outbox: null,
        }),
      ),
    );
    expect(
      expectOk<{ total: number; versions: { cid?: string }[] }>(
        await repoStub.rpc(
          "listRecordVersions",
          JSON.stringify({
            collection: "org.tangled.track.ticket",
            rkey: "t1",
            limit: 10,
            offset: 0,
            newest_first: true,
          }),
        ),
      ),
    ).toMatchObject({ total: 1, versions: [{ cid: v2Cid }] });

    // 2. RegistryDO live v1 -> v2 upgrade
    const regStub = env.REGISTRY_DO.getByName("migration-v1-v2-registry");
    const seededRepoDid = "did:plc:v1regrepo000000000000001";
    await runInDurableObject(regStub, (_instance, state) => {
      const sql = state.storage.sql;
      resetToV1Schema(sql, registryInitSql);
      sql.exec(
        "INSERT INTO repos (did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (?, 'did:plc:v1owner', 'r1', 'r1', 'sha256', 'public', 'anyone', 'main', NULL, 1700000000)",
        seededRepoDid,
      );

      const host = createSqlHost(state.storage);
      doMigrateRegistry(host, 1_700_000_001);
      doMigrateRegistry(host, 1_700_000_002);
      expect(
        sql
          .exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC")
          .toArray(),
      ).toEqual([{ version: 1 }, { version: 2 }]);
    });

    expect(
      expectOk<{ did: string } | null>(
        await regStub.registryRpc("getRepo", JSON.stringify({ did: seededRepoDid })),
      )?.did,
    ).toBe(seededRepoDid);
    expect(
      expectOk<number>(
        await regStub.registryRpc(
          "currentLeaseVersion",
          JSON.stringify({ min_floor: 0, initial_floor: 50 }),
        ),
      ),
    ).toBe(50);

    // 3. FirehoseDO live v1 -> v2 upgrade backfills firehose_meta.total_bytes
    const firehoseStub = env.FIREHOSE_DO.getByName("migration-v1-v2-firehose");
    await runInDurableObject(firehoseStub, (_instance, state) => {
      const sql = state.storage.sql;
      resetToV1Schema(sql, firehoseInitSql);
      sql.exec(
        "INSERT INTO firehose_frames (seq, repo_did, rev, bytes, created_at) VALUES (1, 'did:plc:fhv1', 'rev-1', ?, 1700000000)",
        new Uint8Array(120).fill(0x41),
      );
      sql.exec("INSERT INTO firehose_meta (id, latest_seq) VALUES (1, 1)");

      const host = createSqlHost(state.storage);
      doMigrateFirehose(host, 1_700_000_001);
      doMigrateFirehose(host, 1_700_000_002);
      expect(
        sql
          .exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC")
          .toArray(),
      ).toEqual([{ version: 1 }, { version: 2 }]);
      expect(
        sql
          .exec<{ latest_seq: number; total_bytes: number }>(
            "SELECT latest_seq, total_bytes FROM firehose_meta WHERE id = 1",
          )
          .one(),
      ).toEqual({ latest_seq: 1, total_bytes: 120 });
    });
  });

  it("enforces fail-fast config parsing, minimal 8-var ComputeContainer env, and single-flight cold-start readiness", async () => {
    for (const [key, val] of [
      ["PRUSIK_QUOTA_REPO_BYTES", "1GB"],
      ["PRUSIK_QUOTA_OWNER_BYTES", "-10"],
      ["PRUSIK_OBJECT_FORMAT", "md5"],
      ["PRUSIK_OPEN_ADMISSION", "maybe"],
      ["PRUSIK_COMPACTION_MIN_L0_PACKS", "1.5"],
    ] as const) {
      expect(() => buildKnotConfigJson({ ...env, [key]: val }), key).toThrow(new RegExp(key));
    }

    expect(resolveComputePoolSize(env)).toBe(4);
    expect(resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "8" })).toBe(8);
    expect(() => resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "0" })).toThrow(/PRUSIK_COMPUTE_POOL_SIZE/);
    expect(() => resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "nope" })).toThrow(/PRUSIK_COMPUTE_POOL_SIZE/);

    expect(
      (JSON.parse(buildKnotConfigJson(env)) as { compute_offload_threshold_bytes: number })
        .compute_offload_threshold_bytes,
    ).toBe(8 * 1024 * 1024);
    expect(
      (
        JSON.parse(
          buildKnotConfigJson({ ...env, PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "262144" }),
        ) as { compute_offload_threshold_bytes: number }
      ).compute_offload_threshold_bytes,
    ).toBe(262144);
    expect(resolveMaxBodyBytes(env)).toBeNull();
    expect(resolveMaxBodyBytes({ ...env, PRUSIK_MAX_BODY_BYTES: "16777216" })).toBe(16777216);
    expect(() => resolveMaxBodyBytes({ ...env, PRUSIK_MAX_BODY_BYTES: "0" })).toThrow(/PRUSIK_MAX_BODY_BYTES/);
    expect(resolveHttpRequestTimeoutSecs(env)).toBeNull();
    expect(resolveHttpRequestTimeoutSecs({ ...env, PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "90" })).toBe(90);
    expect(() => resolveHttpRequestTimeoutSecs({ ...env, PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "0" })).toThrow(/PRUSIK_HTTP_REQUEST_TIMEOUT_SECS/);

    const partialCfg = JSON.parse(
      buildKnotConfigJson({
        ...env,
        PRUSIK_OBJECT_FORMAT: "",
        PRUSIK_COMPACTION_MIN_L0_PACKS: "8",
        PRUSIK_ADMIN_SECRET: "  admin-secret-123  ",
      }),
    ) as {
      default_object_format: string;
      compaction_policy: { min_l0_packs: number };
      admin_secret: string | null;
    };
    expect(partialCfg.default_object_format).toBe("sha1");
    expect(partialCfg.compaction_policy).toMatchObject({ min_l0_packs: 8 });
    expect(partialCfg.admin_secret).toBe("admin-secret-123");
    expect(
      (
        JSON.parse(buildKnotConfigJson({ ...env, PRUSIK_ADMIN_SECRET: "   " })) as {
          admin_secret: string | null;
        }
      ).admin_secret,
    ).toBeNull();

    expect(() => buildContainerEnv({ ...env, PRUSIK_COMPUTE_SECRET: undefined })).toThrow(/PRUSIK_COMPUTE_SECRET/);
    expect(() => buildContainerEnv({ ...env, PRUSIK_COMPUTE_SECRET: "secret-123", PRUSIK_S3_ACCOUNT_ID: undefined })).toThrow(/PRUSIK_S3_/);

    const containerEnv: Env = {
      ...env,
      PRUSIK_SIGNING_KEY_HEX: "22".repeat(32),
      PRUSIK_COMPUTE_SECRET: "secret-123",
      PRUSIK_S3_ACCOUNT_ID: "acct123",
      PRUSIK_S3_BUCKET: "prusik-objects",
      PRUSIK_S3_ACCESS_KEY_ID: "ak-1",
      PRUSIK_S3_SECRET_ACCESS_KEY: "sk-1",
    };
    const containerVars = buildContainerEnv(containerEnv);
    expect(containerVars).toEqual({
      PRUSIK_LISTEN: "0.0.0.0:8080",
      PRUSIK_LOG_JSON: "true",
      PRUSIK_COMPUTE_SECRET: "secret-123",
      PRUSIK_S3_BUCKET: "prusik-objects",
      PRUSIK_S3_ENDPOINT: "https://acct123.r2.cloudflarestorage.com",
      PRUSIK_S3_REGION: "auto",
      PRUSIK_S3_ACCESS_KEY_ID: "ak-1",
      PRUSIK_S3_SECRET_ACCESS_KEY: "sk-1",
    });
    expect(containerVars.PRUSIK_SIGNING_KEY_HEX).toBeUndefined();

    expect(
      buildContainerEnv({
        ...containerEnv,
        PRUSIK_MAX_BODY_BYTES: "33554432",
        PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "120",
        PRUSIK_COMPACTION_MIN_L0_PACKS: "6",
      }),
    ).toEqual({
      ...containerVars,
      PRUSIK_MAX_BODY_BYTES: "33554432",
      PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "120",
    });

    // Single-flight cold-start readiness: concurrent requests wait for health probe before hitting `:8080`
    let startCount = 0;
    let running = false;
    let healthResolved = false;
    const healthGate = Promise.withResolvers<void>();
    const workloadSawReady: boolean[] = [];

    const fakeContainer = {
      get running() {
        return running;
      },
      getTcpPort() {
        return {
          async fetch(input: RequestInfo | URL) {
            const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
            if (url.endsWith("/xrpc/_health")) {
              await healthGate.promise;
              return new Response("ok", { status: 200 });
            }
            workloadSawReady.push(healthResolved);
            return new Response("done", { status: 200 });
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
      env: { value: containerEnv },
      readyPromise: { value: null, writable: true },
      isReady: { value: false, writable: true },
    }) as ComputeContainer;

    const req1 = computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }));
    const req2 = computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }));
    await Promise.resolve();
    expect(workloadSawReady).toEqual([]);
    healthResolved = true;
    healthGate.resolve();
    const [r1, r2] = await Promise.all([req1, req2]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(startCount).toBe(1);
    expect(workloadSawReady).toEqual([true, true]);
  });

  it("classifies body route limits via prusik-wasm, enforces 4 MiB vs 64 MiB caps, clamps max_response_bytes, and preserves warm wasm32 IdentityCache", async () => {
    for (const [method, path, expected] of [
      ["POST", "/did%3Aplc%3Aabc/git-receive-pack", { kind: "backend", isLargeBody: true, isReceivePack: true }],
      ["POST", "/did%3Aplc%3Aabc/git%2Dreceive%2Dpack", { kind: "backend", isLargeBody: true, isReceivePack: true }],
      ["POST", "/alice.test/my%20repo/git%2Dreceive%2Dpack", { kind: "backend", isLargeBody: true, isReceivePack: true }],
      ["POST", "/%ZZ/git-receive-pack", { kind: "backend", isLargeBody: true, isReceivePack: true }],
      ["POST", "/%FF/git-receive-pack", { kind: "frontend", isLargeBody: false, isReceivePack: false }],
      ["POST", "/alice.test/demo/git-upload-pack", { kind: "backend", isLargeBody: true, isReceivePack: false }],
      ["POST", "/xrpc/com.atproto.repo.uploadBlob", { kind: "backend", isLargeBody: true, isReceivePack: false }],
      ["POST", "/xrpc/org.tangled.temp.server.uploadBlob", { kind: "backend", isLargeBody: true, isReceivePack: false }],
      ["PUT", `/did%3Aplc%3Aabc/info/lfs/objects/${"aa".repeat(32)}`, { kind: "backend", isLargeBody: true, isReceivePack: false }],
      ["POST", "/xrpc/com.atproto.repo.createRecord", { kind: "backend", isLargeBody: false, isReceivePack: false }],
      ["GET", "/xrpc/com.atproto.sync.subscribeRepos", { kind: "subscribe_repos", isLargeBody: false, isReceivePack: false }],
      ["POST", "/did:plc:abc/info/lfs/objects/batch", { kind: "backend", isLargeBody: false, isReceivePack: false }],
      ["POST", "/did:plc:abc/info/lfs/objects/verify", { kind: "backend", isLargeBody: false, isReceivePack: false }],
      ["POST", "/alice.test/demo/info/lfs/objects/verify", { kind: "backend", isLargeBody: false, isReceivePack: false }],
    ] as const) {
      expect(classifyHttpRoute(method, path), `${method} ${path}`).toEqual(expected);
    }

    // Warm isolate IdentityCache: two authenticated requests for the same DID trigger only 1 PLC fetch
    const alice = await createTestAccount("did:plc:warmcachealice00000001", "warm-cache.test");
    let plcFetchCount = 0;
    installMockPlc([alice], {
      interceptors: [
        (url) => {
          if (url.origin === "https://plc.directory" && url.pathname.includes(alice.did)) {
            plcFetchCount++;
          }
          return null;
        },
      ],
    });

    const { did: repoDid } = await createRepo(alice, { name: "warm-cache-repo-1" }, { env });
    await createRepo(alice, { name: "warm-cache-repo-2" }, { env });
    expect(plcFetchCount).toBe(1);

    // 4 MiB XRPC cap rejects 5 MiB JSON POST with 413; 5 MiB git-receive-pack reaches auth -> 401
    const oversizedXrpc = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/com.atproto.repo.createRecord`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(5 * 1024 * 1024),
        },
        body: new Uint8Array([0x7b, 0x7d]),
      }),
      env,
    );
    expect(oversizedXrpc.status).toBe(413);
    expect(((await oversizedXrpc.json()) as { error: string }).error).toBe("RequestTooLarge");

    const fiveMibGitPush = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-git-receive-pack-request",
          "Content-Length": String(5 * 1024 * 1024),
        },
        body: new Uint8Array([0x30, 0x30, 0x30, 0x30]),
      }),
      env,
    );
    expect(fiveMibGitPush.status).toBe(401);

    // SSRF max_response_bytes clamping & bridge forwarding
    expect(resolveMaxResponseBytes(undefined)).toBe(DEFAULT_MAX_RESPONSE_BYTES);
    expect(resolveMaxResponseBytes(32 * 1024 * 1024)).toBe(32 * 1024 * 1024);
    expect(resolveMaxResponseBytes(512 * 1024 * 1024)).toBe(MAX_WORKER_RESPONSE_BYTES);
    expect(resolveMaxResponseBytes(-1)).toBe(DEFAULT_MAX_RESPONSE_BYTES);
    expect(resolveMaxResponseBytes(Number.NaN)).toBe(DEFAULT_MAX_RESPONSE_BYTES);

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(new Uint8Array(128).fill(0x41), { status: 200 }),
    );
    const bridge = createHostBridge(env);
    await expect(
      bridge.httpFetch(
        JSON.stringify({
          method: "GET",
          url: "https://example.test/pack",
          headers: [],
          max_response_bytes: 64,
        }),
        new Uint8Array(0),
      ),
    ).rejects.toMatchObject({ code: "too_large", limit: 64 });
  });

  it("round-trips edge-case binary SQL codec values (negative timestamps, 1.7e15 micros, empty BLOB, NULLs) and rolls back ATProto swap conflicts cleanly", async () => {
    const repoDid = "did:plc:codecrollback00000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    const meta = sampleHostedRepo(repoDid, {
      owner: "did:plc:codecowner00000000000001",
      rkey: "codec-repo",
      name: "codec-repo",
      description: null,
    });
    expectOk(await stub.rpc("createRepo", JSON.stringify(meta)));

    // NULL description round-trips through DO SQLite <-> WASM binary codec
    expect(
      expectOk<{ did: string; description: string | null } | null>(await stub.rpc("getRepo", "{}")),
    ).toMatchObject({ did: repoDid, description: null });

    // Negative author_time (-3600) & committer_time (-7200), empty parents BLOB ([]), and NULL delta_base
    const rootCommitOid = "aa".repeat(32);
    const rootTreeOid = "bb".repeat(32);
    const packId = "codec-edge-pack";
    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: rootCommitOid } }],
        pack: {
          meta: {
            pack_id: packId,
            level: 0,
            byte_size: 128,
            object_count: 1,
            state: "Active",
            created_at_secs: 1_700_000_000,
          },
          index: {
            kind: "inline",
            objects: [
              {
                oid: rootCommitOid,
                kind: "commit",
                pack_id: packId,
                pack_offset: 12,
                compressed_len: 40,
                uncompressed_len: 80,
                delta_base: null,
              },
            ],
            commits: [
              {
                oid: rootCommitOid,
                tree_oid: rootTreeOid,
                parents: [],
                author_time: -3_600,
                committer_time: -7_200,
                author_line: "Pre Epoch <pre@example.test>",
                summary: "negative unix time & empty parents blob",
              },
            ],
          },
        },
      }),
    );

    expect(
      expectOk<CommitGraphPageDto>(
        await stub.rpc(
          "queryCommits",
          JSON.stringify({ tip: rootCommitOid, cursor: null, limit: 10 }),
        ),
      ),
    ).toEqual({
      commits: [
        {
          oid: rootCommitOid,
          tree_oid: rootTreeOid,
          parents: [],
          author_time: -3_600,
          committer_time: -7_200,
          author_line: "Pre Epoch <pre@example.test>",
          summary: "negative unix time & empty parents blob",
        },
      ],
      next_cursor: null,
    });

    expect(
      expectOk<PackLocationDto[]>(
        await stub.rpc("lookupObjects", JSON.stringify({ oids: [rootCommitOid], max_delta_depth: 0 })),
      ),
    ).toEqual([
      {
        oid: rootCommitOid,
        kind: "commit",
        pack_id: packId,
        pack_offset: 12,
        compressed_len: 40,
        uncompressed_len: 80,
        delta_base: null,
      },
    ]);

    // Large microsecond timestamp (~1.7e15+ in i64 LE) on RepoDO admitJti & RegistryDO admitKnotJti
    const expiresMicros = Math.max(1_700_000_000_123_456, Date.now() * 1000 + 60_000_000);
    const jtiPayload = JSON.stringify({
      issuer: "did:plc:codecissuer0000000000001",
      jti: "jti-17e15-edge",
      expires_micros: expiresMicros,
    });
    expect(expectOk<boolean>(await stub.rpc("admitJti", jtiPayload))).toBe(true);
    expect(expectOk<boolean>(await stub.rpc("admitJti", jtiPayload))).toBe(false);

    const reg = env.REGISTRY_DO.getByName("codec-jti-registry");
    expect(expectOk<boolean>(await reg.registryRpc("admitKnotJti", jtiPayload))).toBe(true);
    expect(expectOk<boolean>(await reg.registryRpc("admitKnotJti", jtiPayload))).toBe(false);

    // Multi-write ATProto commitRecords hitting invalid_swap on write #2 must roll back write #1
    // and head cleanly with zero partial writes persisted.
    const cidSeed = testRecordCid(2000);
    const cid1 = testRecordCid(2001);
    const cid2 = testRecordCid(2002);
    const wrongCid = testRecordCid(2003);
    const seedRev = testTid(98);
    expectOk(
      await stub.rpc(
        "commitRecords",
        JSON.stringify({
          writes: [
            {
              collection: "org.tangled.track.ticket",
              rkey: "rollback-second",
              swap: { kind: "must_not_exist" },
              write: {
                kind: "put",
                cid: cidSeed,
                body_b64: TEXT_ENCODER.encode("seed").toBase64(),
              },
              social: null,
            },
          ],
          at_commit: {
            head: { cid: cidSeed, rev: seedRev, data_cid: cidSeed },
            commit_bytes_b64: new Uint8Array([0xa0]).toBase64(),
          },
          outbox: null,
        }),
      ),
    );

    const rollbackErr = expectErr(
      await stub.rpc(
        "commitRecords",
        JSON.stringify({
          writes: [
            {
              collection: "org.tangled.track.ticket",
              rkey: "rollback-first",
              swap: { kind: "must_not_exist" },
              write: { kind: "put", cid: cid1, body_b64: TEXT_ENCODER.encode("first").toBase64() },
              social: null,
            },
            {
              collection: "org.tangled.track.ticket",
              rkey: "rollback-second",
              swap: { kind: "matches", cid: wrongCid },
              write: { kind: "put", cid: cid2, body_b64: TEXT_ENCODER.encode("second").toBase64() },
              social: null,
            },
          ],
          at_commit: {
            head: { cid: cid2, rev: testTid(99), data_cid: cid2 },
            commit_bytes_b64: new Uint8Array([0xa0]).toBase64(),
          },
          outbox: null,
        }),
      ),
    );
    expect(rollbackErr).toMatchObject({ code: "invalid_swap", current_cid: cidSeed });
    expect(
      expectOk<StoredRecordDto | null>(
        await stub.rpc(
          "getRecord",
          JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "rollback-first" }),
        ),
      ),
    ).toBeNull();
    expect(
      expectOk<StoredRecordDto | null>(
        await stub.rpc(
          "getRecord",
          JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "rollback-second" }),
        ),
      )?.cid,
    ).toBe(cidSeed);
    expect(expectOk(await stub.rpc("head", "{}"))).toEqual({
      head: { cid: cidSeed, rev: seedRev, data_cid: cidSeed },
      commit_bytes_b64: new Uint8Array([0xa0]).toBase64(),
    });
  });
});
