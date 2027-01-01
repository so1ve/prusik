import { runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import firehoseInitSql from "../../sql/firehose/0001_init.sql?raw";
import registryInitSql from "../../sql/registry/0001_init.sql?raw";
import repoInitSql from "../../sql/repo/0001_init.sql?raw";
import {
  resolveComputePoolSize,
  resolveHttpRequestTimeoutSecs,
  resolveMaxBodyBytes,
} from "../src/config.js";
import { buildContainerEnv } from "../src/do/compute-container.js";
import { createSqlHost } from "../src/do/sql-host.js";
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  MAX_WORKER_RESPONSE_BYTES,
  resolveMaxResponseBytes,
} from "../src/lib/ssrf.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import { doMigrateFirehose, doMigrateRegistry, doMigrateRepo } from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  createRepo,
  createTestAccount,
  expectErr,
  expectOk,
  fetchWithEnv,
  installMockPlc,
  makeFakeComputeContainer,
  rpcCommitPush,
  sampleHostedRepo,
  syntheticOid,
  testRecordCid,
  testTid,
  type CommitGraphPageDto,
  type PackLocationDto,
  type StoredRecordDto,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();

function resetToV1Schema(sql: SqlStorage, initSql: string): void {
  const tables = sql
    .exec<{ name: string }>(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
    )
    .toArray();

  for (const { name } of tables) sql.exec(`DROP TABLE "${name.replace(/"/g, '""')}"`);
  sql.exec("CREATE TABLE IF NOT EXISTS _schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)");
  sql.exec(initSql);
  sql.exec("INSERT INTO _schema_migrations (version, applied_at) VALUES (1, 1700000000)");
}

describe("Rust<->TS RPC Contract, Schema Migrations, Config & Boundaries", () => {
  beforeEach(() => vi.restoreAllMocks());
  afterEach(() => vi.restoreAllMocks());

  it("handles >100-item json_each batches on live DO SQLite and preserves _schema_migrations on deleteRepo", async () => {
    const repoDid = "did:plc:batchcontractrepo00000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expectOk(await stub.rpc("createRepo", JSON.stringify(sampleHostedRepo(repoDid))));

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
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: objects[0]!.oid } }],
        pack: {
          meta: { pack_id: "pack-batch", level: 0, byte_size: 4096, object_count: 150, state: "Active", created_at_secs: 1_700_000_100 },
          index: { kind: "inline", objects, commits: [] },
        },
      }),
    );
    expect(
      expectOk<PackLocationDto[]>(
        await stub.rpc("lookupObjects", JSON.stringify({ oids: [...objects.map((o) => o.oid), syntheticOid(0x99, 1)], max_delta_depth: 0 })),
      ),
    ).toHaveLength(150);

    const lfsOids = Array.from({ length: 111 }, (_, idx) => syntheticOid(0x20, idx));
    await runInDurableObject(stub, (_i, state) => {
      state.storage.transactionSync(() => {
        for (let i = 0; i < lfsOids.length; i++) {
          state.storage.sql.exec("INSERT INTO lfs_objects (oid, size, created_at) VALUES (?, ?, 1700000000)", lfsOids[i]!, 100 + i);
        }
      });
    });

    expect(expectOk<number>(await stub.rpc("deleteLfsObjects", JSON.stringify({ oids: lfsOids.slice(0, 110) })))).toBe(110);
    expect(
      expectOk<Record<string, number>>(await stub.rpc("lookupLfsObjects", JSON.stringify({ oids: [lfsOids[0]!, lfsOids[110]!] }))),
    ).toEqual({ [lfsOids[110]!]: 210 });

    const migrationsBefore = await runInDurableObject(stub, (_i, state) =>
      state.storage.sql.exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC").toArray(),
    );
    expectOk(await stub.rpc("deleteRepo", "{}"));

    expect(
      await runInDurableObject(stub, (_i, state) => ({
        refs: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_refs").one().cnt,
        lfs: state.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM lfs_objects").one().cnt,
        migrations: state.storage.sql.exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC").toArray(),
      })),
    ).toEqual({ refs: 0, lfs: 0, migrations: migrationsBefore });
  });

  it("upgrades live v1 SQLite Durable Objects in place without data loss (RepoDO, RegistryDO, FirehoseDO)", async () => {
    const repoDid = "did:plc:migraterepov1v2000000001";
    const repoStub = env.REPO_DO.getByName(repoDid);
    const v1Cid = testRecordCid(101);
    await runInDurableObject(repoStub, (_i, state) => {
      const sql = state.storage.sql;
      resetToV1Schema(sql, repoInitSql);
      sql.exec(
        "INSERT INTO repo_meta (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (1, ?, 'did:plc:v1owner', 'v1', 'v1', 'sha256', 'public', 'anyone', 'main', 'from v1', 1700000000)",
        repoDid,
      );
      sql.exec("INSERT INTO at_records (collection, rkey, cid, body) VALUES ('org.tangled.track.ticket', 't1', ?, ?)", v1Cid, new Uint8Array([1, 2]));

      const host = createSqlHost(state.storage);
      doMigrateRepo(host, 1_700_000_001);
      doMigrateRepo(host, 1_700_000_002);

      expect(sql.exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC").toArray().map((r) => r.version)).toEqual([1, 2, 3, 4, 5, 6]);
    });
    expect(
      expectOk<StoredRecordDto | null>(await repoStub.rpc("getRecord", JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "t1" })))?.cid,
    ).toBe(v1Cid);

    const regStub = env.REGISTRY_DO.getByName("migration-v1-v2-registry");
    const seededRepoDid = "did:plc:v1regrepo000000000000001";
    await runInDurableObject(regStub, (_i, state) => {
      const sql = state.storage.sql;
      resetToV1Schema(sql, registryInitSql);
      sql.exec(
        "INSERT INTO repos (did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (?, 'did:plc:v1owner', 'r1', 'r1', 'sha256', 'public', 'anyone', 'main', NULL, 1700000000)",
        seededRepoDid,
      );

      const host = createSqlHost(state.storage);
      doMigrateRegistry(host, 1_700_000_001);
      doMigrateRegistry(host, 1_700_000_002);

      expect(sql.exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC").toArray().map((r) => r.version)).toEqual([1, 2]);
    });
    expect(expectOk<{ did: string } | null>(await regStub.registryRpc("getRepo", JSON.stringify({ did: seededRepoDid })))?.did).toBe(seededRepoDid);

    const fhStub = env.FIREHOSE_DO.getByName("migration-v1-v2-firehose");
    await runInDurableObject(fhStub, (_i, state) => {
      const sql = state.storage.sql;
      resetToV1Schema(sql, firehoseInitSql);
      sql.exec("INSERT INTO firehose_frames (seq, repo_did, rev, bytes, created_at) VALUES (1, 'did:plc:fhv1', 'rev-1', ?, 1700000000)", new Uint8Array(120).fill(0x41));
      sql.exec("INSERT INTO firehose_meta (id, latest_seq) VALUES (1, 1)");

      const host = createSqlHost(state.storage);
      doMigrateFirehose(host, 1_700_000_001);
      doMigrateFirehose(host, 1_700_000_002);

      expect(sql.exec<{ latest_seq: number; total_bytes: number }>("SELECT latest_seq, total_bytes FROM firehose_meta WHERE id = 1").one()).toEqual({
        latest_seq: 1,
        total_bytes: 120,
      });
    });
  });

  it("parses Worker-shell numeric env vars, builds minimal 8-var ComputeContainer env, and enforces single-flight readiness", async () => {
    expect(resolveComputePoolSize(env)).toBe(4);
    expect(resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "8" })).toBe(8);
    expect(() => resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "0" })).toThrow(/PRUSIK_COMPUTE_POOL_SIZE/);
    expect(resolveMaxBodyBytes({ ...env, PRUSIK_MAX_BODY_BYTES: "16777216" })).toBe(16777216);
    expect(() => resolveMaxBodyBytes({ ...env, PRUSIK_MAX_BODY_BYTES: "0" })).toThrow(/PRUSIK_MAX_BODY_BYTES/);
    expect(resolveHttpRequestTimeoutSecs({ ...env, PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "90" })).toBe(90);
    expect(() => resolveHttpRequestTimeoutSecs({ ...env, PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "0" })).toThrow(/PRUSIK_HTTP_REQUEST_TIMEOUT_SECS/);

    expect(() => buildContainerEnv({ ...env, PRUSIK_COMPUTE_SECRET: undefined })).toThrow(/PRUSIK_COMPUTE_SECRET/);
    expect(() => buildContainerEnv({ ...env, PRUSIK_COMPUTE_SECRET: "s", PRUSIK_S3_ACCOUNT_ID: undefined })).toThrow(/PRUSIK_S3_/);

    const containerEnv: Env = {
      ...env,
      PRUSIK_SIGNING_KEY_HEX: "22".repeat(32),
      PRUSIK_COMPUTE_SECRET: "secret-123",
      PRUSIK_S3_ACCOUNT_ID: "acct123",
      PRUSIK_S3_BUCKET: "prusik-objects",
      PRUSIK_S3_ACCESS_KEY_ID: "ak-1",
      PRUSIK_S3_SECRET_ACCESS_KEY: "sk-1",
    };
    const vars = buildContainerEnv(containerEnv);

    expect(vars).toEqual({
      PRUSIK_LISTEN: "0.0.0.0:8080",
      PRUSIK_LOG_JSON: "true",
      PRUSIK_COMPUTE_SECRET: "secret-123",
      PRUSIK_S3_BUCKET: "prusik-objects",
      PRUSIK_S3_ENDPOINT: "https://acct123.r2.cloudflarestorage.com",
      PRUSIK_S3_REGION: "auto",
      PRUSIK_S3_ACCESS_KEY_ID: "ak-1",
      PRUSIK_S3_SECRET_ACCESS_KEY: "sk-1",
    });
    expect(vars.PRUSIK_SIGNING_KEY_HEX).toBeUndefined();

    // Single-flight cold-start readiness: concurrent requests wait for health probe
    let healthResolved = false;
    const healthGate = Promise.withResolvers<void>();
    const workloadSawReady: boolean[] = [];
    const { computeDo, getStartCount } = makeFakeComputeContainer(async (url) => {
      if (url.endsWith("/xrpc/_health")) {
        await healthGate.promise;
        return new Response("ok", { status: 200 });
      }

      workloadSawReady.push(healthResolved);

      return new Response("done", { status: 200 });
    }, containerEnv);

    const p1 = computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }));
    const p2 = computeDo.fetch(new Request("http://container/_internal/compute/compact", { method: "POST" }));
    await Promise.resolve();
    expect(workloadSawReady).toEqual([]);

    healthResolved = true;
    healthGate.resolve();

    expect((await Promise.all([p1, p2])).map((r) => r.status)).toEqual([200, 200]);
    expect(getStartCount()).toBe(1);
    expect(workloadSawReady).toEqual([true, true]);
  });

  it("enforces 4 MiB vs 64 MiB body caps, clamps max_response_bytes, and preserves warm wasm32 IdentityCache", async () => {
    const alice = await createTestAccount("did:plc:warmcachealice00000001", "warm-cache.test");
    let plcFetches = 0;
    installMockPlc([alice], {
      interceptors: [
        (url) => {
          if (url.origin === "https://plc.directory" && url.pathname.includes(alice.did)) plcFetches++;
          return null;
        },
      ],
    });

    const { did: repoDid } = await createRepo(alice, { name: "warm-cache-repo-1" }, { env });
    await createRepo(alice, { name: "warm-cache-repo-2" }, { env });
    expect(plcFetches).toBe(1);

    const oversizedXrpc = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/com.atproto.repo.createRecord`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Content-Length": String(5 * 1024 * 1024) },
        body: new Uint8Array([0x7b, 0x7d]),
      }),
      env,
    );
    expect(oversizedXrpc.status).toBe(413);

    const fiveMibPush = await fetchWithEnv(
      new Request(`${TEST_BASE}/${repoDid}/git-receive-pack`, {
        method: "POST",
        headers: { "Content-Type": "application/x-git-receive-pack-request", "Content-Length": String(5 * 1024 * 1024) },
        body: new Uint8Array([0x30, 0x30, 0x30, 0x30]),
      }),
      env,
    );
    expect(fiveMibPush.status).toBe(401);

    expect(resolveMaxResponseBytes(undefined)).toBe(DEFAULT_MAX_RESPONSE_BYTES);
    expect(resolveMaxResponseBytes(512 * 1024 * 1024)).toBe(MAX_WORKER_RESPONSE_BYTES);
    expect(resolveMaxResponseBytes(-1)).toBe(DEFAULT_MAX_RESPONSE_BYTES);

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(new Uint8Array(128).fill(0x41), { status: 200 }));

    await expect(
      createHostBridge(env).httpFetch(
        JSON.stringify({ method: "GET", url: "https://example.test/pack", headers: [], max_response_bytes: 64 }),
        new Uint8Array(0),
      ),
    ).rejects.toMatchObject({ code: "too_large", limit: 64 });
  });

  it("round-trips binary SQL codec edge values and rolls back multi-write commitRecords on invalid_swap", async () => {
    const repoDid = "did:plc:codecrollback00000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expectOk(await stub.rpc("createRepo", JSON.stringify(sampleHostedRepo(repoDid, { description: null }))));

    expect(expectOk<{ description: string | null }>(await stub.rpc("getRepo", "{}")).description).toBeNull();

    // Negative timestamps, empty parents BLOB, NULL delta_base, and 1.7e15 microsecond i64 JTI
    const rootCommit = "aa".repeat(32);
    const rootTree = "bb".repeat(32);

    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: rootCommit } }],
        pack: {
          meta: { pack_id: "codec-pack", level: 0, byte_size: 128, object_count: 1, state: "Active", created_at_secs: 1_700_000_000 },
          index: {
            kind: "inline",
            objects: [{ oid: rootCommit, kind: "commit", pack_id: "codec-pack", pack_offset: 12, compressed_len: 40, uncompressed_len: 80, delta_base: null }],
            commits: [{ oid: rootCommit, tree_oid: rootTree, parents: [], author_time: -3_600, committer_time: -7_200, author_line: "Pre <p@e>", summary: "neg time" }],
          },
        },
      }),
    );
    expect(
      expectOk<CommitGraphPageDto>(await stub.rpc("queryCommits", JSON.stringify({ tip: rootCommit, cursor: null, limit: 10 }))).commits[0],
    ).toMatchObject({ oid: rootCommit, parents: [], author_time: -3_600, committer_time: -7_200 });

    const jti = JSON.stringify({ issuer: "did:plc:codecissuer0000000000001", jti: "jti-17e15", expires_micros: Math.max(1_700_000_000_123_456, Date.now() * 1000 + 60_000_000) });

    expect(expectOk<boolean>(await stub.rpc("admitJti", jti))).toBe(true);
    expect(expectOk<boolean>(await stub.rpc("admitJti", jti))).toBe(false);

    // Live workerd transactionSync rollback: invalid_swap on write #2 rolls back write #1 and head
    const [cidSeed, cid1, cid2, wrongCid] = [2000, 2001, 2002, 2003].map(testRecordCid);
    const seedRev = testTid(98);
    const commitBytes = new Uint8Array([0xa0]).toBase64();

    expectOk(
      await stub.rpc(
        "commitRecords",
        JSON.stringify({
          writes: [{ collection: "org.tangled.track.ticket", rkey: "r2", swap: { kind: "must_not_exist" }, write: { kind: "put", cid: cidSeed, body_b64: TEXT_ENCODER.encode("seed").toBase64() }, social: null }],
          at_commit: { head: { cid: cidSeed, rev: seedRev, data_cid: cidSeed }, commit_bytes_b64: commitBytes },
          outbox: null,
        }),
      ),
    );

    expect(
      expectErr(
        await stub.rpc(
          "commitRecords",
          JSON.stringify({
            writes: [
              { collection: "org.tangled.track.ticket", rkey: "r1", swap: { kind: "must_not_exist" }, write: { kind: "put", cid: cid1, body_b64: TEXT_ENCODER.encode("first").toBase64() }, social: null },
              { collection: "org.tangled.track.ticket", rkey: "r2", swap: { kind: "matches", cid: wrongCid }, write: { kind: "put", cid: cid2, body_b64: TEXT_ENCODER.encode("second").toBase64() }, social: null },
            ],
            at_commit: { head: { cid: cid2, rev: testTid(99), data_cid: cid2 }, commit_bytes_b64: commitBytes },
            outbox: null,
          }),
        ),
      ),
    ).toMatchObject({ code: "invalid_swap", current_cid: cidSeed });
    expect(expectOk(await stub.rpc("getRecord", JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "r1" })))).toBeNull();
    expect(expectOk(await stub.rpc("head", "{}"))).toEqual({
      head: { cid: cidSeed, rev: seedRev, data_cid: cidSeed },
      commit_bytes_b64: commitBytes,
    });
  });
});
