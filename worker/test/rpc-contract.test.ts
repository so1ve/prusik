import { runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import registryInitSql from "../../sql/registry/0001_init.sql?raw";
import repoInitSql from "../../sql/repo/0001_init.sql?raw";
import {
  DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES,
  buildKnotConfig,
  resolveComputeOffloadThresholdBytes,
  resolveComputePoolSize,
  resolveHttpRequestTimeoutSecs,
  resolveMaxBodyBytes,
} from "../src/config.js";
import { ComputeContainer, buildContainerEnv } from "../src/do/compute-container.js";
import { createSqlHost } from "../src/do/sql-host.js";
import {
  MAX_DEFAULT_BODY_BYTES,
  MAX_LARGE_BODY_BYTES,
  classifyRequestBodyRoute,
} from "../src/index.js";
import type { RpcEnvelope } from "../src/lib/errors.js";
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  MAX_WORKER_RESPONSE_BYTES,
  resolveMaxResponseBytes,
} from "../src/lib/ssrf.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import { doMigrateRegistry, doMigrateRepo } from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  createRepo,
  createTestAccount,
  fetchWithEnv,
  installMockPlc,
  parseEnvelope,
  rpcCommitPush,
  sampleHostedRepo,
  testBlobCid,
  testRecordCid,
  testTid,
  type BlobListPageDto,
  type CommitGraphPageDto,
  type PackLocationDto,
  type PackMetaDto,
  type PrivateOpsPageDto,
  type RecordCidEntryDto,
  type StoredLfsObjectDto,
  type StoredRecordDto,
} from "./helpers.js";

const TEXT_ENCODER = new TextEncoder();

function contractRepo(did: string) {
  return sampleHostedRepo(did, {
    owner: "did:plc:contractowner00000000001",
    rkey: "contract-repo",
    name: "contract-repo",
    description: "contract test repo",
  });
}

describe("Rust<->TS RPC Contract, Schema Migrations, Config & Boundaries", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("exercises RepoDO ATProto/Git/Lease/Handover/LFS/Ref-CAS RPCs and cleans all user tables on deleteRepo", async () => {
    const repoDid = "did:plc:contractrepo000000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(contractRepo(repoDid))))).toEqual(
      { ok: null },
    );

    const cid1 = testRecordCid(1);
    const cid2 = testRecordCid(2);
    const cid3 = testRecordCid(3);
    const cidCollab = testRecordCid(4);
    const cidN0 = testRecordCid(10);
    const cidN7 = testRecordCid(11);
    const cidN42 = testRecordCid(12);
    const cidNMax = testRecordCid(13);
    const rev1 = testTid(1);
    const rev2 = testTid(2);
    const rev3 = testTid(3);
    const blobCid1 = testBlobCid(1);
    const blobCid2 = testBlobCid(2);
    const blobCid3 = testBlobCid(3);

    const dummyCommit = {
      head: {
        cid: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        rev: rev1,
        data_cid: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
      },
      commit_bytes_b64: new Uint8Array([0xa0]).toBase64(),
    };

    const commitRes = parseEnvelope(
      await stub.rpc(
        "commitRecords",
        JSON.stringify({
          writes: [
            {
              collection: "org.tangled.track.ticket",
              rkey: "r001",
              swap: { kind: "must_not_exist" },
              write: { kind: "put", cid: cid1, body_b64: TEXT_ENCODER.encode("one").toBase64() },
              social: { author: "did:plc:a", parent: null, erased: false },
            },
            {
              collection: "org.tangled.track.ticket",
              rkey: "r002",
              swap: { kind: "any" },
              write: { kind: "put", cid: cid2, body_b64: TEXT_ENCODER.encode("two").toBase64() },
              social: { author: "did:plc:a", parent: null, erased: false },
            },
            {
              collection: "org.tangled.track.ticket",
              rkey: "r003",
              swap: { kind: "any" },
              write: {
                kind: "put",
                cid: cid3,
                body_b64: TEXT_ENCODER.encode("three").toBase64(),
              },
              social: { author: "did:plc:b", parent: "r001", erased: false },
            },
            {
              collection: "org.tangled.graph.collaborator",
              rkey: "did:plc:collab0000000000000001",
              swap: { kind: "must_not_exist" },
              write: {
                kind: "put",
                cid: cidCollab,
                body_b64: TEXT_ENCODER.encode("c").toBase64(),
              },
              social: null,
            },
          ],
          at_commit: dummyCommit,
          outbox: {
            repo_did: repoDid,
            rev: rev1,
            visibility: "public",
            frame_b64: new Uint8Array([1, 2, 3]).toBase64(),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: 0,
          },
        }),
      ),
    );
    expect("ok" in commitRes).toBe(true);

    expect(parseEnvelope<string[]>(await stub.rpc("collections", "{}"))).toEqual({
      ok: ["org.tangled.graph.collaborator", "org.tangled.track.ticket"],
    });

    const recordCids = parseEnvelope<RecordCidEntryDto[]>(await stub.rpc("listRecordCids", "{}"));
    expect(recordCids).toEqual({
      ok: [
        {
          collection: "org.tangled.graph.collaborator",
          rkey: "did:plc:collab0000000000000001",
          cid: cidCollab,
        },
        { collection: "org.tangled.track.ticket", rkey: "r001", cid: cid1 },
        { collection: "org.tangled.track.ticket", rkey: "r002", cid: cid2 },
        { collection: "org.tangled.track.ticket", rkey: "r003", cid: cid3 },
      ],
    });
    if ("ok" in recordCids) {
      for (const entry of recordCids.ok) {
        expect("body_b64" in entry).toBe(false);
      }
    }

    // listRecords: descending + cursor + ascending (reverse: true)
    const descPage1 = parseEnvelope<StoredRecordDto[]>(
      await stub.rpc(
        "listRecords",
        JSON.stringify({
          collection: "org.tangled.track.ticket",
          limit: 2,
          cursor: null,
          reverse: false,
        }),
      ),
    );
    expect("ok" in descPage1 && descPage1.ok.map((r) => r.rkey)).toEqual(["r003", "r002"]);

    const descPage2 = parseEnvelope<StoredRecordDto[]>(
      await stub.rpc(
        "listRecords",
        JSON.stringify({
          collection: "org.tangled.track.ticket",
          limit: 2,
          cursor: "r002",
          reverse: false,
        }),
      ),
    );
    expect("ok" in descPage2 && descPage2.ok.map((r) => r.rkey)).toEqual(["r001"]);

    const ascPage = parseEnvelope<StoredRecordDto[]>(
      await stub.rpc(
        "listRecords",
        JSON.stringify({
          collection: "org.tangled.track.ticket",
          limit: 2,
          cursor: "r001",
          reverse: true,
        }),
      ),
    );
    expect("ok" in ascPage && ascPage.ok.map((r) => r.rkey)).toEqual(["r002", "r003"]);

    // maxNumericSocialRkey: ignores non-numeric, zero, and >u32::MAX rkeys; includes erased numeric rows
    expect(
      parseEnvelope<number>(
        await stub.rpc(
          "maxNumericSocialRkey",
          JSON.stringify({ collection: "org.tangled.track.ticket" }),
        ),
      ),
    ).toEqual({ ok: 0 });
    expect(
      parseEnvelope(
        await stub.rpc(
          "commitRecords",
          JSON.stringify({
            writes: [
              {
                collection: "org.tangled.track.ticket",
                rkey: "0",
                swap: { kind: "any" },
                write: { kind: "put", cid: cidN0, body_b64: TEXT_ENCODER.encode("0").toBase64() },
                social: { author: "did:plc:a", parent: null, erased: false },
              },
              {
                collection: "org.tangled.track.ticket",
                rkey: "7",
                swap: { kind: "any" },
                write: { kind: "put", cid: cidN7, body_b64: TEXT_ENCODER.encode("7").toBase64() },
                social: { author: "did:plc:a", parent: null, erased: false },
              },
              {
                collection: "org.tangled.track.ticket",
                rkey: "42",
                swap: { kind: "any" },
                write: { kind: "put", cid: cidN42, body_b64: TEXT_ENCODER.encode("42").toBase64() },
                social: { author: "did:plc:a", parent: null, erased: true },
              },
              {
                collection: "org.tangled.track.ticket",
                rkey: "4294967296",
                swap: { kind: "any" },
                write: {
                  kind: "put",
                  cid: cidNMax,
                  body_b64: TEXT_ENCODER.encode("ovf").toBase64(),
                },
                social: { author: "did:plc:a", parent: null, erased: false },
              },
            ],
            at_commit: dummyCommit,
            outbox: null,
          }),
        ),
      ),
    ).toHaveProperty("ok");
    expect(
      parseEnvelope<number>(
        await stub.rpc(
          "maxNumericSocialRkey",
          JSON.stringify({ collection: "org.tangled.track.ticket" }),
        ),
      ),
    ).toEqual({ ok: 42 });

    // registerBlob + listBlobs (since + cursor + limit)
    for (const [cid, rev] of [
      [blobCid1, rev1],
      [blobCid2, rev2],
      [blobCid3, rev3],
    ] as const) {
      expect(
        parseEnvelope(
          await stub.rpc(
            "registerBlob",
            JSON.stringify({
              cid,
              mime_type: "text/plain",
              size: 10,
              rev,
              created_at_secs: 1_700_000_000,
            }),
          ),
        ),
      ).toEqual({ ok: null });
    }

    expect(
      parseEnvelope<BlobListPageDto>(
        await stub.rpc(
          "listBlobs",
          JSON.stringify({ since: rev1, cursor: null, limit: 1 }),
        ),
      ),
    ).toEqual({ ok: { cids: [blobCid2], next_cursor: blobCid2 } });

    expect(
      parseEnvelope<BlobListPageDto>(
        await stub.rpc(
          "listBlobs",
          JSON.stringify({ since: rev1, cursor: blobCid2, limit: 5 }),
        ),
      ),
    ).toEqual({ ok: { cids: [blobCid3], next_cursor: null } });

    // markOutboxDelivered DELETES delivered public outbox rows
    expect(
      parseEnvelope(
        await stub.rpc("markOutboxDelivered", JSON.stringify({ rev: rev1 })),
      ),
    ).toEqual({ ok: null });
    const remainingPublicRows = await runInDurableObject(stub, (_instance, state) =>
      state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM outbox WHERE visibility = 'public'")
        .one().cnt,
    );
    expect(remainingPublicRows).toBe(0);

    // Empty inline_bytes ("") preserved; listPackHeaders omits inline_bytes; Ref CAS rejects stale advance
    const oid1 = "aa".repeat(32);
    const oid2 = "bb".repeat(32);
    const oid3 = "cc".repeat(32);
    expect(
      await rpcCommitPush(stub, {
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: oid1 } }],
        pack: {
          meta: {
            pack_id: "p-empty-inline",
            level: 0,
            byte_size: 0,
            object_count: 0,
            inline_bytes: "",
            state: "Active",
            created_at_secs: 1_700_000_000,
          },
          index: { kind: "inline", objects: [], commits: [] },
        },
        outbox: {
          repo_did: repoDid,
          rev: rev2,
          visibility: "private",
          frame_b64: new Uint8Array([0x01]).toBase64(),
          delivered: false,
          attempts: 0,
          next_retry_at_secs: 0,
        },
      }),
    ).toEqual({ ok: null });

    const staleCas = await rpcCommitPush(stub, {
      ref_updates: [
        { name: "refs/heads/main", transition: { kind: "advance", old: oid2, new: oid3 } },
      ],
    });
    expect("err" in staleCas && staleCas.err.code).toBe("cas_conflict");

    const packs = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packs && packs.ok[0]?.inline_bytes).toBe("");

    const packHeaders = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPackHeaders", "{}"));
    expect("ok" in packHeaders).toBe(true);
    if ("ok" in packHeaders) {
      expect(packHeaders.ok).toHaveLength(1);
      expect(packHeaders.ok[0]?.pack_id).toBe("p-empty-inline");
      expect("inline_bytes" in packHeaders.ok[0]!).toBe(false);
    }

    const privOps = parseEnvelope<PrivateOpsPageDto>(
      await stub.rpc("listPrivateOps", JSON.stringify({ since: null, limit: 10 })),
    );
    expect("ok" in privOps && privOps.ok.ops.map((o) => o.rev)).toEqual([rev2]);

    // upsertLease persists caller-supplied lease_version directly; revokeExpiredLeases deletes expired rows
    const lease = parseEnvelope<{ lease_version: number }>(
      await stub.rpc(
        "upsertLease",
        JSON.stringify({
          indexer: "did:web:idx1.example.test",
          expires_at: 1_700_100_000,
          lease_seconds: 86_400,
          lease_version: 42,
        }),
      ),
    );
    expect(lease).toEqual({
      ok: {
        indexer: "did:web:idx1.example.test",
        expires_at: 1_700_100_000,
        lease_seconds: 86_400,
        lease_version: 42,
      },
    });
    expect(
      parseEnvelope<number>(
        await stub.rpc("revokeExpiredLeases", JSON.stringify({ now: 1_700_200_000 })),
      ),
    ).toEqual({ ok: 1 });

    // putHandover / getHandover round-trip without repo or token_hash
    const handover = {
      target_knot: "did:web:foster.example.test",
      target_url: "https://foster.example.test",
      phase: "pending",
      updated_at: 1_700_000_500,
    };
    expect(parseEnvelope(await stub.rpc("putHandover", JSON.stringify(handover)))).toEqual({
      ok: null,
    });
    expect(parseEnvelope(await stub.rpc("getHandover", "{}"))).toEqual({ ok: handover });

    // recordLfsObject + storageUsage
    await stub.rpc("recordLfsObject", JSON.stringify({ oid: "ab".repeat(32), size: 4096 }));
    expect(parseEnvelope(await stub.rpc("storageUsage", "{}"))).toEqual({
      ok: { pack_bytes: 0, lfs_bytes: 4096, blob_bytes: 30 },
    });

    // deleteRepo cleans ALL user tables while preserving _schema_migrations
    expect(parseEnvelope(await stub.rpc("deleteRepo", "{}"))).toEqual({ ok: null });
    const postDelete = await runInDurableObject(stub, (_instance, state) => {
      const records = state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM at_records")
        .one().cnt;
      const refs = state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_refs")
        .one().cnt;
      const blobs = state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM blobs")
        .one().cnt;
      const migrations = state.storage.sql
        .exec<{ version: number }>("SELECT version FROM _schema_migrations")
        .toArray();
      return { records, refs, blobs, migrations };
    });
    expect(postDelete.records).toBe(0);
    expect(postDelete.refs).toBe(0);
    expect(postDelete.blobs).toBe(0);
    expect(postDelete.migrations).toEqual([{ version: 1 }, { version: 2 }, { version: 3 }]);
  });

  it("exercises RegistryDO membership, blocklist, key reservations (put/get/take), owner storage accounting, and persisted lease_version", async () => {
    const reg = env.REGISTRY_DO.getByName("global");
    const alice = "did:plc:regcontractalice000001";
    const bob = "did:plc:regcontractbob00000002";
    const repoDid = "did:plc:regcontractrepo0000001";

    // Members: add -> check -> remove
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "addMember",
          JSON.stringify({ did: bob, invited_by: alice, created_at: 1_700_000_000 }),
        ),
      ),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("isMember", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: true });
    expect(
      parseEnvelope(await reg.registryRpc("removeMember", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("isMember", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: false });

    // Blocked accounts: block -> check -> unblock
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "blockAccount",
          JSON.stringify({ did: bob, reason: "abuse", created_at: 1_700_000_000 }),
        ),
      ),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("isBlocked", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: true });
    expect(
      parseEnvelope(await reg.registryRpc("unblockAccount", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("isBlocked", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: false });

    // putReservation(now) + getReservation + conflict + expiry takeover + takeReservation
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "putReservation",
          JSON.stringify({
            reservation: {
              repo_did: repoDid,
              owner: alice,
              expires_at: 1_700_000_100,
            },
            now: 1_700_000_000,
          }),
        ),
      ),
    ).toEqual({ ok: null });

    const activeGet = parseEnvelope<{ repo_did: string; owner: string; expires_at: number } | null>(
      await reg.registryRpc(
        "getReservation",
        JSON.stringify({ repo_did: repoDid, now: 1_700_000_050 }),
      ),
    );
    expect(activeGet).toEqual({
      ok: { repo_did: repoDid, owner: alice, expires_at: 1_700_000_100 },
    });

    const conflictPut = parseEnvelope(
      await reg.registryRpc(
        "putReservation",
        JSON.stringify({
          reservation: {
            repo_did: repoDid,
            owner: bob,
            expires_at: 1_700_000_200,
          },
          now: 1_700_000_050,
        }),
      ),
    );
    expect("err" in conflictPut && conflictPut.err.code).toBe("already_exists");

    // Wrong owner cannot takeReservation
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "takeReservation",
          JSON.stringify({ repo_did: repoDid, owner: bob, now: 1_700_000_050 }),
        ),
      ),
    ).toEqual({ ok: null });

    // Once expired at now = 1_700_000_100, Bob takes over and consumes via takeReservation
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "putReservation",
          JSON.stringify({
            reservation: {
              repo_did: repoDid,
              owner: bob,
              expires_at: 1_700_000_200,
            },
            now: 1_700_000_100,
          }),
        ),
      ),
    ).toEqual({ ok: null });

    const taken = parseEnvelope<{ repo_did: string; owner: string; expires_at: number } | null>(
      await reg.registryRpc(
        "takeReservation",
        JSON.stringify({ repo_did: repoDid, owner: bob, now: 1_700_000_150 }),
      ),
    );
    expect(taken).toEqual({
      ok: { repo_did: repoDid, owner: bob, expires_at: 1_700_000_200 },
    });
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "getReservation",
          JSON.stringify({ repo_did: repoDid, now: 1_700_000_150 }),
        ),
      ),
    ).toEqual({ ok: null });

    // Owner storage aggregation & cleanup on deleteRepo
    const storOwner = "did:plc:m3storowner00000000000001";
    const r1Did = "did:plc:m3storrepo000000000000001";
    const r2Did = "did:plc:m3storrepo000000000000002";
    for (const [did, rkey] of [
      [r1Did, "s-one"],
      [r2Did, "s-two"],
    ] as const) {
      expect(
        parseEnvelope(
          await reg.registryRpc(
            "registerRepo",
            JSON.stringify(sampleHostedRepo(did, { owner: storOwner, rkey, name: rkey })),
          ),
        ),
      ).toEqual({ ok: null });
    }
    await reg.registryRpc(
      "updateRepoStorageBytes",
      JSON.stringify({ repo_did: r1Did, total_bytes: 1_200 }),
    );
    await reg.registryRpc(
      "updateRepoStorageBytes",
      JSON.stringify({ repo_did: r2Did, total_bytes: 3_800 }),
    );
    expect(
      parseEnvelope(await reg.registryRpc("ownerStorageBytes", JSON.stringify({ owner: storOwner }))),
    ).toEqual({ ok: 5_000 });
    await reg.registryRpc("deleteRepo", JSON.stringify({ did: r1Did }));
    expect(
      parseEnvelope(await reg.registryRpc("ownerStorageBytes", JSON.stringify({ owner: storOwner }))),
    ).toEqual({ ok: 3_800 });

    // unregisterRepo removes repo & storage usage WITHOUT tombstoning deleted_repos (allowing clean re-register)
    expect(
      parseEnvelope(await reg.registryRpc("unregisterRepo", JSON.stringify({ did: r2Did }))),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("getRepo", JSON.stringify({ did: r2Did }))),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("isDeleted", JSON.stringify({ did: r2Did }))),
    ).toEqual({ ok: false });
    expect(
      parseEnvelope(await reg.registryRpc("ownerStorageBytes", JSON.stringify({ owner: storOwner }))),
    ).toEqual({ ok: 0 });
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "registerRepo",
          JSON.stringify(sampleHostedRepo(r2Did, { owner: storOwner, rkey: "s-two", name: "s-two" })),
        ),
      ),
    ).toEqual({ ok: null });
    // Idempotent when absent
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "unregisterRepo",
          JSON.stringify({ did: "did:plc:absentunreg00000000001" }),
        ),
      ),
    ).toEqual({ ok: null });

    // Persisted knot-wide lease_version: stable on reads, raises on min_floor, strictly monotonic on advance
    const vInit = parseEnvelope<number>(
      await reg.registryRpc(
        "currentLeaseVersion",
        JSON.stringify({ min_floor: 0, initial_floor: 1_700_000_000_000_000 }),
      ),
    );
    expect("ok" in vInit).toBe(true);
    const v0 = "ok" in vInit ? vInit.ok : 0;
    expect(v0).toBeGreaterThanOrEqual(1_700_000_000_000_000);

    expect(
      parseEnvelope<number>(
        await reg.registryRpc(
          "currentLeaseVersion",
          JSON.stringify({ min_floor: 0, initial_floor: v0 + 999_999 }),
        ),
      ),
    ).toEqual({ ok: v0 });

    expect(
      parseEnvelope<number>(
        await reg.registryRpc(
          "currentLeaseVersion",
          JSON.stringify({ min_floor: v0 + 10, initial_floor: 1 }),
        ),
      ),
    ).toEqual({ ok: v0 + 10 });

    expect(
      parseEnvelope<number>(
        await reg.registryRpc("advanceLeaseVersion", JSON.stringify({ min_version: 1 })),
      ),
    ).toEqual({ ok: v0 + 11 });

    expect(
      parseEnvelope<number>(
        await reg.registryRpc("advanceLeaseVersion", JSON.stringify({ min_version: v0 + 500 })),
      ),
    ).toEqual({ ok: v0 + 500 });
  });

  it("upgrades live v1 SQLite Durable Objects without data loss (RepoDO 0001->0003 & RegistryDO 0001->0002)", async () => {
    // 1. RepoDO live v1 -> v3 upgrade (`0001_init.sql` -> `0002_record_versions.sql` -> `0003_pack_clean.sql`)
    const repoDid = "did:plc:migraterepov1v2000000001";
    const repoStub = env.REPO_DO.getByName(repoDid);
    await runInDurableObject(repoStub, (_instance, state) => {
      const sql = state.storage.sql;
      // Tear down to a clean v1-only database
      const tables = sql
        .exec<{ name: string }>(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
        )
        .toArray();
      for (const { name } of tables) {
        sql.exec(`DROP TABLE "${name.replace(/"/g, '""')}"`);
      }

      // Apply ONLY v1 migration
      sql.exec(
        "CREATE TABLE IF NOT EXISTS _schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
      );
      sql.exec(repoInitSql);
      sql.exec("INSERT INTO _schema_migrations (version, applied_at) VALUES (1, 1700000000)");
      expect(
        sql.exec<{ version: number }>("SELECT version FROM _schema_migrations").toArray(),
      ).toEqual([{ version: 1 }]);

      // Seed real v1 rows
      const v1Cid = testRecordCid(101);
      sql.exec(
        "INSERT INTO repo_meta (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (1, ?, 'did:plc:v1owner', 'v1', 'v1', 'sha256', 'public', 'anyone', 'main', 'from v1', 1700000000)",
        repoDid,
      );
      sql.exec(
        "INSERT INTO at_records (collection, rkey, cid, body) VALUES ('org.tangled.track.ticket', 't1', ?, ?)",
        v1Cid,
        new Uint8Array([0x01, 0x02]),
      );

      // Run full WASM migrations -> upgrades v1 -> v3 in place (and initializes staging tables)
      const host = createSqlHost(state.storage);
      doMigrateRepo(host, 1_700_000_001);
      // Idempotent re-run must be a clean no-op
      doMigrateRepo(host, 1_700_000_002);

      expect(
        sql
          .exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC")
          .toArray(),
      ).toEqual([{ version: 1 }, { version: 2 }, { version: 3 }]);
    });

    // Existing v1 rows survived intact
    const v1Cid = testRecordCid(101);
    const existingRec = parseEnvelope<StoredRecordDto | null>(
      await repoStub.rpc(
        "getRecord",
        JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "t1" }),
      ),
    );
    expect("ok" in existingRec && existingRec.ok?.cid).toBe(v1Cid);

    // New v2 `record_versions` RPC works immediately after upgrade
    const headCid = testRecordCid(102);
    const v2Cid = testRecordCid(103);
    expect(
      parseEnvelope(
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
      ),
    ).toHaveProperty("ok");

    const versionsAfterUpgrade = parseEnvelope<{ total: number; versions: { cid?: string }[] }>(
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
    );
    expect(versionsAfterUpgrade).toMatchObject({
      ok: { total: 1, versions: [{ cid: v2Cid }] },
    });

    // 2. RegistryDO live v1 -> v2 upgrade (`0001_init.sql` -> `0002_lease_version.sql`)
    const regStub = env.REGISTRY_DO.getByName("migration-v1-v2-registry");
    const seededRepoDid = "did:plc:v1regrepo000000000000001";
    await runInDurableObject(regStub, (_instance, state) => {
      const sql = state.storage.sql;
      const tables = sql
        .exec<{ name: string }>(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
        )
        .toArray();
      for (const { name } of tables) {
        sql.exec(`DROP TABLE "${name.replace(/"/g, '""')}"`);
      }

      // Apply ONLY v1 migration & seed v1 data
      sql.exec(
        "CREATE TABLE IF NOT EXISTS _schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
      );
      sql.exec(registryInitSql);
      sql.exec("INSERT INTO _schema_migrations (version, applied_at) VALUES (1, 1700000000)");
      sql.exec(
        "INSERT INTO repos (did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (?, 'did:plc:v1owner', 'r1', 'r1', 'sha256', 'public', 'anyone', 'main', NULL, 1700000000)",
        seededRepoDid,
      );

      // Upgrade v1 -> v2 + idempotent re-run via WASM
      const host = createSqlHost(state.storage);
      doMigrateRegistry(host, 1_700_000_001);
      doMigrateRegistry(host, 1_700_000_002);

      expect(
        sql
          .exec<{ version: number }>("SELECT version FROM _schema_migrations ORDER BY version ASC")
          .toArray(),
      ).toEqual([{ version: 1 }, { version: 2 }]);
    });

    // Existing v1 repo survived + new v2 lease_version RPC works
    const survivingRepo = parseEnvelope<{ did: string } | null>(
      await regStub.registryRpc("getRepo", JSON.stringify({ did: seededRepoDid })),
    );
    expect("ok" in survivingRepo && survivingRepo.ok?.did).toBe(seededRepoDid);

    expect(
      parseEnvelope<number>(
        await regStub.registryRpc(
          "currentLeaseVersion",
          JSON.stringify({ min_floor: 0, initial_floor: 50 }),
        ),
      ),
    ).toEqual({ ok: 50 });
    expect(
      parseEnvelope<number>(
        await regStub.registryRpc("advanceLeaseVersion", JSON.stringify({ min_version: 1 })),
      ),
    ).toEqual({ ok: 51 });
  });

  it("enforces fail-fast config parsing, minimal 9-var ComputeContainer env, and single-flight cold-start readiness", async () => {
    expect(() =>
      buildKnotConfig({ ...env, PRUSIK_QUOTA_REPO_BYTES: "1GB" }),
    ).toThrow(/PRUSIK_QUOTA_REPO_BYTES/);
    expect(() =>
      buildKnotConfig({ ...env, PRUSIK_QUOTA_OWNER_BYTES: "-10" }),
    ).toThrow(/PRUSIK_QUOTA_OWNER_BYTES/);
    expect(() =>
      buildKnotConfig({ ...env, PRUSIK_OBJECT_FORMAT: "md5" }),
    ).toThrow(/PRUSIK_OBJECT_FORMAT/);
    expect(() =>
      buildKnotConfig({ ...env, PRUSIK_OPEN_ADMISSION: "maybe" }),
    ).toThrow(/PRUSIK_OPEN_ADMISSION/);
    expect(() =>
      buildKnotConfig({ ...env, PRUSIK_COMPACTION_MIN_L0_PACKS: "1.5" }),
    ).toThrow(/PRUSIK_COMPACTION_MIN_L0_PACKS/);

    expect(resolveComputePoolSize(env)).toBe(4);
    expect(resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "8" })).toBe(8);
    expect(() => resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "0" })).toThrow(
      /PRUSIK_COMPUTE_POOL_SIZE/,
    );
    expect(() => resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "nope" })).toThrow(
      /PRUSIK_COMPUTE_POOL_SIZE/,
    );

    expect(DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES).toBe(8 * 1024 * 1024);
    expect(resolveComputeOffloadThresholdBytes(env)).toBe(8 * 1024 * 1024);
    expect(
      resolveComputeOffloadThresholdBytes({
        ...env,
        PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "262144",
      }),
    ).toBe(262144);
    expect(resolveMaxBodyBytes(env)).toBeNull();
    expect(resolveMaxBodyBytes({ ...env, PRUSIK_MAX_BODY_BYTES: "16777216" })).toBe(16777216);
    expect(() => resolveMaxBodyBytes({ ...env, PRUSIK_MAX_BODY_BYTES: "0" })).toThrow(
      /PRUSIK_MAX_BODY_BYTES/,
    );
    expect(resolveHttpRequestTimeoutSecs(env)).toBeNull();
    expect(resolveHttpRequestTimeoutSecs({ ...env, PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "90" })).toBe(
      90,
    );
    expect(() =>
      resolveHttpRequestTimeoutSecs({ ...env, PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "0" }),
    ).toThrow(/PRUSIK_HTTP_REQUEST_TIMEOUT_SECS/);

    const partialCfg = buildKnotConfig({
      ...env,
      PRUSIK_OBJECT_FORMAT: "",
      PRUSIK_COMPACTION_MIN_L0_PACKS: "8",
      PRUSIK_ADMIN_SECRET: "  admin-secret-123  ",
    });
    expect(partialCfg.default_object_format).toBe("sha1");
    expect(partialCfg.compaction_policy).toEqual({ min_l0_packs: 8 });
    expect("runtime_profile" in partialCfg).toBe(false);
    expect("compute_offload_enabled" in partialCfg).toBe(false);
    expect(partialCfg.admin_secret).toBe("admin-secret-123");
    expect(buildKnotConfig({ ...env, PRUSIK_ADMIN_SECRET: "   " }).admin_secret).toBeUndefined();

    // ComputeContainer env fails fast without secret or S3 creds, and emits ONLY the 8 real `prusik compute` vars
    expect(() =>
      buildContainerEnv({ ...env, PRUSIK_COMPUTE_SECRET: undefined }),
    ).toThrow(/PRUSIK_COMPUTE_SECRET/);
    expect(() =>
      buildContainerEnv({
        ...env,
        PRUSIK_COMPUTE_SECRET: "secret-123",
        PRUSIK_S3_ACCOUNT_ID: undefined,
      }),
    ).toThrow(/PRUSIK_S3_/);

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
    expect(containerVars.PRUSIK_DATA_DIR).toBeUndefined();

    const tunedContainerVars = buildContainerEnv({
      ...containerEnv,
      PRUSIK_MAX_BODY_BYTES: "33554432",
      PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "120",
      PRUSIK_COMPACTION_MIN_L0_PACKS: "6",
      PRUSIK_COMPACTION_MAX_L0_BYTES: "67108864",
      PRUSIK_COMPACTION_RETIRE_GRACE_SECS: "300",
    });
    expect(tunedContainerVars).toEqual({
      ...containerVars,
      PRUSIK_MAX_BODY_BYTES: "33554432",
      PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: "120",
    });

    // Single-flight cold-start readiness: concurrent requests wait for health probe before hitting `:8080`
    let startCount = 0;
    let running = false;
    let healthResolved = false;
    let releaseHealth!: () => void;
    const healthGate = new Promise<void>((resolve) => {
      releaseHealth = () => {
        healthResolved = true;
        resolve();
      };
    });
    const workloadSawReady: boolean[] = [];

    const fakeContainer = {
      get running() {
        return running;
      },
      getTcpPort() {
        return {
          async fetch(input: RequestInfo | URL) {
            const url =
              typeof input === "string"
                ? input
                : input instanceof URL
                  ? input.toString()
                  : input.url;
            if (url.endsWith("/xrpc/_health")) {
              await healthGate;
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
    }) as ComputeContainer;

    const req1 = computeDo.fetch(
      new Request("http://container/_internal/compute/compact", { method: "POST" }),
    );
    const req2 = computeDo.fetch(
      new Request("http://container/_internal/compute/compact", { method: "POST" }),
    );
    // Neither workload request may bypass `/xrpc/_health` while `:8080` is still binding
    await Promise.resolve();
    expect(workloadSawReady).toEqual([]);
    releaseHealth();
    const [r1, r2] = await Promise.all([req1, req2]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(startCount).toBe(1);
    expect(workloadSawReady).toEqual([true, true]);
  });

  it("classifies body route limits, enforces 4 MiB vs 64 MiB caps, clamps max_response_bytes, and preserves warm wasm32 IdentityCache", async () => {
    expect(classifyRequestBodyRoute("POST", "/did%3Aplc%3Aabc/git-receive-pack")).toEqual({
      limitBytes: MAX_LARGE_BODY_BYTES,
      isReceivePack: true,
    });
    expect(classifyRequestBodyRoute("POST", "/did%3Aplc%3Aabc/git%2Dreceive%2Dpack")).toEqual({
      limitBytes: MAX_LARGE_BODY_BYTES,
      isReceivePack: true,
    });
    expect(classifyRequestBodyRoute("POST", "/alice.test/my%20repo/git%2Dreceive%2Dpack")).toEqual({
      limitBytes: MAX_LARGE_BODY_BYTES,
      isReceivePack: true,
    });
    expect(classifyRequestBodyRoute("POST", "/%ZZ/git-receive-pack")).toEqual({
      limitBytes: MAX_DEFAULT_BODY_BYTES,
      isReceivePack: false,
    });
    expect(classifyRequestBodyRoute("POST", "/alice.test/demo/git-upload-pack")).toEqual({
      limitBytes: MAX_LARGE_BODY_BYTES,
      isReceivePack: false,
    });
    expect(classifyRequestBodyRoute("POST", "/xrpc/com.atproto.repo.uploadBlob")).toEqual({
      limitBytes: MAX_LARGE_BODY_BYTES,
      isReceivePack: false,
    });
    expect(classifyRequestBodyRoute("POST", "/xrpc/org.tangled.temp.server.uploadBlob")).toEqual({
      limitBytes: MAX_LARGE_BODY_BYTES,
      isReceivePack: false,
    });
    expect(
      classifyRequestBodyRoute("PUT", `/did%3Aplc%3Aabc/info/lfs/objects/${"aa".repeat(32)}`),
    ).toEqual({
      limitBytes: MAX_LARGE_BODY_BYTES,
      isReceivePack: false,
    });
    expect(classifyRequestBodyRoute("POST", "/xrpc/com.atproto.repo.createRecord")).toEqual({
      limitBytes: MAX_DEFAULT_BODY_BYTES,
      isReceivePack: false,
    });
    expect(classifyRequestBodyRoute("POST", "/did:plc:abc/info/lfs/objects/batch")).toEqual({
      limitBytes: MAX_DEFAULT_BODY_BYTES,
      isReceivePack: false,
    });
    expect(classifyRequestBodyRoute("POST", "/did:plc:abc/info/lfs/objects/verify")).toEqual({
      limitBytes: MAX_DEFAULT_BODY_BYTES,
      isReceivePack: false,
    });
    expect(classifyRequestBodyRoute("POST", "/alice.test/demo/info/lfs/objects/verify")).toEqual({
      limitBytes: MAX_DEFAULT_BODY_BYTES,
      isReceivePack: false,
    });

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

  it("paginates queryCommits for both tip=null (SQL tie-breaking) and tip!=null merge-graph (CommitMaxHeap cursor resume)", async () => {
    const repoDid = "did:plc:sqlcommitpage00000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(contractRepo(repoDid))))).toEqual(
      { ok: null },
    );

    const treeOid = "01".repeat(32);
    const cRoot = "10".repeat(32);
    const cBranchA = "20".repeat(32);
    const cBranchB = "30".repeat(32);
    const cMerge = "40".repeat(32);
    const cUnrelated = "50".repeat(32);

    expect(
      await rpcCommitPush(stub, {
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: cMerge } }],
        pack: {
          meta: {
            pack_id: "pack-commit-page",
            level: 0,
            byte_size: 256,
            object_count: 5,
            state: "Active",
            created_at_secs: 400,
          },
          index: {
            kind: "inline",
            objects: [],
            commits: [
              {
                oid: cRoot,
                tree_oid: treeOid,
                parents: [],
                author_time: 100,
                committer_time: 100,
                author_line: "A <a@test>",
                summary: "root",
              },
              {
                oid: cBranchB,
                tree_oid: treeOid,
                parents: [cRoot],
                author_time: 200,
                committer_time: 200,
                author_line: "A <a@test>",
                summary: "branch-b",
              },
              {
                oid: cBranchA,
                tree_oid: treeOid,
                parents: [cRoot],
                author_time: 200,
                committer_time: 200,
                author_line: "A <a@test>",
                summary: "branch-a",
              },
              {
                oid: cMerge,
                tree_oid: treeOid,
                parents: [cBranchA, cBranchB],
                author_time: 300,
                committer_time: 300,
                author_line: "A <a@test>",
                summary: "merge",
              },
              {
                oid: cUnrelated,
                tree_oid: treeOid,
                parents: [],
                author_time: 400,
                committer_time: 400,
                author_line: "A <a@test>",
                summary: "unrelated branch",
              },
            ],
          },
        },
      }),
    ).toEqual({ ok: null });

    // 1. tip=null SQL pagination orders by (committer_time DESC, oid ASC)
    const sqlPage1 = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: null, limit: 3 })),
    );
    expect("ok" in sqlPage1 && sqlPage1.ok.commits.map((c) => c.oid)).toEqual([
      cUnrelated,
      cMerge,
      cBranchA,
    ]);
    expect("ok" in sqlPage1 && sqlPage1.ok.next_cursor).toBe(cBranchA);

    const sqlPage2 = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: cBranchA, limit: 3 })),
    );
    expect("ok" in sqlPage2 && sqlPage2.ok.commits.map((c) => c.oid)).toEqual([cBranchB, cRoot]);
    expect("ok" in sqlPage2 && sqlPage2.ok.next_cursor).toBeNull();

    expect(
      parseEnvelope<CommitGraphPageDto>(
        await stub.rpc(
          "queryCommits",
          JSON.stringify({ tip: null, cursor: "ff".repeat(32), limit: 2 }),
        ),
      ),
    ).toEqual({ ok: { commits: [], next_cursor: null } });

    expect(
      parseEnvelope<CommitGraphPageDto>(
        await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: "not-hex", limit: 2 })),
      ),
    ).toMatchObject({ err: { code: "invalid_input" } });

    // 2. tip!=null merge-graph CommitMaxHeap pagination walks reachable diamond DAG only
    //    (excludes cUnrelated) and resumes cleanly across pages without duplicating cRoot!
    const tipPage1 = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: cMerge, cursor: null, limit: 2 })),
    );
    expect("ok" in tipPage1 && tipPage1.ok.commits.map((c) => c.oid)).toEqual([cMerge, cBranchA]);
    expect("ok" in tipPage1 && tipPage1.ok.next_cursor).toBe(cBranchA);

    const tipPage2 = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: cMerge, cursor: cBranchA, limit: 2 })),
    );
    expect("ok" in tipPage2 && tipPage2.ok.commits.map((c) => c.oid)).toEqual([cBranchB, cRoot]);
    expect("ok" in tipPage2 && tipPage2.ok.next_cursor).toBeNull();

    // 3. countReachableCommits counts unique reachable commits across diamond merge DAG & handles missing tip / missing repo
    expect(
      parseEnvelope<number>(
        await stub.rpc("countReachableCommits", JSON.stringify({ tip: cMerge })),
      ),
    ).toEqual({ ok: 4 });
    expect(
      parseEnvelope<number>(
        await stub.rpc("countReachableCommits", JSON.stringify({ tip: cBranchA })),
      ),
    ).toEqual({ ok: 2 });
    expect(
      parseEnvelope<number>(
        await stub.rpc("countReachableCommits", JSON.stringify({ tip: cUnrelated })),
      ),
    ).toEqual({ ok: 1 });
    expect(
      parseEnvelope<number>(
        await stub.rpc("countReachableCommits", JSON.stringify({ tip: "ff".repeat(32) })),
      ),
    ).toEqual({ ok: 0 });
    const missingRepoStub = env.REPO_DO.getByName("did:plc:missingcountrepo000001");
    expect(
      parseEnvelope<number>(
        await missingRepoStub.rpc("countReachableCommits", JSON.stringify({ tip: cMerge })),
      ),
    ).toMatchObject({ err: { code: "not_found" } });
  });

  it("counts >256 reachable commits in batched SQLite traversal and paginates deep merge DAG via batched queryCommits(tip)", async () => {
    const repoDid = "did:plc:deepdagcommits00000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(contractRepo(repoDid))))).toEqual(
      { ok: null },
    );

    const treeOid = "02".repeat(32);
    const oidFor = (prefix: number, n: number) =>
      `${prefix.toString(16).padStart(2, "0")}${n.toString(16).padStart(62, "0")}`;

    // Build a 310-commit DAG with 100 chained diamond merges (root + 100*(left, right, merge) + 9 tail)
    // plus 5 unreachable commits so both >256 batching and exact (committer_time DESC, arrival ASC) ordering are exercised.
    const rootOid = oidFor(0x01, 0);
    const commits: {
      oid: string;
      tree_oid: string;
      parents: string[];
      author_time: number;
      committer_time: number;
      author_line: string;
      summary: string;
    }[] = [
      {
        oid: rootOid,
        tree_oid: treeOid,
        parents: [],
        author_time: 100,
        committer_time: 100,
        author_line: "A <a@test>",
        summary: "root",
      },
    ];

    const expectedOrder: string[] = [];
    let prev = rootOid;
    let time = 100;
    for (let i = 1; i <= 100; i++) {
      time += 10;
      const left = oidFor(0x02, i);
      const right = oidFor(0x03, i);
      const merge = oidFor(0x04, i);
      // Give left and right the SAME committer_time so arrival order (merge lists [left, right]) breaks ties!
      commits.push(
        {
          oid: left,
          tree_oid: treeOid,
          parents: [prev],
          author_time: time,
          committer_time: time,
          author_line: "A <a@test>",
          summary: `left-${i}`,
        },
        {
          oid: right,
          tree_oid: treeOid,
          parents: [prev],
          author_time: time,
          committer_time: time,
          author_line: "A <a@test>",
          summary: `right-${i}`,
        },
        {
          oid: merge,
          tree_oid: treeOid,
          parents: [left, right],
          author_time: time + 5,
          committer_time: time + 5,
          author_line: "A <a@test>",
          summary: `merge-${i}`,
        },
      );
      expectedOrder.unshift(merge, left, right);
      prev = merge;
    }
    for (let i = 1; i <= 9; i++) {
      time += 10;
      const linear = oidFor(0x05, i);
      commits.push({
        oid: linear,
        tree_oid: treeOid,
        parents: [prev],
        author_time: time,
        committer_time: time,
        author_line: "A <a@test>",
        summary: `tail-${i}`,
      });
      expectedOrder.unshift(linear);
      prev = linear;
    }
    expectedOrder.push(rootOid);
    const tipOid = prev;
    expect(expectedOrder).toHaveLength(310);

    // Add 5 unreachable commits on a separate history
    for (let i = 1; i <= 5; i++) {
      commits.push({
        oid: oidFor(0x09, i),
        tree_oid: treeOid,
        parents: i === 1 ? [] : [oidFor(0x09, i - 1)],
        author_time: 999_999 + i,
        committer_time: 999_999 + i,
        author_line: "B <b@test>",
        summary: `orphan-${i}`,
      });
    }

    expect(
      await rpcCommitPush(stub, {
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: tipOid } }],
        pack: {
          meta: {
            pack_id: "pack-deep-dag",
            level: 0,
            byte_size: 4096,
            object_count: commits.length,
            state: "Active",
            created_at_secs: 1_700_000_000,
          },
          index: {
            kind: "inline",
            objects: [],
            commits,
          },
        },
      }),
    ).toEqual({ ok: null });

    // countReachableCommits traverses >256 reachable commits accurately and ignores the 5 unreachable commits
    expect(
      parseEnvelope<number>(
        await stub.rpc("countReachableCommits", JSON.stringify({ tip: tipOid })),
      ),
    ).toEqual({ ok: 310 });
    expect(
      parseEnvelope<number>(
        await stub.rpc("countReachableCommits", JSON.stringify({ tip: oidFor(0x09, 5) })),
      ),
    ).toEqual({ ok: 5 });

    // Paginate through all 310 commits in slices of 37 using queryCommits(tip)
    const walked: string[] = [];
    let cursor: string | null = null;
    while (true) {
      const raw = await stub.rpc("queryCommits", JSON.stringify({ tip: tipOid, cursor, limit: 37 }));
      const page: RpcEnvelope<CommitGraphPageDto> = parseEnvelope<CommitGraphPageDto>(raw);
      expect("ok" in page).toBe(true);
      if (!("ok" in page)) {
        break;
      }
      for (const c of page.ok.commits) {
        walked.push(c.oid);
      }
      cursor = page.ok.next_cursor;
      if (cursor === null) {
        break;
      }
    }
    expect(walked).toEqual(expectedOrder);
  });

  it("handles >100-param batches (150 OIDs / 150 CIDs via json_each), full-over-delta upsert, prefetchCommitGraph, and listRecordVersions tombstones/pagination", async () => {
    const repoDid = "did:plc:batchcontractrepo00000001";
    const repoStub = env.REPO_DO.getByName(repoDid);
    expect(
      parseEnvelope(await repoStub.rpc("createRepo", JSON.stringify(contractRepo(repoDid)))),
    ).toEqual({ ok: null });

    const hexOid = (n: number) => n.toString(16).padStart(40, "0");
    const treeOid = hexOid(0xaaaa);
    const commits = Array.from({ length: 5 }, (_, idx) => ({
      oid: hexOid(idx + 1),
      tree_oid: treeOid,
      parents: idx === 0 ? [] : [hexOid(idx)],
      author_time: 1_700_000_000 + idx * 10,
      committer_time: 1_700_000_000 + idx * 10,
      author_line: "Alice <alice@example.test>",
      summary: `commit ${idx + 1}`,
    }));

    // 150 unique objects (> 100 Cloudflare DO SQLite bind-parameter limit!)
    const objects = Array.from({ length: 150 }, (_, idx) => ({
      oid: hexOid(100 + idx),
      kind: "blob" as const,
      pack_id: "pack-batch",
      pack_offset: 12 + idx * 16,
      compressed_len: 16,
      uncompressed_len: 12,
      // Build a 3-hop delta chain at 103 -> 102 -> 101 -> 100 (base).
      delta_base: idx >= 1 && idx <= 3 ? hexOid(100 + idx - 1) : null,
    }));

    expect(
      await rpcCommitPush(repoStub, {
        ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: hexOid(5) } }],
        pack: {
          meta: {
            pack_id: "pack-batch",
            level: 0,
            byte_size: 4096,
            object_count: 150,
            state: "Active",
            created_at_secs: 1_700_000_100,
          },
          index: {
            kind: "inline",
            objects,
            commits,
          },
        },
      }),
    ).toEqual({ ok: null });

    // 1. prefetchCommitGraph walks chain and honors stop_at/limit
    const fullChain = parseEnvelope<Array<{ oid: string }>>(
      await repoStub.rpc(
        "prefetchCommitGraph",
        JSON.stringify({ starts: [hexOid(5)], stop_at: [], limit: 100 }),
      ),
    );
    expect("ok" in fullChain && fullChain.ok.map((c) => c.oid)).toEqual([
      hexOid(5),
      hexOid(4),
      hexOid(3),
      hexOid(2),
      hexOid(1),
    ]);

    const stoppedChain = parseEnvelope<Array<{ oid: string }>>(
      await repoStub.rpc(
        "prefetchCommitGraph",
        JSON.stringify({ starts: [hexOid(5)], stop_at: [hexOid(3)], limit: 100 }),
      ),
    );
    expect("ok" in stoppedChain && stoppedChain.ok.map((c) => c.oid)).toEqual([
      hexOid(5),
      hexOid(4),
      hexOid(3),
    ]);

    // 2. lookupObjects with 150 unique OIDs (>100 bind cap!) via json_each + unhex
    const queryOids = [...objects.map((o) => o.oid), hexOid(9999), hexOid(100)];
    const directLookup = parseEnvelope<PackLocationDto[]>(
      await repoStub.rpc("lookupObjects", JSON.stringify({ oids: queryOids, max_delta_depth: 0 })),
    );
    expect("ok" in directLookup).toBe(true);
    if ("ok" in directLookup) {
      // Deduplicated, missing OID omitted -> exactly 150 found rows
      expect(directLookup.ok).toHaveLength(150);
      expect(new Set(directLookup.ok.map((o) => o.oid)).size).toBe(150);
    }

    // 2b. lookupObjects with max_delta_depth > 0 resolves transitive delta chains
    const fullDeltaChain = parseEnvelope<PackLocationDto[]>(
      await repoStub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [hexOid(103), hexOid(9999)], max_delta_depth: 10 }),
      ),
    );
    expect("ok" in fullDeltaChain && fullDeltaChain.ok.map((o) => o.oid).sort()).toEqual([
      hexOid(100),
      hexOid(101),
      hexOid(102),
      hexOid(103),
    ]);

    const cappedDeltaChain = parseEnvelope<PackLocationDto[]>(
      await repoStub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [hexOid(103)], max_delta_depth: 1 }),
      ),
    );
    expect("ok" in cappedDeltaChain && cappedDeltaChain.ok.map((o) => o.oid).sort()).toEqual([
      hexOid(102),
      hexOid(103),
    ]);

    // 2c. applyGitPush full object supersedes prior delta row (while delta never overwrites full)
    expect(
      await rpcCommitPush(repoStub, {
        pack: {
          meta: {
            pack_id: "pack-full-upgrade",
            level: 0,
            byte_size: 128,
            object_count: 2,
            state: "Active",
            created_at_secs: 1_700_000_200,
          },
          index: {
            kind: "inline",
            objects: [
              // Upgrade existing delta (101) to full object
              {
                oid: hexOid(101),
                kind: "blob",
                pack_id: "pack-full-upgrade",
                pack_offset: 12,
                compressed_len: 20,
                uncompressed_len: 12,
                delta_base: null,
              },
              // Attempt to overwrite existing full object (100) with a delta -> MUST keep full!
              {
                oid: hexOid(100),
                kind: "blob",
                pack_id: "pack-full-upgrade",
                pack_offset: 32,
                compressed_len: 8,
                uncompressed_len: 12,
                delta_base: hexOid(101),
              },
            ],
            commits: [],
          },
        },
      }),
    ).toEqual({ ok: null });

    const afterUpgrade = parseEnvelope<PackLocationDto[]>(
      await repoStub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [hexOid(100), hexOid(101)], max_delta_depth: 0 }),
      ),
    );
    expect("ok" in afterUpgrade).toBe(true);
    if ("ok" in afterUpgrade) {
      const loc100 = afterUpgrade.ok.find((o) => o.oid === hexOid(100))!;
      const loc101 = afterUpgrade.ok.find((o) => o.oid === hexOid(101))!;
      expect(loc100.pack_id).toBe("pack-batch");
      expect(loc100.delta_base).toBeNull();
      expect(loc101.pack_id).toBe("pack-full-upgrade");
      expect(loc101.delta_base).toBeNull();
    }

    // 3. listRecordVersions (tombstone cid: null + newest_first: false + offset > 0)
    //    + historicalRecordBlocks with 150 unique CIDs (>100 cap!) + GROUP BY cid dedup on revert
    const headCid = testRecordCid(500);
    const mkCid = (i: number) => testRecordCid(1_000 + i);
    const cids150 = Array.from({ length: 150 }, (_, i) => mkCid(i + 1));

    // Seed 150 distinct versioned records in one commitRecords batch
    expect(
      parseEnvelope(
        await repoStub.rpc(
          "commitRecords",
          JSON.stringify({
            writes: cids150.map((cid, idx) => ({
              collection: "org.tangled.track.ticket",
              rkey: `hist-${idx}`,
              swap: { kind: "any" },
              write: { kind: "put", cid, body_b64: btoa(`body-${idx}`) },
              social: null,
              version: {
                change_id: idx.toString(16).padStart(40, "0"),
                editor: "did:plc:alice000000000000000001",
                created_at: "2026-12-30T10:00:00Z",
              },
            })),
            at_commit: {
              head: { cid: headCid, rev: testTid(30), data_cid: headCid },
              commit_bytes_b64: btoa("head"),
            },
            outbox: null,
          }),
        ),
      ),
    ).toHaveProperty("ok");

    // On `hist-0`: update to new CID -> revert back to cids150[0] (duplicate CID!) -> delete (tombstone cid: null)
    const vMidCid = mkCid(999);
    let stepIdx = 31;
    for (const [, write] of [
      [
        "update",
        {
          collection: "org.tangled.track.ticket",
          rkey: "hist-0",
          swap: { kind: "matches", cid: cids150[0] },
          write: { kind: "put", cid: vMidCid, body_b64: btoa("body-mid") },
          social: null,
          version: {
            change_id: "b".repeat(40),
            editor: "did:plc:alice000000000000000001",
            created_at: "2026-12-30T10:01:00Z",
          },
        },
      ],
      [
        "revert",
        {
          collection: "org.tangled.track.ticket",
          rkey: "hist-0",
          swap: { kind: "matches", cid: vMidCid },
          write: { kind: "put", cid: cids150[0], body_b64: btoa("body-0") },
          social: null,
          version: {
            change_id: "c".repeat(40),
            editor: "did:plc:alice000000000000000001",
            created_at: "2026-12-30T10:02:00Z",
          },
        },
      ],
      [
        "delete",
        {
          collection: "org.tangled.track.ticket",
          rkey: "hist-0",
          swap: { kind: "matches", cid: cids150[0] },
          write: { kind: "delete" },
          social: null,
          version: {
            change_id: "d".repeat(40),
            editor: "did:plc:alice000000000000000001",
            created_at: "2026-12-30T10:03:00Z",
          },
        },
      ],
    ] as const) {
      expect(
        parseEnvelope(
          await repoStub.rpc(
            "commitRecords",
            JSON.stringify({
              writes: [write],
              at_commit: {
                head: { cid: headCid, rev: testTid(stepIdx++), data_cid: headCid },
                commit_bytes_b64: btoa("head"),
              },
              outbox: null,
            }),
          ),
        ),
      ).toHaveProperty("ok");
    }

    // newest_first: true, offset: 0 -> first entry is the delete tombstone (no cid field)
    const verNewest = parseEnvelope<{
      total: number;
      versions: Array<{ cid?: string; change_id: string }>;
    }>(
      await repoStub.rpc(
        "listRecordVersions",
        JSON.stringify({
          collection: "org.tangled.track.ticket",
          rkey: "hist-0",
          limit: 2,
          offset: 0,
          newest_first: true,
        }),
      ),
    );
    expect(verNewest).toEqual({
      ok: {
        total: 4,
        versions: [
          {
            change_id: "d".repeat(40),
            editor: "did:plc:alice000000000000000001",
            created_at: "2026-12-30T10:03:00Z",
          },
          {
            cid: cids150[0],
            change_id: "c".repeat(40),
            editor: "did:plc:alice000000000000000001",
            created_at: "2026-12-30T10:02:00Z",
          },
        ],
      },
    });
    if ("ok" in verNewest) {
      expect("cid" in verNewest.ok.versions[0]!).toBe(false);
    }

    // newest_first: false + offset > 0 -> oldest-first slice skips initial entry
    const verOldestOffset = parseEnvelope<{
      total: number;
      versions: Array<{ cid?: string; change_id: string }>;
    }>(
      await repoStub.rpc(
        "listRecordVersions",
        JSON.stringify({
          collection: "org.tangled.track.ticket",
          rkey: "hist-0",
          limit: 2,
          offset: 1,
          newest_first: false,
        }),
      ),
    );
    expect("ok" in verOldestOffset && verOldestOffset.ok.total).toBe(4);
    expect(
      "ok" in verOldestOffset && verOldestOffset.ok.versions.map((v) => v.change_id),
    ).toEqual(["b".repeat(40), "c".repeat(40)]);

    // historicalRecordBlocks with 150 unique CIDs (>100 cap!) returns 150 deduplicated blocks
    // (cids150[0] appears twice in record_versions due to revert, GROUP BY cid deduplicates it!)
    const histBlocks = parseEnvelope<Array<{ cid: string; body_b64: string }>>(
      await repoStub.rpc("historicalRecordBlocks", JSON.stringify({ cids: cids150 })),
    );
    expect("ok" in histBlocks).toBe(true);
    if ("ok" in histBlocks) {
      expect(histBlocks.ok).toHaveLength(150);
      expect(new Set(histBlocks.ok.map((b) => b.cid)).size).toBe(150);
      expect(histBlocks.ok.find((b) => b.cid === cids150[0])?.body_b64).toBe(btoa("body-0"));
      expect(histBlocks.ok.find((b) => b.cid === cids150[149])?.body_b64).toBe(btoa("body-149"));
    }

    // 4. LFS object index RPCs: lookupLfsObjects (150 OIDs via json_each), listLfsObjects, deleteLfsObjects
    const lfsHexOid = (n: number) => n.toString(16).padStart(64, "0");
    const lfsOids150 = Array.from({ length: 150 }, (_, idx) => lfsHexOid(idx + 1));
    const missingLfsOid = lfsHexOid(9999);

    expect(
      parseEnvelope<Record<string, number>>(
        await repoStub.rpc("lookupLfsObjects", JSON.stringify({ oids: [] })),
      ),
    ).toEqual({ ok: {} });
    expect(
      parseEnvelope<number>(
        await repoStub.rpc("deleteLfsObjects", JSON.stringify({ oids: [] })),
      ),
    ).toEqual({ ok: 0 });

    // Seed 150 LFS objects with controlled created_at ordering to test (created_at ASC, oid ASC)
    await runInDurableObject(repoStub, (_instance, state) => {
      for (let idx = 0; idx < lfsOids150.length; idx++) {
        const createdAt = idx < 2 ? 1_700_000_010 : 1_700_000_000 + idx;
        state.storage.sql.exec(
          "INSERT INTO lfs_objects (oid, size, created_at) VALUES (?, ?, ?)",
          lfsOids150[idx]!,
          100 + idx,
          createdAt,
        );
      }
    });

    const lfsLookupAll = parseEnvelope<Record<string, number>>(
      await repoStub.rpc(
        "lookupLfsObjects",
        JSON.stringify({ oids: [...lfsOids150, missingLfsOid, lfsOids150[0]] }),
      ),
    );
    expect("ok" in lfsLookupAll).toBe(true);
    if ("ok" in lfsLookupAll) {
      expect(Object.keys(lfsLookupAll.ok)).toHaveLength(150);
      expect(lfsLookupAll.ok[lfsOids150[0]!]).toBe(100);
      expect(lfsLookupAll.ok[lfsOids150[149]!]).toBe(249);
      expect(lfsLookupAll.ok[missingLfsOid]).toBeUndefined();
    }

    const lfsListed = parseEnvelope<StoredLfsObjectDto[]>(
      await repoStub.rpc("listLfsObjects", "{}"),
    );
    expect("ok" in lfsListed).toBe(true);
    if ("ok" in lfsListed) {
      expect(lfsListed.ok).toHaveLength(150);
      // Lowest created_at (1_700_000_002 for idx=2) comes first; ties at 1_700_000_010 break by oid ASC
      expect(lfsListed.ok[0]).toEqual({
        oid: lfsOids150[2]!,
        size: 102,
        created_at: 1_700_000_002,
      });
      const tiedAtTen = lfsListed.ok.filter((e) => e.created_at === 1_700_000_010);
      expect(tiedAtTen.map((e) => e.oid)).toEqual([lfsOids150[0]!, lfsOids150[1]!, lfsOids150[10]!]);
    }

    // Delete 110 OIDs (>100 bind cap!) plus one missing OID via json_each
    const deleteBatch = [...lfsOids150.slice(0, 110), missingLfsOid];
    expect(
      parseEnvelope<number>(
        await repoStub.rpc("deleteLfsObjects", JSON.stringify({ oids: deleteBatch })),
      ),
    ).toEqual({ ok: 110 });

    const remainingList = parseEnvelope<StoredLfsObjectDto[]>(
      await repoStub.rpc("listLfsObjects", "{}"),
    );
    expect("ok" in remainingList && remainingList.ok).toHaveLength(40);
    const remainingLookup = parseEnvelope<Record<string, number>>(
      await repoStub.rpc(
        "lookupLfsObjects",
        JSON.stringify({ oids: [lfsOids150[0]!, lfsOids150[109]!, lfsOids150[110]!] }),
      ),
    );
    expect(remainingLookup).toEqual({ ok: { [lfsOids150[110]!]: 210 } });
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
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(meta)))).toEqual({ ok: null });

    // NULL description round-trips through DO SQLite <-> WASM binary codec
    const loadedMeta = parseEnvelope<{ description: string | null } | null>(
      await stub.rpc("getRepo", "{}"),
    );
    expect(loadedMeta).toMatchObject({ ok: { did: repoDid, description: null } });

    // Negative author_time (-3600) & committer_time (-7200), empty parents BLOB ([]), and NULL delta_base
    const rootCommitOid = "aa".repeat(32);
    const rootTreeOid = "bb".repeat(32);
    const packId = "codec-edge-pack";
    expect(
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
    ).toEqual({ ok: null });

    const page = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc(
        "queryCommits",
        JSON.stringify({ tip: rootCommitOid, cursor: null, limit: 10 }),
      ),
    );
    expect(page).toEqual({
      ok: {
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
      },
    });

    const objs = parseEnvelope<PackLocationDto[]>(
      await stub.rpc("lookupObjects", JSON.stringify({ oids: [rootCommitOid], max_delta_depth: 0 })),
    );
    expect(objs).toEqual({
      ok: [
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
    });

    // Large microsecond timestamp (~1.7e15+ in i64 LE) on RepoDO admitJti & RegistryDO admitKnotJti
    const expiresMicros = Math.max(1_700_000_000_123_456, Date.now() * 1000 + 60_000_000);
    const jtiPayload = JSON.stringify({
      issuer: "did:plc:codecissuer0000000000001",
      jti: "jti-17e15-edge",
      expires_micros: expiresMicros,
    });
    expect(parseEnvelope<boolean>(await stub.rpc("admitJti", jtiPayload))).toEqual({ ok: true });
    expect(parseEnvelope<boolean>(await stub.rpc("admitJti", jtiPayload))).toEqual({ ok: false });

    const reg = env.REGISTRY_DO.getByName("codec-jti-registry");
    expect(parseEnvelope<boolean>(await reg.registryRpc("admitKnotJti", jtiPayload))).toEqual({
      ok: true,
    });
    expect(parseEnvelope<boolean>(await reg.registryRpc("admitKnotJti", jtiPayload))).toEqual({
      ok: false,
    });

    // Multi-write ATProto commitRecords hitting invalid_swap on write #2 must roll back write #1
    // and head via TX_ROLLBACK_SENTINEL with zero partial writes persisted.
    const cidSeed = testRecordCid(2000);
    const cid1 = testRecordCid(2001);
    const cid2 = testRecordCid(2002);
    const wrongCid = testRecordCid(2003);
    const seedRev = testTid(98);
    expect(
      parseEnvelope(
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
      ),
    ).toEqual({ ok: null });

    const rollbackRes = parseEnvelope(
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
    expect(rollbackRes).toMatchObject({ err: { code: "invalid_swap", current_cid: cidSeed } });
    expect(
      parseEnvelope<StoredRecordDto | null>(
        await stub.rpc(
          "getRecord",
          JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "rollback-first" }),
        ),
      ),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope<StoredRecordDto | null>(
        await stub.rpc(
          "getRecord",
          JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "rollback-second" }),
        ),
      ),
    ).toMatchObject({ ok: { cid: cidSeed } });
    expect(parseEnvelope(await stub.rpc("head", "{}"))).toEqual({
      ok: {
        head: { cid: cidSeed, rev: seedRev, data_cid: cidSeed },
        commit_bytes_b64: new Uint8Array([0xa0]).toBase64(),
      },
    });
  });
});
