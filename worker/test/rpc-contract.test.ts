import {
  createExecutionContext,
  runInDurableObject,
  waitOnExecutionContext,
} from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildKnotConfig, resolveComputePoolSize } from "../src/config.js";
import {
  ComputeContainer,
  buildContainerEnv,
  waitForContainerReady,
} from "../src/do/compute-container.js";
import { FIREHOSE_MIGRATIONS } from "../src/do/firehose.js";
import { REGISTRY_MIGRATIONS } from "../src/do/registry.js";
import { COMPACTION_RETRY_KEY, runRepoAlarm } from "../src/do/repo/alarm.js";
import type {
  BlobListPageDto,
  PrivateOpsPageDto,
  RecordCidEntryDto,
  StoredRecordDto,
} from "../src/do/repo/atproto-store.js";
import type {
  CommitGraphPageDto,
  PackMetaDto,
  RefSnapshotDto,
} from "../src/do/repo/git-store.js";
import { REPO_MIGRATIONS } from "../src/do/repo/index.js";
import { applyMigrationsInTransaction } from "../src/do/util.js";
import {
  MAX_DEFAULT_BODY_BYTES,
  MAX_LARGE_BODY_BYTES,
  isReceivePackRoute,
  requestBodyLimitBytes,
} from "../src/index.js";
import { bytesToBase64 } from "../src/lib/encoding.js";
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  MAX_WORKER_RESPONSE_BYTES,
  resolveMaxResponseBytes,
} from "../src/lib/ssrf.js";
import { createHostBridge } from "../src/runtime/bridge.js";
import {
  SPACE_NOTIFY_LXMS,
  extractSpaceNotifyLxm,
  handleNotifyQueue,
  type SpaceNotifyQueueMessage,
} from "../src/runtime/queue.js";
import { make_info_frame } from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  TEST_KNOT_DID,
  createRepo,
  createTestAccount,
  decodeJwtClaims,
  fetchWithEnv,
  installMockPlc,
  parseEnvelope,
  sampleHostedRepo,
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

describe("Rust<->TS RPC Contract, Schema Migrations, Config & Queue Guarantees", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("exercises RepoDO listRecords, collections, listRecordCids, listBlobs, outbox deletion, empty inline pack, and listPackHeaders", async () => {
    const repoDid = "did:plc:contractrepo000000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(contractRepo(repoDid))))).toEqual(
      { ok: null },
    );

    const dummyCommit = {
      head: { cid: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku", rev: "3lubrptx57d01", data_cid: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku" },
      commit_bytes_b64: bytesToBase64(new Uint8Array([0xa0])),
    };

    // Commit records across two collections + public outbox entry
    const commitRes = parseEnvelope(
      await stub.rpc(
        "commitRecords",
        JSON.stringify({
          writes: [
            {
              collection: "org.tangled.track.ticket",
              rkey: "r001",
              swap: { kind: "must_not_exist" },
              write: { kind: "put", cid: "cid-1", body_b64: bytesToBase64(TEXT_ENCODER.encode("one")) },
              social: { author: "did:plc:a", parent: null, erased: false },
            },
            {
              collection: "org.tangled.track.ticket",
              rkey: "r002",
              swap: { kind: "any" },
              write: { kind: "put", cid: "cid-2", body_b64: bytesToBase64(TEXT_ENCODER.encode("two")) },
              social: { author: "did:plc:a", parent: null, erased: false },
            },
            {
              collection: "org.tangled.track.ticket",
              rkey: "r003",
              swap: { kind: "any" },
              write: { kind: "put", cid: "cid-3", body_b64: bytesToBase64(TEXT_ENCODER.encode("three")) },
              social: { author: "did:plc:b", parent: "r001", erased: false },
            },
            {
              collection: "org.tangled.graph.collaborator",
              rkey: "did:plc:collab0000000000000001",
              swap: { kind: "must_not_exist" },
              write: { kind: "put", cid: "cid-c", body_b64: bytesToBase64(TEXT_ENCODER.encode("c")) },
              social: null,
            },
          ],
          at_commit: dummyCommit,
          outbox: {
            repo_did: repoDid,
            rev: "3lubrptx57d01",
            visibility: "public",
            frame_b64: bytesToBase64(new Uint8Array([1, 2, 3])),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: 0,
          },
        }),
      ),
    );
    expect("ok" in commitRes).toBe(true);

    // collections RPC
    const collections = parseEnvelope<string[]>(await stub.rpc("collections", "{}"));
    expect(collections).toEqual({
      ok: ["org.tangled.graph.collaborator", "org.tangled.track.ticket"],
    });

    // listRecordCids RPC returns { collection, rkey, cid } in canonical order with zero body_b64
    const recordCids = parseEnvelope<RecordCidEntryDto[]>(await stub.rpc("listRecordCids", "{}"));
    expect(recordCids).toEqual({
      ok: [
        {
          collection: "org.tangled.graph.collaborator",
          rkey: "did:plc:collab0000000000000001",
          cid: "cid-c",
        },
        { collection: "org.tangled.track.ticket", rkey: "r001", cid: "cid-1" },
        { collection: "org.tangled.track.ticket", rkey: "r002", cid: "cid-2" },
        { collection: "org.tangled.track.ticket", rkey: "r003", cid: "cid-3" },
      ],
    });
    if ("ok" in recordCids) {
      for (const entry of recordCids.ok) {
        expect("body_b64" in entry).toBe(false);
      }
    }

    // listRecords RPC: descending (default) + cursor + ascending (reverse: true)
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

    // registerBlob + listBlobs RPC (since + cursor + limit)
    for (const [cid, rev] of [
      ["bafkreia001", "3lubrptx57d01"],
      ["bafkreia002", "3lubrptx57d02"],
      ["bafkreia003", "3lubrptx57d03"],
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

    const blobsPage1 = parseEnvelope<BlobListPageDto>(
      await stub.rpc(
        "listBlobs",
        JSON.stringify({ since: "3lubrptx57d01", cursor: null, limit: 1 }),
      ),
    );
    expect(blobsPage1).toEqual({
      ok: { cids: ["bafkreia002"], next_cursor: "bafkreia002" },
    });

    const blobsPage2 = parseEnvelope<BlobListPageDto>(
      await stub.rpc(
        "listBlobs",
        JSON.stringify({ since: "3lubrptx57d01", cursor: "bafkreia002", limit: 5 }),
      ),
    );
    expect(blobsPage2).toEqual({
      ok: { cids: ["bafkreia003"], next_cursor: null },
    });

    // markOutboxDelivered DELETES delivered public outbox rows instead of keeping CAR BLOBs forever
    expect(
      parseEnvelope(
        await stub.rpc("markOutboxDelivered", JSON.stringify({ rev: "3lubrptx57d01" })),
      ),
    ).toEqual({ ok: null });
    const remainingPublicRows = await runInDurableObject(stub, (_instance, state) =>
      state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM outbox WHERE visibility = 'public'")
        .one().cnt,
    );
    expect(remainingPublicRows).toBe(0);

    // Empty inline_bytes ("") is preserved as Uint8Array(0) (not coerced to SQL NULL)
    const emptyInlinePush = parseEnvelope(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: "aa".repeat(32) } }],
          new_default_branch: null,
          pack: {
            pack_id: "p-empty-inline",
            level: 0,
            byte_size: 0,
            object_count: 0,
            inline_bytes: "",
            state: "Active",
            created_at_secs: 1_700_000_000,
          },
          objects: [],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: {
            repo_did: repoDid,
            rev: "3lubrptx57d02",
            visibility: "private",
            frame_b64: bytesToBase64(new Uint8Array([0x01])),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: 0,
          },
        }),
      ),
    );
    expect("ok" in emptyInlinePush).toBe(true);
    const packs = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packs && packs.ok[0]?.inline_bytes).toBe("");

    // listPackHeaders omits inline_bytes even for inline packs
    const packHeaders = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPackHeaders", "{}"));
    expect("ok" in packHeaders).toBe(true);
    if ("ok" in packHeaders) {
      expect(packHeaders.ok).toHaveLength(1);
      expect(packHeaders.ok[0]?.pack_id).toBe("p-empty-inline");
      expect(packHeaders.ok[0]?.inline_bytes).toBeUndefined();
      expect("inline_bytes" in packHeaders.ok[0]!).toBe(false);
    }

    const privOps = parseEnvelope<PrivateOpsPageDto>(
      await stub.rpc("listPrivateOps", JSON.stringify({ since: null, limit: 10 })),
    );
    expect("ok" in privOps && privOps.ok.ops.map((o) => o.rev)).toEqual(["3lubrptx57d02"]);
  });

  it("rejects unknown SwapCondition/RecordWriteKind/RefTransition variants without mutating state and cleans all user tables on deleteRepo", async () => {
    const repoDid = "did:plc:contractstrict0000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(contractRepo(repoDid))))).toEqual(
      { ok: null },
    );

    const dummyCommit = {
      head: {
        cid: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        rev: "3lubrptx57d01",
        data_cid: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
      },
      commit_bytes_b64: bytesToBase64(new Uint8Array([0xa0])),
    };

    expect(
      parseEnvelope(
        await stub.rpc(
          "commitRecords",
          JSON.stringify({
            writes: [
              {
                collection: "org.tangled.track.ticket",
                rkey: "r001",
                swap: { kind: "must_not_exist" },
                write: { kind: "put", cid: "cid-1", body_b64: bytesToBase64(TEXT_ENCODER.encode("one")) },
                social: null,
              },
            ],
            at_commit: dummyCommit,
            outbox: null,
          }),
        ),
      ),
    ).toMatchObject({ ok: expect.anything() });
    expect(
      parseEnvelope(
        await stub.rpc(
          "registerBlob",
          JSON.stringify({
            cid: "bafkreistict001",
            mime_type: "text/plain",
            size: 3,
            rev: "3lubrptx57d01",
            created_at_secs: 1_700_000_000,
          }),
        ),
      ),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(
        await stub.rpc(
          "commitPush",
          JSON.stringify({
            ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: "aa".repeat(32) } }],
            new_default_branch: null,
            pack: null,
            objects: [],
            commits: [],
            record_writes: [],
            at_commit: null,
            outbox: null,
          }),
        ),
      ),
    ).toMatchObject({ ok: expect.anything() });

    // Exhaustive invalid-variant rejection (SwapCondition, RecordWriteKind, RefTransition)
    const badSwap = parseEnvelope(
      await stub.rpc(
        "commitRecords",
        JSON.stringify({
          writes: [
            {
              collection: "org.tangled.track.ticket",
              rkey: "r001",
              swap: { kind: "bogus_swap" },
              write: { kind: "put", cid: "cid-x", body_b64: bytesToBase64(new Uint8Array([1])) },
              social: null,
            },
          ],
          at_commit: dummyCommit,
          outbox: null,
        }),
      ),
    );
    expect("err" in badSwap && badSwap.err.code).toBe("invalid_input");

    const badWrite = parseEnvelope(
      await stub.rpc(
        "commitRecords",
        JSON.stringify({
          writes: [
            {
              collection: "org.tangled.track.ticket",
              rkey: "r001",
              swap: { kind: "any" },
              write: { kind: "bogus_write" },
              social: null,
            },
          ],
          at_commit: dummyCommit,
          outbox: null,
        }),
      ),
    );
    expect("err" in badWrite && badWrite.err.code).toBe("invalid_input");
    // Must NOT have deleted r001!
    const r001Still = parseEnvelope<StoredRecordDto | null>(
      await stub.rpc(
        "getRecord",
        JSON.stringify({ collection: "org.tangled.track.ticket", rkey: "r001" }),
      ),
    );
    expect("ok" in r001Still && r001Still.ok?.cid).toBe("cid-1");

    const badRefTransition = parseEnvelope(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [{ name: "refs/heads/main", transition: { kind: "force_rewrite" } }],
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
    expect("err" in badRefTransition && badRefTransition.err.code).toBe("invalid_input");
    // Must NOT have deleted refs/heads/main!
    const refsStill = parseEnvelope<RefSnapshotDto>(await stub.rpc("listRefs", "{}"));
    expect("ok" in refsStill && refsStill.ok.refs["refs/heads/main"]).toBe("aa".repeat(32));

    // deleteRepo cleans ALL user tables via sqlite_master while preserving _schema_migrations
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
    expect(postDelete.migrations).toEqual([{ version: 1 }, { version: 2 }]);
  });

  it("exercises RegistryDO unblockAccount, removeMember, listMembers, listBlocked, listInviteCodes, putReservation(now_secs) & getReservation", async () => {
    const reg = env.REGISTRY_DO.getByName("global");
    const alice = "did:plc:regcontractalice000001";
    const bob = "did:plc:regcontractbob00000002";
    const repoDid = "did:plc:regcontractrepo0000001";

    // Invite codes
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "createInviteCode",
          JSON.stringify({
            code: "CONTRACT-INV-1",
            created_by: alice,
            created_at: 1_700_000_000,
            expires_at: null,
            max_uses: 2,
            uses: 0,
            revoked: false,
          }),
        ),
      ),
    ).toEqual({ ok: null });
    const invites = parseEnvelope<{ code: string; max_uses: number }[]>(
      await reg.registryRpc("listInviteCodes", "{}"),
    );
    expect("ok" in invites && invites.ok.some((i) => i.code === "CONTRACT-INV-1")).toBe(true);

    // Members: add -> list -> remove
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "addMember",
          JSON.stringify({ did: bob, invited_by: alice, created_at: 1_700_000_000 }),
        ),
      ),
    ).toEqual({ ok: null });
    const membersBefore = parseEnvelope<{ did: string }[]>(
      await reg.registryRpc("listMembers", "{}"),
    );
    expect("ok" in membersBefore && membersBefore.ok.some((m) => m.did === bob)).toBe(true);
    expect(
      parseEnvelope(await reg.registryRpc("removeMember", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("isMember", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: false });

    // Blocked accounts: block -> list -> unblock
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "blockAccount",
          JSON.stringify({ did: bob, reason: "abuse", created_at: 1_700_000_000 }),
        ),
      ),
    ).toEqual({ ok: null });
    const blockedBefore = parseEnvelope<{ did: string; reason: string | null }[]>(
      await reg.registryRpc("listBlocked", "{}"),
    );
    expect(
      "ok" in blockedBefore &&
        blockedBefore.ok.some((b) => b.did === bob && b.reason === "abuse"),
    ).toBe(true);
    expect(
      parseEnvelope(await reg.registryRpc("unblockAccount", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await reg.registryRpc("isBlocked", JSON.stringify({ did: bob }))),
    ).toEqual({ ok: false });

    // putReservation uses deterministic `now_secs` (no wall-clock drift) + getReservation
    expect(
      parseEnvelope(
        await reg.registryRpc(
          "putReservation",
          JSON.stringify({
            reservation: {
              repo_did: repoDid,
              owner: alice,
              rkey: "res-demo",
              signing_key_multibase: "zQ3shAlice",
              expires_at: 1_700_000_100,
            },
            now_secs: 1_700_000_000,
          }),
        ),
      ),
    ).toEqual({ ok: null });

    const activeGet = parseEnvelope<{ owner: string; signing_key_multibase: string } | null>(
      await reg.registryRpc(
        "getReservation",
        JSON.stringify({ repo_did: repoDid, now: 1_700_000_050 }),
      ),
    );
    expect("ok" in activeGet && activeGet.ok?.owner).toBe(alice);

    // Bob cannot steal while active at now_secs = 1_700_000_050
    const conflictPut = parseEnvelope(
      await reg.registryRpc(
        "putReservation",
        JSON.stringify({
          reservation: {
            repo_did: repoDid,
            owner: bob,
            rkey: "res-demo",
            signing_key_multibase: "zQ3shBob",
            expires_at: 1_700_000_200,
          },
          now_secs: 1_700_000_050,
        }),
      ),
    );
    expect("err" in conflictPut && conflictPut.err.code).toBe("already_exists");

    // Once expired at now_secs = 1_700_000_100, Bob takes over cleanly (even under past clock)
    const takeoverPut = parseEnvelope(
      await reg.registryRpc(
        "putReservation",
        JSON.stringify({
          reservation: {
            repo_did: repoDid,
            owner: bob,
            rkey: "res-demo",
            signing_key_multibase: "zQ3shBob",
            expires_at: 1_700_000_200,
          },
          now_secs: 1_700_000_100,
        }),
      ),
    );
    expect(takeoverPut).toEqual({ ok: null });

    const bobGet = parseEnvelope<{ owner: string; signing_key_multibase: string } | null>(
      await reg.registryRpc(
        "getReservation",
        JSON.stringify({ repo_did: repoDid, now: 1_700_000_150 }),
      ),
    );
    expect("ok" in bobGet && bobGet.ok?.owner).toBe(bob);
  });

  it("verifies _schema_migrations idempotency, unified knot_jti table, and secondary indexes across RepoDO, RegistryDO, and FirehoseDO", async () => {
    const repoStub = env.REPO_DO.getByName("did:plc:migrationcheck00000001");
    const regStub = env.REGISTRY_DO.getByName("global");
    const firehoseStub = env.FIREHOSE_DO.getByName("global");

    const repoCheck = await runInDurableObject(repoStub, (_instance, state) => {
      const before = state.storage.sql
        .exec<{ version: number; applied_at: number }>(
          "SELECT version, applied_at FROM _schema_migrations",
        )
        .toArray();
      // Re-running migrations must be a pure idempotent no-op
      applyMigrationsInTransaction(state.storage, REPO_MIGRATIONS);
      const after = state.storage.sql
        .exec<{ version: number; applied_at: number }>(
          "SELECT version, applied_at FROM _schema_migrations",
        )
        .toArray();
      const indexes = state.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index'")
        .toArray()
        .map((r) => r.name);
      return { before, after, indexes };
    });
    expect(repoCheck.before).toHaveLength(2);
    expect(repoCheck.after).toEqual(repoCheck.before);
    for (const idx of [
      "git_objects_pack",
      "idx_outbox_pending",
      "idx_jti_seen_expires",
      "idx_git_packs_state_retiring",
      "idx_git_packs_created",
      "idx_git_commits_time_oid",
      "idx_blobs_rev_cid",
      "idx_private_leases_expires",
      "idx_record_versions_lookup",
      "idx_record_versions_cid",
    ]) {
      expect(repoCheck.indexes, `RepoDO index ${idx}`).toContain(idx);
    }

    const regCheck = await runInDurableObject(regStub, (_instance, state) => {
      applyMigrationsInTransaction(state.storage, REGISTRY_MIGRATIONS);
      const versions = state.storage.sql
        .exec<{ version: number }>("SELECT version FROM _schema_migrations")
        .toArray();
      const tables = state.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table'")
        .toArray()
        .map((r) => r.name);
      const indexes = state.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index'")
        .toArray()
        .map((r) => r.name);
      return { versions, tables, indexes };
    });
    expect(regCheck.versions).toEqual([{ version: 1 }, { version: 2 }]);
    expect(regCheck.tables).toContain("knot_lease_version");
    expect(regCheck.tables.filter((t) => t.includes("jti"))).toEqual(["knot_jti"]);
    for (const idx of ["repos_owner_name", "idx_knot_jti_expires", "idx_key_reservations_expires"]) {
      expect(regCheck.indexes, `RegistryDO index ${idx}`).toContain(idx);
    }

    const fhCheck = await runInDurableObject(firehoseStub, (_instance, state) => {
      applyMigrationsInTransaction(state.storage, FIREHOSE_MIGRATIONS);
      const versions = state.storage.sql
        .exec<{ version: number }>("SELECT version FROM _schema_migrations")
        .toArray();
      const indexes = state.storage.sql
        .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index'")
        .toArray()
        .map((r) => r.name);
      return { versions, indexes };
    });
    expect(fhCheck.versions).toEqual([{ version: 1 }]);
    expect(fhCheck.indexes).toContain("idx_firehose_frames_created");

    // FirehoseDO replayFrames RPC contract
    const frameBytes = make_info_frame("ContractInfo", "hello");
    const delivered = parseEnvelope<number>(
      await firehoseStub.firehoseRpc(
        "deliverPublicFrame",
        JSON.stringify({
          repo_did: "did:plc:fhcontract000000000001",
          rev: "3lubrptx57d77",
          frame_b64: bytesToBase64(frameBytes),
        }),
      ),
    );
    expect("ok" in delivered && delivered.ok).toBeGreaterThanOrEqual(1);
    const replayed = parseEnvelope<{ seq: number; repo_did: string; rev: string; bytes_b64: string }[]>(
      await firehoseStub.firehoseRpc(
        "replayFrames",
        JSON.stringify({ after_seq: 0, limit: 10 }),
      ),
    );
    expect(
      "ok" in replayed && replayed.ok.some((f) => f.rev === "3lubrptx57d77"),
    ).toBe(true);
  });

  it("reschedules compaction with exponential backoff when signing key is missing and protects active packs from retired-pack GC", async () => {
    const repoDid = "did:plc:alarmbackoff000000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    const meta = contractRepo(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(meta)))).toEqual({ ok: null });

    // Insert an active pack that erroneously has retiring_at = 1 AND a due compaction schedule
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec(
        "INSERT INTO git_packs (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at) VALUES ('active-guarded', 0, 12, 1, NULL, 'active', 1, 100)",
      );
      state.storage.sql.exec(
        "INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, 1)",
      );

      const envNoKey: Env = { ...env, PRUSIK_SIGNING_KEY_HEX: undefined };
      await runRepoAlarm(state.storage, envNoKey, meta, (m, p) => stub.rpc(m, p));

      const sched = state.storage.sql
        .exec<{ scheduled_at: number }>("SELECT scheduled_at FROM compaction_schedule WHERE id = 1")
        .toArray()[0];
      expect(sched).toBeDefined();
      expect(sched!.scheduled_at).toBeGreaterThan(Math.floor(Date.now() / 1000));

      const attempts = await state.storage.get<number>(COMPACTION_RETRY_KEY);
      expect(attempts).toBe(1);

      const alarm = await state.storage.getAlarm();
      expect(alarm).not.toBeNull();

      // Guarded active pack must still exist!
      const stillActive = state.storage.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM git_packs WHERE pack_id = 'active-guarded'",
        )
        .one().cnt;
      expect(stillActive).toBe(1);
    });
  });

  it("enforces fail-fast config parsing and ComputeContainer env/entrypoint startup", async () => {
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

    // Partial compaction override omits untouched defaults (Rust owns canonical defaults)
    const partialCfg = buildKnotConfig({
      ...env,
      PRUSIK_OBJECT_FORMAT: "",
      PRUSIK_COMPACTION_MIN_L0_PACKS: "8",
      PRUSIK_ADMIN_SECRET: "  admin-secret-123  ",
    });
    expect(partialCfg.default_object_format).toBe("sha1");
    expect(partialCfg.compaction_policy).toEqual({ min_l0_packs: 8 });
    expect(partialCfg.runtime_profile).toBe("wasm");
    expect(partialCfg.admin_secret).toBe("admin-secret-123");
    expect(buildKnotConfig({ ...env, PRUSIK_ADMIN_SECRET: "   " }).admin_secret).toBeUndefined();

    // ComputeContainer env fails fast without secret or S3 creds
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
      PRUSIK_TRUSTED_INDEXERS: "did:web:idx.example.test",
      PRUSIK_QUOTA_REPO_BYTES: "1048576",
      PRUSIK_QUOTA_OWNER_BYTES: "10485760",
      PRUSIK_COMPACTION_MIN_L0_PACKS: "8",
      PRUSIK_COMPACTION_MAX_L0_BYTES: "16777216",
      PRUSIK_COMPACTION_RETIRE_GRACE_SECS: "600",
    };
    const containerVars = buildContainerEnv(containerEnv);
    expect(Object.keys(containerVars).sort()).toEqual([
      "PRUSIK_ADMINS",
      "PRUSIK_COMPACTION_MAX_L0_BYTES",
      "PRUSIK_COMPACTION_MIN_L0_PACKS",
      "PRUSIK_COMPACTION_RETIRE_GRACE_SECS",
      "PRUSIK_COMPUTE_SECRET",
      "PRUSIK_DATA_DIR",
      "PRUSIK_HOSTNAME",
      "PRUSIK_LISTEN",
      "PRUSIK_LOG_JSON",
      "PRUSIK_OBJECT_FORMAT",
      "PRUSIK_PLC_URL",
      "PRUSIK_QUOTA_OWNER_BYTES",
      "PRUSIK_QUOTA_REPO_BYTES",
      "PRUSIK_S3_ACCESS_KEY_ID",
      "PRUSIK_S3_BUCKET",
      "PRUSIK_S3_ENDPOINT",
      "PRUSIK_S3_REGION",
      "PRUSIK_S3_SECRET_ACCESS_KEY",
      "PRUSIK_SERVICE_URL",
      "PRUSIK_TRUSTED_INDEXERS",
    ]);
    expect(containerVars.PRUSIK_SIGNING_KEY_HEX).toBeUndefined();
    expect(containerVars.PRUSIK_TRUSTED_INDEXERS).toBe("did:web:idx.example.test");
    expect(containerVars.PRUSIK_QUOTA_REPO_BYTES).toBe("1048576");
    expect(containerVars.PRUSIK_QUOTA_OWNER_BYTES).toBe("10485760");
    expect(containerVars.PRUSIK_COMPACTION_MIN_L0_PACKS).toBe("8");
    expect(containerVars.PRUSIK_COMPACTION_MAX_L0_BYTES).toBe("16777216");
    expect(containerVars.PRUSIK_COMPACTION_RETIRE_GRACE_SECS).toBe("600");

    // ComputeContainer starts with explicit `prusik compute` entrypoint and exact compute env
    const startCalls: ContainerStartupOptions[] = [];
    const inactivityTimeouts: number[] = [];
    const portRequests: string[] = [];
    let running = false;
    const fakeContainer = {
      get running() {
        return running;
      },
      getTcpPort(port: number) {
        expect(port).toBe(8080);
        return {
          async fetch(input: RequestInfo | URL) {
            const url =
              typeof input === "string"
                ? input
                : input instanceof URL
                  ? input.toString()
                  : input.url;
            portRequests.push(url);
            return new Response("ok", { status: 200 });
          },
        } as unknown as Fetcher;
      },
      start(options?: ContainerStartupOptions) {
        running = true;
        if (options) {
          startCalls.push(options);
        }
      },
      async setInactivityTimeout(timeoutMs: number) {
        inactivityTimeouts.push(timeoutMs);
      },
    } as unknown as Container;

    const computeDo = Object.defineProperties(Object.create(ComputeContainer.prototype), {
      ctx: { value: { container: fakeContainer } },
      env: { value: containerEnv },
    }) as ComputeContainer;
    const resp = await computeDo.fetch(
      new Request("http://container/_internal/compute/compact", { method: "POST" }),
    );
    expect(resp.status).toBe(200);
    expect(startCalls).toHaveLength(1);
    expect(startCalls[0]?.entrypoint).toEqual(["/usr/local/bin/prusik", "compute"]);
    expect(startCalls[0]?.enableInternet).toBe(true);
    expect(startCalls[0]?.env).toEqual(containerVars);
    expect(inactivityTimeouts).toEqual([5 * 60 * 1000]);
    expect(portRequests).toEqual([
      "http://container/xrpc/_health",
      "http://container/_internal/compute/compact",
    ]);
  });

  it("enqueues all 3 private-space notify NSIDs without frozen Authorization and mints fresh 60s Service JWTs on every retry", async () => {
    for (const lxm of SPACE_NOTIFY_LXMS) {
      expect(extractSpaceNotifyLxm(`https://idx.example.test/xrpc/${lxm}`)).toBe(lxm);
    }
    expect(extractSpaceNotifyLxm("https://idx.example.test/xrpc/com.atproto.repo.getRecord")).toBeNull();

    const enqueued: SpaceNotifyQueueMessage[] = [];
    const fakeQueue = {
      async send(msg: SpaceNotifyQueueMessage) {
        enqueued.push(msg);
      },
    } as unknown as Queue<SpaceNotifyQueueMessage>;

    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("down", { status: 503 }));
    const bridge = createHostBridge({ ...env, NOTIFY_QUEUE: fakeQueue });

    const encodeFakeJwt = (aud: string) => {
      const hdr = bytesToBase64(TEXT_ENCODER.encode(JSON.stringify({ alg: "ES256K" }))).replace(
        /=+$/,
        "",
      );
      const pay = bytesToBase64(TEXT_ENCODER.encode(JSON.stringify({ aud }))).replace(/=+$/, "");
      return `${hdr}.${pay}.sig`;
    };

    for (const lxm of SPACE_NOTIFY_LXMS) {
      await bridge.httpFetch(
        JSON.stringify({
          method: "POST",
          url: `https://idx.example.test/xrpc/${lxm}`,
          headers: [
            ["content-type", "application/json"],
            ["authorization", `Bearer ${encodeFakeJwt("did:plc:indexer00000000000001")}`],
          ],
          has_body: true,
        }),
        TEXT_ENCODER.encode(JSON.stringify({ space: "did:plc:privspace00000000001", rev: "rev1" })),
      );
    }

    expect(enqueued).toHaveLength(3);
    for (let i = 0; i < SPACE_NOTIFY_LXMS.length; i++) {
      const msg = enqueued[i]!;
      expect(msg.kind).toBe("space_notify");
      expect(msg.lxm).toBe(SPACE_NOTIFY_LXMS[i]);
      expect(msg.audience).toBe("did:plc:indexer00000000000001");
      expect("headers" in msg).toBe(false);
    }

    // Also verify network-error (rejected fetch) enqueues via catch branch and 400 does NOT enqueue
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new TypeError("connection reset"));
    await expect(
      bridge.httpFetch(
        JSON.stringify({
          method: "POST",
          url: "https://idx.example.test/xrpc/org.tangled.space.notifyWrite",
          headers: [
            ["content-type", "application/json"],
            ["authorization", `Bearer ${encodeFakeJwt("did:plc:indexer00000000000001")}`],
          ],
          has_body: true,
        }),
        TEXT_ENCODER.encode(JSON.stringify({ space: "did:plc:privspace00000000001", rev: "rev2" })),
      ),
    ).rejects.toThrow();
    expect(enqueued).toHaveLength(4);
    expect(enqueued[3]?.rev).toBe("rev2");
    expect("headers" in enqueued[3]!).toBe(false);

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("bad request", { status: 400 }));
    await bridge.httpFetch(
      JSON.stringify({
        method: "POST",
        url: "https://idx.example.test/xrpc/org.tangled.space.notifyWrite",
        headers: [["content-type", "application/json"]],
        has_body: true,
      }),
      TEXT_ENCODER.encode(JSON.stringify({ space: "did:plc:privspace00000000001", rev: "rev3" })),
    );
    expect(enqueued).toHaveLength(4);

    // Now verify handleNotifyQueue mints a fresh 60s Service JWT with a unique jti on each attempt
    const mintedJwts: string[] = [];
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const auth = new Headers(init?.headers).get("Authorization");
      expect(auth).toMatch(/^Bearer /);
      mintedJwts.push(auth!.slice("Bearer ".length));
      return new Response(null, { status: 200 });
    });

    const deliverTwice = async (msg: SpaceNotifyQueueMessage) => {
      const batch: MessageBatch<SpaceNotifyQueueMessage> = {
        queue: "prusik-notify-retries",
        metadata: { metrics: { backlogCount: 0, backlogBytes: 0 } },
        messages: [
          {
            id: "retry-1",
            timestamp: new Date(),
            body: msg,
            attempts: 1,
            ack: () => {},
            retry: () => {},
          },
          {
            id: "retry-2",
            timestamp: new Date(),
            body: msg,
            attempts: 2,
            ack: () => {},
            retry: () => {},
          },
        ],
        ackAll: () => {},
        retryAll: () => {},
      };
      const ctx = createExecutionContext();
      await handleNotifyQueue(batch, env, ctx);
      await waitOnExecutionContext(ctx);
    };

    await deliverTwice(enqueued[0]!);
    expect(mintedJwts).toHaveLength(2);
    const claims1 = decodeJwtClaims(mintedJwts[0]!);
    const claims2 = decodeJwtClaims(mintedJwts[1]!);
    expect(claims1.iss).toBe(TEST_KNOT_DID);
    expect(claims1.aud).toBe("did:plc:indexer00000000000001");
    expect(claims1.lxm).toBe("org.tangled.space.notifyWrite");
    expect((claims1.exp as number) - (claims1.iat as number)).toBe(60);
    expect(claims2.jti).not.toBe(claims1.jti);
  });

  it("percent-decodes isReceivePackRoute, preserves warm wasm32 IdentityCache, and returns Cache-Control: no-store on authenticated R2 TOCTOU 404", async () => {
    expect(isReceivePackRoute("/did%3Aplc%3Aabc/git-receive-pack")).toBe(true);
    expect(isReceivePackRoute("/did%3Aplc%3Aabc/git%2Dreceive%2Dpack")).toBe(true);
    expect(isReceivePackRoute("/alice.test/my%20repo/git%2Dreceive%2Dpack")).toBe(true);
    expect(isReceivePackRoute("/%ZZ/git-receive-pack")).toBe(false);
    expect(isReceivePackRoute("/did:plc:abc/git-upload-pack")).toBe(false);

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

    // Authenticated R2 TOCTOU 404 miss includes Cache-Control: no-store
    const blobBytes = TEXT_ENCODER.encode("hello blob");
    const uploadTok = await alice.mintJwt(repoDid, "com.atproto.repo.uploadBlob");
    const upResp = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/com.atproto.repo.uploadBlob?repo=${encodeURIComponent(repoDid)}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${uploadTok}`, "Content-Type": "text/plain" },
        body: blobBytes,
      }),
      env,
    );
    expect(upResp.status).toBe(200);
    const { blob } = (await upResp.json()) as { blob: { ref: { $link: string } } };
    const blobCid = blob.ref.$link;

    const toctouObjects = {
      head: (key: string) => env.OBJECTS.head(key),
      get: async () => null,
      put: env.OBJECTS.put.bind(env.OBJECTS),
      delete: env.OBJECTS.delete.bind(env.OBJECTS),
      list: env.OBJECTS.list.bind(env.OBJECTS),
    } as unknown as R2Bucket;

    const getTok = await alice.mintJwt(repoDid, "com.atproto.sync.getBlob");
    const toctouResp = await fetchWithEnv(
      new Request(
        `${TEST_BASE}/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(repoDid)}&cid=${encodeURIComponent(blobCid)}`,
        { headers: { Authorization: `Bearer ${getTok}` } },
      ),
      { ...env, OBJECTS: toctouObjects },
    );
    expect(toctouResp.status).toBe(404);
    expect(toctouResp.headers.get("Cache-Control")).toBe("no-store");
  });

  it("paginates queryCommits(tip=null) in SQL with tie-breaking, enforces 4 MiB XRPC cap vs 64 MiB Git/LFS/blob cap, clamps max_response_bytes, logs cf_ray, and verifies container readiness timeout", async () => {
    // 1. SQL-paginated queryCommits(tip=null) with committer_time ties
    const repoDid = "did:plc:sqlcommitpage00000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(contractRepo(repoDid))))).toEqual(
      { ok: null },
    );

    const treeOid = "01".repeat(32);
    const cOld = "10".repeat(32);
    const cTieA = "20".repeat(32);
    const cTieB = "30".repeat(32);
    const cNew = "40".repeat(32);
    expect(
      parseEnvelope(
        await stub.rpc(
          "commitPush",
          JSON.stringify({
            ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: cNew } }],
            new_default_branch: null,
            pack: {
              pack_id: "p-inline-hdr",
              level: 0,
              byte_size: 8,
              object_count: 1,
              inline_bytes: bytesToBase64(new Uint8Array([0x50, 0x41, 0x43, 0x4b])),
              state: "Active",
              created_at_secs: 100,
            },
            objects: [],
            commits: [
              {
                oid: cOld,
                tree_oid: treeOid,
                parents: [],
                author_time: 100,
                committer_time: 100,
                author_line: "A <a@test>",
                summary: "old",
              },
              {
                oid: cTieB,
                tree_oid: treeOid,
                parents: [cOld],
                author_time: 200,
                committer_time: 200,
                author_line: "A <a@test>",
                summary: "tie-b",
              },
              {
                oid: cTieA,
                tree_oid: treeOid,
                parents: [cOld],
                author_time: 200,
                committer_time: 200,
                author_line: "A <a@test>",
                summary: "tie-a",
              },
              {
                oid: cNew,
                tree_oid: treeOid,
                parents: [cTieA],
                author_time: 300,
                committer_time: 300,
                author_line: "A <a@test>",
                summary: "new",
              },
            ],
            record_writes: [],
            at_commit: null,
            outbox: null,
          }),
        ),
      ),
    ).toMatchObject({ ok: expect.anything() });

    const page1 = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: null, limit: 2 })),
    );
    expect("ok" in page1).toBe(true);
    if ("ok" in page1) {
      expect(page1.ok.commits.map((c) => c.oid)).toEqual([cNew, cTieA]);
      expect(page1.ok.next_cursor).toBe(cTieA);
    }

    const page2 = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: cTieA, limit: 2 })),
    );
    expect("ok" in page2).toBe(true);
    if ("ok" in page2) {
      expect(page2.ok.commits.map((c) => c.oid)).toEqual([cTieB, cOld]);
      expect(page2.ok.next_cursor).toBeNull();
    }

    const missingCursor = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc(
        "queryCommits",
        JSON.stringify({ tip: null, cursor: "ff".repeat(32), limit: 2 }),
      ),
    );
    expect(missingCursor).toEqual({ ok: { commits: [], next_cursor: null } });

    const badHexCursor = parseEnvelope<CommitGraphPageDto>(
      await stub.rpc("queryCommits", JSON.stringify({ tip: null, cursor: "not-hex", limit: 2 })),
    );
    expect(badHexCursor).toEqual({ ok: { commits: [], next_cursor: null } });

    // listPackHeaders omits non-empty inline_bytes while listPacks retains it
    const fullPacks = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    const hdrPacks = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPackHeaders", "{}"));
    expect("ok" in fullPacks && fullPacks.ok[0]?.inline_bytes).toBeTypeOf("string");
    expect("ok" in hdrPacks && hdrPacks.ok[0]?.inline_bytes).toBeUndefined();

    // 2. 4 MiB XRPC body cap vs 64 MiB Git/LFS/uploadBlob allowance
    expect(requestBodyLimitBytes("POST", "/xrpc/com.atproto.repo.createRecord")).toBe(
      MAX_DEFAULT_BODY_BYTES,
    );
    expect(requestBodyLimitBytes("POST", "/xrpc/org.tangled.repo.createRepo")).toBe(
      MAX_DEFAULT_BODY_BYTES,
    );
    expect(requestBodyLimitBytes("POST", "/xrpc/com.atproto.repo.uploadBlob")).toBe(
      MAX_LARGE_BODY_BYTES,
    );
    expect(requestBodyLimitBytes("POST", "/xrpc/org.tangled.temp.server.uploadBlob")).toBe(
      MAX_LARGE_BODY_BYTES,
    );
    expect(requestBodyLimitBytes("POST", `/did%3Aplc%3Aabc/git-receive-pack`)).toBe(
      MAX_LARGE_BODY_BYTES,
    );
    expect(requestBodyLimitBytes("POST", "/alice.test/demo/git-upload-pack")).toBe(
      MAX_LARGE_BODY_BYTES,
    );
    expect(
      requestBodyLimitBytes("PUT", `/did%3Aplc%3Aabc/info/lfs/objects/${"aa".repeat(32)}`),
    ).toBe(MAX_LARGE_BODY_BYTES);
    expect(requestBodyLimitBytes("POST", "/did:plc:abc/info/lfs/objects/batch")).toBe(
      MAX_DEFAULT_BODY_BYTES,
    );

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const oversizedXrpc = await fetchWithEnv(
      new Request(`${TEST_BASE}/xrpc/com.atproto.repo.createRecord`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(5 * 1024 * 1024),
          "cf-ray": "ray-test-12345",
        },
        body: new Uint8Array([0x7b, 0x7d]),
      }),
      env,
    );
    expect(oversizedXrpc.status).toBe(413);
    expect(((await oversizedXrpc.json()) as { error: string }).error).toBe("RequestTooLarge");

    // Verify cf_ray is emitted in structured http_request JSON log
    const loggedEvents = logSpy.mock.calls
      .map((args) => {
        try {
          return JSON.parse(String(args[0])) as { event?: string; cf_ray?: string | null };
        } catch {
          return null;
        }
      })
      .filter((e): e is { event?: string; cf_ray?: string | null } => e !== null);
    expect(
      loggedEvents.some((e) => e.event === "http_request" && e.cf_ray === "ray-test-12345"),
    ).toBe(true);
    logSpy.mockRestore();

    // A 5 MiB git-receive-pack POST is NOT rejected by the 4 MiB XRPC cap (reaches auth -> 401)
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

    // 3. SSRF max_response_bytes clamping & bridge forwarding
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
          has_body: false,
          max_response_bytes: 64,
        }),
        new Uint8Array(0),
      ),
    ).rejects.toMatchObject({ code: "too_large", limit: 64 });

    // 4. PRUSIK_COMPUTE_POOL_SIZE fail-fast validation & ComputeContainer probe timeout
    expect(resolveComputePoolSize(env)).toBe(4);
    expect(resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "8" })).toBe(8);
    expect(() => resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "0" })).toThrow(
      /PRUSIK_COMPUTE_POOL_SIZE/,
    );
    expect(() => resolveComputePoolSize({ ...env, PRUSIK_COMPUTE_POOL_SIZE: "nope" })).toThrow(
      /PRUSIK_COMPUTE_POOL_SIZE/,
    );

    let probeCalls = 0;
    const deadPort = {
      async fetch() {
        probeCalls += 1;
        return new Response("starting", { status: 503 });
      },
    } as unknown as Fetcher;
    expect(await waitForContainerReady(deadPort, 3, 0)).toBe(false);
    expect(probeCalls).toBe(3);

    const healthyPort = {
      async fetch() {
        return new Response("ok", { status: 200 });
      },
    } as unknown as Fetcher;
    expect(await waitForContainerReady(healthyPort, 3, 0)).toBe(true);
  });

  it("exercises RepoDO prefetchCommitGraph + chunked lookupObjects (>64 OIDs) and RegistryDO persisted lease_version", async () => {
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
    const objects = Array.from({ length: 80 }, (_, idx) => ({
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
      parseEnvelope(
        await repoStub.rpc(
          "commitPush",
          JSON.stringify({
            ref_updates: [{ name: "refs/heads/main", transition: { kind: "create", new: hexOid(5) } }],
            new_default_branch: null,
            pack: {
              pack_id: "pack-batch",
              level: 0,
              byte_size: 2048,
              object_count: 80,
              state: "Active",
              created_at_secs: 1_700_000_100,
            },
            objects,
            commits,
            record_writes: [],
            at_commit: null,
            outbox: null,
          }),
        ),
      ),
    ).toHaveProperty("ok");

    // 1. prefetchCommitGraph walks full chain in one RPC and honors stop_at/limit.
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

    // 2. lookupObjects spans >64 OIDs (multiple SQL IN chunks), preserves input order & nulls.
    const queryOids = [...objects.map((o) => o.oid), hexOid(9999), hexOid(100)];
    const lookedUp = parseEnvelope<Array<{ oid: string } | null>>(
      await repoStub.rpc("lookupObjects", JSON.stringify({ oids: queryOids })),
    );
    expect("ok" in lookedUp).toBe(true);
    if ("ok" in lookedUp) {
      expect(lookedUp.ok).toHaveLength(queryOids.length);
      expect(lookedUp.ok[0]?.oid).toBe(hexOid(100));
      expect(lookedUp.ok[79]?.oid).toBe(hexOid(179));
      expect(lookedUp.ok[80]).toBeNull();
      expect(lookedUp.ok[81]?.oid).toBe(hexOid(100));
    }

    // 2b. lookupObjectsWithBases resolves multi-hop delta chains in one RPC and honors max_depth.
    const fullDeltaChain = parseEnvelope<Array<{ oid: string }>>(
      await repoStub.rpc(
        "lookupObjectsWithBases",
        JSON.stringify({ oids: [hexOid(103), hexOid(9999)], max_depth: 10 }),
      ),
    );
    expect("ok" in fullDeltaChain).toBe(true);
    if ("ok" in fullDeltaChain) {
      expect(fullDeltaChain.ok.map((o) => o.oid).sort()).toEqual([
        hexOid(100),
        hexOid(101),
        hexOid(102),
        hexOid(103),
      ]);
    }

    const cappedDeltaChain = parseEnvelope<Array<{ oid: string }>>(
      await repoStub.rpc(
        "lookupObjectsWithBases",
        JSON.stringify({ oids: [hexOid(103)], max_depth: 1 }),
      ),
    );
    expect("ok" in cappedDeltaChain).toBe(true);
    if ("ok" in cappedDeltaChain) {
      expect(cappedDeltaChain.ok.map((o) => o.oid).sort()).toEqual([hexOid(102), hexOid(103)]);
    }

    // 3. RegistryDO persisted knot-wide lease_version: stable on reads, strictly monotonic on advance.
    const regStub = env.REGISTRY_DO.getByName("global");
    const vInit = parseEnvelope<number>(
      await regStub.registryRpc(
        "currentLeaseVersion",
        JSON.stringify({ min_floor: 0, initial_floor: 1_700_000_000_000_000 }),
      ),
    );
    expect("ok" in vInit).toBe(true);
    const v0 = "ok" in vInit ? vInit.ok : 0;
    expect(v0).toBeGreaterThanOrEqual(1_700_000_000_000_000);

    // Subsequent read with higher initial_floor must NOT churn the persisted version.
    const vRead = parseEnvelope<number>(
      await regStub.registryRpc(
        "currentLeaseVersion",
        JSON.stringify({ min_floor: 0, initial_floor: v0 + 999_999 }),
      ),
    );
    expect(vRead).toEqual({ ok: v0 });

    const vAdv1 = parseEnvelope<number>(
      await regStub.registryRpc("advanceLeaseVersion", JSON.stringify({ min_version: 1 })),
    );
    expect(vAdv1).toEqual({ ok: v0 + 1 });

    const vAdv2 = parseEnvelope<number>(
      await regStub.registryRpc("advanceLeaseVersion", JSON.stringify({ min_version: v0 + 500 })),
    );
    expect(vAdv2).toEqual({ ok: v0 + 500 });

    const vReadAfter = parseEnvelope<number>(
      await regStub.registryRpc("currentLeaseVersion", JSON.stringify({ min_floor: 0, initial_floor: 1 })),
    );
    expect(vReadAfter).toEqual({ ok: v0 + 500 });

    // 4. RepoDO record_versions + historicalRecordBlocks contract.
    const v1Cid = "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const v2Cid = "bafyreibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const headCid = "bafyreicccccccccccccccccccccccccccccccccccccccccccccccccccc";
    expect(
      parseEnvelope(
        await repoStub.rpc(
          "commitRecords",
          JSON.stringify({
            writes: [
              {
                collection: "org.tangled.repo.manifest",
                rkey: "self",
                swap: { kind: "any" },
                write: { kind: "put", cid: v1Cid, body_b64: btoa("v1-body") },
                social: null,
                version: {
                  change_id: "a".repeat(40),
                  editor: "did:plc:alice000000000000000001",
                  created_at: "2026-12-30T10:00:00Z",
                },
              },
            ],
            at_commit: {
              head: { cid: headCid, rev: "3n5u000000001", data_cid: headCid },
              commit_bytes_b64: btoa("head"),
            },
            outbox: null,
          }),
        ),
      ),
    ).toHaveProperty("ok");

    expect(
      parseEnvelope(
        await repoStub.rpc(
          "commitRecords",
          JSON.stringify({
            writes: [
              {
                collection: "org.tangled.repo.manifest",
                rkey: "self",
                swap: { kind: "matches", cid: v1Cid },
                write: { kind: "put", cid: v2Cid, body_b64: btoa("v2-body") },
                social: null,
                version: {
                  change_id: "b".repeat(40),
                  editor: "did:plc:alice000000000000000001",
                  created_at: "2026-12-30T10:01:00Z",
                },
              },
            ],
            at_commit: {
              head: { cid: headCid, rev: "3n5u000000002", data_cid: headCid },
              commit_bytes_b64: btoa("head"),
            },
            outbox: null,
          }),
        ),
      ),
    ).toHaveProperty("ok");

    const versionsDesc = parseEnvelope<{ total: number; versions: Array<{ cid?: string; change_id: string }> }>(
      await repoStub.rpc(
        "listRecordVersions",
        JSON.stringify({
          collection: "org.tangled.repo.manifest",
          rkey: "self",
          limit: 1,
          offset: 0,
          newest_first: true,
        }),
      ),
    );
    expect("ok" in versionsDesc).toBe(true);
    if ("ok" in versionsDesc) {
      expect(versionsDesc.ok.total).toBe(2);
      expect(versionsDesc.ok.versions).toHaveLength(1);
      expect(versionsDesc.ok.versions[0]?.cid).toBe(v2Cid);
      expect(versionsDesc.ok.versions[0]?.change_id).toBe("b".repeat(40));
    }

    const histBlocks = parseEnvelope<Array<{ cid: string; body_b64: string }>>(
      await repoStub.rpc("historicalRecordBlocks", JSON.stringify({ cids: [v1Cid, v2Cid] })),
    );
    expect("ok" in histBlocks).toBe(true);
    if ("ok" in histBlocks) {
      expect(histBlocks.ok).toHaveLength(2);
      expect(histBlocks.ok.find((b) => b.cid === v1Cid)?.body_b64).toBe(btoa("v1-body"));
      expect(histBlocks.ok.find((b) => b.cid === v2Cid)?.body_b64).toBe(btoa("v2-body"));
    }
  });
});
