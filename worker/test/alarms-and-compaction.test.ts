import { SELF, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  COMPACTION_RETRY_KEY,
  LFS_UNREFERENCED_DUE_KEY,
  LFS_UNVERIFIED_DUE_KEY,
  runRepoAlarm,
} from "../src/do/repo/alarm.js";
import type { RepoDO } from "../src/do/repo/index.js";
import type { HostedRepoDto } from "../src/types.js";
import {
  TEST_BASE,
  createRepoAndPush,
  createTestAccount,
  encodeTestInfoFrame,
  expectOk,
  firehoseLatestSeq,
  incompressibleBytes,
  installMockPlc,
  pushSimpleCommit,
  rpcCommitPush,
  sampleHostedRepo,
  wrapR2Bucket,
  type PackLocationDto,
  type PackMetaDto,
  type StoredLfsObjectDto,
} from "./helpers.js";

async function runAlarmWithEnv<T = void>(
  stub: DurableObjectStub<RepoDO>,
  meta: HostedRepoDto,
  envOverride: Env,
  opts?: {
    before?: (state: DurableObjectState) => Promise<void> | void;
    after?: (state: DurableObjectState) => Promise<T> | T;
  },
): Promise<{
  alarm: number | null;
  compactionRetries: number | undefined;
  lfsUnverifiedDue: number | undefined;
  lfsUnreferencedDue: number | undefined;
  afterResult: T;
}> {
  return runInDurableObject(stub, async (instance, state) => {
    if (opts?.before) {
      await opts.before(state);
    }
    await runRepoAlarm(state.storage, envOverride, meta, (m, p) => instance.rpc(m, p));
    const afterResult = (opts?.after ? await opts.after(state) : undefined) as T;
    return {
      alarm: await state.storage.getAlarm(),
      compactionRetries: await state.storage.get<number>(COMPACTION_RETRY_KEY),
      lfsUnverifiedDue: await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY),
      lfsUnreferencedDue: await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY),
      afterResult,
    };
  });
}

describe("RepoDO Alarm-Driven LSM Compaction, Outbox Retry & Pack GC", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("runs LSM packfile compaction via RepoDO.alarm() preserving refs/tngl/keep/*, pruning orphans, and GC'ing retired R2 packs to getAlarm() === null", async () => {
    const alice = await createTestAccount("did:plc:m3compactalice0000000001", "compact.test");
    installMockPlc([alice]);

    // Push Pack 1 (L0 > 64 KiB incompressible -> stored in R2 naturally): main + unreachable orphan
    const pushed1 = await createRepoAndPush(alice, {
      name: "compact-alarm-m3",
      files: {
        "main.txt": "main branch file\n",
        "r2-pad-1.bin": incompressibleBytes(68 * 1024, 0x201),
      },
      extraBlobs: ["unreachable orphan\n"],
      message: "main commit",
    });
    const repoDid = pushed1.repoDid;
    const mainBlob = pushed1.blobs["main.txt"]!;
    const orphanBlob = pushed1.extraBlobs[0]!;
    const mainCommit = pushed1.commit;

    // Push Pack 2 (L0 > 64 KiB incompressible -> stored in R2 naturally): patch commit to be kept via refs/tngl/keep/*
    const pushed2 = await pushSimpleCommit(alice, repoDid, {
      ref: "refs/heads/temp-pr",
      files: {
        "patch.txt": "kept patch content\n",
        "r2-pad-2.bin": incompressibleBytes(68 * 1024, 0x202),
      },
      parentsHex: [mainCommit.oidHex],
      timestampSecs: 1_700_000_100,
      message: "kept patch",
    });
    const keepBlob = pushed2.blobs["patch.txt"]!;
    const keepCommit = pushed2.commit;

    const stub = env.REPO_DO.getByName(repoDid);
    const packsBefore = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect(packsBefore).toHaveLength(2);
    const l0Ids = packsBefore.map((p) => p.pack_id);
    for (const p of packsBefore) {
      expect(p.inline_bytes).toBeUndefined();
      expect(await env.OBJECTS.head(`packs/${repoDid}/${p.pack_id}.pack`)).not.toBeNull();
    }

    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [
          { name: "refs/tngl/keep/pr-77", transition: { kind: "create", new: keepCommit.oidHex } },
          { name: "refs/heads/temp-pr", transition: { kind: "delete", old: keepCommit.oidHex } },
        ],
      }),
    );

    const lookupBefore = expectOk<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({
          oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex],
          max_delta_depth: 0,
        }),
      ),
    );
    expect(lookupBefore.map((x) => x.oid).sort()).toEqual(
      [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex].sort(),
    );

    // Schedule due compaction and fire RepoDO.alarm()
    expect(
      expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 }))),
    ).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    // After compaction: 1 active L1 pack + 2 retiring L0 packs
    const packsAfterCompact = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect(packsAfterCompact.filter((p) => p.state === "Active" && p.level === 1)).toHaveLength(1);
    expect(
      packsAfterCompact.filter((p) => typeof p.state === "object" && "Retiring" in p.state),
    ).toHaveLength(2);

    // Surviving main + refs/tngl/keep/pr-77 objects retained; unreachable orphan pruned
    const lookupAfter = expectOk<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({
          oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex],
          max_delta_depth: 0,
        }),
      ),
    );
    expect(lookupAfter.map((x) => x.oid).sort()).toEqual([mainBlob.oidHex, keepBlob.oidHex].sort());

    // Advance retired L0 packs past grace period and fire alarm -> R2 objects & SQLite rows deleted, getAlarm() === null
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec("UPDATE git_packs SET retiring_at = 1 WHERE state = 'retiring'");
      await state.storage.setAlarm(Date.now() + 1000);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    for (const id of l0Ids) {
      expect(await env.OBJECTS.head(`packs/${repoDid}/${id}.pack`)).toBeNull();
    }
    expect(expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"))).toHaveLength(1);
    expect(await runInDurableObject(stub, (_i, state) => state.storage.getAlarm())).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);

    // Readable after GC: both `main` and the compacted `refs/tngl/keep/pr-77` commit serve cleanly from L1
    const readMain = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=main.txt`,
    );
    expect(readMain.status).toBe(200);
    expect(await readMain.text()).toBe("main branch file\n");

    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [
          {
            name: "refs/heads/merged-pr",
            transition: { kind: "create", new: keepCommit.oidHex },
          },
        ],
      }),
    );

    const readKeep = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=merged-pr&path=patch.txt`,
    );
    expect(readKeep.status).toBe(200);
    expect(await readKeep.text()).toBe("kept patch content\n");

    const usage = expectOk<{ pack_bytes: number; lfs_bytes: number; blob_bytes: number }>(
      await stub.rpc("storageUsage", "{}"),
    );
    expect(usage.pack_bytes).toBeGreaterThan(0);
  });

  it("backs off public outbox delivery exponentially on FIREHOSE_DO failures and delivers cleanly upon recovery", async () => {
    const repoDid = "did:plc:outboxbackoff00000000001";
    const meta = sampleHostedRepo(repoDid, { name: "outbox-backoff", rkey: "outbox-backoff" });
    const stub = env.REPO_DO.getByName(repoDid);
    expect(expectOk(await stub.rpc("createRepo", JSON.stringify(meta)))).toBeNull();

    const rev = "3lubrptx57d22";
    const frameBytes = encodeTestInfoFrame("OutboxBackoff", "retry me");
    expectOk(
      await rpcCommitPush(stub, {
        outbox: {
          repo_did: repoDid,
          rev,
          visibility: "public",
          frame_b64: frameBytes.toBase64(),
          delivered: false,
          attempts: 0,
          next_retry_at_secs: 0,
        },
      }),
    );

    const seqBefore = await firehoseLatestSeq();
    let failCalls = 0;
    const seenFrames: { repoDid: string; rev: string; byteLength: number }[] = [];
    const makeFailingFirehoseEnv = (mode: "unavailable" | "transport"): Env =>
      ({
        ...env,
        FIREHOSE_DO: {
          getByName: () => ({
            async deliverPublicFrame(targetRepo: string, targetRev: string, frame: Uint8Array) {
              failCalls++;
              seenFrames.push({
                repoDid: targetRepo,
                rev: targetRev,
                byteLength: frame.byteLength,
              });
              throw new Error(
                mode === "unavailable" ? "firehose unavailable" : "firehose RPC transport error",
              );
            },
          }),
        },
      }) as unknown as Env;

    const readOutboxRow = (state: DurableObjectState) =>
      state.storage.sql
        .exec<{ delivered: number; attempts: number; next_retry_at: number }>(
          "SELECT delivered, attempts, next_retry_at FROM outbox WHERE rev = ?",
          rev,
        )
        .one();

    // Attempt 1: direct binary deliverPublicFrame throws -> attempts=1, backoff=2s, alarm rescheduled
    const now1 = Math.floor(Date.now() / 1000);
    const attempt1 = await runAlarmWithEnv(stub, meta, makeFailingFirehoseEnv("unavailable"), {
      after: readOutboxRow,
    });
    expect(failCalls).toBe(1);
    expect(seenFrames[0]).toEqual({ repoDid, rev, byteLength: frameBytes.byteLength });
    expect(attempt1.afterResult.delivered).toBe(0);
    expect(attempt1.afterResult.attempts).toBe(1);
    expect(attempt1.afterResult.next_retry_at).toBeGreaterThanOrEqual(now1 + 2);
    expect(attempt1.alarm).not.toBeNull();

    // Immediate alarm before next_retry_at must NOT retry prematurely
    await runAlarmWithEnv(stub, meta, makeFailingFirehoseEnv("transport"));
    expect(failCalls).toBe(1);

    // Make row due again; Attempt 2 throws -> attempts=2, backoff=4s (exponential!)
    const now2 = Math.floor(Date.now() / 1000);
    const attempt2 = await runAlarmWithEnv(stub, meta, makeFailingFirehoseEnv("transport"), {
      before(state) {
        state.storage.sql.exec("UPDATE outbox SET next_retry_at = 0 WHERE rev = ?", rev);
      },
      after(state) {
        const row = readOutboxRow(state);
        state.storage.sql.exec("UPDATE outbox SET next_retry_at = 0 WHERE rev = ?", rev);
        return row;
      },
    });
    expect(failCalls).toBe(2);
    expect(attempt2.afterResult.delivered).toBe(0);
    expect(attempt2.afterResult.attempts).toBe(2);
    expect(attempt2.afterResult.next_retry_at).toBeGreaterThanOrEqual(now2 + 4);
    expect(attempt2.alarm).not.toBeNull();

    // Recovery via real RepoDO.alarm() -> delivers to FirehoseDO and clears outbox + alarm
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    await runInDurableObject(stub, async (_instance, state) => {
      const remaining = state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM outbox WHERE rev = ?", rev)
        .one().cnt;
      expect(remaining).toBe(0);
      expect(await state.storage.getAlarm()).toBeNull();
    });
    expect(await firehoseLatestSeq()).toBe(seqBefore + 1);
  });

  it("retains compaction_schedule with exponential backoff on missing signing key and compaction errors, then clears retry state on recovery", async () => {
    const alice = await createTestAccount("did:plc:compactfailalice000001", "compact-fail.test");
    installMockPlc([alice]);

    const { repoDid, commit: c1 } = await createRepoAndPush(alice, {
      name: "compact-retry-repo",
      files: { "a.txt": "alpha\n" },
      message: "c1",
    });
    await pushSimpleCommit(alice, repoDid, {
      files: { "a.txt": "beta\n" },
      oldOid: c1.oidHex,
      parentsHex: [c1.oidHex],
      timestampSecs: 1_700_000_100,
      message: "c2",
    });

    const stub = env.REPO_DO.getByName(repoDid);
    const meta = expectOk<HostedRepoDto>(await stub.rpc("getRepo", "{}"));
    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));

    let containerCompactCalls = 0;
    const failingContainerNs = {
      getByName: () => ({
        async fetch() {
          containerCompactCalls++;
          return Response.json(
            { error: "InternalError", message: "simulated compaction failure" },
            { status: 500 },
          );
        },
      }),
    } as unknown as Env["COMPUTE_CONTAINER"];

    // 1. Missing PRUSIK_SIGNING_KEY_HEX -> retains schedule (+30s), attempts=1, alarm set
    const now1 = Math.floor(Date.now() / 1000);
    const run1 = await runAlarmWithEnv(
      stub,
      meta,
      { ...env, PRUSIK_SIGNING_KEY_HEX: undefined },
      {
        after: (state) =>
          state.storage.sql
            .exec<{ scheduled_at: number }>("SELECT scheduled_at FROM compaction_schedule WHERE id = 1")
            .toArray()[0],
      },
    );
    expect(run1.afterResult?.scheduled_at).toBeGreaterThanOrEqual(now1 + 30);
    expect(run1.compactionRetries).toBe(1);
    expect(run1.alarm).not.toBeNull();

    // 2. Make schedule due via RPC and trigger runtime compaction error (HTTP 500) -> backoff (+60s), attempts=2
    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));
    const now2 = Math.floor(Date.now() / 1000);
    const run2 = await runAlarmWithEnv(
      stub,
      meta,
      {
        ...env,
        PRUSIK_COMPUTE_OFFLOAD_URL: "",
        PRUSIK_COMPUTE_SECRET: "secret-compact-fail",
        COMPUTE_CONTAINER: failingContainerNs,
      },
      {
        after: (state) => ({
          sched: state.storage.sql
            .exec<{ scheduled_at: number }>("SELECT scheduled_at FROM compaction_schedule WHERE id = 1")
            .toArray()[0],
          activeCount: state.storage.sql
            .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_packs WHERE state = 'active'")
            .one().cnt,
        }),
      },
    );
    expect(containerCompactCalls).toBe(1);
    expect(run2.afterResult.sched?.scheduled_at).toBeGreaterThanOrEqual(now2 + 60);
    expect(run2.compactionRetries).toBe(2);
    expect(run2.alarm).not.toBeNull();
    expect(run2.afterResult.activeCount).toBe(2);

    // 3. Recovery via real RepoDO.alarm() -> compacts L0 -> L1 and clears schedule + retry counter
    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    await runInDurableObject(stub, async (_instance, state) => {
      const schedAfter = state.storage.sql
        .exec<{ scheduled_at: number }>("SELECT scheduled_at FROM compaction_schedule WHERE id = 1")
        .toArray();
      expect(schedAfter).toHaveLength(0);
      expect(await state.storage.get<number>(COMPACTION_RETRY_KEY)).toBeUndefined();
    });

    const packsAfter = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect(packsAfter.filter((p) => p.state === "Active" && p.level === 1)).toHaveLength(1);
    expect(
      packsAfter.filter((p) => typeof p.state === "object" && "Retiring" in p.state),
    ).toHaveLength(2);
  });

  it("reschedules retired-pack R2 GC with backoff on R2 error, deletes cleanly on recovery, and clears 0-pack compaction schedules", async () => {
    const repoDid = "did:plc:packgcbackoff00000000001";
    const meta = sampleHostedRepo(repoDid, { name: "pack-gc-backoff", rkey: "pack-gc-backoff" });
    const stub = env.REPO_DO.getByName(repoDid);
    expectOk(await stub.rpc("createRepo", JSON.stringify(meta)));

    const packId = "retired-fail-pack";
    const packKey = `packs/${repoDid}/${packId}.pack`;
    const objOid = "aa".repeat(32);
    await env.OBJECTS.put(packKey, new Uint8Array([0x50, 0x41, 0x43, 0x4b]));

    expectOk(
      await rpcCommitPush(stub, {
        pack: {
          meta: {
            pack_id: packId,
            level: 0,
            byte_size: 4,
            object_count: 1,
            state: { Retiring: { retiring_at_secs: 1 } },
            created_at_secs: 1,
          },
          index: {
            kind: "inline",
            objects: [
              {
                oid: objOid,
                kind: "blob",
                pack_id: packId,
                pack_offset: 12,
                compressed_len: 4,
                uncompressed_len: 4,
                delta_base: null,
              },
            ],
            commits: [],
          },
        },
      }),
    );

    // 1. R2 delete fails -> pack & object rows preserved, retiring_at pushed +60s, alarm set
    const now = Math.floor(Date.now() / 1000);
    const failedGc = await runAlarmWithEnv(
      stub,
      meta,
      {
        ...env,
        OBJECTS: wrapR2Bucket(env.OBJECTS, {
          delete: async () => {
            throw new Error("simulated R2 delete 503");
          },
        }),
      },
      {
        after: (state) =>
          state.storage.sql
            .exec<{ state: string; retiring_at: number }>(
              "SELECT state, retiring_at FROM git_packs WHERE pack_id = ?",
              packId,
            )
            .one(),
      },
    );
    expect(failedGc.afterResult.state).toBe("retiring");
    expect(failedGc.afterResult.retiring_at).toBeGreaterThanOrEqual(now + 60);
    expect(failedGc.alarm).not.toBeNull();

    // R2 object and indexed git_objects row were NOT lost
    expect(await env.OBJECTS.head(packKey)).not.toBeNull();
    const lookupDuringFailure = expectOk<PackLocationDto[]>(
      await stub.rpc("lookupObjects", JSON.stringify({ oids: [objOid], max_delta_depth: 0 })),
    );
    expect(lookupDuringFailure[0]?.pack_id).toBe(packId);

    // 2. Recovery via real RepoDO.alarm(): once due and R2 recovers, pack & objects & alarm are cleanly removed
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("UPDATE git_packs SET retiring_at = 1 WHERE pack_id = ?", packId);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await runInDurableObject(stub, (_instance, state) => state.storage.getAlarm())).toBeNull();

    expect(await env.OBJECTS.head(packKey)).toBeNull();
    expect(expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"))).toEqual([]);
    expect(
      expectOk<PackLocationDto[]>(
        await stub.rpc("lookupObjects", JSON.stringify({ oids: [objOid], max_delta_depth: 0 })),
      ),
    ).toEqual([]);

    // 3. Regression: 0-pack scheduleCompaction fires once, clears schedule, and leaves getAlarm() === null
    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await runInDurableObject(stub, (_instance, state) => state.storage.getAlarm())).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);
  });

  it("schedules alarms on LFS-only repos, reschedules fresh unverified blobs, and sweeps stale unverified R2 LFS uploads", async () => {
    const repoDid = "did:plc:lfsorphansweep000000000001";
    const meta = sampleHostedRepo(repoDid, { name: "lfs-alarm-sweep", rkey: "lfs-alarm-sweep" });
    const stub = env.REPO_DO.getByName(repoDid);
    expectOk(await stub.rpc("createRepo", JSON.stringify(meta)));
    expect(await runInDurableObject(stub, (_i, state) => state.storage.getAlarm())).toBeNull();

    const verifiedOid = "11".repeat(32);
    const staleUnverifiedOid = "22".repeat(32);
    const freshUnverifiedOid = "33".repeat(32);
    const verifiedKey = `lfs/${repoDid}/${verifiedOid}`;
    const staleKey = `lfs/${repoDid}/${staleUnverifiedOid}`;
    const freshKey = `lfs/${repoDid}/${freshUnverifiedOid}`;

    // 1. lookupLfsObjects miss on a 0-pack repo schedules lfs_unverified_due_at and sets a real RepoDO alarm
    const beforeLookup = Math.floor(Date.now() / 1000);
    expect(expectOk(await stub.rpc("lookupLfsObjects", JSON.stringify({ oids: [staleUnverifiedOid] })))).toEqual({});
    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY)).toBeGreaterThanOrEqual(beforeLookup + 3600 + 900);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    await env.OBJECTS.put(verifiedKey, new Uint8Array([1, 2, 3]));
    await env.OBJECTS.put(staleKey, new Uint8Array([4, 5, 6]));
    await env.OBJECTS.put(freshKey, new Uint8Array([7, 8, 9]));

    // 2. recordLfsObject schedules lfs_unreferenced_due_at (+24h)
    const beforeRecord = Math.floor(Date.now() / 1000);
    expectOk(await stub.rpc("recordLfsObject", JSON.stringify({ oid: verifiedOid, size: 3 })));
    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBeGreaterThanOrEqual(beforeRecord + 86400);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    // 3. Make lfs_unverified_due_at due with controlled timestamps: stale deleted, fresh reschedules
    const nowMs = Date.now();
    const staleUploaded = new Date(nowMs - 3700 * 1000);
    const freshUploaded = new Date(nowMs - 60 * 1000);
    const expectedFreshDueAt = Math.floor(freshUploaded.getTime() / 1000) + 3600;

    const agedR2 = (uploadedForKey: (key: string) => Date) =>
      wrapR2Bucket(env.OBJECTS, {
        list: async (opts?: R2ListOptions) => {
          const page = await env.OBJECTS.list(opts);
          return {
            ...page,
            objects: page.objects.map((o) => ({
              ...o,
              uploaded: uploadedForKey(o.key),
              writeHttpMetadata: o.writeHttpMetadata.bind(o),
            })),
          };
        },
      });

    const sweep1 = await runAlarmWithEnv(
      stub,
      meta,
      { ...env, OBJECTS: agedR2((k) => (k === freshKey ? freshUploaded : staleUploaded)) },
      {
        before: async (state) => {
          await state.storage.put(LFS_UNVERIFIED_DUE_KEY, 1);
        },
      },
    );
    expect(sweep1.lfsUnverifiedDue).toBe(expectedFreshDueAt);
    expect(sweep1.alarm).not.toBeNull();
    expect(await env.OBJECTS.head(staleKey)).toBeNull();
    expect(await env.OBJECTS.head(verifiedKey)).not.toBeNull();
    expect(await env.OBJECTS.head(freshKey)).not.toBeNull();

    // 4. Once freshKey ages past >3600s, sweep deletes it and clears lfs_unverified_due_at
    const sweep2 = await runAlarmWithEnv(
      stub,
      meta,
      { ...env, OBJECTS: agedR2(() => staleUploaded) },
      {
        before: async (state) => {
          await state.storage.put(LFS_UNVERIFIED_DUE_KEY, 1);
        },
      },
    );
    expect(sweep2.lfsUnverifiedDue).toBeUndefined();
    expect(sweep2.alarm).not.toBeNull();
    expect(await env.OBJECTS.head(freshKey)).toBeNull();
    expect(await env.OBJECTS.head(verifiedKey)).not.toBeNull();
  });

  it("runs due unverified and unreferenced LFS sweeps independently even when compaction runs in the same alarm", async () => {
    const alice = await createTestAccount("did:plc:indeplfscompact0000001", "indep-lfs.test");
    installMockPlc([alice]);

    const { repoDid, commit: c1 } = await createRepoAndPush(alice, {
      name: "indep-lfs-repo",
      files: { "a.txt": "alpha\n" },
      message: "c1",
    });
    await pushSimpleCommit(alice, repoDid, {
      files: { "a.txt": "beta\n" },
      oldOid: c1.oidHex,
      parentsHex: [c1.oidHex],
      timestampSecs: 1_700_000_100,
      message: "c2",
    });

    const stub = env.REPO_DO.getByName(repoDid);
    const meta = expectOk<HostedRepoDto>(await stub.rpc("getRepo", "{}"));

    const staleUnverifiedOid = "aa".repeat(32);
    const staleUnrefOid = "bb".repeat(32);
    const staleUnverifiedKey = `lfs/${repoDid}/${staleUnverifiedOid}`;
    const staleUnrefKey = `lfs/${repoDid}/${staleUnrefOid}`;
    await env.OBJECTS.put(staleUnverifiedKey, new Uint8Array([1, 2, 3]));
    await env.OBJECTS.put(staleUnrefKey, new Uint8Array([4, 5, 6]));

    expectOk(await stub.rpc("recordLfsObject", JSON.stringify({ oid: staleUnrefOid, size: 3 })));
    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));

    let lfsListCalls = 0;
    const staleUploaded = new Date(Date.now() - 3700 * 1000);
    const staleCreatedAt = Math.floor(Date.now() / 1000) - 86400 - 120;
    const result = await runAlarmWithEnv(
      stub,
      meta,
      {
        ...env,
        OBJECTS: wrapR2Bucket(env.OBJECTS, {
          list: async (opts?: R2ListOptions) => {
            if (opts?.prefix === `lfs/${repoDid}/`) {
              lfsListCalls++;
            }
            const page = await env.OBJECTS.list(opts);
            return {
              ...page,
              objects: page.objects.map((o) => ({
                ...o,
                uploaded: staleUploaded,
                writeHttpMetadata: o.writeHttpMetadata.bind(o),
              })),
            };
          },
        }),
      },
      {
        before: async (state) => {
          state.storage.sql.exec(
            "UPDATE lfs_objects SET created_at = ? WHERE oid = ?",
            staleCreatedAt,
            staleUnrefOid,
          );
          await state.storage.put(LFS_UNVERIFIED_DUE_KEY, 1);
          await state.storage.put(LFS_UNREFERENCED_DUE_KEY, 1);
        },
      },
    );
    expect(result.lfsUnverifiedDue).toBeUndefined();
    expect(result.lfsUnreferencedDue).toBeUndefined();

    const packsAfter = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect(packsAfter.filter((p) => p.state === "Active" && p.level === 1)).toHaveLength(1);
    expect(lfsListCalls).toBe(1);
    expect(await env.OBJECTS.head(staleUnverifiedKey)).toBeNull();
    expect(await env.OBJECTS.head(staleUnrefKey)).toBeNull();
    expect(expectOk<StoredLfsObjectDto[]>(await stub.rpc("listLfsObjects", "{}"))).toEqual([]);
  });

  it("garbage-collects stale unreferenced verified LFS objects via runLfsGc on LFS-only repos (0 Git packs) and preserves 24h schedule across ref deletes", async () => {
    const repoDid = "did:plc:lfsunreferencedgc000000001";
    const meta = sampleHostedRepo(repoDid, { name: "lfs-only-gc", rkey: "lfs-only-gc" });
    const stub = env.REPO_DO.getByName(repoDid);
    expectOk(await stub.rpc("createRepo", JSON.stringify(meta)));

    const staleOid = "44".repeat(32);
    const freshOid = "55".repeat(32);
    const staleKey = `lfs/${repoDid}/${staleOid}`;
    const freshKey = `lfs/${repoDid}/${freshOid}`;
    await env.OBJECTS.put(staleKey, new Uint8Array([10, 20, 30]));
    await env.OBJECTS.put(freshKey, new Uint8Array([40, 50, 60]));

    expectOk(await stub.rpc("recordLfsObject", JSON.stringify({ oid: staleOid, size: 3 })));
    expectOk(await stub.rpc("recordLfsObject", JSON.stringify({ oid: freshOid, size: 3 })));

    const nowSecs = Math.floor(Date.now() / 1000);
    const staleCreatedAt = nowSecs - 86400 - 120;
    const freshCreatedAt = nowSecs - 60;
    await runInDurableObject(stub, async (_i, state) => {
      const packCount = state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_packs")
        .one().cnt;
      expect(packCount).toBe(0);
      expect(await state.storage.getAlarm()).not.toBeNull();

      state.storage.sql.exec(
        "UPDATE lfs_objects SET created_at = ? WHERE oid = ?",
        staleCreatedAt,
        staleOid,
      );
      state.storage.sql.exec(
        "UPDATE lfs_objects SET created_at = ? WHERE oid = ?",
        freshCreatedAt,
        freshOid,
      );
      await state.storage.put(LFS_UNREFERENCED_DUE_KEY, 1);
      await state.storage.setAlarm(Date.now() + 1000);
    });

    // 1. Fire real RepoDO.alarm() -> invokes runLfsGc even with 0 Git packs
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await env.OBJECTS.head(staleKey)).toBeNull();
    expect(await env.OBJECTS.head(freshKey)).not.toBeNull();
    expect(
      expectOk<StoredLfsObjectDto[]>(await stub.rpc("listLfsObjects", "{}")).map((x) => x.oid),
    ).toEqual([freshOid]);

    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBe(
        freshCreatedAt + 86400,
      );
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    // 2. Deleting a ref via commitPush pulls lfs_unreferenced_due_at forward to `now`
    //    without losing the fresh object's +24h schedule
    const dummyRefOid = "ab".repeat(32);
    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [
          { name: "refs/heads/temp-lfs", transition: { kind: "create", new: dummyRefOid } },
        ],
      }),
    );
    const beforeDeleteRef = Math.floor(Date.now() / 1000);
    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [
          { name: "refs/heads/temp-lfs", transition: { kind: "delete", old: dummyRefOid } },
        ],
      }),
    );

    await runInDurableObject(stub, async (_i, state) => {
      const dueAfterDelete = await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY);
      expect(dueAfterDelete).toBeLessThanOrEqual(beforeDeleteRef + 5);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await env.OBJECTS.head(freshKey)).not.toBeNull();
    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBe(
        freshCreatedAt + 86400,
      );
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    // 3. Transient failure during runLfsGc backs off by +60s and retains alarm
    const nowBefore = Math.floor(Date.now() / 1000);
    const backoff = await runAlarmWithEnv(
      stub,
      meta,
      { ...env, PRUSIK_SIGNING_KEY_HEX: undefined },
      {
        before: async (state) => {
          await state.storage.put(LFS_UNREFERENCED_DUE_KEY, 1);
        },
      },
    );
    expect(backoff.lfsUnreferencedDue).toBeGreaterThanOrEqual(nowBefore + 60);
    expect(backoff.alarm).not.toBeNull();

    // 4. Age freshOid past 24h and fire real RepoDO.alarm() -> deleted, KV cleared, getAlarm() === null
    await runInDurableObject(stub, async (_i, state) => {
      state.storage.sql.exec(
        "UPDATE lfs_objects SET created_at = ? WHERE oid = ?",
        staleCreatedAt,
        freshOid,
      );
      await state.storage.put(LFS_UNREFERENCED_DUE_KEY, 1);
      await state.storage.setAlarm(Date.now() + 1000);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await env.OBJECTS.head(freshKey)).toBeNull();
    expect(expectOk<StoredLfsObjectDto[]>(await stub.rpc("listLfsObjects", "{}"))).toEqual([]);
    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBeUndefined();
      expect(await state.storage.getAlarm()).toBeNull();
    });

    // 5. deleteRepo clears both LFS KV due keys and cancels any pending alarm
    expect(
      expectOk(await stub.rpc("lookupLfsObjects", JSON.stringify({ oids: [staleOid] }))),
    ).toEqual({});
    expectOk(await stub.rpc("recordLfsObject", JSON.stringify({ oid: staleOid, size: 3 })));
    expectOk(await stub.rpc("deleteRepo", "{}"));
    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY)).toBeUndefined();
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBeUndefined();
      expect(await state.storage.getAlarm()).toBeNull();
    });
  });
});
