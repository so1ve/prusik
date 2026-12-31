import { SELF, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  COMPACTION_RETRY_KEY,
  LFS_UNREFERENCED_DUE_KEY,
  LFS_UNVERIFIED_DUE_KEY,
  runRepoAlarm,
} from "../src/do/repo/alarm.js";
import type { PackLocationDto, PackMetaDto } from "../src/do/repo/git-store.js";
import type { StoredLfsObjectDto } from "../src/do/repo/lfs.js";
import { makeInfoFrame } from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  createRepoAndPush,
  createTestAccount,
  firehoseLatestSeq,
  incompressibleBytes,
  installMockPlc,
  parseEnvelope,
  pushSimpleCommit,
  rpcCommitPush,
  sampleHostedRepo,
} from "./helpers.js";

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
    const packsBefore = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsBefore && packsBefore.ok.length).toBe(2);
    const l0Ids = "ok" in packsBefore ? packsBefore.ok.map((p) => p.pack_id) : [];
    if ("ok" in packsBefore) {
      for (const p of packsBefore.ok) {
        expect(p.inline_bytes).toBeUndefined();
        expect(await env.OBJECTS.head(`packs/${repoDid}/${p.pack_id}.pack`)).not.toBeNull();
      }
    }

    const moveRefRes = await rpcCommitPush(stub, {
      ref_updates: [
        { name: "refs/tngl/keep/pr-77", transition: { kind: "create", new: keepCommit.oidHex } },
        { name: "refs/heads/temp-pr", transition: { kind: "delete", old: keepCommit.oidHex } },
      ],
    });
    expect("ok" in moveRefRes).toBe(true);

    const lookupBefore = parseEnvelope<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({
          oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex],
          max_delta_depth: 0,
        }),
      ),
    );
    expect("ok" in lookupBefore && lookupBefore.ok.map((x) => x.oid).sort()).toEqual(
      [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex].sort(),
    );

    // Schedule due compaction and fire RepoDO.alarm()
    expect(
      parseEnvelope(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 }))),
    ).toEqual({ ok: null });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    // After compaction: 1 active L1 pack + 2 retiring L0 packs
    const packsAfterCompact = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsAfterCompact).toBe(true);
    if ("ok" in packsAfterCompact) {
      const activeL1 = packsAfterCompact.ok.filter((p) => p.state === "Active" && p.level === 1);
      const retiringL0 = packsAfterCompact.ok.filter(
        (p) => typeof p.state === "object" && "Retiring" in p.state,
      );
      expect(activeL1).toHaveLength(1);
      expect(retiringL0).toHaveLength(2);
    }

    // Surviving main + refs/tngl/keep/pr-77 objects retained; unreachable orphan pruned
    const lookupAfter = parseEnvelope<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({
          oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex],
          max_delta_depth: 0,
        }),
      ),
    );
    expect("ok" in lookupAfter && lookupAfter.ok.map((x) => x.oid).sort()).toEqual(
      [mainBlob.oidHex, keepBlob.oidHex].sort(),
    );

    // Advance retired L0 packs past grace period and fire alarm -> R2 objects & SQLite rows deleted, getAlarm() === null
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec("UPDATE git_packs SET retiring_at = 1 WHERE state = 'retiring'");
      await state.storage.setAlarm(Date.now() + 1000);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    for (const id of l0Ids) {
      expect(await env.OBJECTS.head(`packs/${repoDid}/${id}.pack`)).toBeNull();
    }
    const packsFinal = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsFinal && packsFinal.ok.length).toBe(1);

    const idleAlarm = await runInDurableObject(stub, (_instance, state) =>
      state.storage.getAlarm(),
    );
    expect(idleAlarm).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);

    // Readable after GC: both `main` and the compacted `refs/tngl/keep/pr-77` commit serve cleanly from L1
    const readMain = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=main.txt`,
    );
    expect(readMain.status).toBe(200);
    expect(await readMain.text()).toBe("main branch file\n");

    const promoteKeep = await rpcCommitPush(stub, {
      ref_updates: [
        {
          name: "refs/heads/merged-pr",
          transition: { kind: "create", new: keepCommit.oidHex },
        },
      ],
    });
    expect("ok" in promoteKeep).toBe(true);

    const readKeep = await SELF.fetch(
      `${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=merged-pr&path=patch.txt`,
    );
    expect(readKeep.status).toBe(200);
    expect(await readKeep.text()).toBe("kept patch content\n");

    const usage = parseEnvelope<{ pack_bytes: number; lfs_bytes: number; blob_bytes: number }>(
      await stub.rpc("storageUsage", "{}"),
    );
    expect("ok" in usage && usage.ok.pack_bytes > 0).toBe(true);
  });

  it("backs off public outbox delivery exponentially on FIREHOSE_DO failures and delivers cleanly upon recovery", async () => {
    const repoDid = "did:plc:outboxbackoff00000000001";
    const meta = sampleHostedRepo(repoDid, { name: "outbox-backoff", rkey: "outbox-backoff" });
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(meta)))).toEqual({ ok: null });

    const rev = "3lubrptx57d88";
    const frameBytes = makeInfoFrame("OutboxBackoff", "retry me");
    const seeded = await rpcCommitPush(stub, {
      outbox: {
        repo_did: repoDid,
        rev,
        visibility: "public",
        frame_b64: frameBytes.toBase64(),
        delivered: false,
        attempts: 0,
        next_retry_at_secs: 0,
      },
    });
    expect("ok" in seeded).toBe(true);

    const seqBefore = await firehoseLatestSeq();

    let failCalls = 0;
    const seenFrames: { repoDid: string; rev: string; byteLength: number }[] = [];
    const makeFailingFirehoseEnv = (baseEnv: Env, mode: "unavailable" | "transport"): Env =>
      ({
        ...baseEnv,
        FIREHOSE_DO: {
          getByName: () => ({
            async deliverPublicFrame(targetRepo: string, targetRev: string, frame: Uint8Array) {
              failCalls++;
              seenFrames.push({
                repoDid: targetRepo,
                rev: targetRev,
                byteLength: frame.byteLength,
              });
              if (mode === "unavailable") {
                throw new Error("firehose unavailable");
              }
              throw new Error("firehose RPC transport error");
            },
          }),
        },
      }) as unknown as Env;

    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      const now1 = Math.floor(Date.now() / 1000);
      // Attempt 1: direct binary deliverPublicFrame throws -> attempts=1, backoff=2s, alarm rescheduled
      await runRepoAlarm(state.storage, makeFailingFirehoseEnv(doEnv, "unavailable"), meta, localRpc);
      expect(failCalls).toBe(1);
      expect(seenFrames[0]).toEqual({
        repoDid,
        rev,
        byteLength: frameBytes.byteLength,
      });

      const row1 = state.storage.sql
        .exec<{ delivered: number; attempts: number; next_retry_at: number }>(
          "SELECT delivered, attempts, next_retry_at FROM outbox WHERE rev = ?",
          rev,
        )
        .one();
      expect(row1.delivered).toBe(0);
      expect(row1.attempts).toBe(1);
      expect(row1.next_retry_at).toBeGreaterThanOrEqual(now1 + 2);
      expect(await state.storage.getAlarm()).not.toBeNull();

      // Immediate alarm before next_retry_at must NOT retry prematurely
      await runRepoAlarm(state.storage, makeFailingFirehoseEnv(doEnv, "transport"), meta, localRpc);
      expect(failCalls).toBe(1);

      // Make row due again; Attempt 2 throws -> attempts=2, backoff=4s (exponential!)
      state.storage.sql.exec("UPDATE outbox SET next_retry_at = 0 WHERE rev = ?", rev);
      const now2 = Math.floor(Date.now() / 1000);
      await runRepoAlarm(state.storage, makeFailingFirehoseEnv(doEnv, "transport"), meta, localRpc);
      expect(failCalls).toBe(2);

      const row2 = state.storage.sql
        .exec<{ delivered: number; attempts: number; next_retry_at: number }>(
          "SELECT delivered, attempts, next_retry_at FROM outbox WHERE rev = ?",
          rev,
        )
        .one();
      expect(row2.delivered).toBe(0);
      expect(row2.attempts).toBe(2);
      expect(row2.next_retry_at).toBeGreaterThanOrEqual(now2 + 4);
      expect(await state.storage.getAlarm()).not.toBeNull();

      // Advance retry timestamp so the rescheduled alarm is due
      state.storage.sql.exec("UPDATE outbox SET next_retry_at = 0 WHERE rev = ?", rev);
    });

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
    const metaEnv = parseEnvelope<ReturnType<typeof sampleHostedRepo>>(await stub.rpc("getRepo", "{}"));
    expect("ok" in metaEnv && metaEnv.ok !== null).toBe(true);
    const meta = ("ok" in metaEnv ? metaEnv.ok : null)!;

    expect(
      parseEnvelope(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 }))),
    ).toEqual({ ok: null });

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

    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);

      // 1. Missing PRUSIK_SIGNING_KEY_HEX -> retains schedule (+30s), attempts=1, alarm set
      const now1 = Math.floor(Date.now() / 1000);
      await runRepoAlarm(
        state.storage,
        { ...doEnv, PRUSIK_SIGNING_KEY_HEX: undefined },
        meta,
        localRpc,
      );
      const sched1 = state.storage.sql
        .exec<{ scheduled_at: number }>("SELECT scheduled_at FROM compaction_schedule WHERE id = 1")
        .toArray()[0];
      expect(sched1).toBeDefined();
      expect(sched1!.scheduled_at).toBeGreaterThanOrEqual(now1 + 30);
      expect(await state.storage.get<number>(COMPACTION_RETRY_KEY)).toBe(1);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    // 2. Make schedule due via RPC and trigger runtime compaction error (HTTP 500 from compute) -> escalates backoff (+60s), attempts=2
    expect(
      parseEnvelope(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 }))),
    ).toEqual({ ok: null });
    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      const now2 = Math.floor(Date.now() / 1000);
      const failingComputeEnv: Env = {
        ...doEnv,
        PRUSIK_COMPUTE_OFFLOAD_URL: "",
        PRUSIK_COMPUTE_SECRET: "secret-compact-fail",
        COMPUTE_CONTAINER: failingContainerNs,
      };
      await runRepoAlarm(state.storage, failingComputeEnv, meta, localRpc);
      expect(containerCompactCalls).toBe(1);

      const sched2 = state.storage.sql
        .exec<{ scheduled_at: number }>("SELECT scheduled_at FROM compaction_schedule WHERE id = 1")
        .toArray()[0];
      expect(sched2).toBeDefined();
      expect(sched2!.scheduled_at).toBeGreaterThanOrEqual(now2 + 60);
      expect(await state.storage.get<number>(COMPACTION_RETRY_KEY)).toBe(2);
      expect(await state.storage.getAlarm()).not.toBeNull();

      // Active L0 packs must still be intact after failed compaction attempts
      const activeCount = state.storage.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_packs WHERE state = 'active'")
        .one().cnt;
      expect(activeCount).toBe(2);
    });

    // 3. Recovery via real RepoDO.alarm() -> compacts L0 -> L1 and clears schedule + retry counter
    expect(
      parseEnvelope(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 }))),
    ).toEqual({ ok: null });
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    await runInDurableObject(stub, async (_instance, state) => {
      const schedAfter = state.storage.sql
        .exec<{ scheduled_at: number }>("SELECT scheduled_at FROM compaction_schedule WHERE id = 1")
        .toArray();
      expect(schedAfter).toHaveLength(0);
      expect(await state.storage.get<number>(COMPACTION_RETRY_KEY)).toBeUndefined();
    });

    const packsAfter = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsAfter).toBe(true);
    if ("ok" in packsAfter) {
      expect(packsAfter.ok.filter((p) => p.state === "Active" && p.level === 1)).toHaveLength(1);
      expect(
        packsAfter.ok.filter((p) => typeof p.state === "object" && "Retiring" in p.state),
      ).toHaveLength(2);
    }
  });

  it("reschedules retired-pack R2 GC with backoff on R2 error, deletes cleanly on recovery, and clears 0-pack compaction schedules", async () => {
    const repoDid = "did:plc:packgcbackoff00000000001";
    const meta = sampleHostedRepo(repoDid, { name: "pack-gc-backoff", rkey: "pack-gc-backoff" });
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(meta)))).toEqual({ ok: null });

    const packId = "retired-fail-pack";
    const packKey = `packs/${repoDid}/${packId}.pack`;
    const objOid = "aa".repeat(32);
    await env.OBJECTS.put(packKey, new Uint8Array([0x50, 0x41, 0x43, 0x4b]));

    expect(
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
    ).toEqual({ ok: null });

    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      const failingR2Env: Env = {
        ...doEnv,
        OBJECTS: {
          head: doEnv.OBJECTS.head.bind(doEnv.OBJECTS),
          get: doEnv.OBJECTS.get.bind(doEnv.OBJECTS),
          put: doEnv.OBJECTS.put.bind(doEnv.OBJECTS),
          list: doEnv.OBJECTS.list.bind(doEnv.OBJECTS),
          delete: async () => {
            throw new Error("simulated R2 delete 503");
          },
        } as unknown as R2Bucket,
      };

      // 1. R2 delete fails -> pack & object rows preserved, retiring_at pushed +60s, alarm set
      const now = Math.floor(Date.now() / 1000);
      await runRepoAlarm(state.storage, failingR2Env, meta, localRpc);

      const row = state.storage.sql
        .exec<{ state: string; retiring_at: number }>(
          "SELECT state, retiring_at FROM git_packs WHERE pack_id = ?",
          packId,
        )
        .one();
      expect(row.state).toBe("retiring");
      expect(row.retiring_at).toBeGreaterThanOrEqual(now + 60);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    // R2 object and indexed git_objects row were NOT lost
    expect(await env.OBJECTS.head(packKey)).not.toBeNull();
    const lookupDuringFailure = parseEnvelope<PackLocationDto[]>(
      await stub.rpc("lookupObjects", JSON.stringify({ oids: [objOid], max_delta_depth: 0 })),
    );
    expect("ok" in lookupDuringFailure && lookupDuringFailure.ok[0]?.pack_id).toBe(packId);

    // 2. Recovery via real RepoDO.alarm(): once due and R2 recovers, pack & objects & alarm are cleanly removed
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("UPDATE git_packs SET retiring_at = 1 WHERE pack_id = ?", packId);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await runInDurableObject(stub, (_instance, state) => state.storage.getAlarm())).toBeNull();

    expect(await env.OBJECTS.head(packKey)).toBeNull();
    expect(parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"))).toEqual({ ok: [] });
    expect(
      parseEnvelope<PackLocationDto[]>(
        await stub.rpc("lookupObjects", JSON.stringify({ oids: [objOid], max_delta_depth: 0 })),
      ),
    ).toEqual({ ok: [] });

    // 3. Regression: 0-pack scheduleCompaction fires once, clears schedule, and leaves getAlarm() === null
    expect(
      parseEnvelope(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 }))),
    ).toEqual({ ok: null });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await runInDurableObject(stub, (_instance, state) => state.storage.getAlarm())).toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(false);
  });

  it("schedules alarms on LFS-only repos, reschedules fresh unverified blobs, and sweeps stale unverified R2 LFS uploads", async () => {
    const repoDid = "did:plc:lfsorphansweep000000000001";
    const meta = sampleHostedRepo(repoDid, { name: "lfs-alarm-sweep", rkey: "lfs-alarm-sweep" });
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(meta)))).toEqual({ ok: null });

    expect(await runInDurableObject(stub, (_i, state) => state.storage.getAlarm())).toBeNull();

    const verifiedOid = "11".repeat(32);
    const staleUnverifiedOid = "22".repeat(32);
    const freshUnverifiedOid = "33".repeat(32);
    const verifiedKey = `lfs/${repoDid}/${verifiedOid}`;
    const staleKey = `lfs/${repoDid}/${staleUnverifiedOid}`;
    const freshKey = `lfs/${repoDid}/${freshUnverifiedOid}`;

    // 1. lookupLfsObjects miss on a 0-pack repo schedules lfs_unverified_due_at and sets a real RepoDO alarm
    const beforeLookup = Math.floor(Date.now() / 1000);
    expect(
      parseEnvelope(
        await stub.rpc("lookupLfsObjects", JSON.stringify({ oids: [staleUnverifiedOid] })),
      ),
    ).toEqual({ ok: {} });
    await runInDurableObject(stub, async (_i, state) => {
      const due = await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY);
      expect(due).toBeDefined();
      expect(due!).toBeGreaterThanOrEqual(beforeLookup + 3600 + 900);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    await env.OBJECTS.put(verifiedKey, new Uint8Array([1, 2, 3]));
    await env.OBJECTS.put(staleKey, new Uint8Array([4, 5, 6]));
    await env.OBJECTS.put(freshKey, new Uint8Array([7, 8, 9]));

    // 2. recordLfsObject schedules lfs_unreferenced_due_at (+24h)
    const beforeRecord = Math.floor(Date.now() / 1000);
    expect(
      parseEnvelope(await stub.rpc("recordLfsObject", JSON.stringify({ oid: verifiedOid, size: 3 }))),
    ).toEqual({ ok: null });
    await runInDurableObject(stub, async (_i, state) => {
      const unrefDue = await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY);
      expect(unrefDue).toBeDefined();
      expect(unrefDue!).toBeGreaterThanOrEqual(beforeRecord + 86400);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    // 3. Make lfs_unverified_due_at due and run alarm with controlled timestamps:
    //    verified & stale are >3600s old, fresh is 60s old -> stale deleted, fresh reschedules lfs_unverified_due_at!
    const nowMs = Date.now();
    const staleUploaded = new Date(nowMs - 3700 * 1000);
    const freshUploaded = new Date(nowMs - 60 * 1000);
    const expectedFreshDueAt = Math.floor(freshUploaded.getTime() / 1000) + 3600;

    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      await state.storage.put(LFS_UNVERIFIED_DUE_KEY, 1);

      const agedR2Env: Env = {
        ...doEnv,
        OBJECTS: {
          head: doEnv.OBJECTS.head.bind(doEnv.OBJECTS),
          get: doEnv.OBJECTS.get.bind(doEnv.OBJECTS),
          put: doEnv.OBJECTS.put.bind(doEnv.OBJECTS),
          delete: doEnv.OBJECTS.delete.bind(doEnv.OBJECTS),
          list: async (opts?: R2ListOptions) => {
            const page = await doEnv.OBJECTS.list(opts);
            return {
              ...page,
              objects: page.objects.map((o) => ({
                ...o,
                uploaded: o.key === freshKey ? freshUploaded : staleUploaded,
              })),
            };
          },
        } as unknown as R2Bucket,
      };

      await runRepoAlarm(state.storage, agedR2Env, meta, localRpc);
      expect(await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY)).toBe(expectedFreshDueAt);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    expect(await env.OBJECTS.head(staleKey)).toBeNull();
    expect(await env.OBJECTS.head(verifiedKey)).not.toBeNull();
    expect(await env.OBJECTS.head(freshKey)).not.toBeNull();

    // 4. Once freshKey ages past >3600s and sweep runs again, freshKey is deleted and lfs_unverified_due_at is cleared
    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      await state.storage.put(LFS_UNVERIFIED_DUE_KEY, 1);

      const allStaleR2Env: Env = {
        ...doEnv,
        OBJECTS: {
          head: doEnv.OBJECTS.head.bind(doEnv.OBJECTS),
          get: doEnv.OBJECTS.get.bind(doEnv.OBJECTS),
          put: doEnv.OBJECTS.put.bind(doEnv.OBJECTS),
          delete: doEnv.OBJECTS.delete.bind(doEnv.OBJECTS),
          list: async (opts?: R2ListOptions) => {
            const page = await doEnv.OBJECTS.list(opts);
            return {
              ...page,
              objects: page.objects.map((o) => ({
                ...o,
                uploaded: staleUploaded,
              })),
            };
          },
        } as unknown as R2Bucket,
      };

      await runRepoAlarm(state.storage, allStaleR2Env, meta, localRpc);
      expect(await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY)).toBeUndefined();
      // lfs_unreferenced_due_at for verifiedOid is still pending -> alarm remains scheduled
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    expect(await env.OBJECTS.head(freshKey)).toBeNull();
    expect(await env.OBJECTS.head(verifiedKey)).not.toBeNull();
  });

  it("paginates past >500 verified LFS objects and reschedules when hitting per-pass unverified deletion cap", async () => {
    const repoDid = "did:plc:lfspaginate000000000000001";
    const meta = sampleHostedRepo(repoDid, { name: "lfs-paginate", rkey: "lfs-paginate" });
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(meta)))).toEqual({ ok: null });

    const makeOid = (prefix: string, idx: number) =>
      `${prefix}${idx.toString(16).padStart(64 - prefix.length, "0")}`;

    const page1VerifiedOids = Array.from({ length: 500 }, (_, i) => makeOid("a0", i));
    const page2StaleOid = makeOid("ff", 1);
    const page2StaleKey = `lfs/${repoDid}/${page2StaleOid}`;
    await env.OBJECTS.put(page2StaleKey, new Uint8Array([9, 8, 7]));

    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      const staleUploaded = new Date(Date.now() - 3700 * 1000);
      const nowSecs = Math.floor(Date.now() / 1000);

      state.storage.transactionSync(() => {
        for (const oid of page1VerifiedOids) {
          state.storage.sql.exec(
            "INSERT INTO lfs_objects (oid, size, created_at) VALUES (?, 1, ?)",
            oid,
            nowSecs,
          );
        }
      });
      await state.storage.put(LFS_UNVERIFIED_DUE_KEY, 1);

      const cursorsSeen: (string | undefined)[] = [];
      const paginatedR2Env: Env = {
        ...doEnv,
        OBJECTS: {
          head: doEnv.OBJECTS.head.bind(doEnv.OBJECTS),
          get: doEnv.OBJECTS.get.bind(doEnv.OBJECTS),
          put: doEnv.OBJECTS.put.bind(doEnv.OBJECTS),
          delete: doEnv.OBJECTS.delete.bind(doEnv.OBJECTS),
          list: async (opts?: R2ListOptions) => {
            cursorsSeen.push(opts?.cursor);
            if (!opts?.cursor) {
              return {
                objects: page1VerifiedOids.map((oid) => ({
                  key: `lfs/${repoDid}/${oid}`,
                  size: 1,
                  uploaded: staleUploaded,
                })),
                truncated: true,
                cursor: "page-2",
                delimitedPrefixes: [],
              } as unknown as R2Objects;
            }
            return {
              objects: [{ key: page2StaleKey, size: 3, uploaded: staleUploaded }],
              truncated: false,
              delimitedPrefixes: [],
            } as unknown as R2Objects;
          },
        } as unknown as R2Bucket,
      };

      await runRepoAlarm(state.storage, paginatedR2Env, meta, localRpc);
      expect(cursorsSeen).toEqual([undefined, "page-2"]);
      expect(await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY)).toBeUndefined();
    });

    expect(await env.OBJECTS.head(page2StaleKey)).toBeNull();

    // Verify WASM per-pass deletion cap (512) reschedules lfs_unverified_due_at = now + 60
    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      const staleUploaded = new Date(Date.now() - 3700 * 1000);
      const cappedOids = Array.from({ length: 520 }, (_, i) => makeOid("cc", i));
      const deletedKeys: string[] = [];

      await state.storage.put(LFS_UNVERIFIED_DUE_KEY, 1);
      const nowBefore = Math.floor(Date.now() / 1000);
      const cappedR2Env: Env = {
        ...doEnv,
        OBJECTS: {
          head: doEnv.OBJECTS.head.bind(doEnv.OBJECTS),
          get: doEnv.OBJECTS.get.bind(doEnv.OBJECTS),
          put: doEnv.OBJECTS.put.bind(doEnv.OBJECTS),
          delete: async (keys: string | string[]) => {
            deletedKeys.push(...(Array.isArray(keys) ? keys : [keys]));
          },
          list: async (opts?: R2ListOptions) => {
            const items = opts?.cursor ? cappedOids.slice(500) : cappedOids.slice(0, 500);
            const hasMore = !opts?.cursor;
            return {
              objects: items.map((oid) => ({
                key: `lfs/${repoDid}/${oid}`,
                size: 1,
                uploaded: staleUploaded,
              })),
              truncated: hasMore,
              ...(hasMore ? { cursor: "cap-page-2" } : {}),
              delimitedPrefixes: [],
            } as unknown as R2Objects;
          },
        } as unknown as R2Bucket,
      };

      await runRepoAlarm(state.storage, cappedR2Env, meta, localRpc);
      expect(deletedKeys).toHaveLength(512);
      const retryDue = await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY);
      expect(retryDue).toBeDefined();
      expect(retryDue!).toBeGreaterThanOrEqual(nowBefore + 60);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });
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
    const metaEnv = parseEnvelope<ReturnType<typeof sampleHostedRepo>>(await stub.rpc("getRepo", "{}"));
    const meta = ("ok" in metaEnv ? metaEnv.ok : null)!;

    const staleUnverifiedOid = "aa".repeat(32);
    const staleUnrefOid = "bb".repeat(32);
    const staleUnverifiedKey = `lfs/${repoDid}/${staleUnverifiedOid}`;
    const staleUnrefKey = `lfs/${repoDid}/${staleUnrefOid}`;
    await env.OBJECTS.put(staleUnverifiedKey, new Uint8Array([1, 2, 3]));
    await env.OBJECTS.put(staleUnrefKey, new Uint8Array([4, 5, 6]));

    expect(
      parseEnvelope(
        await stub.rpc("recordLfsObject", JSON.stringify({ oid: staleUnrefOid, size: 3 })),
      ),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 }))),
    ).toEqual({ ok: null });

    let lfsListCalls = 0;
    const staleUploaded = new Date(Date.now() - 3700 * 1000);
    const staleCreatedAt = Math.floor(Date.now() / 1000) - 86400 - 120;
    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      state.storage.sql.exec(
        "UPDATE lfs_objects SET created_at = ? WHERE oid = ?",
        staleCreatedAt,
        staleUnrefOid,
      );
      await state.storage.put(LFS_UNVERIFIED_DUE_KEY, 1);
      await state.storage.put(LFS_UNREFERENCED_DUE_KEY, 1);

      const trackedR2Env: Env = {
        ...doEnv,
        OBJECTS: {
          head: doEnv.OBJECTS.head.bind(doEnv.OBJECTS),
          get: doEnv.OBJECTS.get.bind(doEnv.OBJECTS),
          put: doEnv.OBJECTS.put.bind(doEnv.OBJECTS),
          delete: doEnv.OBJECTS.delete.bind(doEnv.OBJECTS),
          list: async (opts?: R2ListOptions) => {
            if (opts?.prefix === `lfs/${repoDid}/`) {
              lfsListCalls++;
            }
            const page = await doEnv.OBJECTS.list(opts);
            return {
              ...page,
              objects: page.objects.map((o) => ({
                ...o,
                uploaded: staleUploaded,
              })),
            };
          },
        } as unknown as R2Bucket,
      };

      await runRepoAlarm(state.storage, trackedR2Env, meta, localRpc);
      expect(await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY)).toBeUndefined();
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBeUndefined();
    });

    // Compaction ran (1 active L1 pack + 2 retiring L0 packs), AND Step 3b ran exactly once
    // to sweep the stale unverified blob, AND Step 3c ran to GC the stale unreferenced blob.
    const packsAfter = parseEnvelope<PackMetaDto[]>(await stub.rpc("listPacks", "{}"));
    expect("ok" in packsAfter).toBe(true);
    if ("ok" in packsAfter) {
      expect(packsAfter.ok.filter((p) => p.state === "Active" && p.level === 1)).toHaveLength(1);
    }
    expect(lfsListCalls).toBe(1);
    expect(await env.OBJECTS.head(staleUnverifiedKey)).toBeNull();
    expect(await env.OBJECTS.head(staleUnrefKey)).toBeNull();
    expect(parseEnvelope<StoredLfsObjectDto[]>(await stub.rpc("listLfsObjects", "{}"))).toEqual({
      ok: [],
    });
  });

  it("garbage-collects stale unreferenced verified LFS objects via runLfsGc on LFS-only repos (0 Git packs) and preserves 24h schedule across ref deletes", async () => {
    const repoDid = "did:plc:lfsunreferencedgc000000001";
    const meta = sampleHostedRepo(repoDid, { name: "lfs-only-gc", rkey: "lfs-only-gc" });
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(meta)))).toEqual({ ok: null });

    const staleOid = "44".repeat(32);
    const freshOid = "55".repeat(32);
    const staleKey = `lfs/${repoDid}/${staleOid}`;
    const freshKey = `lfs/${repoDid}/${freshOid}`;
    await env.OBJECTS.put(staleKey, new Uint8Array([10, 20, 30]));
    await env.OBJECTS.put(freshKey, new Uint8Array([40, 50, 60]));

    expect(
      parseEnvelope(await stub.rpc("recordLfsObject", JSON.stringify({ oid: staleOid, size: 3 }))),
    ).toEqual({ ok: null });
    expect(
      parseEnvelope(await stub.rpc("recordLfsObject", JSON.stringify({ oid: freshOid, size: 3 }))),
    ).toEqual({ ok: null });

    // Confirm 0 Git packs, no compaction schedule, and real RepoDO alarm is set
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

    // 1. Fire real RepoDO.alarm() -> invokes runLfsGc even with 0 Git packs!
    //    Deletes staleOid (>24h), keeps freshOid (<24h), and reschedules lfs_unreferenced_due_at = freshCreatedAt + 86400.
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await env.OBJECTS.head(staleKey)).toBeNull();
    expect(await env.OBJECTS.head(freshKey)).not.toBeNull();

    const listedAfter1 = parseEnvelope<StoredLfsObjectDto[]>(
      await stub.rpc("listLfsObjects", "{}"),
    );
    expect("ok" in listedAfter1 && listedAfter1.ok.map((x) => x.oid)).toEqual([freshOid]);

    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBe(
        freshCreatedAt + 86400,
      );
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    // 2. Deleting a ref via commitPush pulls lfs_unreferenced_due_at forward to `now`,
    //    and running the alarm does NOT lose the fresh object's +24h schedule!
    const dummyRefOid = "ab".repeat(20);
    expect(
      await rpcCommitPush(stub, {
        ref_updates: [
          { name: "refs/heads/temp-lfs", transition: { kind: "create", new: dummyRefOid } },
        ],
      }),
    ).toEqual({ ok: null });
    const beforeDeleteRef = Math.floor(Date.now() / 1000);
    expect(
      await rpcCommitPush(stub, {
        ref_updates: [
          { name: "refs/heads/temp-lfs", transition: { kind: "delete", old: dummyRefOid } },
        ],
      }),
    ).toEqual({ ok: null });

    await runInDurableObject(stub, async (_i, state) => {
      const dueAfterDelete = await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY);
      expect(dueAfterDelete).toBeDefined();
      expect(dueAfterDelete!).toBeLessThanOrEqual(beforeDeleteRef + 5);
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
    await runInDurableObject(stub, async (instance, state) => {
      const doEnv = (instance as unknown as { env: Env }).env;
      const localRpc = (m: string, p: string) => instance.rpc(m, p);
      await state.storage.put(LFS_UNREFERENCED_DUE_KEY, 1);
      const nowBefore = Math.floor(Date.now() / 1000);
      await runRepoAlarm(
        state.storage,
        { ...doEnv, PRUSIK_SIGNING_KEY_HEX: undefined },
        meta,
        localRpc,
      );
      const backoffDue = await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY);
      expect(backoffDue).toBeDefined();
      expect(backoffDue!).toBeGreaterThanOrEqual(nowBefore + 60);
      expect(await state.storage.getAlarm()).not.toBeNull();
    });

    // 4. Age freshOid past 24h and fire real RepoDO.alarm() -> deleted, KV cleared, getAlarm() === null!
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
    expect(parseEnvelope<StoredLfsObjectDto[]>(await stub.rpc("listLfsObjects", "{}"))).toEqual({
      ok: [],
    });
    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBeUndefined();
      expect(await state.storage.getAlarm()).toBeNull();
    });

    // 5. deleteRepo clears both LFS KV due keys and cancels any pending alarm
    expect(
      parseEnvelope(await stub.rpc("lookupLfsObjects", JSON.stringify({ oids: [staleOid] }))),
    ).toEqual({ ok: {} });
    expect(
      parseEnvelope(await stub.rpc("recordLfsObject", JSON.stringify({ oid: staleOid, size: 3 }))),
    ).toEqual({ ok: null });
    expect(parseEnvelope(await stub.rpc("deleteRepo", "{}"))).toEqual({ ok: null });
    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get<number>(LFS_UNVERIFIED_DUE_KEY)).toBeUndefined();
      expect(await state.storage.get<number>(LFS_UNREFERENCED_DUE_KEY)).toBeUndefined();
      expect(await state.storage.getAlarm()).toBeNull();
    });
  });
});
