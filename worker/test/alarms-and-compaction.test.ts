import { SELF, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { COMPACTION_RETRY_KEY, runRepoAlarm } from "../src/do/repo/alarm.js";
import type { OutboxEntryDto } from "../src/do/repo/atproto-store.js";
import type { PackLocationDto, PackMetaDto } from "../src/do/repo/git-store.js";
import { bytesToBase64 } from "../src/lib/encoding.js";
import { make_info_frame } from "../src/runtime/wasm.js";
import {
  TEST_BASE,
  createRepoAndPush,
  createTestAccount,
  incompressibleBytes,
  installMockPlc,
  parseEnvelope,
  pushSimpleCommit,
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

    const moveRefRes = parseEnvelope(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [
            { name: "refs/tngl/keep/pr-77", transition: { kind: "create", new: keepCommit.oidHex } },
            { name: "refs/heads/temp-pr", transition: { kind: "delete", old: keepCommit.oidHex } },
          ],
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
    expect("ok" in moveRefRes).toBe(true);

    const lookupBefore = parseEnvelope<(PackLocationDto | null)[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex] }),
      ),
    );
    expect("ok" in lookupBefore && lookupBefore.ok.every((x) => x !== null)).toBe(true);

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
    const lookupAfter = parseEnvelope<(PackLocationDto | null)[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({ oids: [mainBlob.oidHex, keepBlob.oidHex, orphanBlob.oidHex] }),
      ),
    );
    expect("ok" in lookupAfter).toBe(true);
    if ("ok" in lookupAfter) {
      expect(lookupAfter.ok[0]).not.toBeNull();
      expect(lookupAfter.ok[1]).not.toBeNull();
      expect(lookupAfter.ok[2]).toBeNull();
    }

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

    const promoteKeep = parseEnvelope(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [
            {
              name: "refs/heads/merged-pr",
              transition: { kind: "create", new: keepCommit.oidHex },
            },
          ],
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
    const frameBytes = make_info_frame("OutboxBackoff", "retry me");
    const seeded = parseEnvelope(
      await stub.rpc(
        "commitPush",
        JSON.stringify({
          ref_updates: [],
          new_default_branch: null,
          pack: null,
          objects: [],
          commits: [],
          record_writes: [],
          at_commit: null,
          outbox: {
            repo_did: repoDid,
            rev,
            visibility: "public",
            frame_b64: bytesToBase64(frameBytes),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: 0,
          },
        }),
      ),
    );
    expect("ok" in seeded).toBe(true);

    const firehose = env.FIREHOSE_DO.getByName("global");
    const seqBefore = (
      parseEnvelope<number>(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }
    ).ok;

    let failCalls = 0;
    const makeFailingFirehoseEnv = (baseEnv: Env, mode: "rpc_err" | "throw"): Env =>
      ({
        ...baseEnv,
        FIREHOSE_DO: {
          getByName: () => ({
            async firehoseRpc() {
              failCalls++;
              if (mode === "rpc_err") {
                return JSON.stringify({
                  err: { code: "unavailable", message: "firehose unavailable" },
                });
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
      // Attempt 1: Firehose returns RpcEnvelope error -> attempts=1, backoff=2s, alarm rescheduled
      await runRepoAlarm(state.storage, makeFailingFirehoseEnv(doEnv, "rpc_err"), meta, localRpc);
      expect(failCalls).toBe(1);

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
      await runRepoAlarm(state.storage, makeFailingFirehoseEnv(doEnv, "throw"), meta, localRpc);
      expect(failCalls).toBe(1);

      // Make row due again; Attempt 2 throws -> attempts=2, backoff=4s (exponential!)
      state.storage.sql.exec("UPDATE outbox SET next_retry_at = 0 WHERE rev = ?", rev);
      const now2 = Math.floor(Date.now() / 1000);
      await runRepoAlarm(state.storage, makeFailingFirehoseEnv(doEnv, "throw"), meta, localRpc);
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

    const seqAfter = (
      parseEnvelope<number>(await firehose.firehoseRpc("latestSeq", "{}")) as { ok: number }
    ).ok;
    expect(seqAfter).toBe(seqBefore + 1);
    expect(parseEnvelope<OutboxEntryDto[]>(await stub.rpc("outboxPending", JSON.stringify({ limit: 10 })))).toEqual({
      ok: [],
    });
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

  it("reschedules retired-pack R2 GC with backoff when R2 delete fails and deletes cleanly upon recovery", async () => {
    const repoDid = "did:plc:packgcbackoff00000000001";
    const meta = sampleHostedRepo(repoDid, { name: "pack-gc-backoff", rkey: "pack-gc-backoff" });
    const stub = env.REPO_DO.getByName(repoDid);
    expect(parseEnvelope(await stub.rpc("createRepo", JSON.stringify(meta)))).toEqual({ ok: null });

    const packId = "retired-fail-pack";
    const packKey = `packs/${repoDid}/${packId}.pack`;
    const objOid = "aa".repeat(32);
    await env.OBJECTS.put(packKey, new Uint8Array([0x50, 0x41, 0x43, 0x4b]));

    expect(
      parseEnvelope(
        await stub.rpc(
          "commitPush",
          JSON.stringify({
            ref_updates: [],
            new_default_branch: null,
            pack: {
              pack_id: packId,
              level: 0,
              byte_size: 4,
              object_count: 1,
              state: { Retiring: { retiring_at_secs: 1 } },
              created_at_secs: 1,
            },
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
            record_writes: [],
            at_commit: null,
            outbox: null,
          }),
        ),
      ),
    ).toMatchObject({ ok: expect.anything() });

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
    const lookupDuringFailure = parseEnvelope<(PackLocationDto | null)[]>(
      await stub.rpc("lookupObjects", JSON.stringify({ oids: [objOid] })),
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
      parseEnvelope<(PackLocationDto | null)[]>(
        await stub.rpc("lookupObjects", JSON.stringify({ oids: [objOid] })),
      ),
    ).toEqual({ ok: [null] });
  });
});
