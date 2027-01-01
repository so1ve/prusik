import { SELF, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runRepoAlarm } from "../src/do/repo/alarm.js";
import type { RepoDO } from "../src/do/repo/index.js";
import {
  TEST_BASE,
  createRepoAndPush,
  createTestAccount,
  encodeTestInfoFrame,
  expectOk,
  firehoseLatestSeq,
  incompressibleBytes,
  installMockPlc,
  makeMockComputeContainerNs,
  pushSimpleCommit,
  rpcCommitPush,
  sampleHostedRepo,
  wrapR2Bucket,
  type PackLocationDto,
  type PackMetaDto,
  type StoredLfsObjectDto,
} from "./helpers.js";

interface RepoMaintenanceStateDto {
  compaction_retry_count: number;
  compaction_next_retry_at?: number | null;
  lfs_unverified_due_at?: number | null;
  lfs_unreferenced_due_at?: number | null;
  retired_packs_retry_count: number;
  retired_packs_next_retry_at?: number | null;
}

async function readMaintenanceState(stub: DurableObjectStub<RepoDO>): Promise<RepoMaintenanceStateDto> {
  return expectOk<RepoMaintenanceStateDto>(await stub.rpc("getMaintenanceState", "{}"));
}

async function patchMaintenanceState(
  stub: DurableObjectStub<RepoDO>,
  patch: Partial<RepoMaintenanceStateDto>,
): Promise<void> {
  const current = await readMaintenanceState(stub);
  expectOk(await stub.rpc("putMaintenanceState", JSON.stringify({ ...current, ...patch })));
}

async function runAlarmWithEnv(
  stub: DurableObjectStub<RepoDO>,
  envOverride: Env,
): Promise<{ alarm: number | null; maintenance: RepoMaintenanceStateDto }> {
  return runInDurableObject(stub, async (instance, state) => {
    await runRepoAlarm(state.storage, envOverride, (m, p) => instance.rpc(m, p));

    return {
      alarm: await state.storage.getAlarm(),
      maintenance: expectOk<RepoMaintenanceStateDto>(await instance.rpc("getMaintenanceState", "{}")),
    };
  });
}

function wrapR2WithUploadedAt(uploadedForKey: (key: string) => Date): R2Bucket {
  return wrapR2Bucket(env.OBJECTS, {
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
}

describe("RepoDO Alarm-Driven LSM Compaction, Outbox Retry, Pack & LFS GC", () => {
  beforeEach(() => vi.restoreAllMocks());
  afterEach(() => vi.restoreAllMocks());

  it("compacts R2 L0 packs via RepoDO.alarm(), retries failed R2 delete, GCs retired packs, and clears 0-pack schedules", async () => {
    const alice = await createTestAccount("did:plc:m3compactalice0000000001", "compact.test");
    installMockPlc([alice]);

    const pushed1 = await createRepoAndPush(alice, {
      name: "compact-alarm-m3",
      files: { "main.txt": "main branch file\n", "r2-pad-1.bin": incompressibleBytes(68 * 1024, 0x201) },
      extraBlobs: ["unreachable orphan\n"],
      message: "main commit",
    });
    const repoDid = pushed1.repoDid;
    const pushed2 = await pushSimpleCommit(alice, repoDid, {
      ref: "refs/heads/temp-pr",
      files: { "patch.txt": "kept patch content\n", "r2-pad-2.bin": incompressibleBytes(68 * 1024, 0x202) },
      parentsHex: [pushed1.commit.oidHex],
      timestampSecs: 1_700_000_100,
      message: "kept patch",
    });

    const stub = env.REPO_DO.getByName(repoDid);
    const l0Ids = expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}")).map((p) => p.pack_id);
    expect(l0Ids).toHaveLength(2);

    expectOk(
      await rpcCommitPush(stub, {
        ref_updates: [
          { name: "refs/tngl/keep/pr-77", transition: { kind: "create", new: pushed2.commit.oidHex } },
          { name: "refs/heads/temp-pr", transition: { kind: "delete", old: pushed2.commit.oidHex } },
        ],
      }),
    );

    expectOk(await stub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));
    expect(await runDurableObjectAlarm(stub)).toBe(true);

    const lookupAfter = expectOk<PackLocationDto[]>(
      await stub.rpc(
        "lookupObjects",
        JSON.stringify({
          oids: [pushed1.blobs["main.txt"]!.oidHex, pushed2.blobs["patch.txt"]!.oidHex, pushed1.extraBlobs[0]!.oidHex],
          max_delta_depth: 0,
        }),
      ),
    );
    expect(lookupAfter.map((x) => x.oid).sort()).toEqual(
      [pushed1.blobs["main.txt"]!.oidHex, pushed2.blobs["patch.txt"]!.oidHex].sort(),
    );

    // Expire retired L0 packs: transient R2 delete failure keeps packs & schedules retry
    await runInDurableObject(stub, (_i, state) => {
      state.storage.sql.exec("UPDATE git_packs SET retiring_at = 1 WHERE state = 'retiring'");
    });

    const failedGc = await runAlarmWithEnv(stub, {
      ...env,
      OBJECTS: wrapR2Bucket(env.OBJECTS, {
        delete: async () => {
          throw new Error("simulated R2 delete 503");
        },
      }),
    });

    expect(failedGc.maintenance.retired_packs_retry_count).toBe(1);
    expect(failedGc.alarm).not.toBeNull();
    expect(await env.OBJECTS.head(`packs/${repoDid}/${l0Ids[0]!}.pack`)).not.toBeNull();

    // Recovery deletes both retired L0 packs from R2 + SQLite and clears alarm
    await runInDurableObject(stub, async (_i, state) => {
      state.storage.sql.exec("UPDATE git_packs SET retiring_at = 1 WHERE state = 'retiring'");
      state.storage.sql.exec("UPDATE repo_maintenance_state SET retired_packs_next_retry_at = 1 WHERE id = 1");
      await state.storage.setAlarm(Date.now() + 1000);
    });

    expect(await runDurableObjectAlarm(stub)).toBe(true);
    for (const id of l0Ids) expect(await env.OBJECTS.head(`packs/${repoDid}/${id}.pack`)).toBeNull();
    expect(expectOk<PackMetaDto[]>(await stub.rpc("listPacks", "{}"))).toHaveLength(1);
    expect(await runInDurableObject(stub, (_i, state) => state.storage.getAlarm())).toBeNull();

    // Both main and compacted keep-ref read back cleanly from L1
    expect(
      await (
        await SELF.fetch(`${TEST_BASE}/xrpc/org.tangled.git.getBlob?repo=${encodeURIComponent(repoDid)}&ref=main&path=main.txt`)
      ).text(),
    ).toBe("main branch file\n");

    // 0-pack repo scheduleCompaction clears cleanly without alarm loop
    const emptyStub = env.REPO_DO.getByName("did:plc:emptycompact000000000001");
    expectOk(await emptyStub.rpc("createRepo", JSON.stringify(sampleHostedRepo("did:plc:emptycompact000000000001"))));
    expectOk(await emptyStub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));

    expect(await runDurableObjectAlarm(emptyStub)).toBe(true);
    expect(await runInDurableObject(emptyStub, (_i, state) => state.storage.getAlarm())).toBeNull();
    expect(await runDurableObjectAlarm(emptyStub)).toBe(false);
  });

  it("recovers public outbox delivery after FIREHOSE_DO failure and reschedules alarm on missing signing key or failing compute container", async () => {
    const repoDid = "did:plc:outboxbackoff00000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expectOk(await stub.rpc("createRepo", JSON.stringify(sampleHostedRepo(repoDid))));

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

    // 1. Missing signing key retains state and reschedules DO alarm (+60s)
    const beforeMissingKeyMs = Date.now();
    const missingKeyRun = await runAlarmWithEnv(stub, { ...env, PRUSIK_SIGNING_KEY_HEX: undefined });

    expect(missingKeyRun.alarm).toBeGreaterThanOrEqual(beforeMissingKeyMs + 55_000);

    // 2. Failing FIREHOSE_DO reschedules outbox retry; real RepoDO.alarm() delivers upon recovery
    const seqBefore = await firehoseLatestSeq();
    const failedFirehose = await runAlarmWithEnv(stub, {
      ...env,
      FIREHOSE_DO: {
        getByName: () => ({
          async firehoseRpc() {
            return JSON.stringify({ err: { code: "unavailable", message: "down" } });
          },
        }),
      },
    } as unknown as Env);

    expect(failedFirehose.alarm).not.toBeNull();

    await runInDurableObject(stub, async (_i, state) => {
      state.storage.sql.exec("UPDATE outbox SET next_retry_at = 0 WHERE rev = ?", rev);
      await state.storage.setAlarm(Date.now() + 1000);
    });

    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await firehoseLatestSeq()).toBe(seqBefore + 1);
    expect(await runInDurableObject(stub, (_i, state) => state.storage.getAlarm())).toBeNull();

    // 3. Failing COMPUTE_CONTAINER during compaction increments retry_count and retains alarm
    const alice = await createTestAccount("did:plc:compactfailalice000001", "compact-fail.test");
    installMockPlc([alice]);
    const { repoDid: compactRepo, commit: c1 } = await createRepoAndPush(alice, {
      name: "compact-retry-repo",
      files: { "a.txt": "alpha\n" },
    });
    await pushSimpleCommit(alice, compactRepo, { files: { "a.txt": "beta\n" }, oldOid: c1.oidHex, parentsHex: [c1.oidHex] });

    const cStub = env.REPO_DO.getByName(compactRepo);
    expectOk(await cStub.rpc("scheduleCompaction", JSON.stringify({ delay_secs: 0 })));

    const failedCompact = await runAlarmWithEnv(cStub, {
      ...env,
      PRUSIK_COMPUTE_OFFLOAD_URL: "",
      PRUSIK_COMPUTE_SECRET: "secret-compact-fail",
      COMPUTE_CONTAINER: makeMockComputeContainerNs(() => Response.json({ error: "InternalError", message: "boom" }, { status: 500 })),
    });

    expect(failedCompact.maintenance.compaction_retry_count).toBe(1);
    expect(failedCompact.alarm).not.toBeNull();
  });

  it("sweeps stale unverified and unreferenced R2 LFS objects via RepoDO.alarm() while preserving fresh blobs", async () => {
    const repoDid = "did:plc:lfsorphansweep000000000001";
    const stub = env.REPO_DO.getByName(repoDid);
    expectOk(await stub.rpc("createRepo", JSON.stringify(sampleHostedRepo(repoDid))));

    const staleUnverifiedOid = "22".repeat(32);
    const freshUnverifiedOid = "33".repeat(32);
    const staleVerifiedOid = "44".repeat(32);
    const freshVerifiedOid = "55".repeat(32);
    const key = (oid: string) => `lfs/${repoDid}/${oid}`;

    for (const oid of [staleUnverifiedOid, freshUnverifiedOid, staleVerifiedOid, freshVerifiedOid]) {
      await env.OBJECTS.put(key(oid), new Uint8Array([1, 2, 3]));
    }

    expectOk(await stub.rpc("lookupLfsObjects", JSON.stringify({ oids: [staleUnverifiedOid] })));
    expectOk(await stub.rpc("recordLfsObject", JSON.stringify({ oid: staleVerifiedOid, size: 3 })));
    expectOk(await stub.rpc("recordLfsObject", JSON.stringify({ oid: freshVerifiedOid, size: 3 })));
    expect(await runInDurableObject(stub, (_i, state) => state.storage.getAlarm())).not.toBeNull();

    const nowSecs = Math.floor(Date.now() / 1000);
    await runInDurableObject(stub, (_i, state) => {
      state.storage.sql.exec("UPDATE lfs_objects SET created_at = ? WHERE oid = ?", nowSecs - 86520, staleVerifiedOid);
      state.storage.sql.exec("UPDATE lfs_objects SET created_at = ? WHERE oid = ?", nowSecs - 60, freshVerifiedOid);
    });
    await patchMaintenanceState(stub, { lfs_unverified_due_at: 1, lfs_unreferenced_due_at: 1 });

    const staleUploaded = new Date(Date.now() - 3700 * 1000);
    const freshUploaded = new Date(Date.now() - 60 * 1000);
    const run = await runAlarmWithEnv(stub, {
      ...env,
      OBJECTS: wrapR2WithUploadedAt((k) => (k === key(freshUnverifiedOid) ? freshUploaded : staleUploaded)),
    });

    expect(run.alarm).not.toBeNull();
    expect(await env.OBJECTS.head(key(staleUnverifiedOid))).toBeNull();
    expect(await env.OBJECTS.head(key(staleVerifiedOid))).toBeNull();
    expect(await env.OBJECTS.head(key(freshUnverifiedOid))).not.toBeNull();
    expect(await env.OBJECTS.head(key(freshVerifiedOid))).not.toBeNull();
    expect(expectOk<StoredLfsObjectDto[]>(await stub.rpc("listLfsObjects", "{}")).map((x) => x.oid)).toEqual([
      freshVerifiedOid,
    ]);
  });
});
