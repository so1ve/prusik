import { DurableObject } from "cloudflare:workers";
import repoInitSql from "../../../../sql/repo/0001_init.sql?raw";
import repoRecordVersionsSql from "../../../../sql/repo/0002_record_versions.sql?raw";
import { PortBridgeError } from "../../lib/errors.js";
import type { HostedRepoDto, RepoPatchDto } from "../../types.js";
import { dispatchRpc, type RpcHandlers } from "../rpc.js";
import { admitJtiInTable, applyMigrationsInTransaction, type SchemaMigration } from "../util.js";
import * as alarm from "./alarm.js";
import * as atproto from "./atproto-store.js";
import * as git from "./git-store.js";
import * as lfs from "./lfs.js";
import * as lifecycle from "./lifecycle.js";
import * as spaces from "./spaces.js";

export const REPO_MIGRATIONS: readonly SchemaMigration[] = [
  { version: 1, sql: repoInitSql },
  { version: 2, sql: repoRecordVersionsSql },
];

export interface PushCommitTxDto {
  ref_updates: git.RefUpdateDto[];
  new_default_branch: string | null;
  pack: git.PackMetaDto | null;
  objects: git.PackLocationDto[];
  commits: git.CommitRowDto[];
  record_writes: atproto.RecordWriteDto[];
  at_commit: atproto.SignedAtCommitDto | null;
  outbox: atproto.OutboxEntryDto | null;
  index_key?: string | null;
}

interface PushCommitResultDto {
  refs: git.RefSnapshotDto;
  commit_head: atproto.CommitHeadDto | null;
}

type RepoRpcPayloads = {
  createRepo: HostedRepoDto;
  getRepo: Record<string, never>;
  updateRepo: RepoPatchDto;
  deleteRepo: Record<string, never>;
  storageUsage: Record<string, never>;
  getImportState: Record<string, never>;
  putImportState: lifecycle.ImportStateDto;
  getHandover: Record<string, never>;
  putHandover: lifecycle.HandoverRecordDto;

  commitPush: PushCommitTxDto;
  listRefs: Record<string, never>;
  lookupObjects: { oids: string[]; max_delta_depth?: number };
  listPacks: Record<string, never>;
  listPackHeaders: Record<string, never>;
  prefetchCommitGraph: { starts: string[]; stop_at: string[]; limit: number };
  queryCommits: git.CommitGraphQueryDto;
  scheduleCompaction: { delay_secs: number };
  applyCompaction: git.CompactionSwapTxDto;
  exportGitSnapshot: Record<string, never>;
  stageGitSnapshot: { snapshot_key: string };

  recordLfsObject: { oid: string; size: number };
  lookupLfsObjects: { oids: string[] };
  listLfsObjects: Record<string, never>;
  deleteLfsObjects: { oids: string[] };

  commitRecords: atproto.RecordCommitTxDto;
  getRecord: { collection: string; rkey: string };
  listRecords: atproto.ListRecordsQueryDto;
  allRecords: Record<string, never>;
  listRecordCids: Record<string, never>;
  listRecordVersions: atproto.ListRecordVersionsQueryDto;
  historicalRecordBlocks: { cids: string[] };
  collections: Record<string, never>;
  head: Record<string, never>;
  exportCar: { path_filter: string | null };
  registerBlob: atproto.StoredBlobMetaDto;
  getBlobMeta: { cid: string };
  listBlobs: { since: string | null; cursor: string | null; limit: number };
  admitJti: { issuer: string; jti: string; expires_micros: number };
  socialStanding: { actor: string };
  getSocialEntry: { collection: string; rkey: string };
  listSocialEntries: { collection: string };
  maxNumericSocialRkey: { collection: string };
  listPrivateOps: { since: string | null; limit: number };
  markOutboxDelivered: { rev: string };

  upsertLease: spaces.SpaceLeaseDto;
  listLeases: Record<string, never>;
  revokeExpiredLeases: { now: number };
};

function applyCommitPushAtomic(
  storage: DurableObjectStorage,
  txReq: PushCommitTxDto,
  stageId?: string,
): PushCommitResultDto {
  return storage.transactionSync(() => {
    const sql = storage.sql;
    const meta = lifecycle.requireRepoMeta(sql);
    const defaultBranch = git.applyGitPush(
      sql,
      meta.default_branch,
      txReq.ref_updates,
      txReq.new_default_branch,
      txReq.pack,
      txReq.objects,
      txReq.commits,
    );
    if (stageId !== undefined && txReq.pack !== null) {
      git.mergeStagedIndexIntoRepo(sql, stageId, txReq.pack.pack_id, false);
    }

    atproto.applyRecordWrites(sql, meta.did, txReq.record_writes);
    let commitHead: atproto.CommitHeadDto | null = null;
    if (txReq.at_commit !== null) {
      atproto.upsertAtCommit(sql, txReq.at_commit);
      commitHead = txReq.at_commit.head;
    }
    if (txReq.outbox !== null) {
      atproto.insertOutbox(sql, txReq.outbox);
    }

    return {
      refs: git.loadRefSnapshot(sql, defaultBranch),
      commit_head: commitHead,
    };
  });
}

export async function commitPush(
  storage: DurableObjectStorage,
  bucket: Pick<R2Bucket, "get">,
  txReq: PushCommitTxDto,
): Promise<PushCommitResultDto> {
  let result: PushCommitResultDto;
  if (txReq.index_key != null) {
    if (txReq.pack === null) {
      throw PortBridgeError.invalidInput("commitPush with index_key requires pack metadata");
    }

    // Preflight: verify repo exists and ref CAS preconditions before reading R2.
    storage.transactionSync(() => {
      lifecycle.requireRepoMeta(storage.sql);
      git.verifyRefUpdatesCas(storage.sql, txReq.ref_updates);
    });

    const stageId = crypto.randomUUID();
    try {
      await git.streamStagedIndexIntoStaging(storage, bucket, txReq.index_key, stageId, false);
      result = applyCommitPushAtomic(storage, txReq, stageId);
    } catch (err) {
      storage.transactionSync(() => {
        git.clearStagedIndex(storage.sql, stageId);
      });
      throw err;
    }
  } else {
    result = applyCommitPushAtomic(storage, txReq);
  }

  const hasPendingPublicOutbox =
    txReq.outbox !== null && txReq.outbox.visibility === "public" && !txReq.outbox.delivered;
  const hasRetiringPack = txReq.pack !== null && git.isRetiringPackState(txReq.pack.state);
  const hasDeletedRef = txReq.ref_updates.some((u) => u.transition.kind === "delete");
  const hasLfsObjectsForRefDelete = hasDeletedRef && lfs.hasLfsObjects(storage.sql);

  if (hasLfsObjectsForRefDelete) {
    await alarm.scheduleUnreferencedLfsGc(storage, 0);
  }
  if (hasPendingPublicOutbox || hasRetiringPack || hasLfsObjectsForRefDelete) {
    await alarm.scheduleNextAlarm(storage);
  }

  return result;
}

async function commitRecords(
  storage: DurableObjectStorage,
  txReq: atproto.RecordCommitTxDto,
): Promise<atproto.RecordCommitResultDto> {
  const result = storage.transactionSync(() => {
    const sql = storage.sql;
    const meta = lifecycle.requireRepoMeta(sql);
    atproto.applyRecordWrites(sql, meta.did, txReq.writes);
    atproto.upsertAtCommit(sql, txReq.at_commit);
    if (txReq.outbox !== null) {
      atproto.insertOutbox(sql, txReq.outbox);
    }
    return { head: txReq.at_commit.head };
  });

  if (txReq.outbox !== null && txReq.outbox.visibility === "public" && !txReq.outbox.delivered) {
    await alarm.scheduleNextAlarm(storage);
  }

  return result;
}

async function applyCompactionSwap(
  storage: DurableObjectStorage,
  bucket: Pick<R2Bucket, "get">,
  swapTx: git.CompactionSwapTxDto,
): Promise<void> {
  if (swapTx.index_key != null) {
    storage.transactionSync(() => {
      lifecycle.requireRepoMeta(storage.sql);
    });

    const stageId = crypto.randomUUID();
    try {
      await git.streamStagedIndexIntoStaging(storage, bucket, swapTx.index_key, stageId, true);
      storage.transactionSync(() => {
        lifecycle.requireRepoMeta(storage.sql);
        git.upsertPack(storage.sql, swapTx.new_pack);
        git.mergeStagedIndexIntoRepo(storage.sql, stageId, swapTx.new_pack.pack_id, true);
        git.finishCompactionSwap(storage.sql, swapTx);
      });
    } catch (err) {
      storage.transactionSync(() => {
        git.clearStagedIndex(storage.sql, stageId);
      });
      throw err;
    }
  } else {
    storage.transactionSync(() => {
      lifecycle.requireRepoMeta(storage.sql);
      git.applyCompaction(storage.sql, swapTx);
    });
  }

  if (swapTx.retire_pack_ids.length > 0 || git.isRetiringPackState(swapTx.new_pack.state)) {
    await alarm.scheduleNextAlarm(storage);
  }
}

function buildRepoRpcHandlers(
  storage: DurableObjectStorage,
  bucket: R2Bucket,
): RpcHandlers<RepoRpcPayloads> {
  return {
    // Repository lifecycle, imports, handover & storage usage
    createRepo: (repo) => {
      lifecycle.createRepo(storage, repo);
    },
    getRepo: () => lifecycle.loadRepoMeta(storage.sql),
    updateRepo: (patch) => lifecycle.updateRepo(storage, patch),
    deleteRepo: () => lifecycle.deleteRepo(storage),
    storageUsage: () => {
      lifecycle.requireRepoMeta(storage.sql);
      return lifecycle.computeStorageUsage(storage.sql);
    },
    getImportState: () =>
      lifecycle.getImportState(storage.sql, lifecycle.requireRepoMeta(storage.sql).did),
    putImportState: (state) => {
      lifecycle.requireRepoMeta(storage.sql);
      lifecycle.putImportState(storage.sql, state);
    },
    getHandover: () =>
      lifecycle.getHandover(storage.sql, lifecycle.requireRepoMeta(storage.sql).did),
    putHandover: (record) => {
      lifecycle.requireRepoMeta(storage.sql);
      lifecycle.putHandover(storage.sql, record);
    },

    // Git transport, objects, packs & compaction
    commitPush: (txReq) => commitPush(storage, bucket, txReq),
    listRefs: () =>
      git.loadRefSnapshot(storage.sql, lifecycle.requireRepoMeta(storage.sql).default_branch),
    lookupObjects: (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      return git.lookupObjects(storage.sql, p.oids, p.max_delta_depth ?? 0);
    },
    listPacks: () => {
      lifecycle.requireRepoMeta(storage.sql);
      return git.loadPacks(storage.sql);
    },
    listPackHeaders: () => {
      lifecycle.requireRepoMeta(storage.sql);
      return git.loadPackHeaders(storage.sql);
    },
    prefetchCommitGraph: (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      return git.prefetchCommitGraph(storage.sql, p.starts, p.stop_at, p.limit);
    },
    queryCommits: (query) => {
      lifecycle.requireRepoMeta(storage.sql);
      return git.queryCommits(storage.sql, query);
    },
    scheduleCompaction: async (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      git.scheduleCompaction(storage.sql, p.delay_secs);
      await alarm.scheduleNextAlarm(storage);
    },
    applyCompaction: (swapTx) => applyCompactionSwap(storage, bucket, swapTx),
    exportGitSnapshot: () =>
      storage.transactionSync(() =>
        git.exportGitSnapshot(storage.sql, lifecycle.requireRepoMeta(storage.sql)),
      ),
    stageGitSnapshot: (p) => {
      const meta = lifecycle.requireRepoMeta(storage.sql);
      return git.stageGitSnapshot(storage, bucket, meta, p.snapshot_key);
    },

    // Git LFS
    recordLfsObject: async (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      lfs.recordLfsObject(storage.sql, p.oid, p.size);
      await alarm.scheduleUnreferencedLfsGc(storage);
      await alarm.scheduleNextAlarm(storage);
    },
    lookupLfsObjects: async (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      const found = lfs.lookupLfsObjects(storage.sql, p.oids);
      const hasMissing = p.oids.some((oid) => !Object.hasOwn(found, oid));
      if (hasMissing) {
        await alarm.scheduleUnverifiedLfsSweep(storage);
        await alarm.scheduleNextAlarm(storage);
      }
      return found;
    },
    listLfsObjects: () => {
      lifecycle.requireRepoMeta(storage.sql);
      return lfs.listLfsObjects(storage.sql);
    },
    deleteLfsObjects: (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      return lfs.deleteLfsObjects(storage.sql, p.oids);
    },

    // ATProto records, blobs, social, JTI & outbox
    commitRecords: (txReq) => commitRecords(storage, txReq),
    getRecord: (p) => atproto.getRecord(storage.sql, p.collection, p.rkey),
    listRecords: (query) => atproto.listRecords(storage.sql, query),
    allRecords: () => atproto.loadAllRecords(storage.sql),
    listRecordCids: () => atproto.listRecordCids(storage.sql),
    listRecordVersions: (query) => atproto.listRecordVersions(storage.sql, query),
    historicalRecordBlocks: (p) => atproto.historicalRecordBlocks(storage.sql, p.cids),
    collections: () => atproto.listCollections(storage.sql),
    head: () => atproto.getHead(storage.sql),
    exportCar: (p) => atproto.exportCar(storage.sql, p.path_filter ?? null),
    registerBlob: (blob) => {
      lifecycle.requireRepoMeta(storage.sql);
      atproto.registerBlob(storage.sql, blob);
    },
    getBlobMeta: (p) => atproto.getBlobMeta(storage.sql, p.cid),
    listBlobs: (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      return atproto.listBlobs(storage.sql, p.since ?? null, p.cursor ?? null, p.limit);
    },
    admitJti: (p) =>
      storage.transactionSync(() => {
        lifecycle.requireRepoMeta(storage.sql);
        return admitJtiInTable(storage.sql, "jti_seen", p.issuer, p.jti, p.expires_micros);
      }),
    socialStanding: (p) =>
      atproto.getSocialStanding(storage.sql, lifecycle.requireRepoMeta(storage.sql), p.actor),
    getSocialEntry: (p) => atproto.getSocialEntry(storage.sql, p.collection, p.rkey),
    listSocialEntries: (p) => atproto.listSocialEntries(storage.sql, p.collection),
    maxNumericSocialRkey: (p) => atproto.maxNumericSocialRkey(storage.sql, p.collection),
    listPrivateOps: (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      return atproto.listPrivateOps(storage.sql, p.since ?? null, p.limit);
    },
    markOutboxDelivered: (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      atproto.markOutboxDelivered(storage.sql, p.rev);
    },

    // Private space leases
    upsertLease: (lease) => {
      lifecycle.requireRepoMeta(storage.sql);
      return spaces.upsertLease(storage.sql, lease);
    },
    listLeases: () => {
      lifecycle.requireRepoMeta(storage.sql);
      return spaces.listLeases(storage.sql);
    },
    revokeExpiredLeases: (p) => {
      lifecycle.requireRepoMeta(storage.sql);
      return spaces.revokeExpiredLeases(storage.sql, p.now);
    },
  };
}

/**
 * Per-repository SQLite Durable Object (`env.REPO_DO.getByName(repoDid)`).
 *
 * Shares canonical SQL migrations (`sql/repo/`) with
 * `crates/prusik/src/storage/repo/`, with atomic `transactionSync` CAS
 * for pushes, ATProto records, and LSM compaction swaps; strict public-only
 * outbox filtering; WASM-delegated CAR export; and alarm-driven outbox retry,
 * LSM compaction, and retired R2 pack garbage collection.
 */
export class RepoDO extends DurableObject<Env> {
  private readonly rpcHandlers: RpcHandlers<RepoRpcPayloads>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.rpcHandlers = buildRepoRpcHandlers(this.ctx.storage, this.env.OBJECTS);
    void ctx.blockConcurrencyWhile(async () => {
      applyMigrationsInTransaction(this.ctx.storage, REPO_MIGRATIONS);
      git.initStagedIndexTables(this.ctx.storage);
    });
  }

  /**
   * Unified JSON RPC dispatcher called by `HostBridge.repoRpc`.
   * Returns a JSON-encoded `RpcEnvelope<T>` (`{ ok: T } | { err: PortErrorDto }`).
   */
  async rpc(method: string, payloadJson: string): Promise<string> {
    return dispatchRpc(this.rpcHandlers, method, payloadJson, "RepoDO RPC");
  }

  override async alarm(): Promise<void> {
    const meta = lifecycle.loadRepoMeta(this.ctx.storage.sql);
    if (!meta) {
      return;
    }
    await alarm.runRepoAlarm(this.ctx.storage, this.env, meta, (method, payloadJson) =>
      this.rpc(method, payloadJson),
    );
  }
}
