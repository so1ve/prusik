import { DurableObject } from "cloudflare:workers";
import { admitJtiInTable, mergeRepoPatch, parseRepoRow, type RepoRow } from "./do-util.js";
import { hexToBytes } from "./encoding.js";
import { PortBridgeError, errJson, okJson } from "./errors.js";
import { runRepoAlarm, scheduleNextAlarm } from "./repo/alarm.js";
import {
  applyRecordWrites,
  exportCar,
  getBlobMeta,
  getHead,
  getRecord,
  getSocialEntry,
  getSocialStanding,
  insertOutbox,
  listBlobs,
  listCollections,
  listPrivateOps,
  listRecords,
  listSocialEntries,
  loadAllRecords,
  markOutboxDelivered,
  outboxPending,
  registerBlob,
  upsertAtCommit,
  type CommitHeadDto,
  type ListRecordsQueryDto,
  type OutboxEntryDto,
  type RecordWriteDto,
  type SignedAtCommitDto,
  type StoredBlobMetaDto,
} from "./repo/atproto-store.js";
import {
  applyCompaction,
  applyGitPush,
  deleteLfsObject,
  exportGitSnapshot,
  getCommit,
  isRetiringPackState,
  loadPacks,
  loadRefSnapshot,
  lookupObjects,
  queryCommits,
  recordLfsObject,
  scheduleCompaction,
  type CommitGraphQueryDto,
  type CommitRowDto,
  type CompactionSwapTxDto,
  type PackLocationDto,
  type PackMetaDto,
  type RefSnapshotDto,
  type RefUpdateDto,
} from "./repo/git-store.js";
import type { HostedRepoDto, RepoPatchDto } from "./types.js";

type ImportStatusKindStr = "fetching" | "present" | "partial" | "failed";
type HandoverPhaseStr =
  | "none"
  | "pending"
  | "acked"
  | "completed"
  | "cancelled"
  | "quarantined";

interface PushCommitTxDto {
  ref_updates: RefUpdateDto[];
  new_default_branch: string | null;
  pack: PackMetaDto | null;
  objects: PackLocationDto[];
  commits: CommitRowDto[];
  record_writes: RecordWriteDto[];
  at_commit: SignedAtCommitDto | null;
  outbox: OutboxEntryDto | null;
}

interface PushCommitResultDto {
  refs: RefSnapshotDto;
  commit_head: CommitHeadDto | null;
}

interface RecordCommitTxDto {
  writes: RecordWriteDto[];
  at_commit: SignedAtCommitDto;
  outbox: OutboxEntryDto | null;
}

interface RecordCommitResultDto {
  head: CommitHeadDto;
}

interface SpaceLeaseDto {
  indexer: string;
  expires_at: number;
  lease_seconds: number;
  notify_url: string | null;
  lease_version: number;
}

interface ImportStateDto {
  repo: string;
  source_url: string;
  status: ImportStatusKindStr;
  message: string | null;
  updated_at: number;
}

interface HandoverRecordDto {
  repo: string;
  target_knot: string;
  target_url: string;
  phase: HandoverPhaseStr;
  token_hash: string;
  updated_at: number;
}

interface StorageUsageDto {
  pack_bytes: number;
  lfs_bytes: number;
  blob_bytes: number;
}

const SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS repo_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    did TEXT NOT NULL,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    name TEXT NOT NULL,
    object_format TEXT NOT NULL CHECK (object_format IN ('sha1', 'sha256')),
    visibility TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'private')),
    contribution_policy TEXT NOT NULL DEFAULT 'anyone' CHECK (contribution_policy IN ('anyone', 'collaborators', 'members')),
    default_branch TEXT NOT NULL DEFAULT 'main',
    description TEXT,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS git_refs (
    name TEXT PRIMARY KEY,
    oid BLOB NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS git_packs (
    pack_id TEXT PRIMARY KEY,
    level INTEGER NOT NULL DEFAULT 0,
    byte_size INTEGER NOT NULL,
    object_count INTEGER NOT NULL,
    inline_bytes BLOB,
    state TEXT NOT NULL CHECK (state IN ('active', 'retiring')),
    retiring_at INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS git_objects (
    oid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    pack_id TEXT NOT NULL,
    pack_offset INTEGER NOT NULL,
    compressed_len INTEGER NOT NULL,
    uncompressed_len INTEGER NOT NULL,
    delta_base BLOB
  )`,
  `CREATE INDEX IF NOT EXISTS git_objects_pack ON git_objects (pack_id)`,
  `CREATE TABLE IF NOT EXISTS git_commits (
    oid BLOB PRIMARY KEY,
    tree_oid BLOB NOT NULL,
    parents BLOB NOT NULL,
    author_time INTEGER NOT NULL,
    committer_time INTEGER NOT NULL,
    author_line TEXT NOT NULL,
    summary TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS at_records (
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (collection, rkey)
  )`,
  `CREATE TABLE IF NOT EXISTS at_commit (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cid TEXT NOT NULL,
    rev TEXT NOT NULL,
    data_cid TEXT NOT NULL,
    body BLOB NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS social_index (
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    author TEXT NOT NULL,
    parent TEXT,
    erased INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (collection, rkey)
  )`,
  `CREATE TABLE IF NOT EXISTS private_leases (
    indexer_did TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL,
    lease_seconds INTEGER NOT NULL DEFAULT 0,
    notify_url TEXT,
    lease_version INTEGER NOT NULL DEFAULT 1
  )`,
  `CREATE TABLE IF NOT EXISTS lease_counter (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE TABLE IF NOT EXISTS outbox (
    rev TEXT PRIMARY KEY,
    visibility TEXT NOT NULL,
    frame BLOB NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE TABLE IF NOT EXISTS jti_seen (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_micros INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
  )`,
  `CREATE TABLE IF NOT EXISTS blobs (
    cid TEXT PRIMARY KEY,
    mime_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    rev TEXT,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS lfs_objects (
    oid TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS import_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    source_url TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('fetching', 'present', 'partial', 'failed')),
    message TEXT,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS handover_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    target_knot TEXT NOT NULL,
    target_url TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('none', 'pending', 'acked', 'completed', 'cancelled', 'quarantined')),
    token_hash TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS compaction_schedule (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    scheduled_at INTEGER NOT NULL
  )`,
];

const ALL_TABLES: readonly string[] = [
  "repo_meta",
  "git_refs",
  "git_packs",
  "git_objects",
  "git_commits",
  "at_records",
  "at_commit",
  "social_index",
  "private_leases",
  "lease_counter",
  "outbox",
  "jti_seen",
  "blobs",
  "lfs_objects",
  "import_state",
  "handover_state",
  "compaction_schedule",
];

/**
 * Per-repository SQLite Durable Object (`env.REPO_DO.getByName(repoDid)`).
 *
 * Mirrors `crates/prusik-adapter-native/src/sqlite_repo/` table-for-table
 * with atomic `transactionSync` CAS for pushes, ATProto records, and LSM
 * compaction swaps; strict public-only outbox filtering; WASM-delegated CAR
 * export; and alarm-driven outbox retry, LSM compaction, and retired R2 pack
 * garbage collection.
 */
export class RepoDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    void ctx.blockConcurrencyWhile(async () => {
      for (const stmt of SCHEMA_STATEMENTS) {
        this.ctx.storage.sql.exec(stmt);
      }
      this.migrateSchema();
    });
  }

  private migrateSchema(): void {
    const cols = new Set(
      this.ctx.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(private_leases)")
        .toArray()
        .map((row) => row.name),
    );
    if (!cols.has("lease_seconds")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE private_leases ADD COLUMN lease_seconds INTEGER NOT NULL DEFAULT 0",
      );
    }
    if (!cols.has("lease_version")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE private_leases ADD COLUMN lease_version INTEGER NOT NULL DEFAULT 1",
      );
    }
  }

  private loadRepoMeta(): HostedRepoDto | null {
    const row = this.ctx.storage.sql
      .exec<RepoRow>(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repo_meta WHERE id = 1",
      )
      .toArray()[0];
    return row ? parseRepoRow(row) : null;
  }

  private requireRepoMeta(): HostedRepoDto {
    const meta = this.loadRepoMeta();
    if (!meta) {
      throw PortBridgeError.notFound("repository not found");
    }
    return meta;
  }

  /**
   * Unified JSON RPC dispatcher called by `HostBridge.repoRpc`.
   * Returns a JSON-encoded `RpcEnvelope<T>` (`{ ok: T } | { err: PortErrorDto }`).
   */
  async rpc(method: string, payloadJson: string): Promise<string> {
    try {
      const sql = this.ctx.storage.sql;
      const payload: unknown = payloadJson.length > 0 ? JSON.parse(payloadJson) : {};
      switch (method) {
        case "createRepo":
          return okJson(this.handleCreateRepo(payload as HostedRepoDto));
        case "getRepo":
          return okJson(this.loadRepoMeta());
        case "updateRepo":
          return okJson(this.handleUpdateRepo(payload as RepoPatchDto));
        case "deleteRepo":
          await this.handleDeleteRepo();
          return okJson(null);
        case "commitPush":
          return okJson(await this.handleCommitPush(payload as PushCommitTxDto));
        case "commitRecords":
          return okJson(await this.handleCommitRecords(payload as RecordCommitTxDto));
        case "listRefs":
          return okJson(loadRefSnapshot(sql, this.requireRepoMeta().default_branch));
        case "lookupObjects":
          this.requireRepoMeta();
          return okJson(lookupObjects(sql, (payload as { oids: string[] }).oids));
        case "listPacks":
          this.requireRepoMeta();
          return okJson(loadPacks(sql));
        case "getCommit":
          this.requireRepoMeta();
          return okJson(getCommit(sql, hexToBytes((payload as { oid: string }).oid)));
        case "queryCommits":
          this.requireRepoMeta();
          return okJson(queryCommits(sql, payload as CommitGraphQueryDto));
        case "getRecord": {
          const p = payload as { collection: string; rkey: string };
          return okJson(getRecord(sql, p.collection, p.rkey));
        }
        case "listRecords":
          return okJson(listRecords(sql, payload as ListRecordsQueryDto));
        case "allRecords":
          return okJson(loadAllRecords(sql));
        case "collections":
          return okJson(listCollections(sql));
        case "head":
          return okJson(getHead(sql));
        case "exportCar": {
          const p = payload as { path_filter: string | null };
          return okJson(exportCar(sql, p.path_filter ?? null));
        }
        case "registerBlob":
          this.requireRepoMeta();
          registerBlob(sql, payload as StoredBlobMetaDto);
          return okJson(null);
        case "getBlobMeta":
          return okJson(getBlobMeta(sql, (payload as { cid: string }).cid));
        case "listBlobs": {
          const p = payload as { since: string | null; cursor: string | null; limit: number };
          this.requireRepoMeta();
          return okJson(listBlobs(sql, p.since ?? null, p.cursor ?? null, p.limit));
        }
        case "admitJti": {
          const p = payload as { issuer: string; jti: string; expires_micros: number };
          return okJson(
            this.ctx.storage.transactionSync(() => {
              this.requireRepoMeta();
              return admitJtiInTable(sql, "jti_seen", p.issuer, p.jti, p.expires_micros);
            }),
          );
        }
        case "socialStanding":
          return okJson(
            getSocialStanding(sql, this.requireRepoMeta(), (payload as { actor: string }).actor),
          );
        case "getSocialEntry": {
          const p = payload as { collection: string; rkey: string };
          return okJson(getSocialEntry(sql, p.collection, p.rkey));
        }
        case "listSocialEntries":
          return okJson(
            listSocialEntries(sql, (payload as { collection: string }).collection),
          );
        case "listPrivateOps": {
          const p = payload as { since: string | null; limit: number };
          this.requireRepoMeta();
          return okJson(listPrivateOps(sql, p.since ?? null, p.limit));
        }
        case "scheduleCompaction": {
          const p = payload as { delay_secs: number };
          this.requireRepoMeta();
          scheduleCompaction(sql, p.delay_secs);
          await scheduleNextAlarm(this.ctx.storage);
          return okJson(null);
        }
        case "outboxPending": {
          const meta = this.loadRepoMeta();
          return okJson(meta ? outboxPending(sql, meta.did, (payload as { limit: number }).limit) : []);
        }
        case "markOutboxDelivered":
          this.requireRepoMeta();
          markOutboxDelivered(sql, (payload as { rev: string }).rev);
          return okJson(null);
        case "upsertLease":
          return okJson(this.handleUpsertLease(payload as SpaceLeaseDto));
        case "listLeases":
          return okJson(this.handleListLeases());
        case "revokeExpiredLeases":
          return okJson(this.handleRevokeExpiredLeases((payload as { now: number }).now));
        case "getImportState":
          return okJson(this.handleGetImportState());
        case "putImportState":
          this.handlePutImportState(payload as ImportStateDto);
          return okJson(null);
        case "getHandover":
          return okJson(this.handleGetHandover());
        case "putHandover":
          this.handlePutHandover(payload as HandoverRecordDto);
          return okJson(null);
        case "applyCompaction":
          await this.handleApplyCompaction(payload as CompactionSwapTxDto);
          return okJson(null);
        case "storageUsage":
          return okJson(this.handleStorageUsage());
        case "recordLfsObject": {
          const p = payload as { oid: string; size: number };
          this.requireRepoMeta();
          recordLfsObject(sql, p.oid, p.size);
          return okJson(null);
        }
        case "deleteLfsObject":
          this.requireRepoMeta();
          deleteLfsObject(sql, (payload as { oid: string }).oid);
          return okJson(null);
        case "exportGitSnapshot":
          return okJson(
            this.ctx.storage.transactionSync(() => exportGitSnapshot(sql, this.requireRepoMeta())),
          );
        default:
          return errJson(PortBridgeError.unsupported(`unknown RepoDO RPC method: ${method}`));
      }
    } catch (err) {
      return errJson(err);
    }
  }

  private handleCreateRepo(repo: HostedRepoDto): null {
    this.ctx.storage.transactionSync(() => {
      if (this.loadRepoMeta() !== null) {
        throw PortBridgeError.alreadyExists(repo.did);
      }
      this.ctx.storage.sql.exec(
        "INSERT INTO repo_meta (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        repo.did,
        repo.owner,
        repo.rkey,
        repo.name,
        repo.object_format,
        repo.visibility,
        repo.contribution_policy,
        repo.default_branch,
        repo.description,
        repo.created_at_secs,
      );
    });
    return null;
  }

  private handleUpdateRepo(patch: RepoPatchDto): HostedRepoDto {
    return this.ctx.storage.transactionSync(() => {
      const next = mergeRepoPatch(this.requireRepoMeta(), patch);
      this.ctx.storage.sql.exec(
        "UPDATE repo_meta SET name = ?, rkey = ?, default_branch = ?, visibility = ?, contribution_policy = ?, description = ? WHERE id = 1",
        next.name,
        next.rkey,
        next.default_branch,
        next.visibility,
        next.contribution_policy,
        next.description,
      );
      return next;
    });
  }

  private async handleDeleteRepo(): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      for (const table of ALL_TABLES) {
        this.ctx.storage.sql.exec(`DELETE FROM ${table}`);
      }
    });
    await this.ctx.storage.deleteAlarm();
  }

  private async handleCommitPush(txReq: PushCommitTxDto): Promise<PushCommitResultDto> {
    const result = this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const meta = this.requireRepoMeta();
      const defaultBranch = applyGitPush(
        sql,
        meta.default_branch,
        txReq.ref_updates,
        txReq.new_default_branch,
        txReq.pack,
        txReq.objects,
        txReq.commits,
      );

      applyRecordWrites(sql, meta.did, txReq.record_writes);
      let commitHead: CommitHeadDto | null = null;
      if (txReq.at_commit !== null) {
        upsertAtCommit(sql, txReq.at_commit);
        commitHead = txReq.at_commit.head;
      }
      if (txReq.outbox !== null) {
        insertOutbox(sql, txReq.outbox);
      }

      return {
        refs: loadRefSnapshot(sql, defaultBranch),
        commit_head: commitHead,
      };
    });

    const hasPendingPublicOutbox =
      txReq.outbox !== null && txReq.outbox.visibility === "public" && !txReq.outbox.delivered;
    const hasRetiringPack = txReq.pack !== null && isRetiringPackState(txReq.pack.state);
    if (hasPendingPublicOutbox || hasRetiringPack) {
      await scheduleNextAlarm(this.ctx.storage);
    }
    return result;
  }

  private async handleCommitRecords(txReq: RecordCommitTxDto): Promise<RecordCommitResultDto> {
    const result = this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const meta = this.requireRepoMeta();
      applyRecordWrites(sql, meta.did, txReq.writes);
      upsertAtCommit(sql, txReq.at_commit);
      if (txReq.outbox !== null) {
        insertOutbox(sql, txReq.outbox);
      }
      return { head: txReq.at_commit.head };
    });

    if (txReq.outbox !== null && txReq.outbox.visibility === "public" && !txReq.outbox.delivered) {
      await scheduleNextAlarm(this.ctx.storage);
    }
    return result;
  }

  private async handleApplyCompaction(swapTx: CompactionSwapTxDto): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      this.requireRepoMeta();
      applyCompaction(this.ctx.storage.sql, swapTx);
    });

    if (swapTx.retire_pack_ids.length > 0 || isRetiringPackState(swapTx.new_pack.state)) {
      await scheduleNextAlarm(this.ctx.storage);
    }
  }

  private handleStorageUsage(): StorageUsageDto {
    this.requireRepoMeta();
    const packBytes =
      this.ctx.storage.sql
        .exec<{ total: number }>(
          "SELECT COALESCE(SUM(byte_size), 0) AS total FROM git_packs WHERE state = 'active'",
        )
        .toArray()[0]?.total ?? 0;
    const lfsBytes =
      this.ctx.storage.sql
        .exec<{ total: number }>("SELECT COALESCE(SUM(size), 0) AS total FROM lfs_objects")
        .toArray()[0]?.total ?? 0;
    const blobBytes =
      this.ctx.storage.sql
        .exec<{ total: number }>("SELECT COALESCE(SUM(size), 0) AS total FROM blobs")
        .toArray()[0]?.total ?? 0;
    return {
      pack_bytes: Math.max(0, packBytes),
      lfs_bytes: Math.max(0, lfsBytes),
      blob_bytes: Math.max(0, blobBytes),
    };
  }

  private handleUpsertLease(lease: SpaceLeaseDto): SpaceLeaseDto {
    return this.ctx.storage.transactionSync(() => {
      this.requireRepoMeta();
      const counterRow = this.ctx.storage.sql
        .exec<{ version: number }>("SELECT version FROM lease_counter WHERE id = 1")
        .toArray()[0];
      const currentVersion = Math.max(0, counterRow?.version ?? 0);
      const maxRow = this.ctx.storage.sql
        .exec<{ max_ver: number }>(
          "SELECT COALESCE(MAX(lease_version), 0) AS max_ver FROM private_leases",
        )
        .toArray()[0];
      const maxRowVersion = Math.max(0, maxRow?.max_ver ?? 0);
      const baseVersion = Math.max(currentVersion, maxRowVersion);
      const nextVersion = lease.lease_version > baseVersion ? lease.lease_version : baseVersion + 1;

      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO lease_counter (id, version) VALUES (1, ?)",
        nextVersion,
      );
      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO private_leases (indexer_did, expires_at, lease_seconds, notify_url, lease_version) VALUES (?, ?, ?, ?, ?)",
        lease.indexer,
        lease.expires_at,
        Math.max(0, Math.floor(lease.lease_seconds)),
        lease.notify_url ?? null,
        nextVersion,
      );
      return {
        ...lease,
        notify_url: lease.notify_url ?? null,
        lease_version: nextVersion,
      };
    });
  }

  private handleListLeases(): SpaceLeaseDto[] {
    this.requireRepoMeta();
    const rows = this.ctx.storage.sql
      .exec<{
        indexer_did: string;
        expires_at: number;
        lease_seconds: number;
        notify_url: string | null;
        lease_version: number;
      }>(
        "SELECT indexer_did, expires_at, lease_seconds, notify_url, lease_version FROM private_leases ORDER BY indexer_did ASC",
      )
      .toArray();
    return rows.map((r) => ({
      indexer: r.indexer_did,
      expires_at: r.expires_at,
      lease_seconds: Math.max(0, r.lease_seconds),
      notify_url: r.notify_url,
      lease_version: Math.max(0, r.lease_version),
    }));
  }

  private handleRevokeExpiredLeases(nowSecs: number): number {
    return this.ctx.storage.transactionSync(() => {
      this.requireRepoMeta();
      const cursor = this.ctx.storage.sql.exec(
        "DELETE FROM private_leases WHERE expires_at <= ?",
        nowSecs,
      );
      const deleted = cursor.rowsWritten;
      if (deleted > 0) {
        const counterRow = this.ctx.storage.sql
          .exec<{ version: number }>("SELECT version FROM lease_counter WHERE id = 1")
          .toArray()[0];
        const nextVersion = Math.max(0, counterRow?.version ?? 0) + 1;
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO lease_counter (id, version) VALUES (1, ?)",
          nextVersion,
        );
      }
      return deleted;
    });
  }

  private handleGetImportState(): ImportStateDto | null {
    const meta = this.requireRepoMeta();
    const row = this.ctx.storage.sql
      .exec<{
        source_url: string;
        status: string;
        message: string | null;
        updated_at: number;
      }>("SELECT source_url, status, message, updated_at FROM import_state WHERE id = 1")
      .toArray()[0];
    if (!row) {
      return null;
    }
    return {
      repo: meta.did,
      source_url: row.source_url,
      status: row.status as ImportStatusKindStr,
      message: row.message,
      updated_at: row.updated_at,
    };
  }

  private handlePutImportState(state: ImportStateDto): void {
    this.requireRepoMeta();
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO import_state (id, source_url, status, message, updated_at) VALUES (1, ?, ?, ?, ?)",
      state.source_url,
      state.status,
      state.message ?? null,
      state.updated_at,
    );
  }

  private handleGetHandover(): HandoverRecordDto | null {
    const meta = this.requireRepoMeta();
    const row = this.ctx.storage.sql
      .exec<{
        target_knot: string;
        target_url: string;
        phase: string;
        token_hash: string;
        updated_at: number;
      }>(
        "SELECT target_knot, target_url, phase, token_hash, updated_at FROM handover_state WHERE id = 1",
      )
      .toArray()[0];
    if (!row) {
      return null;
    }
    return {
      repo: meta.did,
      target_knot: row.target_knot,
      target_url: row.target_url,
      phase: row.phase as HandoverPhaseStr,
      token_hash: row.token_hash,
      updated_at: row.updated_at,
    };
  }

  private handlePutHandover(record: HandoverRecordDto): void {
    this.requireRepoMeta();
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO handover_state (id, target_knot, target_url, phase, token_hash, updated_at) VALUES (1, ?, ?, ?, ?, ?)",
      record.target_knot,
      record.target_url,
      record.phase,
      record.token_hash,
      record.updated_at,
    );
  }

  override async alarm(): Promise<void> {
    const meta = this.loadRepoMeta();
    if (!meta) {
      return;
    }
    await runRepoAlarm(this.ctx.storage, this.env, meta, (method, payloadJson) =>
      this.rpc(method, payloadJson),
    );
  }
}
