import { DurableObject } from "cloudflare:workers";
import { createHostBridge } from "./bridge.js";
import { buildKnotConfig } from "./config.js";
import {
  base64ToBytes,
  bytesEqual,
  bytesToBase64,
  bytesToHex,
  fromSqlBlob,
  hexToBytes,
  toSqlBlob,
} from "./encoding.js";
import { PortBridgeError, errorToPortDto } from "./errors.js";
import type {
  BlobListPageDto,
  CarRecordInput,
  CommitGraphPageDto,
  CommitGraphQueryDto,
  CommitHeadDto,
  CommitRowDto,
  CompactionSwapTxDto,
  ContributionPolicyStr,
  HandoverPhaseStr,
  HandoverRecordDto,
  HostedRepoDto,
  ImportStateDto,
  ImportStatusKindStr,
  ListRecordsQueryDto,
  ObjectFormatStr,
  ObjectKindStr,
  OutboxEntryDto,
  PackLocationDto,
  PackMetaDto,
  PackStateDto,
  PrivateOpDto,
  PrivateOpsPageDto,
  PushCommitResultDto,
  PushCommitTxDto,
  RecordCommitResultDto,
  RecordCommitTxDto,
  RecordWriteDto,
  RefSnapshotDto,
  RepoGitSnapshotDto,
  RepoPatchDto,
  RepoRoleStr,
  RpcEnvelope,
  SignedAtCommitDto,
  SnapshotPackMetaDto,
  SnapshotPackStateDto,
  SocialIndexEntryDto,
  SocialStandingDto,
  SpaceLeaseDto,
  StorageUsageDto,
  StoredBlobMetaDto,
  StoredRecordDto,
  VisibilityStr,
} from "./types.js";
import { wasmBuildCar, wasmRunRepoCompaction } from "./wasm-runtime.js";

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

const MAX_OUTBOX_BACKOFF_SECS = 3600;
const RETIRED_PACK_RETRY_BACKOFF_SECS = 60;
const OUTBOX_ALARM_BATCH = 64;
const RETIRED_PACK_ALARM_BATCH = 128;

function nowUnixSecs(): number {
  return Math.floor(Date.now() / 1000);
}

function nowUnixMicros(): number {
  return Date.now() * 1000;
}

function packObjectKey(repoDid: string, packId: string): string {
  return `packs/${repoDid}/${packId}.pack`;
}

function objectKindToInt(kind: ObjectKindStr): number {
  switch (kind) {
    case "commit":
      return 1;
    case "tree":
      return 2;
    case "blob":
      return 3;
    case "tag":
      return 4;
  }
}

function objectKindFromInt(kind: number): ObjectKindStr {
  switch (kind) {
    case 1:
      return "commit";
    case 2:
      return "tree";
    case 3:
      return "blob";
    case 4:
      return "tag";
    default:
      throw PortBridgeError.corrupt(`bad object kind ${kind}`);
  }
}

function okJson<T>(value: T): string {
  const envelope: RpcEnvelope<T> = { ok: value };
  return JSON.stringify(envelope);
}

function errJson(err: unknown): string {
  const envelope: RpcEnvelope<never> = { err: errorToPortDto(err) };
  return JSON.stringify(envelope);
}

interface HeapItem {
  committerTime: number;
  arrival: number;
  oidHex: string;
  oidBytes: Uint8Array;
}

/** Binary max-heap ordering by `(committerTime DESC, arrival ASC)` matching `sqlite_repo.rs`. */
class CommitMaxHeap {
  private readonly items: HeapItem[] = [];

  get size(): number {
    return this.items.length;
  }

  private higherPriority(a: HeapItem, b: HeapItem): boolean {
    if (a.committerTime !== b.committerTime) {
      return a.committerTime > b.committerTime;
    }
    return a.arrival < b.arrival;
  }

  push(item: HeapItem): void {
    this.items.push(item);
    let idx = this.items.length - 1;
    while (idx > 0) {
      const parent = (idx - 1) >> 1;
      if (!this.higherPriority(this.items[idx]!, this.items[parent]!)) {
        break;
      }
      const tmp = this.items[parent]!;
      this.items[parent] = this.items[idx]!;
      this.items[idx] = tmp;
      idx = parent;
    }
  }

  pop(): HeapItem | undefined {
    if (this.items.length === 0) {
      return undefined;
    }
    const top = this.items[0]!;
    const last = this.items.pop()!;
    if (this.items.length > 0) {
      this.items[0] = last;
      let idx = 0;
      const len = this.items.length;
      while (true) {
        const left = idx * 2 + 1;
        const right = left + 1;
        let best = idx;
        if (left < len && this.higherPriority(this.items[left]!, this.items[best]!)) {
          best = left;
        }
        if (right < len && this.higherPriority(this.items[right]!, this.items[best]!)) {
          best = right;
        }
        if (best === idx) {
          break;
        }
        const tmp = this.items[idx]!;
        this.items[idx] = this.items[best]!;
        this.items[best] = tmp;
        idx = best;
      }
    }
    return top;
  }
}

/**
 * Per-repository SQLite Durable Object (`env.REPO_DO.getByName(repoDid)`).
 *
 * Mirrors `crates/prusik-adapter-native/src/sqlite_repo.rs` table-for-table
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
    const rows = this.ctx.storage.sql
      .exec<{
        did: string;
        owner: string;
        rkey: string;
        name: string;
        object_format: string;
        visibility: string;
        contribution_policy: string;
        default_branch: string;
        description: string | null;
        created_at: number;
      }>(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repo_meta WHERE id = 1",
      )
      .toArray();
    const row = rows[0];
    if (!row) {
      return null;
    }
    return {
      did: row.did,
      owner: row.owner,
      rkey: row.rkey,
      name: row.name,
      object_format: row.object_format as ObjectFormatStr,
      visibility: row.visibility as VisibilityStr,
      contribution_policy: row.contribution_policy as ContributionPolicyStr,
      default_branch: row.default_branch,
      description: row.description,
      created_at_secs: row.created_at,
    };
  }

  private loadRefSnapshot(defaultBranch: string): RefSnapshotDto {
    const rows = this.ctx.storage.sql
      .exec<{ name: string; oid: ArrayBuffer }>(
        "SELECT name, oid FROM git_refs ORDER BY name ASC",
      )
      .toArray();
    const refs: Record<string, string> = {};
    for (const r of rows) {
      refs[r.name] = bytesToHex(fromSqlBlob(r.oid));
    }
    return {
      default_branch: defaultBranch,
      refs,
    };
  }

  private loadHeadRaw(): { head: CommitHeadDto; commitBytes: Uint8Array } | null {
    const rows = this.ctx.storage.sql
      .exec<{ cid: string; rev: string; data_cid: string; body: ArrayBuffer }>(
        "SELECT cid, rev, data_cid, body FROM at_commit WHERE id = 1",
      )
      .toArray();
    const row = rows[0];
    if (!row) {
      return null;
    }
    return {
      head: {
        cid: row.cid,
        rev: row.rev,
        data_cid: row.data_cid,
      },
      commitBytes: fromSqlBlob(row.body),
    };
  }

  private loadAllRecords(): StoredRecordDto[] {
    const rows = this.ctx.storage.sql
      .exec<{ collection: string; rkey: string; cid: string; body: ArrayBuffer }>(
        "SELECT collection, rkey, cid, body FROM at_records ORDER BY collection ASC, rkey ASC",
      )
      .toArray();
    return rows.map((r) => ({
      collection: r.collection,
      rkey: r.rkey,
      cid: r.cid,
      body_b64: bytesToBase64(fromSqlBlob(r.body)),
    }));
  }

  private decodeCommitRow(row: {
    oid: ArrayBuffer;
    tree_oid: ArrayBuffer;
    parents: ArrayBuffer;
    author_time: number;
    committer_time: number;
    author_line: string;
    summary: string;
  }): CommitRowDto {
    const oid = fromSqlBlob(row.oid);
    const treeOid = fromSqlBlob(row.tree_oid);
    const parentsBlob = fromSqlBlob(row.parents);
    const hashLen = oid.byteLength;
    if (hashLen === 0 || parentsBlob.byteLength % hashLen !== 0) {
      throw PortBridgeError.corrupt("malformed parents blob in git_commits");
    }
    const parents: string[] = [];
    for (let offset = 0; offset < parentsBlob.byteLength; offset += hashLen) {
      parents.push(bytesToHex(parentsBlob.subarray(offset, offset + hashLen)));
    }
    return {
      oid: bytesToHex(oid),
      tree_oid: bytesToHex(treeOid),
      parents,
      author_time: row.author_time,
      committer_time: row.committer_time,
      author_line: row.author_line,
      summary: row.summary,
    };
  }

  private getCommitSync(oidBytes: Uint8Array): CommitRowDto | null {
    const rows = this.ctx.storage.sql
      .exec<{
        oid: ArrayBuffer;
        tree_oid: ArrayBuffer;
        parents: ArrayBuffer;
        author_time: number;
        committer_time: number;
        author_line: string;
        summary: string;
      }>(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE oid = ?",
        toSqlBlob(oidBytes),
      )
      .toArray();
    const row = rows[0];
    return row ? this.decodeCommitRow(row) : null;
  }

  private applyRecordWrites(repoDid: string, writes: readonly RecordWriteDto[]): void {
    for (const write of writes) {
      const existingRows = this.ctx.storage.sql
        .exec<{ cid: string }>(
          "SELECT cid FROM at_records WHERE collection = ? AND rkey = ?",
          write.collection,
          write.rkey,
        )
        .toArray();
      const currentCid = existingRows[0]?.cid ?? null;
      const uri = `at://${repoDid}/${write.collection}/${write.rkey}`;

      if (write.swap.kind === "must_not_exist") {
        if (currentCid !== null) {
          throw PortBridgeError.invalidSwap(uri, currentCid, "record already exists");
        }
      } else if (write.swap.kind === "matches") {
        if (currentCid === null) {
          throw PortBridgeError.notFound(`record ${uri} not found`);
        }
        if (currentCid !== write.swap.cid) {
          throw PortBridgeError.invalidSwap(
            uri,
            currentCid,
            `expected swapRecord ${write.swap.cid}, current is ${currentCid}`,
          );
        }
      }

      if (write.write.kind === "put") {
        const body = base64ToBytes(write.write.body_b64);
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO at_records (collection, rkey, cid, body) VALUES (?, ?, ?, ?)",
          write.collection,
          write.rkey,
          write.write.cid,
          toSqlBlob(body),
        );
      } else {
        this.ctx.storage.sql.exec(
          "DELETE FROM at_records WHERE collection = ? AND rkey = ?",
          write.collection,
          write.rkey,
        );
      }

      if (write.social !== null) {
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO social_index (collection, rkey, author, parent, erased) VALUES (?, ?, ?, ?, ?)",
          write.collection,
          write.rkey,
          write.social.author,
          write.social.parent,
          write.social.erased ? 1 : 0,
        );
      }
    }
  }

  private upsertAtCommit(commit: SignedAtCommitDto): void {
    const body = base64ToBytes(commit.commit_bytes_b64);
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO at_commit (id, cid, rev, data_cid, body) VALUES (1, ?, ?, ?, ?)",
      commit.head.cid,
      commit.head.rev,
      commit.head.data_cid,
      toSqlBlob(body),
    );
  }

  private insertOutbox(entry: OutboxEntryDto): void {
    const frame = base64ToBytes(entry.frame_b64);
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO outbox (rev, visibility, frame, delivered, attempts, next_retry_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      entry.rev,
      entry.visibility,
      toSqlBlob(frame),
      entry.delivered ? 1 : 0,
      entry.attempts,
      entry.next_retry_at_secs,
      nowUnixSecs(),
    );
  }

  private async scheduleNextAlarm(): Promise<void> {
    const outboxMin = this.ctx.storage.sql
      .exec<{ next_at: number | null }>(
        "SELECT MIN(next_retry_at) AS next_at FROM outbox WHERE delivered = 0 AND visibility = 'public'",
      )
      .toArray()[0]?.next_at;

    const packMin = this.ctx.storage.sql
      .exec<{ next_at: number | null }>(
        "SELECT MIN(retiring_at) AS next_at FROM git_packs WHERE state = 'retiring' AND retiring_at IS NOT NULL",
      )
      .toArray()[0]?.next_at;

    const compactAt = this.ctx.storage.sql
      .exec<{ scheduled_at: number }>(
        "SELECT scheduled_at FROM compaction_schedule WHERE id = 1",
      )
      .toArray()[0]?.scheduled_at;

    const candidates: number[] = [];
    if (typeof outboxMin === "number") {
      candidates.push(outboxMin);
    }
    if (typeof packMin === "number") {
      candidates.push(packMin);
    }
    if (typeof compactAt === "number") {
      candidates.push(compactAt);
    }

    if (candidates.length === 0) {
      const existing = await this.ctx.storage.getAlarm();
      if (existing !== null) {
        await this.ctx.storage.deleteAlarm();
      }
      return;
    }
    const earliestSecs = Math.min(...candidates);
    const targetMs = Math.max(Date.now() + 1_000, earliestSecs * 1000);
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null || targetMs < existing) {
      await this.ctx.storage.setAlarm(targetMs);
    }
  }

  /**
   * Unified JSON RPC dispatcher called by `HostBridge.repoRpc`.
   * Returns a JSON-encoded `RpcEnvelope<T>` (`{ ok: T } | { err: PortErrorDto }`).
   */
  async rpc(method: string, payloadJson: string): Promise<string> {
    try {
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
          return okJson(this.handleListRefs());
        case "lookupObjects":
          return okJson(this.handleLookupObjects((payload as { oids: string[] }).oids));
        case "listPacks":
          return okJson(this.handleListPacks());
        case "getCommit":
          return okJson(this.handleGetCommit((payload as { oid: string }).oid));
        case "queryCommits":
          return okJson(this.handleQueryCommits(payload as CommitGraphQueryDto));
        case "getRecord": {
          const p = payload as { collection: string; rkey: string };
          return okJson(this.handleGetRecord(p.collection, p.rkey));
        }
        case "listRecords":
          return okJson(this.handleListRecords(payload as ListRecordsQueryDto));
        case "allRecords":
          return okJson(this.loadAllRecords());
        case "collections":
          return okJson(this.handleCollections());
        case "head":
          return okJson(this.handleHead());
        case "exportCar": {
          const p = payload as { path_filter: string | null };
          return okJson(this.handleExportCar(p.path_filter ?? null));
        }
        case "registerBlob":
          this.handleRegisterBlob(payload as StoredBlobMetaDto);
          return okJson(null);
        case "getBlobMeta":
          return okJson(this.handleGetBlobMeta((payload as { cid: string }).cid));
        case "listBlobs": {
          const p = payload as { since: string | null; cursor: string | null; limit: number };
          return okJson(this.handleListBlobs(p.since ?? null, p.cursor ?? null, p.limit));
        }
        case "admitJti": {
          const p = payload as { issuer: string; jti: string; expires_micros: number };
          return okJson(this.handleAdmitJti(p.issuer, p.jti, p.expires_micros));
        }
        case "socialStanding":
          return okJson(this.handleSocialStanding((payload as { actor: string }).actor));
        case "getSocialEntry": {
          const p = payload as { collection: string; rkey: string };
          return okJson(this.handleGetSocialEntry(p.collection, p.rkey));
        }
        case "listSocialEntries":
          return okJson(
            this.handleListSocialEntries((payload as { collection: string }).collection),
          );
        case "listPrivateOps": {
          const p = payload as { since: string | null; limit: number };
          return okJson(this.handleListPrivateOps(p.since ?? null, p.limit));
        }
        case "scheduleCompaction": {
          const p = payload as { delay_secs: number };
          await this.handleScheduleCompaction(p.delay_secs);
          return okJson(null);
        }
        case "outboxPending":
          return okJson(this.handleOutboxPending((payload as { limit: number }).limit));
        case "markOutboxDelivered":
          this.handleMarkOutboxDelivered((payload as { rev: string }).rev);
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
          this.handleRecordLfsObject(p.oid, p.size);
          return okJson(null);
        }
        case "deleteLfsObject":
          this.handleDeleteLfsObject((payload as { oid: string }).oid);
          return okJson(null);
        case "exportGitSnapshot":
          return okJson(this.handleExportGitSnapshot());
        default:
          return errJson(PortBridgeError.unsupported(`unknown RepoDO RPC method: ${method}`));
      }
    } catch (err) {
      return errJson(err);
    }
  }

  /** Marks packs as `retiring` and schedules the GC alarm. */
  async retirePacks(packIds: string[], retiringAtSecs: number): Promise<string> {
    try {
      const updated = this.ctx.storage.transactionSync(() => {
        if (!this.loadRepoMeta()) {
          throw PortBridgeError.notFound("repository not found");
        }
        let count = 0;
        for (const packId of packIds) {
          const cursor = this.ctx.storage.sql.exec(
            "UPDATE git_packs SET state = 'retiring', retiring_at = ? WHERE pack_id = ?",
            retiringAtSecs,
            packId,
          );
          count += cursor.rowsWritten;
        }
        return count;
      });
      if (updated > 0) {
        await this.scheduleNextAlarm();
      }
      return okJson(updated);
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
    const hasDescription = Object.prototype.hasOwnProperty.call(patch, "description");
    return this.ctx.storage.transactionSync(() => {
      const current = this.loadRepoMeta();
      if (!current) {
        throw PortBridgeError.notFound("repository not found");
      }
      const next: HostedRepoDto = {
        ...current,
        name: patch.name ?? current.name,
        rkey: patch.rkey ?? current.rkey,
        default_branch: patch.default_branch ?? current.default_branch,
        visibility: patch.visibility ?? current.visibility,
        contribution_policy: patch.contribution_policy ?? current.contribution_policy,
        description: hasDescription ? (patch.description ?? null) : current.description,
      };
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
      const meta = this.loadRepoMeta();
      if (!meta) {
        throw PortBridgeError.notFound("repository not found");
      }
      const now = nowUnixSecs();

      // 1. Atomic Ref CAS verification & mutation
      for (const update of txReq.ref_updates) {
        const rows = this.ctx.storage.sql
          .exec<{ oid: ArrayBuffer }>("SELECT oid FROM git_refs WHERE name = ?", update.name)
          .toArray();
        const currentOid = rows[0] ? fromSqlBlob(rows[0].oid) : null;

        if (update.transition.kind === "create") {
          if (currentOid !== null) {
            throw PortBridgeError.casConflict(
              `ref ${update.name} already exists at ${bytesToHex(currentOid)}`,
            );
          }
          const newOid = hexToBytes(update.transition.new);
          this.ctx.storage.sql.exec(
            "INSERT INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
            update.name,
            toSqlBlob(newOid),
            now,
          );
        } else if (update.transition.kind === "advance") {
          const expectedOld = hexToBytes(update.transition.old);
          if (currentOid === null || !bytesEqual(currentOid, expectedOld)) {
            throw PortBridgeError.casConflict(
              `ref ${update.name} expected ${update.transition.old}, found ${currentOid ? bytesToHex(currentOid) : "none"}`,
            );
          }
          const newOid = hexToBytes(update.transition.new);
          this.ctx.storage.sql.exec(
            "UPDATE git_refs SET oid = ?, updated_at = ? WHERE name = ?",
            toSqlBlob(newOid),
            now,
            update.name,
          );
        } else {
          const expectedOld = hexToBytes(update.transition.old);
          if (currentOid === null || !bytesEqual(currentOid, expectedOld)) {
            throw PortBridgeError.casConflict(
              `ref ${update.name} delete expected ${update.transition.old}, found ${currentOid ? bytesToHex(currentOid) : "none"}`,
            );
          }
          this.ctx.storage.sql.exec("DELETE FROM git_refs WHERE name = ?", update.name);
        }
      }

      // 2. Optional default branch update
      let defaultBranch = meta.default_branch;
      if (txReq.new_default_branch !== null) {
        this.ctx.storage.sql.exec(
          "UPDATE repo_meta SET default_branch = ? WHERE id = 1",
          txReq.new_default_branch,
        );
        defaultBranch = txReq.new_default_branch;
      }

      // 3. Packfile metadata
      if (txReq.pack !== null) {
        const stateStr = txReq.pack.state.status === "retiring" ? "retiring" : "active";
        const retiringAt =
          txReq.pack.state.status === "retiring" ? txReq.pack.state.retiring_at_secs : null;
        const inlineBlob = txReq.pack.inline_bytes_b64
          ? toSqlBlob(base64ToBytes(txReq.pack.inline_bytes_b64))
          : null;
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO git_packs (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          txReq.pack.pack_id,
          txReq.pack.level,
          txReq.pack.byte_size,
          txReq.pack.object_count,
          inlineBlob,
          stateStr,
          retiringAt,
          txReq.pack.created_at_secs,
        );
      }

      // 4. Pack object locations
      for (const loc of txReq.objects) {
        this.ctx.storage.sql.exec(
          "INSERT OR IGNORE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES (?, ?, ?, ?, ?, ?, ?)",
          toSqlBlob(hexToBytes(loc.oid)),
          objectKindToInt(loc.kind),
          loc.pack_id,
          loc.pack_offset,
          loc.compressed_len,
          loc.uncompressed_len,
          loc.delta_base !== null ? toSqlBlob(hexToBytes(loc.delta_base)) : null,
        );
      }

      // 5. Commit-graph rows
      for (const c of txReq.commits) {
        const parentBytes = c.parents.map((p) => hexToBytes(p));
        const totalParentBytes = parentBytes.reduce((sum, p) => sum + p.byteLength, 0);
        const parentsBlob = new Uint8Array(totalParentBytes);
        let off = 0;
        for (const p of parentBytes) {
          parentsBlob.set(p, off);
          off += p.byteLength;
        }
        this.ctx.storage.sql.exec(
          "INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES (?, ?, ?, ?, ?, ?, ?)",
          toSqlBlob(hexToBytes(c.oid)),
          toSqlBlob(hexToBytes(c.tree_oid)),
          parentsBlob,
          c.author_time,
          c.committer_time,
          c.author_line,
          c.summary,
        );
      }

      // 6. ATProto records, commit, and transactional outbox
      this.applyRecordWrites(meta.did, txReq.record_writes);
      let commitHead: CommitHeadDto | null = null;
      if (txReq.at_commit !== null) {
        this.upsertAtCommit(txReq.at_commit);
        commitHead = txReq.at_commit.head;
      }
      if (txReq.outbox !== null) {
        this.insertOutbox(txReq.outbox);
      }

      return {
        refs: this.loadRefSnapshot(defaultBranch),
        commit_head: commitHead,
      };
    });

    const hasPendingPublicOutbox =
      txReq.outbox !== null && txReq.outbox.visibility === "public" && !txReq.outbox.delivered;
    const hasRetiringPack = txReq.pack !== null && txReq.pack.state.status === "retiring";
    if (hasPendingPublicOutbox || hasRetiringPack) {
      await this.scheduleNextAlarm();
    }
    return result;
  }

  private async handleCommitRecords(txReq: RecordCommitTxDto): Promise<RecordCommitResultDto> {
    const result = this.ctx.storage.transactionSync(() => {
      const meta = this.loadRepoMeta();
      if (!meta) {
        throw PortBridgeError.notFound("repository not found");
      }
      this.applyRecordWrites(meta.did, txReq.writes);
      this.upsertAtCommit(txReq.at_commit);
      if (txReq.outbox !== null) {
        this.insertOutbox(txReq.outbox);
      }
      return { head: txReq.at_commit.head };
    });

    if (txReq.outbox !== null && txReq.outbox.visibility === "public" && !txReq.outbox.delivered) {
      await this.scheduleNextAlarm();
    }
    return result;
  }

  private handleListRefs(): RefSnapshotDto {
    const meta = this.loadRepoMeta();
    if (!meta) {
      throw PortBridgeError.notFound("repository not found");
    }
    return this.loadRefSnapshot(meta.default_branch);
  }

  private handleLookupObjects(oids: string[]): (PackLocationDto | null)[] {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    const out: (PackLocationDto | null)[] = [];
    for (const oidHex of oids) {
      const oidBytes = hexToBytes(oidHex);
      const rows = this.ctx.storage.sql
        .exec<{
          kind: number;
          pack_id: string;
          pack_offset: number;
          compressed_len: number;
          uncompressed_len: number;
          delta_base: ArrayBuffer | null;
        }>(
          "SELECT kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects WHERE oid = ?",
          toSqlBlob(oidBytes),
        )
        .toArray();
      const row = rows[0];
      if (!row) {
        out.push(null);
      } else {
        out.push({
          oid: oidHex,
          kind: objectKindFromInt(row.kind),
          pack_id: row.pack_id,
          pack_offset: row.pack_offset,
          compressed_len: row.compressed_len,
          uncompressed_len: row.uncompressed_len,
          delta_base: row.delta_base !== null ? bytesToHex(fromSqlBlob(row.delta_base)) : null,
        });
      }
    }
    return out;
  }

  private handleListPacks(): PackMetaDto[] {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    const rows = this.ctx.storage.sql
      .exec<{
        pack_id: string;
        level: number;
        byte_size: number;
        object_count: number;
        inline_bytes: ArrayBuffer | null;
        state: string;
        retiring_at: number | null;
        created_at: number;
      }>(
        "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at FROM git_packs ORDER BY created_at ASC",
      )
      .toArray();
    return rows.map((r) => {
      const state: PackStateDto =
        r.state === "retiring"
          ? { status: "retiring", retiring_at_secs: r.retiring_at ?? 0 }
          : { status: "active" };
      return {
        pack_id: r.pack_id,
        level: r.level,
        byte_size: r.byte_size,
        object_count: r.object_count,
        inline_bytes_b64: r.inline_bytes !== null ? bytesToBase64(fromSqlBlob(r.inline_bytes)) : null,
        state,
        created_at_secs: r.created_at,
      };
    });
  }

  private handleGetCommit(oidHex: string): CommitRowDto | null {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    return this.getCommitSync(hexToBytes(oidHex));
  }

  private handleQueryCommits(query: CommitGraphQueryDto): CommitGraphPageDto {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    const limit = Math.max(1, Math.floor(query.limit));
    const cursorHex = query.cursor ?? null;

    if (query.tip !== null) {
      const heap = new CommitMaxHeap();
      const visited = new Set<string>();
      let arrival = 0;
      const tipBytes = hexToBytes(query.tip);
      const first = this.getCommitSync(tipBytes);
      if (first !== null) {
        visited.add(first.oid);
        arrival += 1;
        heap.push({
          committerTime: first.committer_time,
          arrival,
          oidHex: first.oid,
          oidBytes: tipBytes,
        });
      }

      let pastCursor = cursorHex === null;
      const collected: CommitRowDto[] = [];
      while (heap.size > 0) {
        const next = heap.pop()!;
        const row = this.getCommitSync(next.oidBytes);
        if (!row) {
          continue;
        }
        for (const pHex of row.parents) {
          if (!visited.has(pHex)) {
            visited.add(pHex);
            const pBytes = hexToBytes(pHex);
            const pRow = this.getCommitSync(pBytes);
            if (pRow) {
              arrival += 1;
              heap.push({
                committerTime: pRow.committer_time,
                arrival,
                oidHex: pRow.oid,
                oidBytes: pBytes,
              });
            }
          }
        }
        if (!pastCursor) {
          if (cursorHex === next.oidHex) {
            pastCursor = true;
          }
          continue;
        }
        collected.push(row);
        if (collected.length > limit) {
          break;
        }
      }

      const hasMore = collected.length > limit;
      if (hasMore) {
        collected.length = limit;
      }
      return {
        commits: collected,
        next_cursor: hasMore ? (collected[collected.length - 1]?.oid ?? null) : null,
      };
    }

    const rows = this.ctx.storage.sql
      .exec<{
        oid: ArrayBuffer;
        tree_oid: ArrayBuffer;
        parents: ArrayBuffer;
        author_time: number;
        committer_time: number;
        author_line: string;
        summary: string;
      }>(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits ORDER BY committer_time DESC, oid ASC",
      )
      .toArray();

    let pastCursor = cursorHex === null;
    const collected: CommitRowDto[] = [];
    for (const raw of rows) {
      const row = this.decodeCommitRow(raw);
      if (!pastCursor) {
        if (cursorHex === row.oid) {
          pastCursor = true;
        }
        continue;
      }
      collected.push(row);
      if (collected.length > limit) {
        break;
      }
    }
    const hasMore = collected.length > limit;
    if (hasMore) {
      collected.length = limit;
    }
    return {
      commits: collected,
      next_cursor: hasMore ? (collected[collected.length - 1]?.oid ?? null) : null,
    };
  }

  private handleGetRecord(collection: string, rkey: string): StoredRecordDto | null {
    const rows = this.ctx.storage.sql
      .exec<{ cid: string; body: ArrayBuffer }>(
        "SELECT cid, body FROM at_records WHERE collection = ? AND rkey = ?",
        collection,
        rkey,
      )
      .toArray();
    const row = rows[0];
    if (!row) {
      return null;
    }
    return {
      collection,
      rkey,
      cid: row.cid,
      body_b64: bytesToBase64(fromSqlBlob(row.body)),
    };
  }

  private handleListRecords(query: ListRecordsQueryDto): StoredRecordDto[] {
    const sql = query.reverse
      ? "SELECT rkey, cid, body FROM at_records WHERE collection = ? AND (? IS NULL OR rkey > ?) ORDER BY rkey ASC LIMIT ?"
      : "SELECT rkey, cid, body FROM at_records WHERE collection = ? AND (? IS NULL OR rkey < ?) ORDER BY rkey DESC LIMIT ?";
    const rows = this.ctx.storage.sql
      .exec<{ rkey: string; cid: string; body: ArrayBuffer }>(
        sql,
        query.collection,
        query.cursor,
        query.cursor,
        Math.max(0, Math.floor(query.limit)),
      )
      .toArray();
    return rows.map((r) => ({
      collection: query.collection,
      rkey: r.rkey,
      cid: r.cid,
      body_b64: bytesToBase64(fromSqlBlob(r.body)),
    }));
  }

  private handleCollections(): string[] {
    const rows = this.ctx.storage.sql
      .exec<{ collection: string }>(
        "SELECT DISTINCT collection FROM at_records ORDER BY collection ASC",
      )
      .toArray();
    return rows.map((r) => r.collection);
  }

  private handleHead(): SignedAtCommitDto | null {
    const raw = this.loadHeadRaw();
    if (!raw) {
      return null;
    }
    return {
      head: raw.head,
      commit_bytes_b64: bytesToBase64(raw.commitBytes),
    };
  }

  private handleExportCar(pathFilter: string | null): string | null {
    const raw = this.loadHeadRaw();
    if (!raw) {
      return null;
    }
    const records: CarRecordInput[] = this.loadAllRecords();
    const carBytes = wasmBuildCar(
      raw.head.cid,
      raw.commitBytes,
      JSON.stringify(records),
      pathFilter ?? undefined,
    );
    return bytesToBase64(carBytes);
  }

  private handleRegisterBlob(blob: StoredBlobMetaDto): void {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO blobs (cid, mime_type, size, rev, created_at) VALUES (?, ?, ?, ?, ?)",
      blob.cid,
      blob.mime_type,
      blob.size,
      blob.rev,
      blob.created_at_secs,
    );
  }

  private handleGetBlobMeta(cid: string): StoredBlobMetaDto | null {
    const rows = this.ctx.storage.sql
      .exec<{ mime_type: string; size: number; rev: string | null; created_at: number }>(
        "SELECT mime_type, size, rev, created_at FROM blobs WHERE cid = ?",
        cid,
      )
      .toArray();
    const row = rows[0];
    if (!row) {
      return null;
    }
    return {
      cid,
      mime_type: row.mime_type,
      size: row.size,
      rev: row.rev,
      created_at_secs: row.created_at,
    };
  }

  private handleListBlobs(
    since: string | null,
    cursor: string | null,
    limit: number,
  ): BlobListPageDto {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    const limitN = Math.max(1, Math.floor(limit));
    const rows = this.ctx.storage.sql
      .exec<{ cid: string }>(
        "SELECT cid FROM blobs WHERE (? IS NULL OR (rev IS NOT NULL AND rev > ?)) AND (? IS NULL OR cid > ?) ORDER BY cid ASC LIMIT ?",
        since,
        since,
        cursor,
        cursor,
        limitN + 1,
      )
      .toArray();
    const cids = rows.map((r) => r.cid);
    const hasMore = cids.length > limitN;
    if (hasMore) {
      cids.length = limitN;
    }
    return {
      cids,
      next_cursor: hasMore ? (cids[cids.length - 1] ?? null) : null,
    };
  }

  private handleAdmitJti(issuer: string, jti: string, expiresMicros: number): boolean {
    return this.ctx.storage.transactionSync(() => {
      if (!this.loadRepoMeta()) {
        throw PortBridgeError.notFound("repository not found");
      }
      const now = nowUnixMicros();
      this.ctx.storage.sql.exec("DELETE FROM jti_seen WHERE expires_micros <= ?", now);
      const existing = this.ctx.storage.sql
        .exec<{ one: number }>(
          "SELECT 1 AS one FROM jti_seen WHERE issuer = ? AND jti = ?",
          issuer,
          jti,
        )
        .toArray();
      if (existing.length > 0) {
        return false;
      }
      this.ctx.storage.sql.exec(
        "INSERT INTO jti_seen (issuer, jti, expires_micros) VALUES (?, ?, ?)",
        issuer,
        jti,
        expiresMicros,
      );
      return true;
    });
  }

  private handleSocialStanding(actor: string): SocialStandingDto {
    const meta = this.loadRepoMeta();
    if (!meta) {
      throw PortBridgeError.notFound("repository not found");
    }
    let role: RepoRoleStr = "stranger";
    if (meta.owner === actor) {
      role = "owner";
    } else {
      const collab = this.ctx.storage.sql
        .exec<{ one: number }>(
          "SELECT 1 AS one FROM at_records WHERE collection = 'org.tangled.graph.collaborator' AND rkey = ?",
          actor,
        )
        .toArray();
      if (collab.length > 0) {
        role = "collaborator";
      }
    }
    return {
      role,
      blocked: false,
      contribution_policy: meta.contribution_policy,
    };
  }

  private handleGetSocialEntry(collection: string, rkey: string): SocialIndexEntryDto | null {
    const rows = this.ctx.storage.sql
      .exec<{ author: string; parent: string | null; erased: number }>(
        "SELECT author, parent, erased FROM social_index WHERE collection = ? AND rkey = ?",
        collection,
        rkey,
      )
      .toArray();
    const row = rows[0];
    if (!row) {
      return null;
    }
    return {
      collection,
      rkey,
      author: row.author,
      parent: row.parent,
      erased: row.erased !== 0,
    };
  }

  private handleListSocialEntries(collection: string): SocialIndexEntryDto[] {
    const rows = this.ctx.storage.sql
      .exec<{ rkey: string; author: string; parent: string | null; erased: number }>(
        "SELECT rkey, author, parent, erased FROM social_index WHERE collection = ? ORDER BY rkey ASC",
        collection,
      )
      .toArray();
    return rows.map((r) => ({
      collection,
      rkey: r.rkey,
      author: r.author,
      parent: r.parent,
      erased: r.erased !== 0,
    }));
  }

  private handleListPrivateOps(since: string | null, limit: number): PrivateOpsPageDto {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    const limitN = Math.max(1, Math.floor(limit));
    const rows = this.ctx.storage.sql
      .exec<{ rev: string; frame: ArrayBuffer; created_at: number }>(
        "SELECT rev, frame, created_at FROM outbox WHERE visibility = 'private' AND (? IS NULL OR rev > ?) ORDER BY rev ASC LIMIT ?",
        since,
        since,
        limitN + 1,
      )
      .toArray();
    const ops: PrivateOpDto[] = rows.map((r) => ({
      rev: r.rev,
      frame_b64: bytesToBase64(fromSqlBlob(r.frame)),
      created_at_secs: r.created_at,
    }));
    const hasMore = ops.length > limitN;
    if (hasMore) {
      ops.length = limitN;
    }
    return {
      ops,
      next_cursor: hasMore ? (ops[ops.length - 1]?.rev ?? null) : null,
    };
  }

  private async handleScheduleCompaction(delaySecs: number): Promise<void> {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    const at = nowUnixSecs() + Math.max(0, Math.floor(delaySecs));
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, ?)",
      at,
    );
    await this.scheduleNextAlarm();
  }

  private handleOutboxPending(limit: number): OutboxEntryDto[] {
    const meta = this.loadRepoMeta();
    if (!meta) {
      return [];
    }
    // Strictly public-only filter: private ops must never leak into outboxPending.
    const rows = this.ctx.storage.sql
      .exec<{
        rev: string;
        visibility: string;
        frame: ArrayBuffer;
        delivered: number;
        attempts: number;
        next_retry_at: number;
      }>(
        "SELECT rev, visibility, frame, delivered, attempts, next_retry_at FROM outbox WHERE delivered = 0 AND visibility = 'public' ORDER BY rev ASC LIMIT ?",
        Math.max(0, Math.floor(limit)),
      )
      .toArray();
    return rows.map((r) => ({
      repo_did: meta.did,
      rev: r.rev,
      visibility: "public" as const,
      frame_b64: bytesToBase64(fromSqlBlob(r.frame)),
      delivered: r.delivered !== 0,
      attempts: r.attempts,
      next_retry_at_secs: r.next_retry_at,
    }));
  }

  private handleMarkOutboxDelivered(rev: string): void {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    this.ctx.storage.sql.exec("UPDATE outbox SET delivered = 1 WHERE rev = ?", rev);
  }

  // -------------------------------------------------------------------------
  // Milestone 3 RepoMetaStore RPC methods
  // -------------------------------------------------------------------------

  private handleUpsertLease(lease: SpaceLeaseDto): SpaceLeaseDto {
    return this.ctx.storage.transactionSync(() => {
      if (!this.loadRepoMeta()) {
        throw PortBridgeError.notFound("repository not found");
      }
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
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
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
      if (!this.loadRepoMeta()) {
        throw PortBridgeError.notFound("repository not found");
      }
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
    const meta = this.loadRepoMeta();
    if (!meta) {
      throw PortBridgeError.notFound("repository not found");
    }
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
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO import_state (id, source_url, status, message, updated_at) VALUES (1, ?, ?, ?, ?)",
      state.source_url,
      state.status,
      state.message ?? null,
      state.updated_at,
    );
  }

  private handleGetHandover(): HandoverRecordDto | null {
    const meta = this.loadRepoMeta();
    if (!meta) {
      throw PortBridgeError.notFound("repository not found");
    }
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
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO handover_state (id, target_knot, target_url, phase, token_hash, updated_at) VALUES (1, ?, ?, ?, ?, ?)",
      record.target_knot,
      record.target_url,
      record.phase,
      record.token_hash,
      record.updated_at,
    );
  }

  private async handleApplyCompaction(swapTx: CompactionSwapTxDto): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      if (!this.loadRepoMeta()) {
        throw PortBridgeError.notFound("repository not found");
      }

      // 1. Insert the new consolidated L1 pack metadata row.
      const pack = swapTx.new_pack;
      const stateStr = pack.state.status === "retiring" ? "retiring" : "active";
      const packRetiringAt =
        pack.state.status === "retiring" ? pack.state.retiring_at_secs : null;
      const inlineBlob = pack.inline_bytes_b64
        ? toSqlBlob(base64ToBytes(pack.inline_bytes_b64))
        : null;
      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO git_packs (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        pack.pack_id,
        pack.level,
        pack.byte_size,
        pack.object_count,
        inlineBlob,
        stateStr,
        packRetiringAt,
        pack.created_at_secs,
      );

      // 2. Re-point every surviving reachable object to the new L1 pack.
      for (const loc of swapTx.new_objects) {
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES (?, ?, ?, ?, ?, ?, ?)",
          toSqlBlob(hexToBytes(loc.oid)),
          objectKindToInt(loc.kind),
          loc.pack_id,
          loc.pack_offset,
          loc.compressed_len,
          loc.uncompressed_len,
          loc.delta_base !== null ? toSqlBlob(hexToBytes(loc.delta_base)) : null,
        );
      }

      // 3. Prune unreachable object rows still pointing to retired packs, and
      //    mark superseded packs `retiring` with grace timestamp.
      for (const retireId of swapTx.retire_pack_ids) {
        if (retireId === pack.pack_id) {
          continue;
        }
        this.ctx.storage.sql.exec("DELETE FROM git_objects WHERE pack_id = ?", retireId);
        this.ctx.storage.sql.exec(
          "UPDATE git_packs SET state = 'retiring', retiring_at = ? WHERE pack_id = ?",
          swapTx.retiring_at,
          retireId,
        );
      }

      // 4. Prune unreachable commit-graph rows and clear pending schedule.
      this.ctx.storage.sql.exec(
        "DELETE FROM git_commits WHERE NOT EXISTS (SELECT 1 FROM git_objects WHERE git_objects.oid = git_commits.oid)",
      );
      this.ctx.storage.sql.exec("DELETE FROM compaction_schedule WHERE id = 1");
    });

    if (swapTx.retire_pack_ids.length > 0 || swapTx.new_pack.state.status === "retiring") {
      await this.scheduleNextAlarm();
    }
  }

  private handleStorageUsage(): StorageUsageDto {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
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

  private handleRecordLfsObject(oid: string, size: number): void {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO lfs_objects (oid, size, created_at) VALUES (?, ?, ?)",
      oid,
      Math.max(0, Math.floor(size)),
      nowUnixSecs(),
    );
  }

  private handleDeleteLfsObject(oid: string): void {
    if (!this.loadRepoMeta()) {
      throw PortBridgeError.notFound("repository not found");
    }
    this.ctx.storage.sql.exec("DELETE FROM lfs_objects WHERE oid = ?", oid);
  }

  private handleExportGitSnapshot(): RepoGitSnapshotDto {
    return this.ctx.storage.transactionSync(() => {
      const meta = this.loadRepoMeta();
      if (!meta) {
        throw PortBridgeError.notFound("repository not found");
      }

      const refSnapshot = this.loadRefSnapshot(meta.default_branch);

      const packRows = this.ctx.storage.sql
        .exec<{
          pack_id: string;
          level: number;
          byte_size: number;
          object_count: number;
          inline_bytes: ArrayBuffer | null;
          state: string;
          retiring_at: number | null;
          created_at: number;
        }>(
          "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at FROM git_packs ORDER BY created_at ASC",
        )
        .toArray();
      const packs: SnapshotPackMetaDto[] = packRows.map((r) => {
        let state: SnapshotPackStateDto;
        if (r.state === "active") {
          state = "Active";
        } else if (r.state === "retiring") {
          state = { Retiring: { retiring_at_secs: r.retiring_at ?? 0 } };
        } else {
          throw PortBridgeError.corrupt(`bad pack state ${r.state}`);
        }
        const entry: SnapshotPackMetaDto = {
          pack_id: r.pack_id,
          level: r.level,
          byte_size: r.byte_size,
          object_count: r.object_count,
          state,
          created_at_secs: r.created_at,
        };
        if (r.inline_bytes !== null) {
          entry.inline_bytes = bytesToBase64(fromSqlBlob(r.inline_bytes));
        }
        return entry;
      });

      const objectRows = this.ctx.storage.sql
        .exec<{
          oid: ArrayBuffer;
          kind: number;
          pack_id: string;
          pack_offset: number;
          compressed_len: number;
          uncompressed_len: number;
          delta_base: ArrayBuffer | null;
        }>(
          "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects ORDER BY pack_id ASC, pack_offset ASC",
        )
        .toArray();
      const objects: PackLocationDto[] = objectRows.map((r) => ({
        oid: bytesToHex(fromSqlBlob(r.oid)),
        kind: objectKindFromInt(r.kind),
        pack_id: r.pack_id,
        pack_offset: r.pack_offset,
        compressed_len: r.compressed_len,
        uncompressed_len: r.uncompressed_len,
        delta_base: r.delta_base !== null ? bytesToHex(fromSqlBlob(r.delta_base)) : null,
      }));

      const commitRows = this.ctx.storage.sql
        .exec<{
          oid: ArrayBuffer;
          tree_oid: ArrayBuffer;
          parents: ArrayBuffer;
          author_time: number;
          committer_time: number;
          author_line: string;
          summary: string;
        }>(
          "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits ORDER BY committer_time DESC, oid ASC",
        )
        .toArray();
      const commits: CommitRowDto[] = commitRows.map((r) => this.decodeCommitRow(r));

      return {
        object_format: meta.object_format,
        default_branch: meta.default_branch,
        refs: refSnapshot.refs,
        packs,
        objects,
        commits,
      };
    });
  }

  override async alarm(): Promise<void> {
    const meta = this.loadRepoMeta();
    if (!meta) {
      return;
    }
    const now = nowUnixSecs();

    // 1. Retry undelivered PUBLIC outbox frames to FIREHOSE_DO with exponential backoff.
    const pendingOutbox = this.ctx.storage.sql
      .exec<{ rev: string; frame: ArrayBuffer; attempts: number }>(
        "SELECT rev, frame, attempts FROM outbox WHERE delivered = 0 AND visibility = 'public' AND next_retry_at <= ? ORDER BY rev ASC LIMIT ?",
        now,
        OUTBOX_ALARM_BATCH,
      )
      .toArray();

    if (pendingOutbox.length > 0) {
      const firehose = this.env.FIREHOSE_DO.getByName("global");
      for (const entry of pendingOutbox) {
        try {
          const respRaw = await firehose.firehoseRpc(
            "deliverPublicFrame",
            JSON.stringify({
              repo_did: meta.did,
              rev: entry.rev,
              frame_b64: bytesToBase64(fromSqlBlob(entry.frame)),
            }),
          );
          const parsed = JSON.parse(respRaw) as RpcEnvelope<number>;
          if ("err" in parsed) {
            throw new Error(
              "message" in parsed.err ? parsed.err.message : parsed.err.code,
            );
          }
          this.ctx.storage.sql.exec("UPDATE outbox SET delivered = 1 WHERE rev = ?", entry.rev);
        } catch (err) {
          const nextAttempts = entry.attempts + 1;
          const backoffSecs = Math.min(MAX_OUTBOX_BACKOFF_SECS, 1 << Math.min(nextAttempts, 12));
          const nextRetryAt = now + backoffSecs;
          this.ctx.storage.sql.exec(
            "UPDATE outbox SET attempts = ?, next_retry_at = ? WHERE rev = ?",
            nextAttempts,
            nextRetryAt,
            entry.rev,
          );
          console.error(
            JSON.stringify({
              event: "repo_do_outbox_retry_failed",
              repo: meta.did,
              rev: entry.rev,
              attempts: nextAttempts,
              next_retry_at: nextRetryAt,
              error: err instanceof Error ? err.message : String(err),
            }),
          );
        }
      }
    }

    // 2. Run due LSM packfile compaction via WASM (or offload.ts when configured)
    //    BEFORE clearing the due schedule row, while preserving non-looping discipline.
    const dueCompaction = this.ctx.storage.sql
      .exec<{ scheduled_at: number }>(
        "SELECT scheduled_at FROM compaction_schedule WHERE id = 1 AND scheduled_at <= ?",
        now,
      )
      .toArray()[0];

    if (dueCompaction) {
      const activePackCount =
        this.ctx.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM git_packs WHERE state = 'active'")
          .toArray()[0]?.cnt ?? 0;
      const signingKeyHex = this.env.KNOT_SIGNING_KEY_HEX?.trim();

      if (activePackCount > 0 && signingKeyHex) {
        try {
          const configJson = JSON.stringify(buildKnotConfig(this.env));
          const bridge = createHostBridge(this.env, {
            localRepo: {
              repoDid: meta.did,
              rpc: (method, payloadJson) => this.rpc(method, payloadJson),
            },
          });
          const summary = await wasmRunRepoCompaction(meta.did, configJson, signingKeyHex, bridge);
          console.log(
            JSON.stringify({
              event: "repo_do_compaction_completed",
              repo: meta.did,
              new_pack_id: summary.new_pack_id ?? null,
              packs_merged: summary.packs_merged,
              packs_retired: summary.packs_retired,
              objects_kept: summary.objects_kept,
              objects_pruned: summary.objects_pruned,
              bytes_written: summary.bytes_written,
              bytes_reclaimed: summary.bytes_reclaimed,
            }),
          );
        } catch (err) {
          console.error(
            JSON.stringify({
              event: "repo_do_compaction_failed",
              repo: meta.did,
              error: err instanceof Error ? err.message : String(err),
            }),
          );
        }
      }

      // Always clear due schedule rows so alarm() never loops on past schedules.
      this.ctx.storage.sql.exec("DELETE FROM compaction_schedule WHERE scheduled_at <= ?", now);
    }

    // 3. Delete retired packs past `retiring_at <= now` from R2 and SQLite.
    const retiredPacks = this.ctx.storage.sql
      .exec<{ pack_id: string; inline_bytes: ArrayBuffer | null }>(
        "SELECT pack_id, inline_bytes FROM git_packs WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ? ORDER BY retiring_at ASC LIMIT ?",
        now,
        RETIRED_PACK_ALARM_BATCH,
      )
      .toArray();

    if (retiredPacks.length > 0) {
      const remoteKeys = retiredPacks
        .filter((p) => p.inline_bytes === null)
        .map((p) => packObjectKey(meta.did, p.pack_id));

      try {
        if (remoteKeys.length > 0) {
          await this.env.OBJECTS.delete(remoteKeys);
        }
        this.ctx.storage.transactionSync(() => {
          for (const pack of retiredPacks) {
            this.ctx.storage.sql.exec("DELETE FROM git_packs WHERE pack_id = ?", pack.pack_id);
            this.ctx.storage.sql.exec("DELETE FROM git_objects WHERE pack_id = ?", pack.pack_id);
          }
        });
      } catch (err) {
        const retryAt = now + RETIRED_PACK_RETRY_BACKOFF_SECS;
        this.ctx.storage.transactionSync(() => {
          for (const pack of retiredPacks) {
            this.ctx.storage.sql.exec(
              "UPDATE git_packs SET retiring_at = ? WHERE pack_id = ? AND state = 'retiring'",
              retryAt,
              pack.pack_id,
            );
          }
        });
        console.error(
          JSON.stringify({
            event: "repo_do_pack_gc_failed",
            repo: meta.did,
            pack_count: retiredPacks.length,
            retry_at: retryAt,
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      }
    }

    // 4. Reschedule next alarm if pending outbox retries, future pack retirements,
    //    or future compactions remain (and guarantee getAlarm() === null when idle).
    await this.scheduleNextAlarm();
  }
}
