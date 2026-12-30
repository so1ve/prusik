import { base64ToBytes, bytesToBase64, fromSqlBlob, toSqlBlob } from "../../lib/encoding.js";
import { PortBridgeError } from "../../lib/errors.js";
import { build_car } from "../../runtime/wasm.js";
import type { ContributionPolicyStr, HostedRepoDto, VisibilityStr } from "../../types.js";
import { nowUnixSecs, paginateLimitPlusOne } from "../util.js";

const EXPORT_FRAME_WINDOW = 5_000;

type RepoRoleStr = "owner" | "collaborator" | "member" | "stranger";

export interface CommitHeadDto {
  cid: string;
  rev: string;
  data_cid: string;
}

export interface SignedAtCommitDto {
  head: CommitHeadDto;
  commit_bytes_b64: string;
}

export interface OutboxEntryDto {
  repo_did: string;
  rev: string;
  visibility: VisibilityStr;
  frame_b64: string;
  delivered: boolean;
  attempts: number;
  next_retry_at_secs: number;
}

type SwapConditionDto =
  | { kind: "any" }
  | { kind: "must_not_exist" }
  | { kind: "matches"; cid: string };

type RecordWriteKindDto =
  | { kind: "put"; cid: string; body_b64: string }
  | { kind: "delete" };

interface SocialRecordMetaDto {
  author: string;
  parent: string | null;
  erased: boolean;
}

export interface RecordVersionWriteDto {
  change_id: string;
  editor: string;
  created_at: string;
}

export interface RecordWriteDto {
  collection: string;
  rkey: string;
  swap: SwapConditionDto;
  write: RecordWriteKindDto;
  social: SocialRecordMetaDto | null;
  version?: RecordVersionWriteDto | null;
}

export interface RecordVersionEntryDto {
  cid?: string | null;
  change_id: string;
  editor: string;
  created_at: string;
}

export interface ListRecordVersionsQueryDto {
  collection: string;
  rkey: string;
  limit: number;
  offset: number;
  newest_first: boolean;
}

export interface RecordVersionsPageDto {
  total: number;
  versions: RecordVersionEntryDto[];
}

export interface HistoricalRecordBlockDto {
  cid: string;
  body_b64: string;
}

export interface StoredRecordDto {
  collection: string;
  rkey: string;
  cid: string;
  body_b64: string;
}

export interface RecordCidEntryDto {
  collection: string;
  rkey: string;
  cid: string;
}

export interface ListRecordsQueryDto {
  collection: string;
  limit: number;
  cursor: string | null;
  reverse: boolean;
}

export interface StoredBlobMetaDto {
  cid: string;
  mime_type: string;
  size: number;
  rev: string | null;
  created_at_secs: number;
}

export interface BlobListPageDto {
  cids: string[];
  next_cursor: string | null;
}

export interface SocialIndexEntryDto {
  collection: string;
  rkey: string;
  author: string;
  parent: string | null;
  erased: boolean;
}

export interface SocialStandingDto {
  role: RepoRoleStr;
  blocked: boolean;
  contribution_policy: ContributionPolicyStr;
}

interface PrivateOpDto {
  rev: string;
  frame_b64: string;
  created_at_secs: number;
}

export interface PrivateOpsPageDto {
  ops: PrivateOpDto[];
  next_cursor: string | null;
}

function loadHeadRaw(sql: SqlStorage): { head: CommitHeadDto; commitBytes: Uint8Array } | null {
  const row = sql
    .exec<{ cid: string; rev: string; data_cid: string; body: ArrayBuffer }>(
      "SELECT cid, rev, data_cid, body FROM at_commit WHERE id = 1",
    )
    .toArray()[0];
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

export function loadAllRecords(sql: SqlStorage): StoredRecordDto[] {
  const rows = sql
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

export function listRecordCids(sql: SqlStorage): RecordCidEntryDto[] {
  const rows = sql
    .exec<{ collection: string; rkey: string; cid: string }>(
      "SELECT collection, rkey, cid FROM at_records ORDER BY collection ASC, rkey ASC",
    )
    .toArray();
  return rows.map((r) => ({
    collection: r.collection,
    rkey: r.rkey,
    cid: r.cid,
  }));
}

export function applyRecordWrites(
  sql: SqlStorage,
  repoDid: string,
  writes: readonly RecordWriteDto[],
): void {
  for (const write of writes) {
    const existingRows = sql
      .exec<{ cid: string }>(
        "SELECT cid FROM at_records WHERE collection = ? AND rkey = ?",
        write.collection,
        write.rkey,
      )
      .toArray();
    const currentCid = existingRows[0]?.cid ?? null;
    const uri = `at://${repoDid}/${write.collection}/${write.rkey}`;

    switch (write.swap.kind) {
      case "any":
        break;
      case "must_not_exist":
        if (currentCid !== null) {
          throw PortBridgeError.invalidSwap(uri, currentCid, "record already exists");
        }
        break;
      case "matches":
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
        break;
      default: {
        const unknownSwap: never = write.swap;
        throw PortBridgeError.invalidInput(
          `unknown SwapCondition kind: ${JSON.stringify(unknownSwap)}`,
        );
      }
    }

    let versionCid: string | null = null;
    let versionBody: ReturnType<typeof toSqlBlob> | null = null;
    switch (write.write.kind) {
      case "put": {
        const body = base64ToBytes(write.write.body_b64);
        const blob = toSqlBlob(body);
        sql.exec(
          "INSERT OR REPLACE INTO at_records (collection, rkey, cid, body) VALUES (?, ?, ?, ?)",
          write.collection,
          write.rkey,
          write.write.cid,
          blob,
        );
        versionCid = write.write.cid;
        versionBody = blob;
        break;
      }
      case "delete":
        sql.exec(
          "DELETE FROM at_records WHERE collection = ? AND rkey = ?",
          write.collection,
          write.rkey,
        );
        break;
      default: {
        const unknownWrite: never = write.write;
        throw PortBridgeError.invalidInput(
          `unknown RecordWriteKind kind: ${JSON.stringify(unknownWrite)}`,
        );
      }
    }

    if (write.social !== null) {
      sql.exec(
        "INSERT OR REPLACE INTO social_index (collection, rkey, author, parent, erased) VALUES (?, ?, ?, ?, ?)",
        write.collection,
        write.rkey,
        write.social.author,
        write.social.parent,
        write.social.erased ? 1 : 0,
      );
    }

    if (write.version != null) {
      sql.exec(
        "INSERT INTO record_versions (collection, rkey, cid, change_id, editor, created_at, body) VALUES (?, ?, ?, ?, ?, ?, ?)",
        write.collection,
        write.rkey,
        versionCid,
        write.version.change_id,
        write.version.editor,
        write.version.created_at,
        versionBody,
      );
    }
  }
}

export function upsertAtCommit(sql: SqlStorage, commit: SignedAtCommitDto): void {
  const body = base64ToBytes(commit.commit_bytes_b64);
  sql.exec(
    "INSERT OR REPLACE INTO at_commit (id, cid, rev, data_cid, body) VALUES (1, ?, ?, ?, ?)",
    commit.head.cid,
    commit.head.rev,
    commit.head.data_cid,
    toSqlBlob(body),
  );
}

function prunePrivateOutbox(sql: SqlStorage): void {
  sql.exec(
    `DELETE FROM outbox
     WHERE visibility = 'private'
       AND rev NOT IN (
         SELECT rev FROM outbox
         WHERE visibility = 'private'
         ORDER BY rev DESC
         LIMIT ?
       )`,
    EXPORT_FRAME_WINDOW,
  );
}

export function insertOutbox(sql: SqlStorage, entry: OutboxEntryDto): void {
  const frame = base64ToBytes(entry.frame_b64);
  sql.exec(
    "INSERT OR IGNORE INTO outbox (rev, visibility, frame, delivered, attempts, next_retry_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    entry.rev,
    entry.visibility,
    toSqlBlob(frame),
    entry.delivered ? 1 : 0,
    entry.attempts,
    entry.next_retry_at_secs,
    nowUnixSecs(),
  );
  if (entry.visibility === "private") {
    prunePrivateOutbox(sql);
  }
}

export function getRecord(
  sql: SqlStorage,
  collection: string,
  rkey: string,
): StoredRecordDto | null {
  const row = sql
    .exec<{ cid: string; body: ArrayBuffer }>(
      "SELECT cid, body FROM at_records WHERE collection = ? AND rkey = ?",
      collection,
      rkey,
    )
    .toArray()[0];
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

export function listRecords(sql: SqlStorage, query: ListRecordsQueryDto): StoredRecordDto[] {
  const stmt = query.reverse
    ? "SELECT rkey, cid, body FROM at_records WHERE collection = ? AND (? IS NULL OR rkey > ?) ORDER BY rkey ASC LIMIT ?"
    : "SELECT rkey, cid, body FROM at_records WHERE collection = ? AND (? IS NULL OR rkey < ?) ORDER BY rkey DESC LIMIT ?";
  const rows = sql
    .exec<{ rkey: string; cid: string; body: ArrayBuffer }>(
      stmt,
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

export function listRecordVersions(
  sql: SqlStorage,
  query: ListRecordVersionsQueryDto,
): RecordVersionsPageDto {
  const countRow = sql
    .exec<{ total: number }>(
      "SELECT COUNT(*) AS total FROM record_versions WHERE collection = ? AND rkey = ?",
      query.collection,
      query.rkey,
    )
    .toArray()[0];
  const total = Math.max(0, Math.floor(countRow?.total ?? 0));
  const limit = Math.max(0, Math.floor(query.limit));
  const offset = Math.max(0, Math.floor(query.offset));
  if (total === 0 || offset >= total || limit === 0) {
    return { total, versions: [] };
  }

  const stmt = query.newest_first
    ? "SELECT cid, change_id, editor, created_at FROM record_versions WHERE collection = ? AND rkey = ? ORDER BY id DESC LIMIT ? OFFSET ?"
    : "SELECT cid, change_id, editor, created_at FROM record_versions WHERE collection = ? AND rkey = ? ORDER BY id ASC LIMIT ? OFFSET ?";
  const rows = sql
    .exec<{ cid: string | null; change_id: string; editor: string; created_at: string }>(
      stmt,
      query.collection,
      query.rkey,
      limit,
      offset,
    )
    .toArray();
  return {
    total,
    versions: rows.map((r) => ({
      ...(r.cid !== null ? { cid: r.cid } : {}),
      change_id: r.change_id,
      editor: r.editor,
      created_at: r.created_at,
    })),
  };
}

const HISTORICAL_CID_CHUNK = 64;

export function historicalRecordBlocks(
  sql: SqlStorage,
  cids: readonly string[],
): HistoricalRecordBlockDto[] {
  if (cids.length === 0) {
    return [];
  }
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const cid of cids) {
    if (!seen.has(cid)) {
      seen.add(cid);
      unique.push(cid);
    }
  }
  const out = new Map<string, HistoricalRecordBlockDto>();
  for (let i = 0; i < unique.length; i += HISTORICAL_CID_CHUNK) {
    const chunk = unique.slice(i, i + HISTORICAL_CID_CHUNK);
    const placeholders = chunk.map(() => "?").join(", ");
    const rows = sql
      .exec<{ cid: string; body: ArrayBuffer }>(
        `SELECT cid, body FROM record_versions WHERE cid IN (${placeholders}) AND body IS NOT NULL`,
        ...chunk,
      )
      .toArray();
    for (const row of rows) {
      if (!out.has(row.cid)) {
        out.set(row.cid, {
          cid: row.cid,
          body_b64: bytesToBase64(fromSqlBlob(row.body)),
        });
      }
    }
  }
  return Array.from(out.values());
}

export function listCollections(sql: SqlStorage): string[] {
  return sql
    .exec<{ collection: string }>(
      "SELECT DISTINCT collection FROM at_records ORDER BY collection ASC",
    )
    .toArray()
    .map((r) => r.collection);
}

export function getHead(sql: SqlStorage): SignedAtCommitDto | null {
  const raw = loadHeadRaw(sql);
  if (!raw) {
    return null;
  }
  return {
    head: raw.head,
    commit_bytes_b64: bytesToBase64(raw.commitBytes),
  };
}

export function exportCar(sql: SqlStorage, pathFilter: string | null): string | null {
  const raw = loadHeadRaw(sql);
  if (!raw) {
    return null;
  }
  const carBytes = build_car(
    raw.head.cid,
    raw.commitBytes,
    JSON.stringify(loadAllRecords(sql)),
    pathFilter,
  );
  return bytesToBase64(carBytes);
}

export function registerBlob(sql: SqlStorage, blob: StoredBlobMetaDto): void {
  sql.exec(
    "INSERT OR REPLACE INTO blobs (cid, mime_type, size, rev, created_at) VALUES (?, ?, ?, ?, ?)",
    blob.cid,
    blob.mime_type,
    blob.size,
    blob.rev,
    blob.created_at_secs,
  );
}

export function getBlobMeta(sql: SqlStorage, cid: string): StoredBlobMetaDto | null {
  const row = sql
    .exec<{ mime_type: string; size: number; rev: string | null; created_at: number }>(
      "SELECT mime_type, size, rev, created_at FROM blobs WHERE cid = ?",
      cid,
    )
    .toArray()[0];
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

export function listBlobs(
  sql: SqlStorage,
  since: string | null,
  cursor: string | null,
  limit: number,
): BlobListPageDto {
  const limitN = Math.max(1, Math.floor(limit));
  const rows = sql
    .exec<{ cid: string }>(
      "SELECT cid FROM blobs WHERE (? IS NULL OR (rev IS NOT NULL AND rev > ?)) AND (? IS NULL OR cid > ?) ORDER BY cid ASC LIMIT ?",
      since,
      since,
      cursor,
      cursor,
      limitN + 1,
    )
    .toArray();
  const page = paginateLimitPlusOne(
    rows.map((r) => r.cid),
    limitN,
    (cid) => cid,
  );
  return { cids: page.items, next_cursor: page.nextCursor };
}

export function getSocialStanding(
  sql: SqlStorage,
  meta: HostedRepoDto,
  actor: string,
): SocialStandingDto {
  let role: RepoRoleStr = "stranger";
  if (meta.owner === actor) {
    role = "owner";
  } else {
    const collab = sql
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

export function getSocialEntry(
  sql: SqlStorage,
  collection: string,
  rkey: string,
): SocialIndexEntryDto | null {
  const row = sql
    .exec<{ author: string; parent: string | null; erased: number }>(
      "SELECT author, parent, erased FROM social_index WHERE collection = ? AND rkey = ?",
      collection,
      rkey,
    )
    .toArray()[0];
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

export function listSocialEntries(sql: SqlStorage, collection: string): SocialIndexEntryDto[] {
  const rows = sql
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

export function listPrivateOps(
  sql: SqlStorage,
  since: string | null,
  limit: number,
): PrivateOpsPageDto {
  const limitN = Math.max(1, Math.floor(limit));
  const rows = sql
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
  const page = paginateLimitPlusOne(ops, limitN, (op) => op.rev);
  return { ops: page.items, next_cursor: page.nextCursor };
}

export function outboxPending(sql: SqlStorage, repoDid: string, limit: number): OutboxEntryDto[] {
  // Strictly public-only filter: private ops must never leak into outboxPending.
  const rows = sql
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
    repo_did: repoDid,
    rev: r.rev,
    visibility: "public" as const,
    frame_b64: bytesToBase64(fromSqlBlob(r.frame)),
    delivered: r.delivered !== 0,
    attempts: r.attempts,
    next_retry_at_secs: r.next_retry_at,
  }));
}

export function markOutboxDelivered(sql: SqlStorage, rev: string): void {
  sql.exec("DELETE FROM outbox WHERE rev = ? AND visibility = 'public'", rev);
  prunePrivateOutbox(sql);
}
