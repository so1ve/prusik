import { bytesEqual, concatChunks, toSqlBlob } from "../../lib/encoding.js";
import { PortBridgeError } from "../../lib/errors.js";
import type { HostedRepoDto, ObjectFormatStr } from "../../types.js";
import { nowUnixSecs, paginateLimitPlusOne } from "../util.js";

// Cloudflare DO SQLite caps bound parameters at 100 per `sql.exec`:
// - 7-column inserts (`git_objects`, `git_commits`, `_staged_git_objects`): 14 × 7 = 98 <= 100.
// - 8-column inserts (`_staged_git_commits`): 12 × 8 = 96 <= 100.
const SQL_BATCH_ROWS = 14;
const ROW_PLACEHOLDERS = "(?, ?, ?, ?, ?, ?, ?)";
const STAGED_COMMIT_SQL_BATCH_ROWS = 12;
const STAGED_COMMIT_ROW_PLACEHOLDERS = "(?, ?, ?, ?, ?, ?, ?, ?)";
const STAGED_OBJECT_FLUSH_BATCH = 2_000;
const STAGED_COMMIT_FLUSH_BATCH = 1_000;
const SNAPSHOT_PAGE_SIZE = 2_000;
const SNAPSHOT_TEXT_FLUSH_CHARS = 64 * 1024;
const DEFAULT_R2_MULTIPART_PART_BYTES = 5 * 1024 * 1024;
const TEXT_ENCODER = new TextEncoder();
const OID_HEX_RE = /^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/;

type ObjectKindStr = "commit" | "tree" | "blob" | "tag";

type PackStateDto = "Active" | { Retiring: { retiring_at_secs: number } };

export interface PackMetaDto {
  pack_id: string;
  level: number;
  byte_size: number;
  object_count: number;
  inline_bytes?: string | null;
  state: PackStateDto;
  created_at_secs: number;
}

export interface PackLocationDto {
  oid: string;
  kind: ObjectKindStr;
  pack_id: string;
  pack_offset: number;
  compressed_len: number;
  uncompressed_len: number;
  delta_base: string | null;
}

export interface CommitRowDto {
  oid: string;
  tree_oid: string;
  parents: string[];
  author_time: number;
  committer_time: number;
  author_line: string;
  summary: string;
}

export interface CommitGraphQueryDto {
  tip: string | null;
  cursor: string | null;
  limit: number;
}

export interface CommitGraphPageDto {
  commits: CommitRowDto[];
  next_cursor: string | null;
}

export interface RefSnapshotDto {
  default_branch: string;
  refs: Record<string, string>;
}

type RefTransitionDto =
  | { kind: "create"; new: string }
  | { kind: "advance"; old: string; new: string }
  | { kind: "delete"; old: string };

export interface RefUpdateDto {
  name: string;
  transition: RefTransitionDto;
}

export interface RepoGitSnapshotDto {
  object_format: ObjectFormatStr;
  default_branch?: string | null;
  refs: Record<string, string>;
  packs: PackMetaDto[];
  objects: PackLocationDto[];
  commits: CommitRowDto[];
}

export interface CompactionSwapTxDto {
  new_pack: PackMetaDto;
  new_objects: PackLocationDto[];
  retire_pack_ids: string[];
  retiring_at: number;
  index_key?: string | null;
}

type SqlCommitRow = {
  oid: ArrayBuffer;
  tree_oid: ArrayBuffer;
  parents: ArrayBuffer;
  author_time: number;
  committer_time: number;
  author_line: string;
  summary: string;
};

type SqlPackObjectRow = {
  kind: number;
  pack_id: string;
  pack_offset: number;
  compressed_len: number;
  uncompressed_len: number;
  delta_base: ArrayBuffer | null;
};

type SqlPackMetaRow = {
  pack_id: string;
  level: number;
  byte_size: number;
  object_count: number;
  inline_bytes?: ArrayBuffer | null;
  state: string;
  retiring_at: number | null;
  created_at: number;
};

export function packObjectKey(repoDid: string, packId: string): string {
  return `packs/${repoDid}/${packId}.pack`;
}

export function isRetiringPackState(
  state: PackStateDto,
): state is { Retiring: { retiring_at_secs: number } } {
  return typeof state === "object" && "Retiring" in state;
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

function decodePackLocation(oidHex: string, row: SqlPackObjectRow): PackLocationDto {
  return {
    oid: oidHex,
    kind: objectKindFromInt(row.kind),
    pack_id: row.pack_id,
    pack_offset: row.pack_offset,
    compressed_len: row.compressed_len,
    uncompressed_len: row.uncompressed_len,
    delta_base: row.delta_base !== null ? new Uint8Array(row.delta_base).toHex() : null,
  };
}

function decodeCommitRow(row: SqlCommitRow): CommitRowDto {
  const oid = new Uint8Array(row.oid);
  const treeOid = new Uint8Array(row.tree_oid);
  const parentsBlob = new Uint8Array(row.parents);
  const hashLen = oid.byteLength;
  if (hashLen === 0 || parentsBlob.byteLength % hashLen !== 0) {
    throw PortBridgeError.corrupt("malformed parents blob in git_commits");
  }
  const parents: string[] = [];
  for (let offset = 0; offset < parentsBlob.byteLength; offset += hashLen) {
    parents.push(parentsBlob.subarray(offset, offset + hashLen).toHex());
  }
  return {
    oid: oid.toHex(),
    tree_oid: treeOid.toHex(),
    parents,
    author_time: row.author_time,
    committer_time: row.committer_time,
    author_line: row.author_line,
    summary: row.summary,
  };
}

interface HeapItem {
  row: CommitRowDto;
  arrival: number;
}

/** Binary max-heap ordering by `(committerTime DESC, arrival ASC)` matching `storage/repo/`. */
class CommitMaxHeap {
  private readonly items: HeapItem[] = [];

  get size(): number {
    return this.items.length;
  }

  private higherPriority(a: HeapItem, b: HeapItem): boolean {
    if (a.row.committer_time !== b.row.committer_time) {
      return a.row.committer_time > b.row.committer_time;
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

export function loadRefSnapshot(sql: SqlStorage, defaultBranch: string): RefSnapshotDto {
  const rows = sql
    .exec<{ name: string; oid: ArrayBuffer }>("SELECT name, oid FROM git_refs ORDER BY name ASC")
    .toArray();
  const refs: Record<string, string> = {};
  for (const r of rows) {
    refs[r.name] = new Uint8Array(r.oid).toHex();
  }
  return {
    default_branch: defaultBranch,
    refs,
  };
}

function decodePackState(state: string, retiringAt: number | null): PackStateDto {
  if (state === "active") {
    return "Active";
  }
  if (state === "retiring") {
    return { Retiring: { retiring_at_secs: retiringAt ?? 0 } };
  }
  throw PortBridgeError.corrupt(`bad pack state ${state}`);
}

function decodePackMetaRow(row: SqlPackMetaRow, includeInline: boolean): PackMetaDto {
  const entry: PackMetaDto = {
    pack_id: row.pack_id,
    level: row.level,
    byte_size: row.byte_size,
    object_count: row.object_count,
    state: decodePackState(row.state, row.retiring_at),
    created_at_secs: row.created_at,
  };
  if (includeInline && row.inline_bytes != null) {
    entry.inline_bytes = new Uint8Array(row.inline_bytes).toBase64();
  }
  return entry;
}

export function loadPacks(sql: SqlStorage): PackMetaDto[] {
  return sql
    .exec<SqlPackMetaRow>(
      "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at FROM git_packs ORDER BY created_at ASC",
    )
    .toArray()
    .map((r) => decodePackMetaRow(r, true));
}

export function loadPackHeaders(sql: SqlStorage): PackMetaDto[] {
  return sql
    .exec<SqlPackMetaRow>(
      "SELECT pack_id, level, byte_size, object_count, state, retiring_at, created_at FROM git_packs ORDER BY created_at ASC",
    )
    .toArray()
    .map((r) => decodePackMetaRow(r, false));
}

export function upsertPack(sql: SqlStorage, pack: PackMetaDto): void {
  const retiringAt = isRetiringPackState(pack.state)
    ? pack.state.Retiring.retiring_at_secs
    : null;
  const stateStr = retiringAt !== null ? "retiring" : "active";
  const inlineBlob =
    pack.inline_bytes !== undefined && pack.inline_bytes !== null
      ? toSqlBlob(Uint8Array.fromBase64(pack.inline_bytes))
      : null;
  sql.exec(
    "INSERT OR REPLACE INTO git_packs (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    pack.pack_id,
    pack.level,
    pack.byte_size,
    pack.object_count,
    inlineBlob,
    stateStr,
    retiringAt,
    pack.created_at_secs,
  );
}

function buildRowPlaceholders(count: number, row = ROW_PLACEHOLDERS): string {
  return Array.from({ length: count }, () => row).join(", ");
}

function encodeParentsBlob(parents: readonly string[]): Uint8Array {
  const parentBytes = parents.map((hex) => Uint8Array.fromHex(hex));
  const totalParentBytes = parentBytes.reduce((sum, b) => sum + b.byteLength, 0);
  const parentsBlob = new Uint8Array(totalParentBytes);
  let off = 0;
  for (const pb of parentBytes) {
    parentsBlob.set(pb, off);
    off += pb.byteLength;
  }
  return parentsBlob;
}

export function insertObjectsBatched(
  sql: SqlStorage,
  objects: readonly PackLocationDto[],
  replace: boolean,
): void {
  if (objects.length === 0) {
    return;
  }
  const prefix = replace
    ? "INSERT OR REPLACE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES "
    : "INSERT INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES ";
  const suffix = replace
    ? ""
    : ` ON CONFLICT(oid) DO UPDATE SET
         pack_id = excluded.pack_id,
         pack_offset = excluded.pack_offset,
         compressed_len = excluded.compressed_len,
         uncompressed_len = excluded.uncompressed_len,
         kind = excluded.kind,
         delta_base = NULL
       WHERE git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL`;

  for (let i = 0; i < objects.length; i += SQL_BATCH_ROWS) {
    const end = Math.min(i + SQL_BATCH_ROWS, objects.length);
    const count = end - i;
    const params: unknown[] = new Array(count * 7);
    let p = 0;
    for (let j = i; j < end; j++) {
      const loc = objects[j]!;
      params[p++] = toSqlBlob(Uint8Array.fromHex(loc.oid));
      params[p++] = objectKindToInt(loc.kind);
      params[p++] = loc.pack_id;
      params[p++] = loc.pack_offset;
      params[p++] = loc.compressed_len;
      params[p++] = loc.uncompressed_len;
      params[p++] = loc.delta_base !== null ? toSqlBlob(Uint8Array.fromHex(loc.delta_base)) : null;
    }
    sql.exec(`${prefix}${buildRowPlaceholders(count)}${suffix}`, ...params);
  }
}

export function insertCommitsBatched(sql: SqlStorage, commits: readonly CommitRowDto[]): void {
  if (commits.length === 0) {
    return;
  }
  const prefix =
    "INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES ";

  for (let i = 0; i < commits.length; i += SQL_BATCH_ROWS) {
    const end = Math.min(i + SQL_BATCH_ROWS, commits.length);
    const count = end - i;
    const params: unknown[] = new Array(count * 7);
    let p = 0;
    for (let j = i; j < end; j++) {
      const c = commits[j]!;
      params[p++] = toSqlBlob(Uint8Array.fromHex(c.oid));
      params[p++] = toSqlBlob(Uint8Array.fromHex(c.tree_oid));
      params[p++] = toSqlBlob(encodeParentsBlob(c.parents));
      params[p++] = c.author_time;
      params[p++] = c.committer_time;
      params[p++] = c.author_line;
      params[p++] = c.summary;
    }
    sql.exec(`${prefix}${buildRowPlaceholders(count)}`, ...params);
  }
}

export function verifyRefUpdatesCas(sql: SqlStorage, refUpdates: readonly RefUpdateDto[]): void {
  const simulated = new Map<string, Uint8Array | null>();
  for (const update of refUpdates) {
    let currentOid: Uint8Array | null;
    if (simulated.has(update.name)) {
      currentOid = simulated.get(update.name) ?? null;
    } else {
      const rows = sql
        .exec<{ oid: ArrayBuffer }>("SELECT oid FROM git_refs WHERE name = ?", update.name)
        .toArray();
      currentOid = rows[0] ? new Uint8Array(rows[0].oid) : null;
    }

    switch (update.transition.kind) {
      case "create": {
        if (currentOid !== null) {
          throw PortBridgeError.casConflict(
            `ref ${update.name} already exists at ${currentOid.toHex()}`,
          );
        }
        simulated.set(update.name, Uint8Array.fromHex(update.transition.new));
        break;
      }
      case "advance": {
        const expectedOld = Uint8Array.fromHex(update.transition.old);
        if (currentOid === null || !bytesEqual(currentOid, expectedOld)) {
          throw PortBridgeError.casConflict(
            `ref ${update.name} expected ${update.transition.old}, found ${currentOid ? currentOid.toHex() : "none"}`,
          );
        }
        simulated.set(update.name, Uint8Array.fromHex(update.transition.new));
        break;
      }
      case "delete": {
        const expectedOld = Uint8Array.fromHex(update.transition.old);
        if (currentOid === null || !bytesEqual(currentOid, expectedOld)) {
          throw PortBridgeError.casConflict(
            `ref ${update.name} delete expected ${update.transition.old}, found ${currentOid ? currentOid.toHex() : "none"}`,
          );
        }
        simulated.set(update.name, null);
        break;
      }
      default: {
        const unknownTransition: never = update.transition;
        throw PortBridgeError.invalidInput(
          `unknown RefTransition kind: ${JSON.stringify(unknownTransition)}`,
        );
      }
    }
  }
}

function isValidOidHex(value: unknown): value is string {
  return typeof value === "string" && OID_HEX_RE.test(value);
}

function isNonNegSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

type StagedObjectRow = Omit<PackLocationDto, "pack_id">;

export function ensureStagedIndexTables(sql: SqlStorage): void {
  sql.exec(
    `CREATE TABLE IF NOT EXISTS _staged_git_objects (
      stage_id TEXT NOT NULL,
      oid BLOB NOT NULL,
      kind INTEGER NOT NULL,
      pack_offset INTEGER NOT NULL,
      compressed_len INTEGER NOT NULL,
      uncompressed_len INTEGER NOT NULL,
      delta_base BLOB,
      PRIMARY KEY (stage_id, oid)
    )`,
  );
  sql.exec(
    `CREATE TABLE IF NOT EXISTS _staged_git_commits (
      stage_id TEXT NOT NULL,
      oid BLOB NOT NULL,
      tree_oid BLOB NOT NULL,
      parents BLOB NOT NULL,
      author_time INTEGER NOT NULL,
      committer_time INTEGER NOT NULL,
      author_line TEXT NOT NULL,
      summary TEXT NOT NULL,
      PRIMARY KEY (stage_id, oid)
    )`,
  );
}

export function initStagedIndexTables(storage: DurableObjectStorage): void {
  storage.transactionSync(() => {
    ensureStagedIndexTables(storage.sql);
    storage.sql.exec("DELETE FROM _staged_git_objects");
    storage.sql.exec("DELETE FROM _staged_git_commits");
  });
}

export function clearStagedIndex(sql: SqlStorage, stageId: string): void {
  ensureStagedIndexTables(sql);
  sql.exec("DELETE FROM _staged_git_objects WHERE stage_id = ?", stageId);
  sql.exec("DELETE FROM _staged_git_commits WHERE stage_id = ?", stageId);
}

function insertStagedObjectsBatched(
  sql: SqlStorage,
  stageId: string,
  objects: readonly StagedObjectRow[],
  replace: boolean,
): void {
  if (objects.length === 0) {
    return;
  }
  const prefix = replace
    ? "INSERT OR REPLACE INTO _staged_git_objects (stage_id, oid, kind, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES "
    : "INSERT INTO _staged_git_objects (stage_id, oid, kind, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES ";
  const suffix = replace
    ? ""
    : ` ON CONFLICT(stage_id, oid) DO UPDATE SET
         kind = excluded.kind,
         pack_offset = excluded.pack_offset,
         compressed_len = excluded.compressed_len,
         uncompressed_len = excluded.uncompressed_len,
         delta_base = NULL
       WHERE _staged_git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL`;

  for (let i = 0; i < objects.length; i += SQL_BATCH_ROWS) {
    const end = Math.min(i + SQL_BATCH_ROWS, objects.length);
    const count = end - i;
    const params: unknown[] = new Array(count * 7);
    let p = 0;
    for (let j = i; j < end; j++) {
      const loc = objects[j]!;
      params[p++] = stageId;
      params[p++] = toSqlBlob(Uint8Array.fromHex(loc.oid));
      params[p++] = objectKindToInt(loc.kind);
      params[p++] = loc.pack_offset;
      params[p++] = loc.compressed_len;
      params[p++] = loc.uncompressed_len;
      params[p++] = loc.delta_base !== null ? toSqlBlob(Uint8Array.fromHex(loc.delta_base)) : null;
    }
    sql.exec(`${prefix}${buildRowPlaceholders(count)}${suffix}`, ...params);
  }
}

function insertStagedCommitsBatched(
  sql: SqlStorage,
  stageId: string,
  commits: readonly CommitRowDto[],
): void {
  if (commits.length === 0) {
    return;
  }
  const prefix =
    "INSERT OR IGNORE INTO _staged_git_commits (stage_id, oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES ";

  for (let i = 0; i < commits.length; i += STAGED_COMMIT_SQL_BATCH_ROWS) {
    const end = Math.min(i + STAGED_COMMIT_SQL_BATCH_ROWS, commits.length);
    const count = end - i;
    const params: unknown[] = new Array(count * 8);
    let p = 0;
    for (let j = i; j < end; j++) {
      const c = commits[j]!;
      params[p++] = stageId;
      params[p++] = toSqlBlob(Uint8Array.fromHex(c.oid));
      params[p++] = toSqlBlob(Uint8Array.fromHex(c.tree_oid));
      params[p++] = toSqlBlob(encodeParentsBlob(c.parents));
      params[p++] = c.author_time;
      params[p++] = c.committer_time;
      params[p++] = c.author_line;
      params[p++] = c.summary;
    }
    sql.exec(`${prefix}${buildRowPlaceholders(count, STAGED_COMMIT_ROW_PLACEHOLDERS)}`, ...params);
  }
}

function parseStagedIndexLine(
  line: string,
  lineNumber: number,
): { kind: "object"; row: StagedObjectRow } | { kind: "commit"; row: CommitRowDto } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch (err) {
    throw PortBridgeError.corrupt(
      `malformed staged pack index JSON on line ${lineNumber}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw PortBridgeError.corrupt(
      `malformed staged pack index line ${lineNumber}: expected non-empty JSON array`,
    );
  }

  const tag = parsed[0];
  if (tag === "o") {
    if (parsed.length !== 7) {
      throw PortBridgeError.corrupt(
        `malformed staged object row on line ${lineNumber}: expected 7 elements, got ${parsed.length}`,
      );
    }
    const oid = parsed[1];
    const kindNum = parsed[2];
    const packOffset = parsed[3];
    const compressedLen = parsed[4];
    const uncompressedLen = parsed[5];
    const deltaBase = parsed[6];

    if (!isValidOidHex(oid)) {
      throw PortBridgeError.corrupt(`invalid object oid on staged index line ${lineNumber}`);
    }
    if (typeof kindNum !== "number" || !Number.isInteger(kindNum) || kindNum < 1 || kindNum > 4) {
      throw PortBridgeError.corrupt(
        `invalid object kind on staged index line ${lineNumber}: ${String(kindNum)}`,
      );
    }
    if (
      !isNonNegSafeInt(packOffset) ||
      !isNonNegSafeInt(compressedLen) ||
      !isNonNegSafeInt(uncompressedLen)
    ) {
      throw PortBridgeError.corrupt(
        `invalid object offset/length on staged index line ${lineNumber}`,
      );
    }
    if (deltaBase !== null && (!isValidOidHex(deltaBase) || deltaBase.length !== oid.length)) {
      throw PortBridgeError.corrupt(`invalid delta_base oid on staged index line ${lineNumber}`);
    }

    return {
      kind: "object",
      row: {
        oid: oid.toLowerCase(),
        kind: objectKindFromInt(kindNum),
        pack_offset: packOffset,
        compressed_len: compressedLen,
        uncompressed_len: uncompressedLen,
        delta_base: deltaBase !== null ? deltaBase.toLowerCase() : null,
      },
    };
  }

  if (tag === "c") {
    if (parsed.length !== 8) {
      throw PortBridgeError.corrupt(
        `malformed staged commit row on line ${lineNumber}: expected 8 elements, got ${parsed.length}`,
      );
    }
    const oid = parsed[1];
    const treeOid = parsed[2];
    const parentsRaw = parsed[3];
    const authorTime = parsed[4];
    const committerTime = parsed[5];
    const authorLine = parsed[6];
    const summary = parsed[7];

    if (!isValidOidHex(oid) || !isValidOidHex(treeOid) || treeOid.length !== oid.length) {
      throw PortBridgeError.corrupt(`invalid commit/tree oid on staged index line ${lineNumber}`);
    }
    if (!Array.isArray(parentsRaw)) {
      throw PortBridgeError.corrupt(`invalid parents list on staged index line ${lineNumber}`);
    }
    const parents: string[] = [];
    for (const parent of parentsRaw) {
      if (!isValidOidHex(parent) || parent.length !== oid.length) {
        throw PortBridgeError.corrupt(`invalid parent oid on staged index line ${lineNumber}`);
      }
      parents.push(parent.toLowerCase());
    }
    if (!isSafeInt(authorTime) || !isSafeInt(committerTime)) {
      throw PortBridgeError.corrupt(`invalid commit timestamp on staged index line ${lineNumber}`);
    }
    if (typeof authorLine !== "string" || typeof summary !== "string") {
      throw PortBridgeError.corrupt(`invalid commit text fields on staged index line ${lineNumber}`);
    }

    return {
      kind: "commit",
      row: {
        oid: oid.toLowerCase(),
        tree_oid: treeOid.toLowerCase(),
        parents,
        author_time: authorTime,
        committer_time: committerTime,
        author_line: authorLine,
        summary,
      },
    };
  }

  throw PortBridgeError.corrupt(
    `unknown staged index row tag on line ${lineNumber}: ${String(tag)}`,
  );
}

export async function streamStagedIndexIntoStaging(
  storage: DurableObjectStorage,
  bucket: Pick<R2Bucket, "get">,
  indexKey: string,
  stageId: string,
  replace: boolean,
): Promise<void> {
  ensureStagedIndexTables(storage.sql);

  const obj = await bucket.get(indexKey);
  if (!obj) {
    throw PortBridgeError.notFound(`staged pack index not found: ${indexKey}`);
  }

  const decoder = new TextDecoder("utf-8", { fatal: true });
  const reader = obj.body.getReader();
  let streamDone = false;
  let pending = "";
  let lineNumber = 0;
  let objectBatch: StagedObjectRow[] = [];
  let commitBatch: CommitRowDto[] = [];

  const flushObjects = (): void => {
    if (objectBatch.length === 0) {
      return;
    }
    const batch = objectBatch;
    objectBatch = [];
    storage.transactionSync(() => {
      insertStagedObjectsBatched(storage.sql, stageId, batch, replace);
    });
  };

  const flushCommits = (): void => {
    if (commitBatch.length === 0) {
      return;
    }
    const batch = commitBatch;
    commitBatch = [];
    storage.transactionSync(() => {
      insertStagedCommitsBatched(storage.sql, stageId, batch);
    });
  };

  const processLine = (rawLine: string): void => {
    lineNumber++;
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line.length === 0) {
      return;
    }
    const decoded = parseStagedIndexLine(line, lineNumber);
    if (decoded.kind === "object") {
      objectBatch.push(decoded.row);
      if (objectBatch.length >= STAGED_OBJECT_FLUSH_BATCH) {
        flushObjects();
      }
    } else if (!replace) {
      commitBatch.push(decoded.row);
      if (commitBatch.length >= STAGED_COMMIT_FLUSH_BATCH) {
        flushCommits();
      }
    }
  };

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        streamDone = true;
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      let chunkText: string;
      try {
        chunkText = decoder.decode(value, { stream: true });
      } catch (err) {
        throw PortBridgeError.corrupt(
          `staged pack index is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      pending += chunkText;
      let lineStart = 0;
      while (true) {
        const nl = pending.indexOf("\n", lineStart);
        if (nl === -1) {
          break;
        }
        processLine(pending.slice(lineStart, nl));
        lineStart = nl + 1;
      }
      pending = lineStart > 0 ? pending.slice(lineStart) : pending;
    }

    try {
      pending += decoder.decode();
    } catch (err) {
      throw PortBridgeError.corrupt(
        `staged pack index is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (pending.length > 0) {
      processLine(pending);
    }

    if (objectBatch.length > 0 || commitBatch.length > 0) {
      const objectsToFlush = objectBatch;
      const commitsToFlush = commitBatch;
      objectBatch = [];
      commitBatch = [];
      storage.transactionSync(() => {
        insertStagedObjectsBatched(storage.sql, stageId, objectsToFlush, replace);
        insertStagedCommitsBatched(storage.sql, stageId, commitsToFlush);
      });
    }
  } finally {
    if (!streamDone) {
      try {
        await reader.cancel();
      } catch {
        // Ignore stream cancel errors during error propagation.
      }
    }
    reader.releaseLock();
  }
}

export function mergeStagedIndexIntoRepo(
  sql: SqlStorage,
  stageId: string,
  packId: string,
  replace: boolean,
): void {
  if (replace) {
    sql.exec(
      `INSERT OR REPLACE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base)
       SELECT oid, kind, ?, pack_offset, compressed_len, uncompressed_len, delta_base
       FROM _staged_git_objects
       WHERE stage_id = ?`,
      packId,
      stageId,
    );
  } else {
    sql.exec(
      `INSERT INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base)
       SELECT oid, kind, ?, pack_offset, compressed_len, uncompressed_len, delta_base
       FROM _staged_git_objects
       WHERE stage_id = ?
       ON CONFLICT(oid) DO UPDATE SET
         pack_id = excluded.pack_id,
         pack_offset = excluded.pack_offset,
         compressed_len = excluded.compressed_len,
         uncompressed_len = excluded.uncompressed_len,
         kind = excluded.kind,
         delta_base = NULL
       WHERE git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL`,
      packId,
      stageId,
    );
    sql.exec(
      `INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary)
       SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary
       FROM _staged_git_commits
       WHERE stage_id = ?`,
      stageId,
    );
  }
  clearStagedIndex(sql, stageId);
}

export function applyGitPush(
  sql: SqlStorage,
  currentDefaultBranch: string,
  refUpdates: readonly RefUpdateDto[],
  newDefaultBranch: string | null,
  pack: PackMetaDto | null,
  objects: readonly PackLocationDto[],
  commits: readonly CommitRowDto[],
): string {
  const now = nowUnixSecs();

  // 1. Atomic Ref CAS verification & mutation
  for (const update of refUpdates) {
    const rows = sql
      .exec<{ oid: ArrayBuffer }>("SELECT oid FROM git_refs WHERE name = ?", update.name)
      .toArray();
    const currentOid = rows[0] ? new Uint8Array(rows[0].oid) : null;

    switch (update.transition.kind) {
      case "create": {
        if (currentOid !== null) {
          throw PortBridgeError.casConflict(
            `ref ${update.name} already exists at ${currentOid.toHex()}`,
          );
        }
        const newOid = Uint8Array.fromHex(update.transition.new);
        sql.exec(
          "INSERT INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
          update.name,
          toSqlBlob(newOid),
          now,
        );
        break;
      }
      case "advance": {
        const expectedOld = Uint8Array.fromHex(update.transition.old);
        if (currentOid === null || !bytesEqual(currentOid, expectedOld)) {
          throw PortBridgeError.casConflict(
            `ref ${update.name} expected ${update.transition.old}, found ${currentOid ? currentOid.toHex() : "none"}`,
          );
        }
        const newOid = Uint8Array.fromHex(update.transition.new);
        sql.exec(
          "UPDATE git_refs SET oid = ?, updated_at = ? WHERE name = ?",
          toSqlBlob(newOid),
          now,
          update.name,
        );
        break;
      }
      case "delete": {
        const expectedOld = Uint8Array.fromHex(update.transition.old);
        if (currentOid === null || !bytesEqual(currentOid, expectedOld)) {
          throw PortBridgeError.casConflict(
            `ref ${update.name} delete expected ${update.transition.old}, found ${currentOid ? currentOid.toHex() : "none"}`,
          );
        }
        sql.exec("DELETE FROM git_refs WHERE name = ?", update.name);
        break;
      }
      default: {
        const unknownTransition: never = update.transition;
        throw PortBridgeError.invalidInput(
          `unknown RefTransition kind: ${JSON.stringify(unknownTransition)}`,
        );
      }
    }
  }

  // 2. Optional default branch update
  let defaultBranch = currentDefaultBranch;
  if (newDefaultBranch !== null) {
    sql.exec("UPDATE repo_meta SET default_branch = ? WHERE id = 1", newDefaultBranch);
    defaultBranch = newDefaultBranch;
  }

  // 3. Packfile metadata
  if (pack !== null) {
    upsertPack(sql, pack);
  }

  // 4. Pack object locations (full objects supersede prior delta rows)
  insertObjectsBatched(sql, objects, false);

  // 5. Commit-graph rows
  insertCommitsBatched(sql, commits);

  return defaultBranch;
}

function queryObjectsByHex(
  sql: SqlStorage,
  oids: readonly string[],
): Map<string, PackLocationDto> {
  const found = new Map<string, PackLocationDto>();
  if (oids.length === 0) {
    return found;
  }
  const rows = sql
    .exec<SqlPackObjectRow & { oid: ArrayBuffer }>(
      "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
      JSON.stringify(oids),
    )
    .toArray();
  for (const row of rows) {
    const hex = new Uint8Array(row.oid).toHex();
    found.set(hex, decodePackLocation(hex, row));
  }
  return found;
}

export function lookupObjects(
  sql: SqlStorage,
  oids: readonly string[],
  maxDeltaDepth = 0,
): PackLocationDto[] {
  if (oids.length === 0) {
    return [];
  }
  const depthCap = Math.max(0, Math.floor(maxDeltaDepth));
  const seen = new Set<string>();
  let frontier: string[] = [];
  for (const oid of oids) {
    if (!seen.has(oid)) {
      seen.add(oid);
      frontier.push(oid);
    }
  }

  const out = new Map<string, PackLocationDto>();
  for (let depth = 0; depth <= depthCap && frontier.length > 0; depth++) {
    const batch = queryObjectsByHex(sql, frontier);
    const next: string[] = [];
    for (const [hex, loc] of batch) {
      out.set(hex, loc);
      if (depth < depthCap && loc.delta_base !== null && !seen.has(loc.delta_base)) {
        seen.add(loc.delta_base);
        next.push(loc.delta_base);
      }
    }
    frontier = next;
  }

  return Array.from(out.values());
}

function getCommit(sql: SqlStorage, oidBytes: Uint8Array): CommitRowDto | null {
  const row = sql
    .exec<SqlCommitRow>(
      "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE oid = ?",
      toSqlBlob(oidBytes),
    )
    .toArray()[0];
  return row ? decodeCommitRow(row) : null;
}

export function prefetchCommitGraph(
  sql: SqlStorage,
  starts: readonly string[],
  stopAt: readonly string[],
  limit: number,
): CommitRowDto[] {
  const cap = Math.max(0, Math.floor(limit));
  if (starts.length === 0 || cap === 0) {
    return [];
  }
  const stopSet = new Set(stopAt);
  const seen = new Set<string>();
  const queue: string[] = [];
  for (const oid of starts) {
    if (!seen.has(oid)) {
      seen.add(oid);
      queue.push(oid);
    }
  }

  const out: CommitRowDto[] = [];
  let head = 0;
  while (head < queue.length && out.length < cap) {
    const remaining = cap - out.length;
    const batchLen = Math.min(remaining, queue.length - head);
    const batch = queue.slice(head, head + batchLen);
    head += batchLen;

    const rows = sql
      .exec<SqlCommitRow>(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
        JSON.stringify(batch),
      )
      .toArray();
    const byOid = new Map<string, CommitRowDto>();
    for (const row of rows) {
      const decoded = decodeCommitRow(row);
      byOid.set(decoded.oid, decoded);
    }

    for (const oid of batch) {
      if (out.length >= cap) {
        break;
      }
      const decoded = byOid.get(oid);
      if (!decoded) {
        continue;
      }
      if (!stopSet.has(oid)) {
        for (const parent of decoded.parents) {
          if (!seen.has(parent)) {
            seen.add(parent);
            queue.push(parent);
          }
        }
      }
      out.push(decoded);
    }
  }

  return out;
}

export function queryCommits(sql: SqlStorage, query: CommitGraphQueryDto): CommitGraphPageDto {
  const limit = Math.max(1, Math.floor(query.limit));
  const cursorHex = query.cursor ?? null;

  if (query.tip !== null && query.tip !== undefined) {
    const heap = new CommitMaxHeap();
    const visited = new Set<string>();
    let arrival = 0;
    const first = getCommit(sql, Uint8Array.fromHex(query.tip));
    if (first !== null) {
      visited.add(first.oid);
      arrival += 1;
      heap.push({ row: first, arrival });
    }

    let pastCursor = cursorHex === null;
    const collected: CommitRowDto[] = [];
    while (heap.size > 0) {
      const { row } = heap.pop()!;
      for (const pHex of row.parents) {
        if (!visited.has(pHex)) {
          visited.add(pHex);
          const pRow = getCommit(sql, Uint8Array.fromHex(pHex));
          if (pRow) {
            arrival += 1;
            heap.push({ row: pRow, arrival });
          }
        }
      }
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

    const page = paginateLimitPlusOne(collected, limit, (c) => c.oid);
    return { commits: page.items, next_cursor: page.nextCursor };
  }

  let rows: SqlCommitRow[];
  if (cursorHex === null) {
    rows = sql
      .exec<SqlCommitRow>(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits ORDER BY committer_time DESC, oid ASC LIMIT ?",
        limit + 1,
      )
      .toArray();
  } else {
    let cursorOidBytes: Uint8Array;
    try {
      cursorOidBytes = toSqlBlob(Uint8Array.fromHex(cursorHex));
    } catch {
      return { commits: [], next_cursor: null };
    }
    const cursorRow = sql
      .exec<{ committer_time: number }>(
        "SELECT committer_time FROM git_commits WHERE oid = ?",
        cursorOidBytes,
      )
      .toArray()[0];
    if (!cursorRow) {
      return { commits: [], next_cursor: null };
    }
    rows = sql
      .exec<SqlCommitRow>(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE (committer_time < ? OR (committer_time = ? AND oid > ?)) ORDER BY committer_time DESC, oid ASC LIMIT ?",
        cursorRow.committer_time,
        cursorRow.committer_time,
        cursorOidBytes,
        limit + 1,
      )
      .toArray();
  }

  const commits = rows.map(decodeCommitRow);
  const page = paginateLimitPlusOne(commits, limit, (c) => c.oid);
  return { commits: page.items, next_cursor: page.nextCursor };
}

export function finishCompactionSwap(sql: SqlStorage, swapTx: CompactionSwapTxDto): void {
  // 1. Re-point any inline surviving reachable objects to the new L1 pack.
  insertObjectsBatched(sql, swapTx.new_objects, true);

  // 2. Prune unreachable object rows still pointing to retired packs, and
  //    mark superseded packs `retiring` with grace timestamp.
  const retireIds = swapTx.retire_pack_ids.filter((id) => id !== swapTx.new_pack.pack_id);
  if (retireIds.length > 0) {
    const retireJson = JSON.stringify(retireIds);
    sql.exec(
      "DELETE FROM git_objects WHERE pack_id IN (SELECT value FROM json_each(?))",
      retireJson,
    );
    sql.exec(
      "UPDATE git_packs SET state = 'retiring', retiring_at = ? WHERE pack_id IN (SELECT value FROM json_each(?))",
      swapTx.retiring_at,
      retireJson,
    );
  }

  // 3. Prune unreachable commit-graph rows and clear pending schedule.
  sql.exec(
    "DELETE FROM git_commits WHERE NOT EXISTS (SELECT 1 FROM git_objects WHERE git_objects.oid = git_commits.oid)",
  );
  sql.exec("DELETE FROM compaction_schedule WHERE id = 1");
}

export function applyCompaction(sql: SqlStorage, swapTx: CompactionSwapTxDto): void {
  // 1. Insert the new consolidated L1 pack metadata row.
  upsertPack(sql, swapTx.new_pack);

  // 2. Re-point objects, retire old packs, and prune unreachable commits.
  finishCompactionSwap(sql, swapTx);
}

export function scheduleCompaction(sql: SqlStorage, delaySecs: number): void {
  const at = nowUnixSecs() + Math.max(0, Math.floor(delaySecs));
  sql.exec("INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, ?)", at);
}

export interface R2ChunkedWriterBucket {
  put(
    key: string,
    value: ArrayBuffer | ArrayBufferView | string | null,
    options?: R2PutOptions,
  ): Promise<unknown>;
  createMultipartUpload(
    key: string,
    options?: R2MultipartOptions,
  ): Promise<Pick<R2MultipartUpload, "uploadPart" | "complete" | "abort">>;
}

/**
 * Streaming UTF-8 writer targeting R2: writes a single `bucket.put()` when the
 * total payload stays below `partSizeBytes`, or lazily switches to an R2
 * multipart upload once buffered bytes reach `partSizeBytes`, aborting the
 * upload on any failure.
 */
export class R2ChunkedWriter {
  private readonly bucket: R2ChunkedWriterBucket;
  private readonly key: string;
  private readonly partSizeBytes: number;
  private readonly contentType: string;
  private chunks: Uint8Array[] = [];
  private bufferedBytes = 0;
  private upload: Pick<R2MultipartUpload, "uploadPart" | "complete" | "abort"> | null = null;
  private uploadedParts: R2UploadedPart[] = [];
  private nextPartNumber = 1;
  private closed = false;

  constructor(
    bucket: R2ChunkedWriterBucket,
    key: string,
    partSizeBytes = DEFAULT_R2_MULTIPART_PART_BYTES,
    contentType = "application/json",
  ) {
    if (!Number.isSafeInteger(partSizeBytes) || partSizeBytes <= 0) {
      throw PortBridgeError.invalidInput(`invalid R2ChunkedWriter partSizeBytes: ${partSizeBytes}`);
    }
    this.bucket = bucket;
    this.key = key;
    this.partSizeBytes = partSizeBytes;
    this.contentType = contentType;
  }

  private takeExactPart(): Uint8Array {
    const part = new Uint8Array(this.partSizeBytes);
    let filled = 0;
    let idx = 0;
    while (filled < this.partSizeBytes) {
      const chunk = this.chunks[idx]!;
      const needed = this.partSizeBytes - filled;
      if (chunk.byteLength <= needed) {
        part.set(chunk, filled);
        filled += chunk.byteLength;
        idx++;
      } else {
        part.set(chunk.subarray(0, needed), filled);
        this.chunks[idx] = chunk.subarray(needed);
        filled += needed;
      }
    }
    if (idx > 0) {
      this.chunks = this.chunks.slice(idx);
    }
    this.bufferedBytes -= this.partSizeBytes;
    return part;
  }

  async write(text: string): Promise<void> {
    if (this.closed) {
      throw PortBridgeError.invalidInput("R2ChunkedWriter is already closed");
    }
    if (text.length === 0) {
      return;
    }
    const encoded = TEXT_ENCODER.encode(text);
    this.chunks.push(encoded);
    this.bufferedBytes += encoded.byteLength;

    try {
      while (this.bufferedBytes >= this.partSizeBytes) {
        if (this.upload === null) {
          this.upload = await this.bucket.createMultipartUpload(this.key, {
            httpMetadata: { contentType: this.contentType },
          });
        }
        const partBytes = this.takeExactPart();
        const uploaded = await this.upload.uploadPart(this.nextPartNumber++, partBytes);
        this.uploadedParts.push(uploaded);
      }
    } catch (err) {
      await this.abort();
      throw err;
    }
  }

  async finish(): Promise<void> {
    if (this.closed) {
      throw PortBridgeError.invalidInput("R2ChunkedWriter is already closed");
    }
    this.closed = true;

    try {
      if (this.upload === null) {
        const body = concatChunks(this.chunks, this.bufferedBytes);
        this.chunks = [];
        this.bufferedBytes = 0;
        await this.bucket.put(this.key, body, {
          httpMetadata: { contentType: this.contentType },
        });
        return;
      }

      if (this.bufferedBytes > 0) {
        const finalPart = concatChunks(this.chunks, this.bufferedBytes);
        this.chunks = [];
        this.bufferedBytes = 0;
        const uploaded = await this.upload.uploadPart(this.nextPartNumber++, finalPart);
        this.uploadedParts.push(uploaded);
      }

      await this.upload.complete(this.uploadedParts);
      this.upload = null;
    } catch (err) {
      await this.abort();
      throw err;
    }
  }

  async abort(): Promise<void> {
    this.closed = true;
    this.chunks = [];
    this.bufferedBytes = 0;
    const upload = this.upload;
    this.upload = null;
    if (upload !== null) {
      try {
        await upload.abort();
      } catch {
        // Best-effort abort so the original error is preserved.
      }
    }
  }
}

export async function stageGitSnapshot(
  storage: DurableObjectStorage,
  bucket: R2ChunkedWriterBucket,
  meta: HostedRepoDto,
  snapshotKey: string,
): Promise<void> {
  if (typeof snapshotKey !== "string" || snapshotKey.length === 0) {
    throw PortBridgeError.invalidInput("snapshot_key must be a non-empty string");
  }

  const { refSnapshot, packs } = storage.transactionSync(() => ({
    refSnapshot: loadRefSnapshot(storage.sql, meta.default_branch),
    packs: loadPacks(storage.sql),
  }));

  const writer = new R2ChunkedWriter(bucket, snapshotKey);
  try {
    await writer.write(
      `{"object_format":${JSON.stringify(meta.object_format)}` +
        `,"default_branch":${JSON.stringify(meta.default_branch)}` +
        `,"refs":${JSON.stringify(refSnapshot.refs)}` +
        `,"packs":[`,
    );
    for (let i = 0; i < packs.length; i++) {
      await writer.write((i > 0 ? "," : "") + JSON.stringify(packs[i]));
    }
    await writer.write(`],"objects":[`);

    let lastObjectRowid = 0;
    let wroteAnyObject = false;
    while (true) {
      const rows = storage.sql
        .exec<SqlPackObjectRow & { rowid: number; oid: ArrayBuffer }>(
          "SELECT rowid, oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
          lastObjectRowid,
          SNAPSHOT_PAGE_SIZE,
        )
        .toArray();
      if (rows.length === 0) {
        break;
      }
      let buf = "";
      for (const row of rows) {
        const loc = decodePackLocation(new Uint8Array(row.oid).toHex(), row);
        buf += (wroteAnyObject ? "," : "") + JSON.stringify(loc);
        wroteAnyObject = true;
        if (buf.length >= SNAPSHOT_TEXT_FLUSH_CHARS) {
          await writer.write(buf);
          buf = "";
        }
      }
      if (buf.length > 0) {
        await writer.write(buf);
      }
      lastObjectRowid = rows[rows.length - 1]!.rowid;
      if (rows.length < SNAPSHOT_PAGE_SIZE) {
        break;
      }
    }

    await writer.write(`],"commits":[`);

    let lastCommitRowid = 0;
    let wroteAnyCommit = false;
    while (true) {
      const rows = storage.sql
        .exec<SqlCommitRow & { rowid: number }>(
          "SELECT rowid, oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
          lastCommitRowid,
          SNAPSHOT_PAGE_SIZE,
        )
        .toArray();
      if (rows.length === 0) {
        break;
      }
      let buf = "";
      for (const row of rows) {
        const commit = decodeCommitRow(row);
        buf += (wroteAnyCommit ? "," : "") + JSON.stringify(commit);
        wroteAnyCommit = true;
        if (buf.length >= SNAPSHOT_TEXT_FLUSH_CHARS) {
          await writer.write(buf);
          buf = "";
        }
      }
      if (buf.length > 0) {
        await writer.write(buf);
      }
      lastCommitRowid = rows[rows.length - 1]!.rowid;
      if (rows.length < SNAPSHOT_PAGE_SIZE) {
        break;
      }
    }

    await writer.write(`]}`);
    await writer.finish();
  } catch (err) {
    await writer.abort();
    throw err;
  }
}

export function exportGitSnapshot(sql: SqlStorage, meta: HostedRepoDto): RepoGitSnapshotDto {
  const refSnapshot = loadRefSnapshot(sql, meta.default_branch);
  const packs = loadPacks(sql);

  const objectRows = sql
    .exec<SqlPackObjectRow & { oid: ArrayBuffer }>(
      "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects ORDER BY pack_id ASC, pack_offset ASC",
    )
    .toArray();
  const objects = objectRows.map((r) => decodePackLocation(new Uint8Array(r.oid).toHex(), r));

  const commitRows = sql
    .exec<SqlCommitRow>(
      "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits ORDER BY committer_time DESC, oid ASC",
    )
    .toArray();
  const commits = commitRows.map((r) => decodeCommitRow(r));

  return {
    object_format: meta.object_format,
    default_branch: meta.default_branch,
    refs: refSnapshot.refs,
    packs,
    objects,
    commits,
  };
}
