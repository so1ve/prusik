import { bytesEqual, concatChunks, toSqlBlob } from "../../lib/encoding.js";
import { PortBridgeError } from "../../lib/errors.js";
import type { HostedRepoDto } from "../../types.js";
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
const COMMIT_GRAPH_BATCH_SIZE = 256;
const DEFAULT_R2_MULTIPART_PART_BYTES = 5 * 1024 * 1024;
const DEFAULT_R2_MULTIPART_CONCURRENCY = 4;
const TEXT_ENCODER = new TextEncoder();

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

type PackIndexDto =
  | { kind: "inline"; objects: PackLocationDto[]; commits: CommitRowDto[] }
  | { kind: "staged"; index_key: string };

export interface PushPackDto {
  meta: PackMetaDto;
  index: PackIndexDto;
}

type CompactionIndexDto =
  | { kind: "inline"; objects: PackLocationDto[] }
  | { kind: "staged"; index_key: string };

export interface CompactionSwapTxDto {
  new_pack: PackMetaDto;
  objects: CompactionIndexDto;
  retire_pack_ids: string[];
  retiring_at: number;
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

function decodeParentsBlob(hashLen: number, parentsBuf: ArrayBuffer): string[] {
  const parentsBlob = new Uint8Array(parentsBuf);
  if (hashLen === 0 || parentsBlob.byteLength % hashLen !== 0) {
    throw PortBridgeError.corrupt("malformed parents blob in git_commits");
  }
  const parents: string[] = [];
  for (let offset = 0; offset < parentsBlob.byteLength; offset += hashLen) {
    parents.push(parentsBlob.subarray(offset, offset + hashLen).toHex());
  }
  return parents;
}

function decodeCommitRow(row: SqlCommitRow): CommitRowDto {
  const oid = new Uint8Array(row.oid);
  const treeOid = new Uint8Array(row.tree_oid);
  const parents = decodeParentsBlob(oid.byteLength, row.parents);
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

  peekAll(): readonly HeapItem[] {
    return this.items;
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

function upsertPack(sql: SqlStorage, pack: PackMetaDto): void {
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

function decodeOidHex(hex: string): Uint8Array {
  try {
    return Uint8Array.fromHex(hex);
  } catch (err) {
    throw PortBridgeError.corrupt(
      `invalid OID hex: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function encodeParentsBlob(parents: readonly string[]): Uint8Array {
  const parentBytes = parents.map(decodeOidHex);
  const totalParentBytes = parentBytes.reduce((sum, b) => sum + b.byteLength, 0);
  const parentsBlob = new Uint8Array(totalParentBytes);
  let off = 0;
  for (const pb of parentBytes) {
    parentsBlob.set(pb, off);
    off += pb.byteLength;
  }
  return parentsBlob;
}

interface StagedObjectRow {
  oid: string;
  kind: number;
  pack_offset: number;
  compressed_len: number;
  uncompressed_len: number;
  delta_base: string | null;
}

function insertObjectsBatched(
  sql: SqlStorage,
  objects: readonly (PackLocationDto | StagedObjectRow)[],
  replace: boolean,
  stageId?: string,
): void {
  if (objects.length === 0) {
    return;
  }
  const staged = stageId !== undefined;
  const table = staged ? "_staged_git_objects" : "git_objects";
  const columns = staged
    ? "(stage_id, oid, kind, pack_offset, compressed_len, uncompressed_len, delta_base)"
    : "(oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base)";
  const prefix = `${replace ? "INSERT OR REPLACE" : "INSERT"} INTO ${table} ${columns} VALUES `;
  const suffix = replace
    ? ""
    : staged
      ? ` ON CONFLICT(stage_id, oid) DO UPDATE SET
           kind = excluded.kind,
           pack_offset = excluded.pack_offset,
           compressed_len = excluded.compressed_len,
           uncompressed_len = excluded.uncompressed_len,
           delta_base = NULL
         WHERE _staged_git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL`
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
      const oidBlob = toSqlBlob(decodeOidHex(loc.oid));
      const kind = typeof loc.kind === "number" ? loc.kind : objectKindToInt(loc.kind);
      const deltaBlob = loc.delta_base !== null ? toSqlBlob(decodeOidHex(loc.delta_base)) : null;
      if (staged) {
        params[p++] = stageId;
        params[p++] = oidBlob;
        params[p++] = kind;
      } else {
        params[p++] = oidBlob;
        params[p++] = kind;
        params[p++] = (loc as PackLocationDto).pack_id;
      }
      params[p++] = loc.pack_offset;
      params[p++] = loc.compressed_len;
      params[p++] = loc.uncompressed_len;
      params[p++] = deltaBlob;
    }
    sql.exec(`${prefix}${buildRowPlaceholders(count)}${suffix}`, ...params);
  }
}

function insertCommitsBatched(
  sql: SqlStorage,
  commits: readonly CommitRowDto[],
  stageId?: string,
): void {
  if (commits.length === 0) {
    return;
  }
  const staged = stageId !== undefined;
  const batchRows = staged ? STAGED_COMMIT_SQL_BATCH_ROWS : SQL_BATCH_ROWS;
  const placeholders = staged ? STAGED_COMMIT_ROW_PLACEHOLDERS : ROW_PLACEHOLDERS;
  const colsPerRow = staged ? 8 : 7;
  const prefix = staged
    ? "INSERT OR IGNORE INTO _staged_git_commits (stage_id, oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES "
    : "INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES ";

  for (let i = 0; i < commits.length; i += batchRows) {
    const end = Math.min(i + batchRows, commits.length);
    const count = end - i;
    const params: unknown[] = new Array(count * colsPerRow);
    let p = 0;
    for (let j = i; j < end; j++) {
      const c = commits[j]!;
      if (staged) {
        params[p++] = stageId;
      }
      params[p++] = toSqlBlob(decodeOidHex(c.oid));
      params[p++] = toSqlBlob(decodeOidHex(c.tree_oid));
      params[p++] = toSqlBlob(encodeParentsBlob(c.parents));
      params[p++] = c.author_time;
      params[p++] = c.committer_time;
      params[p++] = c.author_line;
      params[p++] = c.summary;
    }
    sql.exec(`${prefix}${buildRowPlaceholders(count, placeholders)}`, ...params);
  }
}

function checkRefTransition(
  name: string,
  currentOid: Uint8Array | null,
  transition: RefTransitionDto,
): Uint8Array | null {
  switch (transition.kind) {
    case "create": {
      if (currentOid !== null) {
        throw PortBridgeError.casConflict(`ref ${name} already exists at ${currentOid.toHex()}`);
      }
      return Uint8Array.fromHex(transition.new);
    }
    case "advance": {
      const expectedOld = Uint8Array.fromHex(transition.old);
      if (currentOid === null || !bytesEqual(currentOid, expectedOld)) {
        throw PortBridgeError.casConflict(
          `ref ${name} expected ${transition.old}, found ${currentOid ? currentOid.toHex() : "none"}`,
        );
      }
      return Uint8Array.fromHex(transition.new);
    }
    case "delete": {
      const expectedOld = Uint8Array.fromHex(transition.old);
      if (currentOid === null || !bytesEqual(currentOid, expectedOld)) {
        throw PortBridgeError.casConflict(
          `ref ${name} delete expected ${transition.old}, found ${currentOid ? currentOid.toHex() : "none"}`,
        );
      }
      return null;
    }
    default: {
      const unknownTransition: never = transition;
      throw PortBridgeError.invalidInput(
        `unknown RefTransition kind: ${JSON.stringify(unknownTransition)}`,
      );
    }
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
    simulated.set(update.name, checkRefTransition(update.name, currentOid, update.transition));
  }
}

export function initStagedIndexTables(storage: DurableObjectStorage): void {
  storage.transactionSync(() => {
    storage.sql.exec(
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
    storage.sql.exec(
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
    storage.sql.exec("DELETE FROM _staged_git_objects");
    storage.sql.exec("DELETE FROM _staged_git_commits");
  });
}

export function clearStagedIndex(sql: SqlStorage, stageId: string): void {
  sql.exec("DELETE FROM _staged_git_objects WHERE stage_id = ?", stageId);
  sql.exec("DELETE FROM _staged_git_commits WHERE stage_id = ?", stageId);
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
    const kindNum = parsed[2];
    if (typeof kindNum !== "number" || !Number.isInteger(kindNum) || kindNum < 1 || kindNum > 4) {
      throw PortBridgeError.corrupt(
        `invalid object kind on staged index line ${lineNumber}: ${String(kindNum)}`,
      );
    }
    return {
      kind: "object",
      row: {
        oid: parsed[1] as string,
        kind: kindNum,
        pack_offset: parsed[3] as number,
        compressed_len: parsed[4] as number,
        uncompressed_len: parsed[5] as number,
        delta_base: parsed[6] as string | null,
      },
    };
  }

  if (tag === "c") {
    if (parsed.length !== 8) {
      throw PortBridgeError.corrupt(
        `malformed staged commit row on line ${lineNumber}: expected 8 elements, got ${parsed.length}`,
      );
    }
    if (!Array.isArray(parsed[3])) {
      throw PortBridgeError.corrupt(`invalid parents list on staged index line ${lineNumber}`);
    }
    return {
      kind: "commit",
      row: {
        oid: parsed[1] as string,
        tree_oid: parsed[2] as string,
        parents: parsed[3] as string[],
        author_time: parsed[4] as number,
        committer_time: parsed[5] as number,
        author_line: parsed[6] as string,
        summary: parsed[7] as string,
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
      insertObjectsBatched(storage.sql, batch, replace, stageId);
    });
  };

  const flushCommits = (): void => {
    if (commitBatch.length === 0) {
      return;
    }
    const batch = commitBatch;
    commitBatch = [];
    storage.transactionSync(() => {
      insertCommitsBatched(storage.sql, batch, stageId);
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
        insertObjectsBatched(storage.sql, objectsToFlush, replace, stageId);
        insertCommitsBatched(storage.sql, commitsToFlush, stageId);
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

function mergeStagedIndexIntoRepo(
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
  refUpdates: readonly RefUpdateDto[],
  newDefaultBranch: string | null,
  pack: PushPackDto | null | undefined,
  stageId?: string,
): void {
  const now = nowUnixSecs();

  // 1. Atomic Ref CAS verification & mutation
  for (const update of refUpdates) {
    const rows = sql
      .exec<{ oid: ArrayBuffer }>("SELECT oid FROM git_refs WHERE name = ?", update.name)
      .toArray();
    const currentOid = rows[0] ? new Uint8Array(rows[0].oid) : null;
    const nextOid = checkRefTransition(update.name, currentOid, update.transition);
    if (nextOid === null) {
      sql.exec("DELETE FROM git_refs WHERE name = ?", update.name);
    } else if (currentOid === null) {
      sql.exec(
        "INSERT INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
        update.name,
        toSqlBlob(nextOid),
        now,
      );
    } else {
      sql.exec(
        "UPDATE git_refs SET oid = ?, updated_at = ? WHERE name = ?",
        toSqlBlob(nextOid),
        now,
        update.name,
      );
    }
  }

  // 2. Optional default branch update
  if (newDefaultBranch !== null) {
    sql.exec("UPDATE repo_meta SET default_branch = ? WHERE id = 1", newDefaultBranch);
  }

  // 3. Packfile metadata + object/commit index (inline or merged from staging)
  if (pack != null) {
    upsertPack(sql, pack.meta);
    if (stageId !== undefined) {
      mergeStagedIndexIntoRepo(sql, stageId, pack.meta.pack_id, false);
    } else if (pack.index.kind === "inline") {
      insertObjectsBatched(sql, pack.index.objects, false);
      insertCommitsBatched(sql, pack.index.commits);
    }
  }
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

function fetchCommitsBatch(
  sql: SqlStorage,
  oids: readonly string[],
  cache: Map<string, CommitRowDto | null>,
): void {
  for (let i = 0; i < oids.length; i += COMMIT_GRAPH_BATCH_SIZE) {
    const batch = oids.slice(i, i + COMMIT_GRAPH_BATCH_SIZE);
    for (const hex of batch) {
      if (!cache.has(hex)) {
        cache.set(hex, null);
      }
    }
    const rows = sql
      .exec<SqlCommitRow>(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
        JSON.stringify(batch),
      )
      .toArray();
    for (const row of rows) {
      const decoded = decodeCommitRow(row);
      cache.set(decoded.oid, decoded);
    }
  }
}

export function countReachableCommits(sql: SqlStorage, tip: string): number {
  const tipLower = tip.toLowerCase();
  const seen = new Set<string>([tipLower]);
  let queue: string[] = [tipLower];
  let head = 0;
  let count = 0;

  while (head < queue.length) {
    const batchEnd = Math.min(head + COMMIT_GRAPH_BATCH_SIZE, queue.length);
    const batch = queue.slice(head, batchEnd);
    head = batchEnd;
    if (head >= 4096 && head * 2 >= queue.length) {
      queue = queue.slice(head);
      head = 0;
    }

    const rows = sql
      .exec<{ oid: ArrayBuffer; parents: ArrayBuffer }>(
        "SELECT oid, parents FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
        JSON.stringify(batch),
      )
      .toArray();

    for (const row of rows) {
      count++;
      const parents = decodeParentsBlob(row.oid.byteLength, row.parents);
      for (const parentHex of parents) {
        if (!seen.has(parentHex)) {
          seen.add(parentHex);
          queue.push(parentHex);
        }
      }
    }
  }

  return count;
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
    const tipHex = query.tip.toLowerCase();
    const normalizedCursor = cursorHex !== null ? cursorHex.toLowerCase() : null;
    const heap = new CommitMaxHeap();
    const visited = new Set<string>();
    const cache = new Map<string, CommitRowDto | null>();
    let arrival = 0;

    fetchCommitsBatch(sql, [tipHex], cache);
    const first = cache.get(tipHex) ?? null;
    if (first !== null) {
      visited.add(first.oid);
      arrival += 1;
      heap.push({ row: first, arrival });
    }

    let pastCursor = normalizedCursor === null;
    const collected: CommitRowDto[] = [];
    while (heap.size > 0) {
      const { row } = heap.pop()!;

      if (!pastCursor) {
        if (normalizedCursor === row.oid) {
          pastCursor = true;
        }
      } else {
        collected.push(row);
        if (collected.length > limit) {
          break;
        }
      }

      const unvisitedParents: string[] = [];
      for (const pHex of row.parents) {
        if (!visited.has(pHex)) {
          visited.add(pHex);
          unvisitedParents.push(pHex);
        }
      }
      if (unvisitedParents.length === 0) {
        continue;
      }

      const toFetch: string[] = [];
      const queuedFetch = new Set<string>();
      for (const pHex of unvisitedParents) {
        if (!cache.has(pHex) && !queuedFetch.has(pHex)) {
          queuedFetch.add(pHex);
          toFetch.push(pHex);
        }
      }
      if (toFetch.length > 0) {
        if (toFetch.length < COMMIT_GRAPH_BATCH_SIZE) {
          for (const item of heap.peekAll()) {
            for (const hp of item.row.parents) {
              if (!visited.has(hp) && !cache.has(hp) && !queuedFetch.has(hp)) {
                queuedFetch.add(hp);
                toFetch.push(hp);
                if (toFetch.length >= COMMIT_GRAPH_BATCH_SIZE) {
                  break;
                }
              }
            }
            if (toFetch.length >= COMMIT_GRAPH_BATCH_SIZE) {
              break;
            }
          }
        }
        fetchCommitsBatch(sql, toFetch, cache);
      }

      for (const pHex of unvisitedParents) {
        const pRow = cache.get(pHex);
        if (pRow) {
          arrival += 1;
          heap.push({ row: pRow, arrival });
        }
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

export function applyCompaction(
  sql: SqlStorage,
  swapTx: CompactionSwapTxDto,
  stageId?: string,
): void {
  // 1. Insert the new consolidated L1 pack metadata row.
  upsertPack(sql, swapTx.new_pack);

  // 2. Re-point surviving reachable objects to the new L1 pack (inline or merged from staging).
  if (stageId !== undefined) {
    mergeStagedIndexIntoRepo(sql, stageId, swapTx.new_pack.pack_id, true);
  } else if (swapTx.objects.kind === "inline") {
    insertObjectsBatched(sql, swapTx.objects.objects, true);
  }

  // 3. Prune unreachable object rows still pointing to retired packs, and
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

  // 4. Prune unreachable commit-graph rows and clear pending schedule.
  sql.exec(
    "DELETE FROM git_commits WHERE NOT EXISTS (SELECT 1 FROM git_objects WHERE git_objects.oid = git_commits.oid)",
  );
  sql.exec("DELETE FROM compaction_schedule WHERE id = 1");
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
 * Streaming binary/UTF-8 writer targeting R2: writes a single `bucket.put()`
 * when the total payload stays below `partSizeBytes`, or lazily switches to a
 * bounded-concurrency R2 multipart upload (`maxConcurrency = 4` by default)
 * once buffered bytes reach `partSizeBytes`, sorting `{ partNumber, etag }`
 * before `complete()` and cleanly awaiting/aborting on any failure.
 */
export class R2ChunkedWriter {
  private readonly bucket: R2ChunkedWriterBucket;
  private readonly key: string;
  private readonly partSizeBytes: number;
  private readonly contentType: string;
  private readonly maxConcurrency: number;
  private chunks: Uint8Array[] = [];
  private bufferedBytes = 0;
  private upload: Pick<R2MultipartUpload, "uploadPart" | "complete" | "abort"> | null = null;
  private uploadedParts: R2UploadedPart[] = [];
  private readonly inFlight = new Set<Promise<void>>();
  private hasError = false;
  private firstError: unknown = null;
  private nextPartNumber = 1;
  private closed = false;

  constructor(
    bucket: R2ChunkedWriterBucket,
    key: string,
    partSizeBytes = DEFAULT_R2_MULTIPART_PART_BYTES,
    contentType = "application/gzip",
    maxConcurrency = DEFAULT_R2_MULTIPART_CONCURRENCY,
  ) {
    if (!Number.isSafeInteger(partSizeBytes) || partSizeBytes <= 0) {
      throw PortBridgeError.invalidInput(`invalid R2ChunkedWriter partSizeBytes: ${partSizeBytes}`);
    }
    if (!Number.isSafeInteger(maxConcurrency) || maxConcurrency <= 0) {
      throw PortBridgeError.invalidInput(
        `invalid R2ChunkedWriter maxConcurrency: ${maxConcurrency}`,
      );
    }
    this.bucket = bucket;
    this.key = key;
    this.partSizeBytes = partSizeBytes;
    this.contentType = contentType;
    this.maxConcurrency = maxConcurrency;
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

  private recordError(err: unknown): void {
    if (!this.hasError) {
      this.hasError = true;
      this.firstError = err;
    }
  }

  private schedulePartUpload(partNumber: number, partBytes: Uint8Array): void {
    const upload = this.upload!;
    let rawPromise: Promise<R2UploadedPart>;
    try {
      rawPromise = upload.uploadPart(partNumber, partBytes);
    } catch (err) {
      this.recordError(err);
      return;
    }
    let task!: Promise<void>;
    task = rawPromise.then(
      (uploaded) => {
        this.uploadedParts.push(uploaded);
        this.inFlight.delete(task);
      },
      (err: unknown) => {
        this.recordError(err);
        this.inFlight.delete(task);
      },
    );
    this.inFlight.add(task);
  }

  async writeBytes(bytes: Uint8Array): Promise<void> {
    if (this.closed) {
      throw PortBridgeError.invalidInput("R2ChunkedWriter is already closed");
    }
    if (this.hasError) {
      await this.abort();
      throw this.firstError;
    }
    if (bytes.byteLength === 0) {
      return;
    }
    this.chunks.push(bytes);
    this.bufferedBytes += bytes.byteLength;

    try {
      while (this.bufferedBytes >= this.partSizeBytes) {
        if (this.hasError) {
          throw this.firstError;
        }
        while (this.inFlight.size >= this.maxConcurrency) {
          await Promise.race(this.inFlight);
          if (this.hasError) {
            throw this.firstError;
          }
        }
        if (this.upload === null) {
          this.upload = await this.bucket.createMultipartUpload(this.key, {
            httpMetadata: { contentType: this.contentType },
          });
        }
        const partBytes = this.takeExactPart();
        this.schedulePartUpload(this.nextPartNumber++, partBytes);
        if (this.hasError) {
          throw this.firstError;
        }
      }
    } catch (err) {
      await this.abort();
      throw err;
    }
  }

  async write(text: string): Promise<void> {
    if (this.closed) {
      throw PortBridgeError.invalidInput("R2ChunkedWriter is already closed");
    }
    if (text.length === 0) {
      if (this.hasError) {
        await this.abort();
        throw this.firstError;
      }
      return;
    }
    await this.writeBytes(TEXT_ENCODER.encode(text));
  }

  async finish(): Promise<void> {
    if (this.closed) {
      throw PortBridgeError.invalidInput("R2ChunkedWriter is already closed");
    }
    this.closed = true;

    try {
      if (this.hasError) {
        throw this.firstError;
      }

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
        while (this.inFlight.size >= this.maxConcurrency) {
          await Promise.race(this.inFlight);
          if (this.hasError) {
            throw this.firstError;
          }
        }
        const finalPart = concatChunks(this.chunks, this.bufferedBytes);
        this.chunks = [];
        this.bufferedBytes = 0;
        this.schedulePartUpload(this.nextPartNumber++, finalPart);
      }

      if (this.inFlight.size > 0) {
        await Promise.all(this.inFlight);
      }
      if (this.hasError) {
        throw this.firstError;
      }

      this.uploadedParts.sort((a, b) => a.partNumber - b.partNumber);
      await this.upload.complete(this.uploadedParts);
      this.upload = null;
      this.uploadedParts = [];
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
    if (this.inFlight.size > 0) {
      await Promise.all(this.inFlight);
    }
    this.uploadedParts = [];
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

  const writer = new R2ChunkedWriter(
    bucket,
    snapshotKey,
    DEFAULT_R2_MULTIPART_PART_BYTES,
    "application/gzip",
  );
  const compressor = new CompressionStream("gzip");
  const gzWriter = compressor.writable.getWriter();
  const gzReader = compressor.readable.getReader();

  let hasPumpError = false;
  let pumpError: unknown = null;
  const pumpCompressed = (async () => {
    try {
      while (true) {
        const { done, value } = await gzReader.read();
        if (done) {
          break;
        }
        if (value && value.byteLength > 0) {
          await writer.writeBytes(value);
        }
      }
    } catch (err) {
      hasPumpError = true;
      pumpError = err;
      await gzReader.cancel(err).catch(() => {});
      throw err;
    } finally {
      gzReader.releaseLock();
    }
  })();
  // Prevent unhandled rejection if the producer fails before awaiting pumpCompressed.
  pumpCompressed.catch(() => {});

  const writeText = async (text: string): Promise<void> => {
    if (text.length === 0) {
      return;
    }
    if (hasPumpError) {
      throw pumpError;
    }
    await gzWriter.write(TEXT_ENCODER.encode(text));
  };

  let gzClosed = false;
  try {
    // Line 1 (header, 5 elements):
    // ["h","<object_format>","<default_branch>"|null,{<refs_map>},[<packs_array>]]\n
    await writeText(
      `["h",${JSON.stringify(meta.object_format)},${JSON.stringify(meta.default_branch)},${JSON.stringify(refSnapshot.refs)},[`,
    );
    for (let i = 0; i < packs.length; i++) {
      await writeText((i > 0 ? "," : "") + JSON.stringify(packs[i]));
    }
    await writeText("]]\n");

    // Object rows (8 elements):
    // ["o","<oid_hex>",<kind_u8>,"<pack_id>",<pack_offset>,<compressed_len>,<uncompressed_len>,"<delta_base_hex>"|null]\n
    let lastObjectRowid = 0;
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
        const oidHex = new Uint8Array(row.oid).toHex();
        const deltaBaseHex =
          row.delta_base !== null ? new Uint8Array(row.delta_base).toHex() : null;
        buf += `${JSON.stringify([
          "o",
          oidHex,
          row.kind,
          row.pack_id,
          row.pack_offset,
          row.compressed_len,
          row.uncompressed_len,
          deltaBaseHex,
        ])}\n`;
        if (buf.length >= SNAPSHOT_TEXT_FLUSH_CHARS) {
          await writeText(buf);
          buf = "";
        }
      }
      if (buf.length > 0) {
        await writeText(buf);
      }
      lastObjectRowid = rows[rows.length - 1]!.rowid;
      if (rows.length < SNAPSHOT_PAGE_SIZE) {
        break;
      }
    }

    // Commit rows (8 elements):
    // ["c","<oid_hex>","<tree_oid_hex>",["<parent_hex>",...],<author_time>,<committer_time>,"<author_line>","<summary>"]\n
    let lastCommitRowid = 0;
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
        buf += `${JSON.stringify([
          "c",
          commit.oid,
          commit.tree_oid,
          commit.parents,
          commit.author_time,
          commit.committer_time,
          commit.author_line,
          commit.summary,
        ])}\n`;
        if (buf.length >= SNAPSHOT_TEXT_FLUSH_CHARS) {
          await writeText(buf);
          buf = "";
        }
      }
      if (buf.length > 0) {
        await writeText(buf);
      }
      lastCommitRowid = rows[rows.length - 1]!.rowid;
      if (rows.length < SNAPSHOT_PAGE_SIZE) {
        break;
      }
    }

    await gzWriter.close();
    gzClosed = true;
    await pumpCompressed;
    await writer.finish();
  } catch (err) {
    const rootErr = hasPumpError ? pumpError : err;
    if (!gzClosed) {
      await gzWriter.abort(rootErr).catch(() => {});
    }
    await pumpCompressed.catch(() => {});
    await writer.abort();
    throw rootErr;
  } finally {
    gzWriter.releaseLock();
  }
}
