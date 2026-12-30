import { bytesEqual, toSqlBlob } from "../../lib/encoding.js";
import { PortBridgeError } from "../../lib/errors.js";
import type { HostedRepoDto, ObjectFormatStr } from "../../types.js";
import { nowUnixSecs, paginateLimitPlusOne } from "../util.js";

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
}

export interface StoredLfsObjectDto {
  oid: string;
  size: number;
  created_at: number;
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
  for (const loc of objects) {
    sql.exec(
      `INSERT INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(oid) DO UPDATE SET
         pack_id = excluded.pack_id,
         pack_offset = excluded.pack_offset,
         compressed_len = excluded.compressed_len,
         uncompressed_len = excluded.uncompressed_len,
         kind = excluded.kind,
         delta_base = NULL
       WHERE git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL`,
      toSqlBlob(Uint8Array.fromHex(loc.oid)),
      objectKindToInt(loc.kind),
      loc.pack_id,
      loc.pack_offset,
      loc.compressed_len,
      loc.uncompressed_len,
      loc.delta_base !== null ? toSqlBlob(Uint8Array.fromHex(loc.delta_base)) : null,
    );
  }

  // 5. Commit-graph rows
  for (const c of commits) {
    const parentBytes = c.parents.map((p) => Uint8Array.fromHex(p));
    const totalParentBytes = parentBytes.reduce((sum, p) => sum + p.byteLength, 0);
    const parentsBlob = new Uint8Array(totalParentBytes);
    let off = 0;
    for (const p of parentBytes) {
      parentsBlob.set(p, off);
      off += p.byteLength;
    }
    sql.exec(
      "INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES (?, ?, ?, ?, ?, ?, ?)",
      toSqlBlob(Uint8Array.fromHex(c.oid)),
      toSqlBlob(Uint8Array.fromHex(c.tree_oid)),
      parentsBlob,
      c.author_time,
      c.committer_time,
      c.author_line,
      c.summary,
    );
  }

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

export function applyCompaction(sql: SqlStorage, swapTx: CompactionSwapTxDto): void {
  // 1. Insert the new consolidated L1 pack metadata row.
  upsertPack(sql, swapTx.new_pack);

  // 2. Re-point every surviving reachable object to the new L1 pack.
  for (const loc of swapTx.new_objects) {
    sql.exec(
      "INSERT OR REPLACE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES (?, ?, ?, ?, ?, ?, ?)",
      toSqlBlob(Uint8Array.fromHex(loc.oid)),
      objectKindToInt(loc.kind),
      loc.pack_id,
      loc.pack_offset,
      loc.compressed_len,
      loc.uncompressed_len,
      loc.delta_base !== null ? toSqlBlob(Uint8Array.fromHex(loc.delta_base)) : null,
    );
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

export function recordLfsObject(sql: SqlStorage, oid: string, size: number): void {
  sql.exec(
    "INSERT OR REPLACE INTO lfs_objects (oid, size, created_at) VALUES (?, ?, ?)",
    oid,
    Math.max(0, Math.floor(size)),
    nowUnixSecs(),
  );
}

export function lookupLfsObjects(
  sql: SqlStorage,
  oids: readonly string[],
): Record<string, number> {
  const found: Record<string, number> = {};
  if (oids.length === 0) {
    return found;
  }
  const rows = sql
    .exec<{ oid: string; size: number }>(
      "SELECT oid, size FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?))",
      JSON.stringify(oids),
    )
    .toArray();
  for (const row of rows) {
    found[row.oid] = Math.max(0, row.size);
  }
  return found;
}

export function listLfsObjects(sql: SqlStorage): StoredLfsObjectDto[] {
  return sql
    .exec<{ oid: string; size: number; created_at: number }>(
      "SELECT oid, size, created_at FROM lfs_objects ORDER BY created_at ASC, oid ASC",
    )
    .toArray()
    .map((row) => ({
      oid: row.oid,
      size: Math.max(0, row.size),
      created_at: row.created_at,
    }));
}

export function deleteLfsObjects(sql: SqlStorage, oids: readonly string[]): number {
  if (oids.length === 0) {
    return 0;
  }
  return sql.exec(
    "DELETE FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?))",
    JSON.stringify(oids),
  ).rowsWritten;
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
