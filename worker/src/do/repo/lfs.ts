import { nowUnixSecs } from "../util.js";

export interface StoredLfsObjectDto {
  oid: string;
  size: number;
  created_at: number;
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

export function hasLfsObjects(sql: SqlStorage): boolean {
  return sql.exec<{ one: number }>("SELECT 1 AS one FROM lfs_objects LIMIT 1").toArray().length > 0;
}
