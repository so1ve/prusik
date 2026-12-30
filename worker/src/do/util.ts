import type {
  ContributionPolicyStr,
  HostedRepoDto,
  ObjectFormatStr,
  RepoPatchDto,
  VisibilityStr,
} from "../types.js";

export interface SchemaMigration {
  readonly version: number;
  readonly sql: string;
}

export type RepoRow = {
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
};

export function nowUnixSecs(): number {
  return Math.floor(Date.now() / 1000);
}

function nowUnixMicros(): number {
  return Date.now() * 1000;
}

function applyMigrations(sql: SqlStorage, migrations: readonly SchemaMigration[]): void {
  sql.exec(
    "CREATE TABLE IF NOT EXISTS _schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
  );
  const applied = new Set(
    sql
      .exec<{ version: number }>("SELECT version FROM _schema_migrations")
      .toArray()
      .map((row) => row.version),
  );
  const ordered = [...migrations].sort((a, b) => a.version - b.version);
  const now = nowUnixSecs();
  for (const migration of ordered) {
    if (applied.has(migration.version)) {
      continue;
    }
    sql.exec(migration.sql);
    sql.exec(
      "INSERT INTO _schema_migrations (version, applied_at) VALUES (?, ?)",
      migration.version,
      now,
    );
  }
}

export function applyMigrationsInTransaction(
  storage: Pick<DurableObjectStorage, "sql" | "transactionSync">,
  migrations: readonly SchemaMigration[],
): void {
  storage.transactionSync(() => {
    applyMigrations(storage.sql, migrations);
  });
}

export function parseRepoRow(row: RepoRow): HostedRepoDto {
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

export function mergeRepoPatch(current: HostedRepoDto, patch: RepoPatchDto): HostedRepoDto {
  const hasDescription = Object.prototype.hasOwnProperty.call(patch, "description");
  return {
    ...current,
    name: patch.name ?? current.name,
    rkey: patch.rkey ?? current.rkey,
    default_branch: patch.default_branch ?? current.default_branch,
    visibility: patch.visibility ?? current.visibility,
    contribution_policy: patch.contribution_policy ?? current.contribution_policy,
    description: hasDescription ? (patch.description ?? null) : current.description,
  };
}

export function admitJtiInTable(
  sql: SqlStorage,
  table: "jti_seen" | "knot_jti",
  issuer: string,
  jti: string,
  expiresMicros: number,
): boolean {
  sql.exec(`DELETE FROM ${table} WHERE expires_micros <= ?`, nowUnixMicros());
  return (
    sql
      .exec<{ one: number }>(
        `INSERT OR IGNORE INTO ${table} (issuer, jti, expires_micros) VALUES (?, ?, ?) RETURNING 1 AS one`,
        issuer,
        jti,
        expiresMicros,
      )
      .toArray().length > 0
  );
}

export function paginateLimitPlusOne<T, C>(
  items: T[],
  limit: number,
  getCursor: (item: T) => C,
): { items: T[]; nextCursor: C | null } {
  const hasMore = items.length > limit;
  if (hasMore) {
    items.length = limit;
  }
  const last = items[items.length - 1];
  return {
    items,
    nextCursor: hasMore && last !== undefined ? getCursor(last) : null,
  };
}
