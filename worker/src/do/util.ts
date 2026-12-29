import type {
  ContributionPolicyStr,
  HostedRepoDto,
  ObjectFormatStr,
  RepoPatchDto,
  VisibilityStr,
} from "../types.js";

const MAX_GET_RANDOM_VALUES_BYTES = 65_536;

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

export function nowUnixMicros(): number {
  return Date.now() * 1000;
}

export function nowUnixMicrosBigInt(): bigint {
  return BigInt(Date.now()) * 1000n;
}

export function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let offset = 0; offset < len; offset += MAX_GET_RANDOM_VALUES_BYTES) {
    const end = Math.min(offset + MAX_GET_RANDOM_VALUES_BYTES, len);
    crypto.getRandomValues(out.subarray(offset, end));
  }
  return out;
}

/**
 * Splits a SQL migration script into executable statements, stripping `--` and
 * `/* ... *\/` comments while preserving semicolons inside quoted literals.
 */
export function splitSqlStatements(sqlText: string): string[] {
  const statements: string[] = [];
  let current = "";
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < sqlText.length; i++) {
    const ch = sqlText[i]!;
    const next = sqlText[i + 1];

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        current += "\n";
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      }
      continue;
    }

    if (inSingleQuote) {
      current += ch;
      if (ch === "'") {
        if (next === "'") {
          current += next;
          i++;
        } else {
          inSingleQuote = false;
        }
      }
      continue;
    }

    if (inDoubleQuote) {
      current += ch;
      if (ch === '"') {
        if (next === '"') {
          current += next;
          i++;
        } else {
          inDoubleQuote = false;
        }
      }
      continue;
    }

    if (ch === "-" && next === "-") {
      inLineComment = true;
      i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i++;
      continue;
    }

    if (ch === "'") {
      inSingleQuote = true;
      current += ch;
      continue;
    }

    if (ch === '"') {
      inDoubleQuote = true;
      current += ch;
      continue;
    }

    if (ch === ";") {
      const trimmed = current.trim();
      if (trimmed.length > 0) {
        statements.push(trimmed);
      }
      current = "";
      continue;
    }

    current += ch;
  }

  const trailing = current.trim();
  if (trailing.length > 0) {
    statements.push(trailing);
  }
  return statements;
}

/**
 * Applies versioned SQL migrations tracked in `_schema_migrations`.
 *
 * Call inside `ctx.storage.transactionSync(...)` (or pass `DurableObjectStorage`
 * to `applyMigrationsInTransaction`) so all pending migrations execute
 * atomically in one SQLite transaction.
 */
export function applyMigrations(
  sql: SqlStorage,
  migrations: readonly SchemaMigration[],
): void {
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
    for (const stmt of splitSqlStatements(migration.sql)) {
      sql.exec(stmt);
    }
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
  const existing = sql
    .exec<{ one: number }>(`SELECT 1 AS one FROM ${table} WHERE issuer = ? AND jti = ?`, issuer, jti)
    .toArray();
  if (existing.length > 0) {
    return false;
  }
  sql.exec(
    `INSERT INTO ${table} (issuer, jti, expires_micros) VALUES (?, ?, ?)`,
    issuer,
    jti,
    expiresMicros,
  );
  return true;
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
