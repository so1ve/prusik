import { PortBridgeError } from "../../lib/errors.js";
import type { HostedRepoDto, RepoPatchDto } from "../../types.js";
import { mergeRepoPatch, parseRepoRow, type RepoRow } from "../util.js";
import { clearRepoAlarms } from "./alarm.js";

type ImportStatusKindStr = "fetching" | "present" | "partial" | "failed";
type HandoverPhaseStr =
  | "none"
  | "pending"
  | "acked"
  | "completed"
  | "cancelled"
  | "quarantined";

export interface ImportStateDto {
  repo: string;
  source_url: string;
  status: ImportStatusKindStr;
  message: string | null;
  updated_at: number;
}

export interface HandoverRecordDto {
  repo: string;
  target_knot: string;
  target_url: string;
  phase: HandoverPhaseStr;
  updated_at: number;
}

export interface StorageUsageDto {
  pack_bytes: number;
  lfs_bytes: number;
  blob_bytes: number;
}

export function loadRepoMeta(sql: SqlStorage): HostedRepoDto | null {
  const row = sql
    .exec<RepoRow>(
      "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repo_meta WHERE id = 1",
    )
    .toArray()[0];

  return row ? parseRepoRow(row) : null;
}

export function requireRepoMeta(sql: SqlStorage): HostedRepoDto {
  const meta = loadRepoMeta(sql);
  if (!meta) {
    throw PortBridgeError.notFound("repository not found");
  }

  return meta;
}

export function createRepo(storage: DurableObjectStorage, repo: HostedRepoDto): void {
  storage.transactionSync(() => {
    if (loadRepoMeta(storage.sql) !== null) {
      throw PortBridgeError.alreadyExists(repo.did);
    }
    storage.sql.exec(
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
}

export function updateRepo(storage: DurableObjectStorage, patch: RepoPatchDto): HostedRepoDto {
  return storage.transactionSync(() => {
    const next = mergeRepoPatch(requireRepoMeta(storage.sql), patch);
    storage.sql.exec(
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

export async function deleteRepo(storage: DurableObjectStorage): Promise<void> {
  storage.transactionSync(() => {
    const tables = storage.sql
      .exec<{ name: string }>(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name != '_schema_migrations'",
      )
      .toArray();
    for (const { name } of tables) {
      const quoted = `"${name.replace(/"/g, '""')}"`;
      storage.sql.exec(`DELETE FROM ${quoted}`);
    }
  });

  await clearRepoAlarms(storage);
}

export function computeStorageUsage(sql: SqlStorage): StorageUsageDto {
  const packBytes =
    sql
      .exec<{ total: number }>(
        "SELECT COALESCE(SUM(byte_size), 0) AS total FROM git_packs WHERE state = 'active'",
      )
      .toArray()[0]?.total ?? 0;
  const lfsBytes =
    sql
      .exec<{ total: number }>("SELECT COALESCE(SUM(size), 0) AS total FROM lfs_objects")
      .toArray()[0]?.total ?? 0;
  const blobBytes =
    sql
      .exec<{ total: number }>("SELECT COALESCE(SUM(size), 0) AS total FROM blobs")
      .toArray()[0]?.total ?? 0;

  return {
    pack_bytes: Math.max(0, packBytes),
    lfs_bytes: Math.max(0, lfsBytes),
    blob_bytes: Math.max(0, blobBytes),
  };
}

function decodeImportStatus(status: string): ImportStatusKindStr {
  switch (status) {
    case "fetching":
    case "present":
    case "partial":
    case "failed":
      return status;
    default:
      throw PortBridgeError.corrupt(`bad import status ${status}`);
  }
}

function decodeHandoverPhase(phase: string): HandoverPhaseStr {
  switch (phase) {
    case "none":
    case "pending":
    case "acked":
    case "completed":
    case "cancelled":
    case "quarantined":
      return phase;
    default:
      throw PortBridgeError.corrupt(`bad handover phase ${phase}`);
  }
}

export function getImportState(sql: SqlStorage, repoDid: string): ImportStateDto | null {
  const row = sql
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
    repo: repoDid,
    source_url: row.source_url,
    status: decodeImportStatus(row.status),
    message: row.message,
    updated_at: row.updated_at,
  };
}

export function putImportState(sql: SqlStorage, state: ImportStateDto): void {
  sql.exec(
    "INSERT OR REPLACE INTO import_state (id, source_url, status, message, updated_at) VALUES (1, ?, ?, ?, ?)",
    state.source_url,
    state.status,
    state.message ?? null,
    state.updated_at,
  );
  if (state.status === "failed") {
    console.error(
      JSON.stringify({
        event: "repo_import_failed",
        repo: state.repo,
        source_url: state.source_url,
        message: state.message ?? null,
      }),
    );
  }
}

export function getHandover(sql: SqlStorage, repoDid: string): HandoverRecordDto | null {
  const row = sql
    .exec<{
      target_knot: string;
      target_url: string;
      phase: string;
      updated_at: number;
    }>("SELECT target_knot, target_url, phase, updated_at FROM handover_state WHERE id = 1")
    .toArray()[0];
  if (!row) {
    return null;
  }

  return {
    repo: repoDid,
    target_knot: row.target_knot,
    target_url: row.target_url,
    phase: decodeHandoverPhase(row.phase),
    updated_at: row.updated_at,
  };
}

export function putHandover(sql: SqlStorage, record: HandoverRecordDto): void {
  sql.exec(
    "INSERT OR REPLACE INTO handover_state (id, target_knot, target_url, phase, token_hash, updated_at) VALUES (1, ?, ?, ?, '', ?)",
    record.target_knot,
    record.target_url,
    record.phase,
    record.updated_at,
  );
}
