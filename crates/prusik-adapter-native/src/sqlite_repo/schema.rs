use std::collections::HashSet;
use std::path::Path;

use prusik_ports::{HostedRepo, PortError, RepoPatch};
use prusik_types::RepoDid;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::sqlite_util::{map_sql, open_sqlite, parse_hosted_repo_row};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS repo_meta (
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
);

CREATE TABLE IF NOT EXISTS git_refs (
    name TEXT PRIMARY KEY,
    oid BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS git_packs (
    pack_id TEXT PRIMARY KEY,
    level INTEGER NOT NULL DEFAULT 0,
    byte_size INTEGER NOT NULL,
    object_count INTEGER NOT NULL,
    inline_bytes BLOB,
    state TEXT NOT NULL CHECK (state IN ('active', 'retiring')),
    retiring_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS git_objects (
    oid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    pack_id TEXT NOT NULL,
    pack_offset INTEGER NOT NULL,
    compressed_len INTEGER NOT NULL,
    uncompressed_len INTEGER NOT NULL,
    delta_base BLOB
);
CREATE INDEX IF NOT EXISTS git_objects_pack ON git_objects (pack_id);

CREATE TABLE IF NOT EXISTS git_commits (
    oid BLOB PRIMARY KEY,
    tree_oid BLOB NOT NULL,
    parents BLOB NOT NULL,
    author_time INTEGER NOT NULL,
    committer_time INTEGER NOT NULL,
    author_line TEXT NOT NULL,
    summary TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS at_records (
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (collection, rkey)
);

CREATE TABLE IF NOT EXISTS at_commit (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cid TEXT NOT NULL,
    rev TEXT NOT NULL,
    data_cid TEXT NOT NULL,
    body BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS social_index (
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    author TEXT NOT NULL,
    parent TEXT,
    erased INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (collection, rkey)
);

CREATE TABLE IF NOT EXISTS private_leases (
    indexer_did TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL,
    lease_seconds INTEGER NOT NULL DEFAULT 0,
    notify_url TEXT,
    lease_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS lease_counter (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS outbox (
    rev TEXT PRIMARY KEY,
    visibility TEXT NOT NULL,
    frame BLOB NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS jti_seen (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_micros INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
);

CREATE TABLE IF NOT EXISTS blobs (
    cid TEXT PRIMARY KEY,
    mime_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    rev TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS lfs_objects (
    oid TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS import_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    source_url TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('fetching', 'present', 'partial', 'failed')),
    message TEXT,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS handover_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    target_knot TEXT NOT NULL,
    target_url TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('none', 'pending', 'acked', 'completed', 'cancelled', 'quarantined')),
    token_hash TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS compaction_schedule (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    scheduled_at INTEGER NOT NULL
);
"#;

pub(super) fn sanitize_did(did: &RepoDid) -> String {
    let mut out = String::with_capacity(did.as_str().len());
    for ch in did.as_str().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }

    out
}

pub(super) fn open_connection(path: Option<&Path>) -> Result<Connection, PortError> {
    let conn = open_sqlite(path, SCHEMA_SQL, true)?;
    migrate_schema(&conn)?;

    Ok(conn)
}

fn migrate_schema(conn: &Connection) -> Result<(), PortError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(private_leases)")
        .map_err(map_sql)?;
    let cols: HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(map_sql)?
        .collect::<Result<HashSet<_>, _>>()
        .map_err(map_sql)?;
    if !cols.contains("lease_seconds") {
        conn.execute(
            "ALTER TABLE private_leases ADD COLUMN lease_seconds INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(map_sql)?;
    }
    if !cols.contains("lease_version") {
        conn.execute(
            "ALTER TABLE private_leases ADD COLUMN lease_version INTEGER NOT NULL DEFAULT 1",
            [],
        )
        .map_err(map_sql)?;
    }

    Ok(())
}

pub(super) fn load_repo_meta(conn: &Connection) -> Result<Option<HostedRepo>, PortError> {
    conn.query_row(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repo_meta WHERE id = 1",
        [],
        |row| Ok(parse_hosted_repo_row(row)),
    )
    .optional()
    .map_err(map_sql)?
    .transpose()
}

pub(super) fn create_repo(conn: &mut Connection, repo: &HostedRepo) -> Result<(), PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    if load_repo_meta(&tx)?.is_some() {
        return Err(PortError::AlreadyExists(repo.did.as_str().to_owned()));
    }
    tx.execute(
        "INSERT INTO repo_meta (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            repo.did.as_str(),
            repo.owner.as_str(),
            repo.rkey.as_str(),
            repo.name.as_str(),
            repo.object_format.as_str(),
            repo.visibility.as_str(),
            repo.contribution_policy.as_str(),
            repo.default_branch.as_str(),
            repo.description.as_deref(),
            repo.created_at_secs,
        ],
    )
    .map_err(map_sql)?;
    tx.commit().map_err(map_sql)?;

    Ok(())
}

pub(super) fn update_repo(
    conn: &mut Connection,
    repo_did: &RepoDid,
    patch: RepoPatch,
) -> Result<HostedRepo, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let mut current =
        load_repo_meta(&tx)?.ok_or_else(|| PortError::NotFound(repo_did.as_str().to_owned()))?;
    current.apply_patch(patch);
    tx.execute(
        "UPDATE repo_meta SET name = ?1, rkey = ?2, default_branch = ?3, visibility = ?4, contribution_policy = ?5, description = ?6 WHERE id = 1",
        params![
            current.name.as_str(),
            current.rkey.as_str(),
            current.default_branch.as_str(),
            current.visibility.as_str(),
            current.contribution_policy.as_str(),
            current.description.as_deref(),
        ],
    )
    .map_err(map_sql)?;
    tx.commit().map_err(map_sql)?;

    Ok(current)
}
