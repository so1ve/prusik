//! Repository schema initialization, staged pack index tables, and `repo_meta`
//! lookups.

use prusik_ports::{HostedRepo, PortError};
use prusik_types::UnixSeconds;

use crate::migrations::REPO_MIGRATIONS;
use crate::session::{SqlExt, SqlParam, SqlSession, apply_migrations};

/// DDL for transient staging tables used to stream large out-of-band pack
/// indexes (`PackIndex::Staged` / `CompactionIndex::Staged`) before atomically
/// merging them into `git_objects` and `git_commits`.
pub const STAGED_INDEX_TABLES_SQL: &str = "\
CREATE TABLE IF NOT EXISTS _staged_git_objects (
    stage_id TEXT NOT NULL,
    oid BLOB NOT NULL,
    kind INTEGER NOT NULL,
    pack_offset INTEGER NOT NULL,
    compressed_len INTEGER NOT NULL,
    uncompressed_len INTEGER NOT NULL,
    delta_base BLOB,
    PRIMARY KEY (stage_id, oid)
);
CREATE TABLE IF NOT EXISTS _staged_git_commits (
    stage_id TEXT NOT NULL,
    oid BLOB NOT NULL,
    tree_oid BLOB NOT NULL,
    parents BLOB NOT NULL,
    author_time INTEGER NOT NULL,
    committer_time INTEGER NOT NULL,
    author_line TEXT NOT NULL,
    summary TEXT NOT NULL,
    PRIMARY KEY (stage_id, oid)
);";

/// Applies canonical per-repository schema migrations (`sql/repo/`).
pub fn migrate_repo<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
) -> Result<(), PortError> {
    apply_migrations(session, REPO_MIGRATIONS, now)
}

/// Ensures transient staged pack index tables exist and clears any abandoned
/// staging rows left behind by an earlier crashed request.
pub fn init_staged_index_tables<S: SqlSession + ?Sized>(session: &S) -> Result<(), PortError> {
    session.transaction(|tx| {
        tx.exec_batch(STAGED_INDEX_TABLES_SQL)?;
        tx.exec("DELETE FROM _staged_git_objects", &[])?;
        tx.exec("DELETE FROM _staged_git_commits", &[])?;
        Ok(())
    })
}

/// Removes all staged object and commit rows belonging to `stage_id`.
pub fn clear_staged_index<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
) -> Result<(), PortError> {
    let params = [SqlParam::Text(stage_id)];
    session.exec(
        "DELETE FROM _staged_git_objects WHERE stage_id = ?",
        &params,
    )?;
    session.exec(
        "DELETE FROM _staged_git_commits WHERE stage_id = ?",
        &params,
    )?;
    Ok(())
}

/// Loads the singleton `repo_meta` row if this repository has been initialized.
pub fn load_repo_meta<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Option<HostedRepo>, PortError> {
    session.fetch_opt(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at \
         FROM repo_meta WHERE id = 1",
        &[],
    )
}

/// Loads the singleton `repo_meta` row or returns [`PortError::NotFound`].
pub fn require_repo_meta<S: SqlSession + ?Sized>(session: &S) -> Result<HostedRepo, PortError> {
    load_repo_meta(session)?.ok_or_else(|| PortError::NotFound("repository not found".to_owned()))
}
