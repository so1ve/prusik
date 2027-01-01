//! Repository lifecycle, pull mirror persistence, and storage usage queries.

use prusik_ports::{
    HandoverRecord, HostedRepo, ImportState, PortError, PullMirrorState, PullMirrorSyncStatus,
    RepoPatch,
};
use prusik_types::StorageUsage;

use super::schema;
use crate::session::{
    FromRow, MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT, RowCursor, SqlExt, SqlParam, SqlSession,
    clamping_u64, impl_from_row,
};

impl_from_row!(ImportState {
    source_url,
    status,
    message,
    updated_at,
});

impl_from_row!(HandoverRecord {
    target_knot,
    target_url,
    phase,
    updated_at,
});

impl FromRow for PullMirrorState {
    fn from_cursor(cur: &mut RowCursor<'_>) -> Result<Self, PortError> {
        Ok(Self {
            remote_url: cur.col()?,
            auth: cur.col()?,
            interval_secs: clamping_u64(cur.col::<i64>()?),
            emit_push_event: cur.col()?,
            next_sync_at: cur.col()?,
            last_sync_at: cur.col()?,
            last_status: cur.col()?,
            last_error: cur.col()?,
            consecutive_failures: cur.col()?,
        })
    }
}

/// Initializes the singleton `repo_meta` row, rejecting with
/// [`PortError::AlreadyExists`] if already created.
pub fn create_repo<S: SqlSession + ?Sized>(
    session: &S,
    repo: &HostedRepo,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        if schema::load_repo_meta(tx)?.is_some() {
            return Err(PortError::AlreadyExists(repo.did.as_str().to_owned()));
        }

        tx.exec(
            "INSERT INTO repo_meta \
             (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) \
             VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                SqlParam::Text(repo.did.as_str()),
                SqlParam::Text(repo.owner.as_str()),
                SqlParam::Text(repo.rkey.as_str()),
                SqlParam::Text(repo.name.as_str()),
                SqlParam::Text(repo.object_format.as_str()),
                SqlParam::Text(repo.visibility.as_str()),
                SqlParam::Text(repo.contribution_policy.as_str()),
                SqlParam::Text(repo.default_branch.as_str()),
                SqlParam::from(repo.description.as_deref()),
                SqlParam::from(repo.created_at_secs),
            ],
        )
    })
}

pub fn update_repo<S: SqlSession + ?Sized>(
    session: &S,
    patch: RepoPatch,
) -> Result<HostedRepo, PortError> {
    session.transaction(|tx| {
        let mut current = schema::require_repo_meta(tx)?;
        current.apply_patch(patch);

        tx.exec(
            "UPDATE repo_meta \
             SET name = ?, rkey = ?, default_branch = ?, visibility = ?, contribution_policy = ?, description = ? \
             WHERE id = 1",
            &[
                SqlParam::Text(current.name.as_str()),
                SqlParam::Text(current.rkey.as_str()),
                SqlParam::Text(current.default_branch.as_str()),
                SqlParam::Text(current.visibility.as_str()),
                SqlParam::Text(current.contribution_policy.as_str()),
                SqlParam::from(current.description.as_deref()),
            ],
        )?;

        Ok(current)
    })
}

/// Deletes every row across all user tables while preserving SQLite internal
/// tables, Cloudflare `_cf_*` tables, and `_schema_migrations`.
pub fn delete_repo<S: SqlSession + ?Sized>(session: &S) -> Result<(), PortError> {
    session.transaction(|tx| {
        let tables = tx.fetch_all::<String>(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' \
               AND name NOT LIKE 'sqlite_%' \
               AND name NOT LIKE '_cf_%' \
               AND name != '_schema_migrations'",
            &[],
        )?;

        for name in tables {
            let escaped = name.replace('"', "\"\"");
            tx.exec(&format!("DELETE FROM \"{escaped}\""), &[])?;
        }

        Ok(())
    })
}

pub fn storage_usage<S: SqlSession + ?Sized>(session: &S) -> Result<StorageUsage, PortError> {
    let (pack_bytes, lfs_bytes, blob_bytes) = session.fetch_one::<(i64, i64, i64)>(
        "SELECT \
             (SELECT COALESCE(SUM(byte_size), 0) FROM git_packs WHERE state = 'active'), \
             (SELECT COALESCE(SUM(size), 0) FROM lfs_objects), \
             (SELECT COALESCE(SUM(size), 0) FROM blobs)",
        &[],
    )?;

    Ok(StorageUsage {
        pack_bytes: clamping_u64(pack_bytes),
        lfs_bytes: clamping_u64(lfs_bytes),
        blob_bytes: clamping_u64(blob_bytes),
    })
}

pub fn put_pull_mirror<S: SqlSession + ?Sized>(
    session: &S,
    state: &PullMirrorState,
) -> Result<(), PortError> {
    let auth_json = serde_json::to_string(&state.auth).map_err(|err| {
        PortError::Internal(format!("failed to encode pull mirror auth JSON: {err}"))
    })?;
    let interval = i64::try_from(state.interval_secs)
        .unwrap_or(MAX_PORTABLE_SQL_INT)
        .clamp(1, MAX_PORTABLE_SQL_INT);
    let next_sync_at = state
        .next_sync_at
        .get()
        .clamp(MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT);

    session.exec(
        "INSERT OR REPLACE INTO repo_pull_mirror \
         (id, remote_url, auth_json, interval_secs, emit_push_event, next_sync_at, \
          last_sync_at, last_status, last_error, consecutive_failures) \
         VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            SqlParam::Text(&state.remote_url),
            SqlParam::Text(&auth_json),
            SqlParam::Int(interval),
            SqlParam::from(state.emit_push_event),
            SqlParam::Int(next_sync_at),
            SqlParam::from(state.last_sync_at),
            SqlParam::from(state.last_status.map(PullMirrorSyncStatus::as_str)),
            SqlParam::from(state.last_error.as_deref()),
            SqlParam::Int(i64::from(state.consecutive_failures)),
        ],
    )
}
