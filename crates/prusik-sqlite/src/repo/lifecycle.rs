//! Repository lifecycle, import/fork state, foster-knot handover, and exact
//! storage usage queries.

use prusik_ports::{HandoverRecord, HostedRepo, ImportState, PortError, RepoPatch};
use prusik_types::{ImportStatusKind, StorageUsage};

use super::schema;
use crate::session::{SqlExt, SqlParam, SqlSession, clamping_u64, impl_from_row};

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
        )?;
        Ok(())
    })
}

/// Atomically applies `patch` to `repo_meta` and returns the updated
/// [`HostedRepo`].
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

/// Deletes every row across all user tables in the repository database
/// (including `repo_maintenance_state`) while preserving SQLite internal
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
            let sql = format!("DELETE FROM \"{escaped}\"");
            tx.exec(&sql, &[])?;
        }
        Ok(())
    })
}

pub fn get_import_state<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Option<ImportState>, PortError> {
    session.fetch_opt(
        "SELECT source_url, status, message, updated_at FROM import_state WHERE id = 1",
        &[],
    )
}

/// Persists `state` into `import_state` and returns `true` when
/// `state.status == ImportStatusKind::Failed` so callers can emit structured
/// failure logs.
pub fn put_import_state<S: SqlSession + ?Sized>(
    session: &S,
    state: &ImportState,
) -> Result<bool, PortError> {
    session.exec(
        "INSERT OR REPLACE INTO import_state (id, source_url, status, message, updated_at) \
         VALUES (1, ?, ?, ?, ?)",
        &[
            SqlParam::Text(&state.source_url),
            SqlParam::Text(state.status.as_str()),
            SqlParam::from(state.message.as_deref()),
            SqlParam::from(state.updated_at),
        ],
    )?;
    Ok(state.status == ImportStatusKind::Failed)
}

pub fn get_handover<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Option<HandoverRecord>, PortError> {
    session.fetch_opt(
        "SELECT target_knot, target_url, phase, updated_at FROM handover_state WHERE id = 1",
        &[],
    )
}

pub fn put_handover<S: SqlSession + ?Sized>(
    session: &S,
    record: &HandoverRecord,
) -> Result<(), PortError> {
    session.exec(
        "INSERT OR REPLACE INTO handover_state (id, target_knot, target_url, phase, token_hash, updated_at) \
         VALUES (1, ?, ?, ?, '', ?)",
        &[
            SqlParam::Text(record.target_knot.as_str()),
            SqlParam::Text(&record.target_url),
            SqlParam::Text(record.phase.as_str()),
            SqlParam::from(record.updated_at),
        ],
    )?;
    Ok(())
}

pub fn storage_usage<S: SqlSession + ?Sized>(session: &S) -> Result<StorageUsage, PortError> {
    let pack_bytes = session.fetch_one::<i64>(
        "SELECT COALESCE(SUM(byte_size), 0) FROM git_packs WHERE state = 'active'",
        &[],
    )?;
    let lfs_bytes =
        session.fetch_one::<i64>("SELECT COALESCE(SUM(size), 0) FROM lfs_objects", &[])?;
    let blob_bytes = session.fetch_one::<i64>("SELECT COALESCE(SUM(size), 0) FROM blobs", &[])?;

    Ok(StorageUsage {
        pack_bytes: clamping_u64(pack_bytes),
        lfs_bytes: clamping_u64(lfs_bytes),
        blob_bytes: clamping_u64(blob_bytes),
    })
}
