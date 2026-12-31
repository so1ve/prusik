//! Repository lifecycle, import/fork state, foster-knot handover, and exact
//! storage usage queries.

use prusik_ports::{
    HandoverRecord, HostedRepo, ImportState, PortError, PullMirrorState, PullMirrorSyncStatus,
    RemoteSyncAuth, RepoPatch,
};
use prusik_types::{ImportStatusKind, StorageUsage, UnixSeconds};

use super::schema;
use crate::session::{
    MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT, SqlExt, SqlParam, SqlSession, clamping_u64,
    impl_from_row,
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

struct PullMirrorRow {
    remote_url: String,
    auth_json: String,
    interval_secs: i64,
    emit_push_event: bool,
    next_sync_at: UnixSeconds,
    last_sync_at: Option<UnixSeconds>,
    last_status: Option<String>,
    last_error: Option<String>,
    consecutive_failures: u32,
}

impl_from_row!(PullMirrorRow {
    remote_url,
    auth_json,
    interval_secs,
    emit_push_event,
    next_sync_at,
    last_sync_at,
    last_status,
    last_error,
    consecutive_failures,
});

/// Loads the singleton `repo_pull_mirror` configuration and sync status if
/// configured.
pub fn get_pull_mirror<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Option<PullMirrorState>, PortError> {
    let Some(row) = session.fetch_opt::<PullMirrorRow>(
        "SELECT remote_url, auth_json, interval_secs, emit_push_event, next_sync_at, \
                last_sync_at, last_status, last_error, consecutive_failures \
         FROM repo_pull_mirror WHERE id = 1",
        &[],
    )?
    else {
        return Ok(None);
    };

    let auth: RemoteSyncAuth = serde_json::from_str(&row.auth_json).map_err(|err| {
        PortError::Corrupt(format!("malformed repo_pull_mirror.auth_json: {err}"))
    })?;
    let last_status = match row.last_status {
        Some(raw) => Some(PullMirrorSyncStatus::parse(&raw).ok_or_else(|| {
            PortError::Corrupt(format!("invalid repo_pull_mirror.last_status: {raw:?}"))
        })?),
        None => None,
    };

    Ok(Some(PullMirrorState {
        remote_url: row.remote_url,
        auth,
        interval_secs: clamping_u64(row.interval_secs),
        emit_push_event: row.emit_push_event,
        next_sync_at: row.next_sync_at,
        last_sync_at: row.last_sync_at,
        last_status,
        last_error: row.last_error,
        consecutive_failures: row.consecutive_failures,
    }))
}

/// Persists or replaces the singleton `repo_pull_mirror` configuration row.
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
    let status_str = state.last_status.map(PullMirrorSyncStatus::as_str);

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
            SqlParam::from(status_str),
            SqlParam::from(state.last_error.as_deref()),
            SqlParam::Int(i64::from(state.consecutive_failures)),
        ],
    )
}

/// Removes the singleton `repo_pull_mirror` row if present, returning `true`
/// when a mirror was removed.
pub fn delete_pull_mirror<S: SqlSession + ?Sized>(session: &S) -> Result<bool, PortError> {
    let removed =
        session.fetch_opt::<i64>("DELETE FROM repo_pull_mirror WHERE id = 1 RETURNING 1", &[])?;
    Ok(removed.is_some())
}

#[cfg(test)]
mod tests {
    use prusik_ports::{PullMirrorState, PullMirrorSyncStatus, RemoteSyncAuth};
    use prusik_types::UnixSeconds;

    use super::*;
    use crate::repo::{maintenance, schema};
    use crate::test_support::{RusqliteSession, sample_repo};

    #[test]
    fn pull_mirror_crud_schedules_maintenance_due_and_cleans_up_on_delete_repo() {
        let now = UnixSeconds::new(1_700_000_000);
        let session = RusqliteSession::in_memory(true);
        schema::migrate_repo(&session, now).unwrap();
        let repo = sample_repo(
            "did:plc:mirror000000000000000001",
            "did:plc:owner000000000000000001",
            "mirrored",
            "mirrored",
        );
        create_repo(&session, &repo).unwrap();

        assert_eq!(get_pull_mirror(&session).unwrap(), None);
        assert_eq!(
            maintenance::next_maintenance_due_at(&session).unwrap(),
            None
        );
        assert!(!delete_pull_mirror(&session).unwrap());

        let state = PullMirrorState {
            remote_url: "https://github.com/example/repo.git".to_owned(),
            auth: RemoteSyncAuth::Bearer {
                token: "tok-123".to_owned(),
            },
            interval_secs: 600,
            emit_push_event: true,
            next_sync_at: UnixSeconds::new(1_700_000_600),
            last_sync_at: Some(now),
            last_status: Some(PullMirrorSyncStatus::Ok),
            last_error: None,
            consecutive_failures: 0,
        };
        put_pull_mirror(&session, &state).unwrap();

        assert_eq!(get_pull_mirror(&session).unwrap(), Some(state));
        assert_eq!(
            maintenance::next_maintenance_due_at(&session).unwrap(),
            Some(UnixSeconds::new(1_700_000_600))
        );

        assert!(delete_pull_mirror(&session).unwrap());
        assert_eq!(get_pull_mirror(&session).unwrap(), None);
        assert_eq!(
            maintenance::next_maintenance_due_at(&session).unwrap(),
            None
        );

        // `delete_repo` also wipes `repo_pull_mirror`.
        put_pull_mirror(
            &session,
            &PullMirrorState {
                remote_url: "https://example.com/a.git".to_owned(),
                auth: RemoteSyncAuth::None,
                interval_secs: 300,
                emit_push_event: false,
                next_sync_at: UnixSeconds::new(1_700_000_300),
                last_sync_at: None,
                last_status: None,
                last_error: None,
                consecutive_failures: 0,
            },
        )
        .unwrap();
        delete_repo(&session).unwrap();
        assert_eq!(get_pull_mirror(&session).unwrap(), None);
    }
}
