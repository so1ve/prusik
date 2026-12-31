//! Unified per-repository background maintenance SQL queries (maintenance state
//! persistence, outbox retry, compaction scheduling, retired pack GC, LFS sweep
//! scheduling, and next-due timestamp computation).

use bytes::Bytes;
use prusik_ports::{OutboxEntry, PackMeta, PortError, RepoMaintenanceState};
use prusik_types::{RepoDid, Tid, UnixSeconds, Visibility};

use crate::session::{
    MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT, SqlExt, SqlParam, SqlSession, encode_json_array,
    impl_from_row,
};

/// Default grace period (seconds) before sweeping newly recorded LFS objects
/// that are not referenced by any live Git ref (24 hours).
pub const UNREFERENCED_LFS_GRACE_SECS: u64 = 24 * 3_600;

/// Default delay (seconds) before sweeping abandoned unverified LFS uploads
/// (1 hour grace + 15 minute presign TTL).
pub const UNVERIFIED_LFS_INITIAL_DELAY_SECS: u64 = 3_600 + 900;

impl_from_row!(RepoMaintenanceState {
    compaction_retry_count,
    compaction_next_retry_at,
    lfs_unverified_due_at,
    lfs_unreferenced_due_at,
    retired_packs_retry_count,
    retired_packs_next_retry_at,
});

/// Loads the persisted per-repository maintenance scheduling and retry state,
/// returning [`RepoMaintenanceState::default`] when no row has been written.
pub fn get_maintenance_state<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<RepoMaintenanceState, PortError> {
    Ok(session
        .fetch_opt::<RepoMaintenanceState>(
            "SELECT compaction_retry_count, compaction_next_retry_at, \
                    lfs_unverified_due_at, lfs_unreferenced_due_at, \
                    retired_packs_retry_count, retired_packs_next_retry_at \
             FROM repo_maintenance_state WHERE id = 1",
            &[],
        )?
        .unwrap_or_default())
}

/// Persists the singleton `repo_maintenance_state` row.
pub fn put_maintenance_state<S: SqlSession + ?Sized>(
    session: &S,
    state: &RepoMaintenanceState,
) -> Result<(), PortError> {
    session.exec(
        "INSERT OR REPLACE INTO repo_maintenance_state \
         (id, compaction_retry_count, compaction_next_retry_at, \
          lfs_unverified_due_at, lfs_unreferenced_due_at, \
          retired_packs_retry_count, retired_packs_next_retry_at) \
         VALUES (1, ?, ?, ?, ?, ?, ?)",
        &[
            SqlParam::Int(i64::from(state.compaction_retry_count)),
            SqlParam::from(state.compaction_next_retry_at),
            SqlParam::from(state.lfs_unverified_due_at),
            SqlParam::from(state.lfs_unreferenced_due_at),
            SqlParam::Int(i64::from(state.retired_packs_retry_count)),
            SqlParam::from(state.retired_packs_next_retry_at),
        ],
    )
}

/// Schedules an unverified LFS sweep at `due_at`, preserving any earlier
/// already-scheduled timestamp in
/// `repo_maintenance_state.lfs_unverified_due_at`.
pub fn schedule_lfs_unverified_due<S: SqlSession + ?Sized>(
    session: &S,
    due_at: UnixSeconds,
) -> Result<(), PortError> {
    session.exec(
        "INSERT INTO repo_maintenance_state (id, lfs_unverified_due_at) VALUES (1, ?) \
         ON CONFLICT(id) DO UPDATE SET \
             lfs_unverified_due_at = CASE \
                 WHEN repo_maintenance_state.lfs_unverified_due_at IS NULL \
                     OR excluded.lfs_unverified_due_at < repo_maintenance_state.lfs_unverified_due_at \
                 THEN excluded.lfs_unverified_due_at \
                 ELSE repo_maintenance_state.lfs_unverified_due_at \
             END",
        &[SqlParam::from(due_at)],
    )
}

/// Schedules an unreferenced LFS GC sweep at `due_at`, preserving any earlier
/// already-scheduled timestamp in
/// `repo_maintenance_state.lfs_unreferenced_due_at`.
pub fn schedule_lfs_unreferenced_due<S: SqlSession + ?Sized>(
    session: &S,
    due_at: UnixSeconds,
) -> Result<(), PortError> {
    session.exec(
        "INSERT INTO repo_maintenance_state (id, lfs_unreferenced_due_at) VALUES (1, ?) \
         ON CONFLICT(id) DO UPDATE SET \
             lfs_unreferenced_due_at = CASE \
                 WHEN repo_maintenance_state.lfs_unreferenced_due_at IS NULL \
                     OR excluded.lfs_unreferenced_due_at < repo_maintenance_state.lfs_unreferenced_due_at \
                 THEN excluded.lfs_unreferenced_due_at \
                 ELSE repo_maintenance_state.lfs_unreferenced_due_at \
             END",
        &[SqlParam::from(due_at)],
    )
}

struct NextMaintenanceDueRow {
    outbox_due: Option<UnixSeconds>,
    compaction_due: Option<UnixSeconds>,
    retiring_due: Option<UnixSeconds>,
    pull_mirror_due: Option<UnixSeconds>,
    compaction_retry_due: Option<UnixSeconds>,
    lfs_unverified_due: Option<UnixSeconds>,
    lfs_unreferenced_due: Option<UnixSeconds>,
    retired_packs_retry_due: Option<UnixSeconds>,
}

impl_from_row!(NextMaintenanceDueRow {
    outbox_due,
    compaction_due,
    retiring_due,
    pull_mirror_due,
    compaction_retry_due,
    lfs_unverified_due,
    lfs_unreferenced_due,
    retired_packs_retry_due,
});

/// Computes the earliest pending Unix timestamp across undelivered public
/// outbox retries, scheduled compaction, retiring packs, scheduled pull
/// mirrors, and persisted maintenance retry/LFS timers, or `None` when idle.
///
/// Uses a single `SELECT` with scalar subqueries and a `LEFT JOIN` (zero
/// `UNION ALL` terms) to stay within Cloudflare Durable Object SQLite's
/// `SQLITE_LIMIT_COMPOUND_SELECT = 5` cap.
pub fn next_maintenance_due_at<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Option<UnixSeconds>, PortError> {
    let row = session.fetch_one::<NextMaintenanceDueRow>(
        "SELECT \
             (SELECT MIN(next_retry_at) FROM outbox WHERE delivered = 0 AND visibility = 'public'), \
             (SELECT scheduled_at FROM compaction_schedule WHERE id = 1), \
             (SELECT MIN(retiring_at) FROM git_packs WHERE state = 'retiring' AND retiring_at IS NOT NULL), \
             (SELECT next_sync_at FROM repo_pull_mirror WHERE id = 1), \
             s.compaction_next_retry_at, \
             s.lfs_unverified_due_at, \
             s.lfs_unreferenced_due_at, \
             s.retired_packs_next_retry_at \
         FROM (SELECT 1) AS _one \
         LEFT JOIN repo_maintenance_state AS s ON s.id = 1",
        &[],
    )?;
    Ok([
        row.outbox_due,
        row.compaction_due,
        row.retiring_due,
        row.pull_mirror_due,
        row.compaction_retry_due,
        row.lfs_unverified_due,
        row.lfs_unreferenced_due,
        row.retired_packs_retry_due,
    ]
    .into_iter()
    .flatten()
    .min())
}

/// Fetches up to `limit` undelivered public outbox frames due at or before
/// `now` in ascending revision order.
pub fn list_pending_outbox<S: SqlSession + ?Sized>(
    session: &S,
    repo_did: &RepoDid,
    now: UnixSeconds,
    limit: u32,
) -> Result<Vec<OutboxEntry>, PortError> {
    let rows = session.fetch_all::<(Tid, Bytes, u32, UnixSeconds)>(
        "SELECT rev, frame, attempts, next_retry_at \
         FROM outbox \
         WHERE delivered = 0 AND visibility = 'public' AND next_retry_at <= ? \
         ORDER BY rev ASC LIMIT ?",
        &[SqlParam::from(now), SqlParam::Int(i64::from(limit))],
    )?;

    Ok(rows
        .into_iter()
        .map(|(rev, frame, attempts, next_retry_at_secs)| OutboxEntry {
            repo_did: repo_did.clone(),
            rev,
            visibility: Visibility::Public,
            frame,
            delivered: false,
            attempts,
            next_retry_at_secs,
        })
        .collect())
}

/// Records a failed public outbox delivery attempt for `rev`, incrementing
/// `attempts` and persisting `next_retry_at`.
pub fn record_outbox_failure<S: SqlSession + ?Sized>(
    session: &S,
    rev: Tid,
    next_retry_at: UnixSeconds,
) -> Result<(), PortError> {
    let clamped = next_retry_at
        .get()
        .clamp(MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT);
    session.exec(
        "UPDATE outbox SET attempts = attempts + 1, next_retry_at = ? \
         WHERE rev = ? AND delivered = 0 AND visibility = 'public'",
        &[SqlParam::Int(clamped), SqlParam::Text(rev.as_str())],
    )
}

pub fn has_pending_public_outbox<S: SqlSession + ?Sized>(session: &S) -> Result<bool, PortError> {
    session.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM outbox WHERE delivered = 0 AND visibility = 'public')",
        &[],
    )
}

pub fn has_scheduled_compaction<S: SqlSession + ?Sized>(session: &S) -> Result<bool, PortError> {
    session.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM compaction_schedule WHERE id = 1)",
        &[],
    )
}

pub fn has_retiring_packs<S: SqlSession + ?Sized>(session: &S) -> Result<bool, PortError> {
    session.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM git_packs WHERE state = 'retiring')",
        &[],
    )
}

/// Atomically consumes a due compaction schedule row (`scheduled_at <= now`),
/// returning `true` if compaction is due.
pub fn take_due_compaction<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
) -> Result<bool, PortError> {
    let taken = session.fetch_opt::<i64>(
        "DELETE FROM compaction_schedule WHERE id = 1 AND scheduled_at <= ? RETURNING 1",
        &[SqlParam::from(now)],
    )?;
    Ok(taken.is_some())
}

/// Lists packs in `PackState::Retiring` whose `retiring_at <= now`, optionally
/// capped to `limit` rows.
pub fn expired_retiring_packs<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
    limit: Option<u32>,
) -> Result<Vec<PackMeta>, PortError> {
    let limit_param = match limit {
        Some(n) => i64::from(n),
        None => -1,
    };
    session.fetch_all(
        "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean \
         FROM git_packs \
         WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ? \
         ORDER BY retiring_at ASC, pack_id ASC LIMIT ?",
        &[SqlParam::from(now), SqlParam::Int(limit_param)],
    )
}

/// Permanently deletes retired pack rows (and any lingering `git_objects` rows
/// pointing at them) inside a single transaction, returning the number of pack
/// rows deleted.
pub fn delete_retired_packs<S: SqlSession + ?Sized>(
    session: &S,
    pack_ids: &[String],
) -> Result<u64, PortError> {
    if pack_ids.is_empty() {
        return Ok(0);
    }
    let pack_ids_json = encode_json_array(pack_ids, "pack_id batch")?;

    session.transaction(|tx| {
        let deleted_ids = tx.fetch_all::<String>(
            "DELETE FROM git_packs \
             WHERE pack_id IN (SELECT value FROM json_each(?)) AND state = 'retiring' \
             RETURNING pack_id",
            &[SqlParam::Text(&pack_ids_json)],
        )?;
        if !deleted_ids.is_empty() {
            let deleted_json = encode_json_array(&deleted_ids, "deleted pack_ids")?;
            tx.exec(
                "DELETE FROM git_objects WHERE pack_id IN (SELECT value FROM json_each(?))",
                &[SqlParam::Text(&deleted_json)],
            )?;
        }
        Ok(deleted_ids.len() as u64)
    })
}

/// Pushes `retiring_at` forward to `new_retiring_at` for the specified
/// retiring packs after a transient object-store deletion failure.
pub fn defer_retiring_packs<S: SqlSession + ?Sized>(
    session: &S,
    pack_ids: &[String],
    new_retiring_at: UnixSeconds,
) -> Result<(), PortError> {
    if pack_ids.is_empty() {
        return Ok(());
    }
    let pack_ids_json = encode_json_array(pack_ids, "pack_id batch")?;
    let clamped = new_retiring_at
        .get()
        .clamp(MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT);
    session.exec(
        "UPDATE git_packs SET retiring_at = ? \
         WHERE pack_id IN (SELECT value FROM json_each(?)) AND state = 'retiring'",
        &[SqlParam::Int(clamped), SqlParam::Text(&pack_ids_json)],
    )
}
