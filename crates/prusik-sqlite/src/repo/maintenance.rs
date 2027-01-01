//! Unified per-repository background maintenance SQL queries.

use bytes::Bytes;
use prusik_ports::{OutboxEntry, PortError, RepoMaintenanceState};
use prusik_types::{RepoDid, Tid, UnixSeconds, Visibility};

use crate::session::{
    MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT, SqlExt, SqlParam, SqlSession, encode_json_array,
    impl_from_row,
};

impl_from_row!(RepoMaintenanceState {
    compaction_retry_count,
    compaction_next_retry_at,
    lfs_unverified_due_at,
    lfs_unreferenced_due_at,
    retired_packs_retry_count,
    retired_packs_next_retry_at,
});

fn schedule_lfs_due<S: SqlSession + ?Sized>(
    session: &S,
    col: &str,
    due_at: UnixSeconds,
) -> Result<(), PortError> {
    session.exec(
        &format!(
            "INSERT INTO repo_maintenance_state (id, {col}) VALUES (1, ?) \
             ON CONFLICT(id) DO UPDATE SET \
                 {col} = CASE \
                     WHEN repo_maintenance_state.{col} IS NULL OR excluded.{col} < repo_maintenance_state.{col} \
                     THEN excluded.{col} \
                     ELSE repo_maintenance_state.{col} \
                 END"
        ),
        &[SqlParam::from(due_at)],
    )
}

pub fn schedule_lfs_unverified_due<S: SqlSession + ?Sized>(
    session: &S,
    due_at: UnixSeconds,
) -> Result<(), PortError> {
    schedule_lfs_due(session, "lfs_unverified_due_at", due_at)
}

pub fn schedule_lfs_unreferenced_due<S: SqlSession + ?Sized>(
    session: &S,
    due_at: UnixSeconds,
) -> Result<(), PortError> {
    schedule_lfs_due(session, "lfs_unreferenced_due_at", due_at)
}

/// Computes the earliest pending Unix timestamp across outbox retries,
/// scheduled compaction, retiring packs, pull mirrors, and maintenance timers.
///
/// Uses a single `SELECT` with scalar subqueries and a `LEFT JOIN` (zero
/// `UNION ALL` terms) to stay within Cloudflare DO SQLite's
/// `SQLITE_LIMIT_COMPOUND_SELECT = 5` cap.
pub fn next_maintenance_due_at<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Option<UnixSeconds>, PortError> {
    let rows = session.query(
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

    let Some(row) = rows.first() else {
        return Err(PortError::Internal(
            "expected one SQL row, got none".to_owned(),
        ));
    };

    let mut min_due: Option<UnixSeconds> = None;
    for i in 0..row.len() {
        if let Some(ts) = row.get::<Option<UnixSeconds>>(i)? {
            min_due = Some(match min_due {
                Some(cur) => cur.min(ts),
                None => ts,
            });
        }
    }

    Ok(min_due)
}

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
