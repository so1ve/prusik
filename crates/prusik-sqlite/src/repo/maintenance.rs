//! Background repository maintenance & alarm SQL queries (outbox retry,
//! compaction scheduling, retired pack GC, and next-alarm scheduling).

use bytes::Bytes;
use prusik_macros::FromRow;
use prusik_ports::{OutboxEntry, PackMeta, PortError};
use prusik_types::{RepoDid, Tid, Visibility};

use super::git::PackMetaRow;
use crate::session::{MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT, SqlExt, SqlParam, SqlSession};

/// Maximum exponential backoff delay in seconds for failed public outbox
/// deliveries.
pub const MAX_OUTBOX_BACKOFF_SECS: i64 = 3_600;

#[derive(FromRow)]
struct OutboxRow {
    #[row(from_str)]
    rev: Tid,
    #[row(from_str)]
    visibility: Visibility,
    #[row(bytes)]
    frame: Bytes,
    #[row(bool_int)]
    delivered: bool,
    #[row(try_from = "i64")]
    attempts: u32,
    next_retry_at_secs: i64,
}

/// Fetches up to `limit` undelivered public outbox frames due at or before
/// `now_secs`.
pub fn pending_outbox_batch<S: SqlSession + ?Sized>(
    session: &S,
    repo_did: &RepoDid,
    now_secs: i64,
    limit: u32,
) -> Result<Vec<OutboxEntry>, PortError> {
    let rows = session.fetch_all::<OutboxRow>(
        "SELECT rev, visibility, frame, delivered, attempts, next_retry_at \
         FROM outbox \
         WHERE delivered = 0 AND visibility = 'public' AND next_retry_at <= ? \
         ORDER BY rev ASC LIMIT ?",
        &[SqlParam::Int(now_secs), SqlParam::Int(i64::from(limit))],
    )?;

    Ok(rows
        .into_iter()
        .map(|row| OutboxEntry {
            repo_did: repo_did.clone(),
            rev: row.rev,
            visibility: row.visibility,
            frame: row.frame,
            delivered: row.delivered,
            attempts: row.attempts,
            next_retry_at_secs: row.next_retry_at_secs,
        })
        .collect())
}

/// Records a failed public outbox delivery attempt for `rev`, incrementing
/// `attempts` and computing the next exponential backoff timestamp (capped at
/// [`MAX_OUTBOX_BACKOFF_SECS`]).
pub fn record_outbox_failure<S: SqlSession + ?Sized>(
    session: &S,
    rev: Tid,
    now_secs: i64,
) -> Result<Option<(u32, i64)>, PortError> {
    session.transaction(|tx| {
        let existing = tx.fetch_opt::<i64>(
            "SELECT attempts FROM outbox WHERE rev = ? AND delivered = 0 AND visibility = 'public'",
            &[SqlParam::Text(rev.as_str())],
        )?;
        let Some(attempts) = existing else {
            return Ok(None);
        };
        let next_attempts = (attempts.max(0) as u32).saturating_add(1);
        let backoff_secs = (1i64 << next_attempts.min(12)).min(MAX_OUTBOX_BACKOFF_SECS);
        let next_retry_at = now_secs
            .saturating_add(backoff_secs)
            .clamp(MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT);
        tx.exec(
            "UPDATE outbox SET attempts = ?, next_retry_at = ? WHERE rev = ? AND visibility = 'public'",
            &[
                SqlParam::Int(i64::from(next_attempts)),
                SqlParam::Int(next_retry_at),
                SqlParam::Text(rev.as_str()),
            ],
        )?;
        Ok(Some((next_attempts, next_retry_at)))
    })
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

/// Atomically consumes a due compaction schedule row (`scheduled_at <=
/// now_secs`), returning `true` if compaction is due.
pub fn take_due_compaction<S: SqlSession + ?Sized>(
    session: &S,
    now_secs: i64,
) -> Result<bool, PortError> {
    let taken = session.fetch_opt::<i64>(
        "DELETE FROM compaction_schedule WHERE id = 1 AND scheduled_at <= ? RETURNING 1",
        &[SqlParam::Int(now_secs)],
    )?;
    Ok(taken.is_some())
}

/// Lists packs in `PackState::Retiring` whose `retiring_at <= now_secs`,
/// optionally capped to `limit` rows.
pub fn expired_retiring_packs<S: SqlSession + ?Sized>(
    session: &S,
    now_secs: i64,
    limit: Option<u32>,
) -> Result<Vec<PackMeta>, PortError> {
    let rows = match limit {
        Some(limit) => session.fetch_all::<PackMetaRow>(
            "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean \
             FROM git_packs \
             WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ? \
             ORDER BY retiring_at ASC, pack_id ASC LIMIT ?",
            &[SqlParam::Int(now_secs), SqlParam::Int(i64::from(limit))],
        )?,
        None => session.fetch_all::<PackMetaRow>(
            "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean \
             FROM git_packs \
             WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ? \
             ORDER BY retiring_at ASC, pack_id ASC",
            &[SqlParam::Int(now_secs)],
        )?,
    };

    rows.into_iter().map(PackMetaRow::into_pack_meta).collect()
}

/// Permanently deletes retired pack rows (and any lingering `git_objects` rows
/// pointing at them) inside a single transaction, returning the number of pack
/// rows deleted.
pub fn delete_retired_packs<S: SqlSession + ?Sized>(
    session: &S,
    pack_ids: &[String],
) -> Result<usize, PortError> {
    if pack_ids.is_empty() {
        return Ok(0);
    }
    let pack_ids_json = serde_json::to_string(pack_ids)
        .map_err(|e| PortError::Internal(format!("serialize pack_id batch: {e}")))?;

    session.transaction(|tx| {
        let deleted_ids = tx.fetch_all::<String>(
            "DELETE FROM git_packs \
             WHERE pack_id IN (SELECT value FROM json_each(?)) AND state = 'retiring' \
             RETURNING pack_id",
            &[SqlParam::Text(&pack_ids_json)],
        )?;
        if !deleted_ids.is_empty() {
            let deleted_json = serde_json::to_string(&deleted_ids)
                .map_err(|e| PortError::Internal(format!("serialize deleted pack_ids: {e}")))?;
            tx.exec(
                "DELETE FROM git_objects WHERE pack_id IN (SELECT value FROM json_each(?))",
                &[SqlParam::Text(&deleted_json)],
            )?;
        }
        Ok(deleted_ids.len())
    })
}

/// Pushes `retiring_at` forward to `next_retiring_at_secs` for the specified
/// retiring packs after a transient object-store deletion failure.
pub fn defer_retiring_packs<S: SqlSession + ?Sized>(
    session: &S,
    pack_ids: &[String],
    next_retiring_at_secs: i64,
) -> Result<usize, PortError> {
    if pack_ids.is_empty() {
        return Ok(0);
    }
    let pack_ids_json = serde_json::to_string(pack_ids)
        .map_err(|e| PortError::Internal(format!("serialize pack_id batch: {e}")))?;
    let updated = session.fetch_all::<i64>(
        "UPDATE git_packs SET retiring_at = ? \
         WHERE pack_id IN (SELECT value FROM json_each(?)) AND state = 'retiring' \
         RETURNING 1",
        &[
            SqlParam::Int(next_retiring_at_secs),
            SqlParam::Text(&pack_ids_json),
        ],
    )?;
    Ok(updated.len())
}

/// Computes the earliest pending Unix timestamp (seconds) across undelivered
/// public outbox entries, retiring packs, and scheduled compactions, or `None`
/// if SQLite has no pending scheduled work.
pub fn next_repo_alarm_at_secs<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Option<i64>, PortError> {
    session.fetch_one::<Option<i64>>(
        "SELECT MIN(ts) FROM (\
             SELECT MIN(next_retry_at) AS ts FROM outbox WHERE delivered = 0 AND visibility = 'public' \
             UNION ALL \
             SELECT MIN(retiring_at) AS ts FROM git_packs WHERE state = 'retiring' AND retiring_at IS NOT NULL \
             UNION ALL \
             SELECT scheduled_at AS ts FROM compaction_schedule WHERE id = 1\
         ) WHERE ts IS NOT NULL",
        &[],
    )
}
