//! Public ATProto Firehose SQLite sequencer, retention/byte-budget eviction,
//! sequence bounds, frame replay, and bounded sync replay window planning.

pub mod rpc;

use bytes::Bytes;
use prusik_atrepo::{error_frame, info_frame, stamp_frame_seq};
use prusik_macros::FromRow;
use prusik_ports::{FirehoseFrame, PortError};
use prusik_types::{RepoDid, Tid};
use serde::{Deserialize, Serialize};

use crate::migrations::FIREHOSE_MIGRATIONS;
use crate::session::{SqlExt, SqlParam, SqlSession, apply_migrations, clamping_u64, sat_i64};

/// Default retained age window for firehose frames (72 hours).
pub const FIREHOSE_RETENTION_SECS: i64 = 72 * 3_600;

/// Maximum retained byte budget across `firehose_frames` (128 MiB).
pub const MAX_RETAINED_BYTES: u64 = 128 * 1024 * 1024;

/// Default maximum frames replayed synchronously during a WebSocket connect.
pub const MAX_SYNC_REPLAY_FRAMES: u32 = 2_000;

/// Default maximum bytes replayed synchronously during a WebSocket connect (16
/// MiB).
pub const MAX_SYNC_REPLAY_BYTES: u64 = 16 * 1024 * 1024;

const PRUNE_BATCH_SIZE: i64 = 512;

/// Retained sequence bounds for the public firehose log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirehoseBounds {
    pub oldest_seq: Option<i64>,
    pub latest_seq: i64,
}

/// Outcome of delivering a public firehose frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveredFrame {
    pub seq: i64,
    pub is_new: bool,
    #[serde(with = "crate::rpc_util::b64_bytes")]
    pub frame_bytes: Bytes,
}

/// Synchronous replay plan returned for a `com.atproto.sync.subscribeRepos`
/// WebSocket subscriber.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReplayPlan {
    Live {
        latest_seq: i64,
    },
    FutureCursor {
        latest_seq: i64,
        #[serde(with = "crate::rpc_util::b64_bytes")]
        error_frame: Bytes,
    },
    Replay {
        after_seq: i64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::rpc_util::opt_b64_bytes"
        )]
        info_frame: Option<Bytes>,
        truncated: bool,
    },
}

#[derive(FromRow)]
struct ExistingFrameRow {
    seq: i64,
    #[row(bytes)]
    bytes: Bytes,
}

#[derive(FromRow)]
struct FirehoseFrameRow {
    seq: i64,
    #[row(from_str)]
    repo_did: RepoDid,
    #[row(from_str)]
    rev: Tid,
    #[row(bytes)]
    bytes: Bytes,
}

impl From<FirehoseFrameRow> for FirehoseFrame {
    fn from(row: FirehoseFrameRow) -> Self {
        Self {
            seq: row.seq,
            repo_did: row.repo_did,
            rev: row.rev,
            bytes: row.bytes,
        }
    }
}

#[derive(FromRow)]
struct SeqSizeRow {
    seq: i64,
    size: i64,
}

/// Applies canonical firehose schema migrations (`sql/firehose/`).
pub fn migrate_firehose<S: SqlSession + ?Sized>(
    session: &S,
    now_secs: i64,
) -> Result<(), PortError> {
    apply_migrations(session, FIREHOSE_MIGRATIONS, now_secs)
}

/// Returns the highest sequence number ever assigned (`0` if empty).
pub fn latest_seq<S: SqlSession + ?Sized>(session: &S) -> Result<i64, PortError> {
    let from_meta = session
        .fetch_opt::<i64>("SELECT latest_seq FROM firehose_meta WHERE id = 1", &[])?
        .unwrap_or(0);
    let from_frames =
        session.fetch_one::<i64>("SELECT COALESCE(MAX(seq), 0) FROM firehose_frames", &[])?;
    Ok(from_meta.max(from_frames))
}

/// Returns the earliest currently retained sequence number, or `None` if no
/// frames are retained.
pub fn oldest_seq<S: SqlSession + ?Sized>(session: &S) -> Result<Option<i64>, PortError> {
    session.fetch_one::<Option<i64>>("SELECT MIN(seq) FROM firehose_frames", &[])
}

/// Returns both [`oldest_seq`] and [`latest_seq`].
pub fn bounds<S: SqlSession + ?Sized>(session: &S) -> Result<FirehoseBounds, PortError> {
    Ok(FirehoseBounds {
        oldest_seq: oldest_seq(session)?,
        latest_seq: latest_seq(session)?,
    })
}

/// Enforces both age (`max_age_secs`) and total retained byte
/// (`max_retained_bytes`) caps on `firehose_frames`, pruning oldest frames
/// first while always retaining `keep_seq` and maintaining
/// `firehose_meta.total_bytes`.
pub fn prune_retained_frames<S: SqlSession + ?Sized>(
    session: &S,
    now_secs: i64,
    keep_seq: i64,
    max_age_secs: i64,
    max_retained_bytes: u64,
) -> Result<(), PortError> {
    let cutoff = now_secs.saturating_sub(max_age_secs.max(0)).max(0);
    let age_deleted = session.fetch_all::<i64>(
        "DELETE FROM firehose_frames WHERE created_at < ? AND seq < ? RETURNING LENGTH(bytes)",
        &[SqlParam::Int(cutoff), SqlParam::Int(keep_seq)],
    )?;
    let age_deleted_bytes: u64 = age_deleted
        .into_iter()
        .map(clamping_u64)
        .fold(0u64, u64::saturating_add);

    let meta_total =
        session.fetch_opt::<i64>("SELECT total_bytes FROM firehose_meta WHERE id = 1", &[])?;
    let has_meta = meta_total.is_some();
    let mut total_bytes: u64 = match meta_total {
        Some(raw) => clamping_u64(raw).saturating_sub(age_deleted_bytes),
        None => clamping_u64(session.fetch_one::<i64>(
            "SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM firehose_frames",
            &[],
        )?),
    };

    let mut size_deleted_bytes: u64 = 0;
    while total_bytes > max_retained_bytes {
        let batch = session.fetch_all::<SeqSizeRow>(
            "SELECT seq, LENGTH(bytes) FROM firehose_frames WHERE seq < ? ORDER BY seq ASC LIMIT ?",
            &[SqlParam::Int(keep_seq), SqlParam::Int(PRUNE_BATCH_SIZE)],
        )?;
        let Some(first) = batch.first() else {
            break;
        };
        let mut bytes_to_drop: u64 = 0;
        let mut cutoff_seq = first.seq;
        for row in &batch {
            bytes_to_drop = bytes_to_drop.saturating_add(clamping_u64(row.size));
            cutoff_seq = row.seq;
            if total_bytes.saturating_sub(bytes_to_drop) <= max_retained_bytes {
                break;
            }
        }
        session.exec(
            "DELETE FROM firehose_frames WHERE seq <= ?",
            &[SqlParam::Int(cutoff_seq)],
        )?;
        total_bytes = total_bytes.saturating_sub(bytes_to_drop);
        size_deleted_bytes = size_deleted_bytes.saturating_add(bytes_to_drop);
    }

    if has_meta {
        if age_deleted_bytes > 0 || size_deleted_bytes > 0 {
            session.exec(
                "UPDATE firehose_meta SET total_bytes = ? WHERE id = 1",
                &[SqlParam::Int(sat_i64(total_bytes))],
            )?;
        }
    } else {
        session.exec(
            "INSERT INTO firehose_meta (id, latest_seq, total_bytes) VALUES (1, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET total_bytes = excluded.total_bytes",
            &[SqlParam::Int(keep_seq), SqlParam::Int(sat_i64(total_bytes))],
        )?;
    }

    Ok(())
}

/// Idempotently sequences, stamps, stores, and evicts retained frames using
/// the default 72h age and 128 MiB byte retention caps.
pub fn deliver_public_frame<S: SqlSession + ?Sized>(
    session: &S,
    repo: &RepoDid,
    rev: &Tid,
    frame: &[u8],
    now_secs: i64,
) -> Result<DeliveredFrame, PortError> {
    deliver_public_frame_with_limits(
        session,
        repo,
        rev,
        frame,
        now_secs,
        FIREHOSE_RETENTION_SECS,
        MAX_RETAINED_BYTES,
    )
}

/// Idempotently sequences, stamps `seq` into the CBOR frame body via
/// [`prusik_atrepo::stamp_frame_seq`], stores the stamped frame, updates
/// `firehose_meta`, and enforces custom retention age and byte limits.
pub fn deliver_public_frame_with_limits<S: SqlSession + ?Sized>(
    session: &S,
    repo: &RepoDid,
    rev: &Tid,
    frame: &[u8],
    now_secs: i64,
    max_age_secs: i64,
    max_retained_bytes: u64,
) -> Result<DeliveredFrame, PortError> {
    session.transaction(|tx| {
        if let Some(existing) = tx.fetch_opt::<ExistingFrameRow>(
            "SELECT seq, bytes FROM firehose_frames WHERE repo_did = ? AND rev = ?",
            &[SqlParam::Text(repo.as_str()), SqlParam::Text(rev.as_str())],
        )? {
            return Ok(DeliveredFrame {
                seq: existing.seq,
                is_new: false,
                frame_bytes: existing.bytes,
            });
        }

        let seq = latest_seq(tx)? + 1;
        let stamped = stamp_frame_seq(frame, seq)
            .map_err(|err| PortError::InvalidInput(format!("invalid firehose frame: {err}")))?;
        let stamped_len = sat_i64(stamped.len() as u64);

        tx.exec(
            "INSERT INTO firehose_frames (seq, repo_did, rev, bytes, created_at) VALUES (?, ?, ?, ?, ?)",
            &[
                SqlParam::Int(seq),
                SqlParam::Text(repo.as_str()),
                SqlParam::Text(rev.as_str()),
                SqlParam::Blob(&stamped),
                SqlParam::Int(now_secs),
            ],
        )?;

        tx.exec(
            "INSERT INTO firehose_meta (id, latest_seq, total_bytes) VALUES (1, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET \
                 latest_seq = MAX(latest_seq, excluded.latest_seq), \
                 total_bytes = total_bytes + excluded.total_bytes",
            &[SqlParam::Int(seq), SqlParam::Int(stamped_len)],
        )?;

        prune_retained_frames(tx, now_secs, seq, max_age_secs, max_retained_bytes)?;

        Ok(DeliveredFrame {
            seq,
            is_new: true,
            frame_bytes: Bytes::from(stamped),
        })
    })
}

/// Loads up to `limit` retained frames strictly after `after_seq` in ascending
/// sequence order.
pub fn replay_frames<S: SqlSession + ?Sized>(
    session: &S,
    after_seq: i64,
    limit: u32,
) -> Result<Vec<FirehoseFrame>, PortError> {
    let rows = session.fetch_all::<FirehoseFrameRow>(
        "SELECT seq, repo_did, rev, bytes FROM firehose_frames WHERE seq > ? ORDER BY seq ASC LIMIT ?",
        &[SqlParam::Int(after_seq), SqlParam::Int(i64::from(limit))],
    )?;
    Ok(rows.into_iter().map(FirehoseFrame::from).collect())
}

/// Plans a bounded synchronous replay window for a `subscribeRepos` subscriber
/// given an optional `?cursor=` parameter, returning exact `Live`,
/// `FutureCursor` (`op = -1`), or `Replay` (with optional `#info`
/// `OutdatedCursor` frame) instructions.
pub fn plan_sync_replay_window<S: SqlSession + ?Sized>(
    session: &S,
    cursor: Option<i64>,
    max_frames: u32,
    max_bytes: u64,
) -> Result<ReplayPlan, PortError> {
    let Some(cursor) = cursor else {
        let latest = latest_seq(session)?;
        return Ok(ReplayPlan::Live { latest_seq: latest });
    };
    if cursor < 0 {
        return Err(PortError::InvalidInput(
            "cursor must be a non-negative integer".to_owned(),
        ));
    }

    let b = bounds(session)?;
    if cursor > b.latest_seq {
        let err_bytes = error_frame(
            "FutureCursor",
            &format!(
                "cursor {cursor} is ahead of latest sequence {}",
                b.latest_seq
            ),
        )
        .map_err(|err| PortError::Internal(err.to_string()))?;
        return Ok(ReplayPlan::FutureCursor {
            latest_seq: b.latest_seq,
            error_frame: Bytes::from(err_bytes),
        });
    }

    let bounded_frames = max_frames.max(1) as usize;
    let bounded_bytes = max_bytes.max(1);
    let rows = session.fetch_all::<SeqSizeRow>(
        "SELECT seq, LENGTH(bytes) FROM firehose_frames WHERE seq > ? ORDER BY seq DESC LIMIT ?",
        &[
            SqlParam::Int(cursor),
            SqlParam::Int(i64::from(max_frames.max(1)) + 1),
        ],
    )?;

    let (start_after_seq, truncated) = if rows.is_empty() {
        (cursor, false)
    } else {
        let mut truncated = rows.len() > bounded_frames;
        let scan_count = rows.len().min(bounded_frames);
        let mut accum_bytes: u64 = 0;
        let mut window_start_seq = rows[0].seq;

        for (i, row) in rows[..scan_count].iter().enumerate() {
            let size = clamping_u64(row.size);
            if i > 0 && accum_bytes.saturating_add(size) > bounded_bytes {
                truncated = true;
                break;
            }
            accum_bytes = accum_bytes.saturating_add(size);
            window_start_seq = row.seq;
        }

        let after = if truncated {
            window_start_seq.saturating_sub(1)
        } else {
            cursor
        };
        (after, truncated)
    };

    let outdated_by_retention = b
        .oldest_seq
        .is_some_and(|oldest| cursor < oldest.saturating_sub(1));
    let info_frame = if outdated_by_retention || truncated {
        let message = if truncated {
            format!(
                "requested cursor {cursor} exceeds per-connect replay window; fast-forwarding to sequence {}",
                start_after_seq + 1
            )
        } else {
            format!(
                "requested cursor {cursor} is older than earliest retained sequence {}",
                b.oldest_seq.unwrap_or(0)
            )
        };
        let bytes = info_frame("OutdatedCursor", &message)
            .map_err(|err| PortError::Internal(err.to_string()))?;
        Some(Bytes::from(bytes))
    } else {
        None
    };

    Ok(ReplayPlan::Replay {
        after_seq: start_after_seq,
        info_frame,
        truncated,
    })
}

#[cfg(test)]
mod tests;
