//! ATProto `com.atproto.sync.subscribeRepos` cursor validation and replay
//! helper.

use bytes::Bytes;
use prusik_atproto::repo::{future_cursor_frame, outdated_cursor_frame, stamp_frame_seq};
use prusik_ports::{FirehoseFrame, FirehoseReplay};
use prusik_types::WireError;

use crate::http_types::CoreResult;

/// Outcome of validating a subscriber's `cursor` against a [`FirehoseReplay`]
/// store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirehoseReplayOutcome {
    /// No cursor supplied — caller should stream only live frames from now on.
    LiveOnly,
    /// Cursor is valid (or aged past retention, signalled via `info_frame`).
    Replay {
        /// Optional leading `#info` (`OutdatedCursor`) binary frame.
        info_frame: Option<Bytes>,
        /// Replayed historical frames with `seq > cursor`.
        frames: Vec<FirehoseFrame>,
    },
    /// Cursor is strictly greater than `latest_seq`: emit this `op = -1`
    /// (`FutureCursor`) frame and close the WebSocket cleanly.
    FutureCursor(Bytes),
}

/// Parses and validates the optional `?cursor=<i64>` query parameter
/// pre-upgrade.
///
/// Rejects malformed integers and negative cursors with `400 InvalidRequest`.
pub fn parse_firehose_cursor(raw: Option<&str>) -> CoreResult<Option<i64>> {
    let Some(raw) = raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let seq: i64 = raw
        .parse()
        .map_err(|_| WireError::invalid_request("cursor must be a non-negative integer"))?;
    if seq < 0 {
        return Err(WireError::invalid_request(
            "cursor must be a non-negative integer",
        ));
    }

    Ok(Some(seq))
}

/// Validates `cursor` against `FirehoseReplay::{latest_seq, oldest_seq}` and
/// fetches replay frames, returning exact `FutureCursor` (`op = -1`) or
/// `OutdatedCursor` (`#info`) frames.
pub async fn subscribe_replay_frames(
    firehose: &dyn FirehoseReplay,
    cursor: Option<i64>,
    limit: u32,
) -> CoreResult<FirehoseReplayOutcome> {
    let Some(cursor) = cursor else {
        return Ok(FirehoseReplayOutcome::LiveOnly);
    };
    if cursor < 0 {
        return Err(WireError::invalid_request(
            "cursor must be a non-negative integer",
        ));
    }

    let latest = firehose.latest_seq().await?;
    if cursor > latest {
        return Ok(FirehoseReplayOutcome::FutureCursor(Bytes::from(
            future_cursor_frame(cursor, latest)?,
        )));
    }

    let oldest = firehose.oldest_seq().await?;
    let outdated_info = if let Some(oldest_seq) = oldest
        && cursor < oldest_seq.saturating_sub(1)
    {
        Some(Bytes::from(outdated_cursor_frame(cursor, oldest_seq)?))
    } else {
        None
    };

    let mut frames = firehose.replay_frames(cursor, limit).await?;
    for frame in &mut frames {
        frame.bytes = Bytes::from(stamp_frame_seq(&frame.bytes, frame.seq)?);
    }

    Ok(FirehoseReplayOutcome::Replay {
        info_frame: outdated_info,
        frames,
    })
}
