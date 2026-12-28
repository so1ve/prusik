//! ATProto `com.atproto.sync.subscribeRepos` cursor validation and replay
//! helper.

use bytes::Bytes;
use prusik_atrepo::{Ipld, decode_frame, encode, error_frame, info_frame};
use prusik_ports::{
    Clock, Entropy, FirehoseFrame, FirehoseHub, HttpClient, ObjectStore, RegistryStore,
    RepoMetaStore, Signer,
};
use prusik_types::WireError;

use crate::KnotService;
use crate::http_types::{CoreError, CoreResult};

/// Outcome of validating a subscriber's `cursor` against the global
/// [`FirehoseHub`].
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
/// Rejects malformed integers and negative cursors with `400 InvalidRequest`
/// per #4 §7.
pub fn parse_firehose_cursor(raw: Option<&str>) -> CoreResult<Option<i64>> {
    let Some(raw) = raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let seq: i64 = raw.parse().map_err(|_| {
        CoreError::new(WireError::invalid_request(
            "cursor must be a non-negative integer",
        ))
    })?;
    if seq < 0 {
        return Err(CoreError::new(WireError::invalid_request(
            "cursor must be a non-negative integer",
        )));
    }
    Ok(Some(seq))
}

/// Rewrites the `"seq"` field inside a binary CBOR firehose frame's body map
/// (preserving header).
///
/// Useful for adapters / firehose sequencers stamping the assigned global `seq`
/// onto pre-rendered outbox frames.
pub fn stamp_frame_seq(frame_bytes: &[u8], seq: i64) -> CoreResult<Bytes> {
    let mut decoded = decode_frame(frame_bytes).map_err(|err| {
        CoreError::new(WireError::internal(format!(
            "failed to decode firehose frame: {err}"
        )))
    })?;
    if let Ipld::Map(ref mut body) = decoded.body {
        body.insert("seq".to_owned(), Ipld::Integer(seq.into()));
    }
    let mut header_map = std::collections::BTreeMap::new();
    header_map.insert("op".to_owned(), Ipld::Integer(decoded.op.into()));
    if let Some(t) = decoded.event_type {
        header_map.insert("t".to_owned(), Ipld::String(t));
    }
    let mut out = encode(&Ipld::Map(header_map)).map_err(|err| {
        CoreError::new(WireError::internal(format!(
            "failed to encode firehose header: {err}"
        )))
    })?;
    let body_bytes = encode(&decoded.body).map_err(|err| {
        CoreError::new(WireError::internal(format!(
            "failed to encode firehose body: {err}"
        )))
    })?;
    out.extend_from_slice(&body_bytes);
    Ok(Bytes::from(out))
}

impl<O, M, R, F, H, C, E, S> KnotService<O, M, R, F, H, C, E, S>
where
    O: ObjectStore,
    M: RepoMetaStore,
    R: RegistryStore,
    F: FirehoseHub,
    H: HttpClient,
    C: Clock,
    E: Entropy,
    S: Signer,
{
    /// Validates `cursor` against `FirehoseHub::{latest_seq, oldest_seq}` and
    /// fetches replay frames, returning exact `FutureCursor` (`op = -1`) or
    /// `OutdatedCursor` (`#info`) frames so Axum WebSockets and Cloudflare
    /// Firehose DO share identical replay semantics.
    pub async fn subscribe_replay_frames(
        &self,
        cursor: Option<i64>,
        limit: u32,
    ) -> CoreResult<FirehoseReplayOutcome> {
        let Some(cursor) = cursor else {
            return Ok(FirehoseReplayOutcome::LiveOnly);
        };
        if cursor < 0 {
            return Err(CoreError::new(WireError::invalid_request(
                "cursor must be a non-negative integer",
            )));
        }

        let latest = self.firehose.latest_seq().await?;
        if cursor > latest {
            let frame = error_frame(
                "FutureCursor",
                &format!("cursor {cursor} is ahead of latest sequence {latest}"),
            )
            .map_err(|err| CoreError::new(WireError::internal(err.to_string())))?;
            return Ok(FirehoseReplayOutcome::FutureCursor(Bytes::from(frame)));
        }

        let oldest = self.firehose.oldest_seq().await?;
        let outdated_info = if let Some(oldest_seq) = oldest
            && cursor < oldest_seq.saturating_sub(1)
        {
            let info = info_frame(
                "OutdatedCursor",
                &format!(
                    "requested cursor {cursor} is older than earliest retained sequence {oldest_seq}"
                ),
            )
            .map_err(|err| CoreError::new(WireError::internal(err.to_string())))?;
            Some(Bytes::from(info))
        } else {
            None
        };

        let mut frames = self.firehose.replay_frames(cursor, limit).await?;
        for frame in &mut frames {
            frame.bytes = stamp_frame_seq(&frame.bytes, frame.seq)?;
        }
        Ok(FirehoseReplayOutcome::Replay {
            info_frame: outdated_info,
            frames,
        })
    }
}
