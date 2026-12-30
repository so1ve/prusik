//! ATProto `com.atproto.sync.subscribeRepos` cursor validation and replay
//! helper.

use bytes::Bytes;
use prusik_atrepo::{Ipld, decode_frame, encode, error_frame, info_frame};
use prusik_ports::{FirehoseFrame, FirehoseReplay};
use prusik_types::WireError;
use serde::Serialize;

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

#[derive(Serialize)]
struct FrameHeader<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    t: Option<&'a str>,
    op: i64,
}

/// Rewrites the `"seq"` field inside a binary CBOR firehose frame's body map
/// (preserving header).
///
/// Useful for adapters / firehose sequencers stamping the assigned global `seq`
/// onto pre-rendered outbox frames.
pub fn stamp_frame_seq(frame_bytes: &[u8], seq: i64) -> CoreResult<Bytes> {
    let mut decoded = decode_frame(frame_bytes)?;
    if let Ipld::Map(ref mut body) = decoded.body {
        body.insert("seq".to_owned(), Ipld::Integer(seq.into()));
    }
    let mut out = serde_ipld_dagcbor::to_vec(&FrameHeader {
        t: decoded.event_type.as_deref(),
        op: decoded.op,
    })
    .map_err(|err| WireError::internal(format!("dag-cbor encode failed: {err}")))?;
    let body_bytes = encode(&decoded.body)?;
    out.extend_from_slice(&body_bytes);

    Ok(Bytes::from(out))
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
        let frame = error_frame(
            "FutureCursor",
            &format!("cursor {cursor} is ahead of latest sequence {latest}"),
        )?;
        return Ok(FirehoseReplayOutcome::FutureCursor(Bytes::from(frame)));
    }

    let oldest = firehose.oldest_seq().await?;
    let outdated_info = if let Some(oldest_seq) = oldest
        && cursor < oldest_seq.saturating_sub(1)
    {
        let info = info_frame(
            "OutdatedCursor",
            &format!(
                "requested cursor {cursor} is older than earliest retained sequence {oldest_seq}"
            ),
        )?;
        Some(Bytes::from(info))
    } else {
        None
    };

    let mut frames = firehose.replay_frames(cursor, limit).await?;
    for frame in &mut frames {
        frame.bytes = stamp_frame_seq(&frame.bytes, frame.seq)?;
    }

    Ok(FirehoseReplayOutcome::Replay {
        info_frame: outdated_info,
        frames,
    })
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use prusik_atrepo::identity_frame;
    use prusik_ports::{FirehoseHub, PortError, portable_async_trait};
    use prusik_types::{RepoDid, Tid};
    use serde::Deserialize;
    use serde::de::IgnoredAny;

    use super::*;

    #[derive(Deserialize)]
    struct FrameSeq {
        seq: i64,
    }

    struct StaticReplay {
        oldest: Option<i64>,
        latest: i64,
        frames: Vec<FirehoseFrame>,
    }

    #[portable_async_trait]
    impl FirehoseHub for StaticReplay {
        async fn deliver_public_frame(
            &self,
            _repo: &RepoDid,
            _rev: &Tid,
            _frame: Bytes,
        ) -> Result<i64, PortError> {
            Ok(0)
        }
    }

    #[portable_async_trait]
    impl FirehoseReplay for StaticReplay {
        async fn latest_seq(&self) -> Result<i64, PortError> {
            Ok(self.latest)
        }

        async fn oldest_seq(&self) -> Result<Option<i64>, PortError> {
            Ok(self.oldest)
        }

        async fn replay_frames(
            &self,
            after_seq: i64,
            limit: u32,
        ) -> Result<Vec<FirehoseFrame>, PortError> {
            Ok(self
                .frames
                .iter()
                .filter(|f| f.seq > after_seq)
                .take(limit as usize)
                .cloned()
                .collect())
        }
    }

    #[test]
    fn cursor_parsing_and_replay_outcomes_match_spec() {
        assert_eq!(parse_firehose_cursor(None).unwrap(), None);
        assert_eq!(parse_firehose_cursor(Some("")).unwrap(), None);
        assert_eq!(parse_firehose_cursor(Some("0")).unwrap(), Some(0));
        assert_eq!(parse_firehose_cursor(Some("42")).unwrap(), Some(42));
        assert!(parse_firehose_cursor(Some("-1")).is_err());
        assert!(parse_firehose_cursor(Some("abc")).is_err());

        let repo = RepoDid::new("did:plc:firehose1234567890abcd").unwrap();
        let rev = Tid::new("3l2a3b4c5d6e7").unwrap();
        let raw = Bytes::from(identity_frame(0, repo.as_str(), "2026-01-01T00:00:00Z").unwrap());
        let replay = StaticReplay {
            oldest: Some(10),
            latest: 12,
            frames: vec![FirehoseFrame {
                seq: 11,
                repo_did: repo,
                rev,
                bytes: raw,
            }],
        };

        block_on(async {
            assert_eq!(
                subscribe_replay_frames(&replay, None, 10).await.unwrap(),
                FirehoseReplayOutcome::LiveOnly
            );

            let future = subscribe_replay_frames(&replay, Some(99), 10)
                .await
                .unwrap();
            let FirehoseReplayOutcome::FutureCursor(err_bytes) = future else {
                panic!("expected FutureCursor");
            };
            assert_eq!(decode_frame(&err_bytes).unwrap().op, -1);

            let outdated = subscribe_replay_frames(&replay, Some(2), 10).await.unwrap();
            let FirehoseReplayOutcome::Replay { info_frame, frames } = outdated else {
                panic!("expected Replay");
            };
            assert!(info_frame.is_some());
            assert_eq!(frames.len(), 1);
            let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(&frames[0].bytes);
            let _header = IgnoredAny::deserialize(&mut de).unwrap();
            let body = FrameSeq::deserialize(&mut de).unwrap();
            de.end().unwrap();
            assert_eq!(body.seq, 11);
        });
    }
}
