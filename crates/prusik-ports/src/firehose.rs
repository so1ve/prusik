use std::sync::Arc;

use bytes::Bytes;
use prusik_types::{RepoDid, Tid};
use serde::{Deserialize, Serialize};

use crate::{BoxFuture, MaybeSend, PortError};

/// A sequenced ATProto Firehose frame stored for subscriber replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirehoseFrame {
    pub seq: i64,
    pub repo_did: RepoDid,
    pub rev: Tid,
    #[serde(rename = "bytes_b64", with = "crate::serde_helpers::base64_bytes")]
    pub bytes: Bytes,
}

/// Global public ATProto Firehose sequencer and subscriber broadcast hub.
///
/// Private repositories must never call [`FirehoseHub::deliver_public_frame`].
pub trait FirehoseHub: MaybeSend + 'static {
    /// Sequentially assigns a monotonic `seq` and persists/broadcasts a public
    /// event frame. Must be idempotent by `(repo, rev)`: re-delivering the same
    /// `(repo, rev)` returns the originally assigned sequence number without
    /// duplicating the frame.
    fn deliver_public_frame<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
        frame: Bytes,
    ) -> BoxFuture<'a, Result<i64, PortError>>;

    fn latest_seq<'a>(&'a self) -> BoxFuture<'a, Result<i64, PortError>>;

    fn oldest_seq<'a>(&'a self) -> BoxFuture<'a, Result<Option<i64>, PortError>>;

    fn replay_frames<'a>(
        &'a self,
        after_seq: i64,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<FirehoseFrame>, PortError>>;
}

impl<T: FirehoseHub + ?Sized> FirehoseHub for Arc<T> {
    fn deliver_public_frame<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
        frame: Bytes,
    ) -> BoxFuture<'a, Result<i64, PortError>> {
        (**self).deliver_public_frame(repo, rev, frame)
    }

    fn latest_seq<'a>(&'a self) -> BoxFuture<'a, Result<i64, PortError>> {
        (**self).latest_seq()
    }

    fn oldest_seq<'a>(&'a self) -> BoxFuture<'a, Result<Option<i64>, PortError>> {
        (**self).oldest_seq()
    }

    fn replay_frames<'a>(
        &'a self,
        after_seq: i64,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<FirehoseFrame>, PortError>> {
        (**self).replay_frames(after_seq, limit)
    }
}
