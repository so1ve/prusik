use bytes::Bytes;
use prusik_types::{RepoDid, Tid};
use serde::{Deserialize, Serialize};
use serde_with::base64::Base64;
use serde_with::{IfIsHumanReadable, serde_as};

use crate::{MaybeSend, PortError, portable_async_trait};

/// A sequenced ATProto Firehose frame stored for subscriber replay.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirehoseFrame {
    pub seq: i64,
    pub repo_did: RepoDid,
    pub rev: Tid,
    #[serde(rename = "bytes_b64")]
    #[serde_as(as = "IfIsHumanReadable<Base64>")]
    pub bytes: Bytes,
}

/// Global public ATProto Firehose publish sink.
///
/// Private repositories must never call [`FirehoseHub::deliver_public_frame`].
#[portable_async_trait]
pub trait FirehoseHub: MaybeSend + 'static {
    /// Sequentially assigns a monotonic `seq` and persists/broadcasts a public
    /// event frame. Must be idempotent by `(repo, rev)`: re-delivering the same
    /// `(repo, rev)` returns the originally assigned sequence number without
    /// duplicating the frame.
    async fn deliver_public_frame(
        &self,
        repo: &RepoDid,
        rev: &Tid,
        frame: Bytes,
    ) -> Result<i64, PortError>;
}

/// Read/replay side of a public ATProto Firehose hub, consumed by native
/// `com.atproto.sync.subscribeRepos` WebSocket servers.
///
/// Separated from [`FirehoseHub`] so write-only publishers (such as Cloudflare
/// Workers WASM calling `FirehoseDO`) do not need to implement or route replay
/// RPCs.
#[portable_async_trait]
pub trait FirehoseReplay: FirehoseHub {
    async fn latest_seq(&self) -> Result<i64, PortError>;

    async fn oldest_seq(&self) -> Result<Option<i64>, PortError>;

    async fn replay_frames(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<FirehoseFrame>, PortError>;
}
