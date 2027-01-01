#![forbid(unsafe_code)]
//! Async-first hexagonal port traits and data transfer objects for `prusik`.
//!
//! All traits are object-safe (`Arc<dyn Trait>`), compatible with native
//! multi-threaded executors (`Send + Sync`), and compile cleanly to
//! single-threaded `wasm32-unknown-unknown`.

extern crate self as prusik_ports;

use std::pin::Pin;

use bytes::Bytes;

#[doc(hidden)]
pub mod __private {
    pub use async_trait::async_trait;
}

pub mod compute;
pub mod error;
pub mod firehose;
pub mod git_meta;
pub mod object_store;
pub mod registry;
pub mod repo_meta;
pub mod runtime;
pub mod ssrf;

/// Marker trait enforcing `Send + Sync` on native targets while relaxing it on
/// `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send + Sync {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: ?Sized + Send + Sync> MaybeSend for T {}

/// Marker trait enforcing `Send + Sync` on native targets while relaxing it on
/// `wasm32`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// Portable boxed byte stream: `Send` on native targets, single-threaded on
/// `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub type ByteStream =
    Pin<Box<dyn futures::Stream<Item = Result<Bytes, error::PortError>> + Send + 'static>>;

/// Portable boxed byte stream: `Send` on native targets, single-threaded on
/// `wasm32`.
#[cfg(target_arch = "wasm32")]
pub type ByteStream =
    Pin<Box<dyn futures::Stream<Item = Result<Bytes, error::PortError>> + 'static>>;

pub use compute::{
    ArchiveComputeRequest, ArchiveWireMode, COMPUTE_ENDPOINT_ARCHIVE, COMPUTE_ENDPOINT_COMPACT,
    COMPUTE_ENDPOINT_LOCAL_FORK, COMPUTE_ENDPOINT_RECEIVE_PACK, COMPUTE_ENDPOINT_REMOTE_SYNC,
    COMPUTE_ENDPOINT_UPLOAD_PACK, COMPUTE_HEADER_OBJECT_FORMAT, COMPUTE_HEADER_REPO_DID,
    COMPUTE_HEADER_SIZE_LIMIT, COMPUTE_HEADER_SNAPSHOT_KEY, CompactionRequest, CompactionSummary,
    ComputeOffload, LocalForkRequest, OffloadedCompactionResult, OffloadedReceivePackResult,
    PreparedPackSummary, ReceivePackCaps, RejectedRefCommand, RemoteSyncAuth, RemoteSyncRequest,
    RemoteSyncSummary, RepoGitSnapshot, ReportStatusMode, STAGED_INDEX_SPILL_THRESHOLD,
    SideBandMode, StagedIndexRow, StagedObjectRow, decode_git_snapshot_ndjson_gz,
    decode_staged_index_row, encode_staged_pack_index_ndjson, staged_index_key,
    staged_snapshot_key, write_commit_line, write_snapshot_object_line,
};
pub use error::PortError;
pub use firehose::{FirehoseFrame, FirehoseHub, FirehoseReplay};
pub use git_meta::{
    CommitGraphPage, CommitGraphQuery, CommitHead, CommitRow, CompactionIndex, CompactionPlan,
    CompactionSwapTx, GitMetaReader, GitObjectReader, ObjectData, ObjectHeader, PackIndex,
    PackLocation, PackMeta, PackState, PushPack, RefSnapshot, RefUpdate, refs_snapshot_digest,
    walk_commit_graph_from_tip,
};
pub use object_store::{
    DEFAULT_PRESIGN_EXPIRES_SECS, LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS, ListPage,
    ObjectMeta, ObjectStore, PresignMethod, PresignRequest, PresignedUrl, PutOptions,
    UNVERIFIED_LFS_INITIAL_DELAY_SECS, lfs_repo_prefix, repo_object_prefixes,
};
pub use prusik_macros::portable_async_trait;
pub use registry::{
    BlockRecord, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration, RegistryStore,
    RepoListPage,
};
pub use repo_meta::{
    BlobListPage, HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState,
    ListRecordVersionsQuery, ListRecordsQuery, ListReflogQuery, OutboxEntry, PrivateOp,
    PrivateOpsPage, PullMirrorState, PullMirrorSyncStatus, PushCommitTx, RecordCidEntry,
    RecordCommitTx, RecordVersionEntry, RecordVersionWrite, RecordVersionsPage, RecordWrite,
    RecordWriteKind, ReflogContext, ReflogEntry, ReflogSource, RepoMaintenanceState, RepoMetaStore,
    RepoPatch, SignedAtCommit, SocialIndexEntry, SocialRecordMeta, SocialStanding, SpaceLease,
    StoredBlobMeta, StoredLfsObject, StoredRecord, SwapCondition,
};
pub use runtime::{
    Clock, Entropy, HttpClient, HttpRequest, HttpResponse, NotifyRetryJob, NotifyRetryQueue, Signer,
};
