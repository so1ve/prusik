#![forbid(unsafe_code)]
//! Async-first hexagonal port traits and data transfer objects for `prusik`.
//!
//! All traits are object-safe (`Arc<dyn Trait>`), compatible with native
//! multi-threaded executors (`Send + Sync`), and compile cleanly to
//! single-threaded `wasm32-unknown-unknown`.

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;

pub mod compute;
pub mod error;
pub mod firehose;
pub mod git_meta;
pub mod http_preconditions;
pub mod object_store;
pub mod registry;
pub mod repo_meta;
pub mod runtime;
mod serde_helpers;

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

/// Portable boxed future: `Send` on native targets, single-threaded on
/// `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Portable boxed future: `Send` on native targets, single-threaded on
/// `wasm32`.
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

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
    CompactionRequest, CompactionSummary, ComputeOffload, HeavyIngestRequest,
    OffloadedReceivePackResult, PreparedPackSummary, ReceivePackCaps, RejectedRefCommand,
    RemoteSyncAuth, RemoteSyncRequest, RemoteSyncSummary, RepoGitSnapshot,
};
pub use error::PortError;
pub use firehose::{FirehoseFrame, FirehoseHub, FirehoseReplay};
pub use git_meta::{
    CommitGraphPage, CommitGraphQuery, CommitHead, CommitRow, CompactionSwapTx, GitMetaReader,
    GitObjectReader, ObjectData, ObjectHeader, PackLocation, PackMeta, PackState, RefSnapshot,
    RefTransition, RefUpdate,
};
pub use http_preconditions::{
    ByteRange, RangeError, etag_matches, etag_matches_value, if_range_allows,
    parse_single_byte_range,
};
pub use object_store::{
    ListPage, ObjectMeta, ObjectStore, PresignMethod, PresignRequest, PresignedUrl, PutOptions,
};
pub use registry::{
    BlockRecord, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration, RegistryStore,
    RepoListPage,
};
pub use repo_meta::{
    BlobListPage, HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState,
    ListRecordVersionsQuery, ListRecordsQuery, OutboxEntry, PrivateOp, PrivateOpsPage,
    PushCommitResult, PushCommitTx, RecordCidEntry, RecordCommitResult, RecordCommitTx,
    RecordVersionEntry, RecordVersionWrite, RecordVersionsPage, RecordWrite, RecordWriteKind,
    RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry, SocialRecordMeta, SocialStanding,
    SpaceLease, StoredBlobMeta, StoredLfsObject, StoredRecord, SwapCondition,
};
pub use runtime::{
    Clock, Entropy, HttpClient, HttpRequest, HttpResponse, NotifyRetryJob, NotifyRetryQueue, Signer,
};
