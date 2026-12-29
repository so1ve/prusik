#![forbid(unsafe_code)]
//! Native Tangled 1.0 Knot server library (`prusik-server`): `prusik-ports`
//! adapter implementations and Axum HTTP/WebSocket hosting:
//! - [`ObjectStoreAdapter`] over Apache `object_store` (InMemory, LocalFS,
//!   S3/R2)
//! - [`SqliteRepoMetaStore`] (per-repo SQLite databases with strict
//!   transactional CAS)
//! - [`SqliteRegistryStore`] (knot-level repository directory & tombstones)
//! - [`SqliteFirehoseHub`] (durable sequenced Firehose log + live broadcast
//!   hub)
//! - [`ReqwestHttpClient`], [`SystemClock`], [`OsEntropy`]
//! - [`compute::client`] (`HttpComputeOffload`) and [`compute::server`]
//!   (`ComputeServerState`, `compute_router`)
//! - [`http::server`] (`NativeKnot`, `router`, `serve`, `subscribeRepos`
//!   WebSocket streaming)

pub mod compute;
pub mod http;
pub mod runtime;
pub mod storage;

pub use self::compute::{
    ComputeServerState, DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES, HttpComputeOffload,
    compute_only_router, compute_router, serve_compute_only,
};
pub use self::http::{
    DEFAULT_COMPACTION_SWEEP_INTERVAL, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_OUTBOX_FLUSH_INTERVAL, DEFAULT_REQUEST_TIMEOUT, DEFAULT_XRPC_MAX_BODY_BYTES,
    NativeKnot, SqliteFirehoseHub, router, router_with_shutdown, serve, serve_with_outbox_interval,
};
pub use self::runtime::{HttpLimits, OsEntropy, ReqwestHttpClient, SystemClock, is_blocked_ip};
pub use self::storage::{
    DEFAULT_MAX_OPEN_REPOS, ObjectStoreAdapter, S3Config, SqliteRegistryStore, SqliteRepoMetaStore,
};
