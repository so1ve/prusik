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
//! - [`compute_client`] (`HttpComputeOffload`) and [`compute_server`]
//!   (`ComputeServerState`, `compute_router`)
//! - [`axum_server`] (`NativeKnot`, `router`, `serve`, `subscribeRepos`
//!   WebSocket streaming)

pub mod axum_server;
pub mod compute_client;
pub mod compute_server;
pub mod firehose;
mod firehose_ws;
pub mod object_store_adapter;
pub mod runtime;
pub mod sqlite_registry;
pub mod sqlite_repo;
mod sqlite_util;

pub use axum_server::{
    DEFAULT_COMPACTION_SWEEP_INTERVAL, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_OUTBOX_FLUSH_INTERVAL, DEFAULT_REQUEST_TIMEOUT, DEFAULT_XRPC_MAX_BODY_BYTES,
    NativeKnot, router, router_with_shutdown, serve, serve_with_outbox_interval,
};
pub use compute_client::HttpComputeOffload;
pub use compute_server::{
    ComputeServerState, DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES, compute_only_router,
    compute_router, serve_compute_only,
};
pub use firehose::SqliteFirehoseHub;
pub use object_store_adapter::{ObjectStoreAdapter, S3Config};
pub use runtime::{HttpLimits, OsEntropy, ReqwestHttpClient, SystemClock, is_blocked_ip};
pub use sqlite_registry::SqliteRegistryStore;
pub use sqlite_repo::{DEFAULT_MAX_OPEN_REPOS, SqliteRepoMetaStore};
