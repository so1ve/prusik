#![forbid(unsafe_code)]
//! Native Tangled 1.0 Knot server, compute-offload node, SSH gateway, and
//! administration library (`prusik`):
//! - [`ObjectStoreAdapter`] over Apache `object_store` (InMemory, LocalFS,
//!   S3/R2)
//! - [`SqliteRepoMetaStore`] (per-repo SQLite databases with strict
//!   transactional CAS)
//! - [`SqliteRegistryStore`] (knot-level repository directory & tombstones)
//! - [`SqliteFirehoseHub`] (durable sequenced Firehose log + live broadcast
//!   hub)
//! - [`ReqwestHttpClient`], [`SystemClock`], [`OsEntropy`]
//! - [`compute::client`] (`HttpComputeOffload`) and [`compute::server`]
//!   (`ComputeServerState`, `compute_router`, `compute_service_router`,
//!   `serve_compute`)
//! - [`http::server`] (`NativeKnot`, `router`, `serve`, `subscribeRepos`
//!   WebSocket streaming)
//! - [`http_proxy`] (`serve_http_proxy`), [`ssh_gateway`] (`SshGatewayArgs`,
//!   `run`), [`cli`] (`ServeArgs`, `ComputeArgs`, `run_serve`, `run_compute`),
//!   and [`admin`] (`AdminArgs`, `run`)

pub mod admin;
mod bootstrap;
pub mod cli;
pub mod compute;
pub mod http;
pub mod http_proxy;
mod http_util;
pub mod runtime;
pub mod ssh_gateway;
pub mod storage;

pub use self::compute::{
    ArchiveComputeRequest, ComputeServerState, DEFAULT_COMPUTE_MAX_BODY_BYTES, HttpComputeOffload,
    compute_router, compute_service_router, serve_compute,
};
pub use self::http::{
    DEFAULT_COMPACTION_SWEEP_INTERVAL, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_OUTBOX_FLUSH_INTERVAL, DEFAULT_REQUEST_TIMEOUT, DEFAULT_XRPC_MAX_BODY_BYTES,
    NativeKnot, SqliteFirehoseHub, router, serve,
};
pub use self::http_proxy::serve_http_proxy;
pub use self::runtime::{HttpLimits, OsEntropy, ReqwestHttpClient, SystemClock, is_blocked_ip};
pub use self::storage::{
    DEFAULT_MAX_OPEN_REPOS, ObjectStoreAdapter, S3Config, SqliteRegistryStore, SqliteRepoMetaStore,
};
