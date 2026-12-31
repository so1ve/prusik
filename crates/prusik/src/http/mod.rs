//! Axum HTTP server, WebSocket `subscribeRepos` streaming, background
//! maintenance sweepers, and durable Firehose hub.

pub mod firehose;
mod firehose_ws;
mod maintenance;
pub mod server;

pub use self::firehose::SqliteFirehoseHub;
pub use self::maintenance::MaintenanceSweepSummary;
pub use self::server::{
    DEFAULT_COMPACTION_SWEEP_INTERVAL, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_XRPC_MAX_BODY_BYTES, NativeKnot, router, serve,
};
