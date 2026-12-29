//! Axum HTTP server, WebSocket `subscribeRepos` streaming, and durable
//! Firehose hub.

pub mod firehose;
mod firehose_ws;
pub mod server;

pub use self::firehose::SqliteFirehoseHub;
pub use self::server::{
    DEFAULT_COMPACTION_SWEEP_INTERVAL, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_OUTBOX_FLUSH_INTERVAL, DEFAULT_REQUEST_TIMEOUT, DEFAULT_XRPC_MAX_BODY_BYTES,
    NativeKnot, router, router_with_shutdown, serve, serve_with_outbox_interval,
};
