//! Stateless Axum `/_internal/compute/*` handlers for `prusik compute`.

pub mod server;

pub use self::server::{
    ComputeServerState, DEFAULT_COMPUTE_MAX_BODY_BYTES, compute_router, compute_service_router,
    serve_compute,
};
