//! Internal compute-offload HTTP client and Axum `/_internal/compute/*`
//! handlers.

pub mod client;
pub mod server;

pub use self::client::HttpComputeOffload;
pub use self::server::{
    ArchiveComputeRequest, ComputeServerState, DEFAULT_COMPUTE_MAX_BODY_BYTES, compute_router,
    compute_service_router, serve_compute,
};
