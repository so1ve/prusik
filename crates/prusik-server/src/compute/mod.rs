//! Internal compute-offload HTTP client and Axum `/_internal/compute/*`
//! handlers.

pub mod client;
pub mod server;

pub use self::client::HttpComputeOffload;
pub use self::server::{
    ComputeServerState, DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES, compute_only_router,
    compute_router, serve_compute_only,
};
