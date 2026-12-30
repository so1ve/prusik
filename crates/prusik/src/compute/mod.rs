//! Internal compute-offload HTTP client and Axum `/_internal/compute/*`
//! handlers.

pub mod client;
pub mod server;

pub use self::client::HttpComputeOffload;
pub use self::server::{ComputeServerState, compute_router, compute_service_router, serve_compute};
