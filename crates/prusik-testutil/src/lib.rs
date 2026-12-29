#![forbid(unsafe_code)]
//! Internal dev-only test support shared across `prusik` workspace crates.

pub mod git_fixtures;
pub mod http;
pub mod object_store;

pub use http::{MockHttpClient, MockHttpHandler, ok_bytes_response, ok_json_response};
pub use object_store::{MemObjectStore, Presigner};
