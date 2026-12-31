#![forbid(unsafe_code)]
//! Portable Tangled 1.0 & ATProto wire protocol contracts for `prusik`:
//!
//! - [`xrpc`]: canonical inbound & outbound XRPC endpoint registry, access
//!   policy flags, shared wire DTOs, and portable [`xrpc::XrpcClient`].
//! - [`lfs`]: pure Git LFS Batch API v1 protocol DTOs, constants, and error
//!   types.
//! - [`http_preconditions`]: RFC 9110 `If-Match`, `If-None-Match`, `If-Range`,
//!   and single byte-range HTTP precondition helpers.
//! - [`ssh`]: `PrusikSsh` internal HMAC-SHA256 SSH gateway authentication
//!   protocol.
//!
//! This crate performs zero direct I/O and compiles cleanly on both native
//! multi-threaded targets (`Send + Sync`) and `wasm32-unknown-unknown`.

extern crate self as prusik_protocol;

pub mod http_preconditions;
pub mod lfs;
pub mod ssh;
pub mod xrpc;

pub use http_preconditions::{format_attachment_content_disposition, if_match_fails};
