#![forbid(unsafe_code)]
//! WebAssembly bridge exposing `prusik-core` and `prusik-sqlite` to Cloudflare
//! Workers (`worker/`) via `wasm-bindgen --target web`.
//!
//! Compiles as both `cdylib` (for `wasm32-unknown-unknown`) and `rlib` (so
//! native unit tests exercise boundary marshalling without a JS runtime).

#[cfg(any(target_arch = "wasm32", test))]
mod adapters;
#[cfg(any(target_arch = "wasm32", test))]
mod bridge;
#[cfg(any(target_arch = "wasm32", test))]
mod do_bridge;
#[cfg(any(target_arch = "wasm32", test))]
mod dto;
#[cfg(target_arch = "wasm32")]
#[allow(clippy::needless_pass_by_value)]
pub mod exports;
#[cfg(any(target_arch = "wasm32", test))]
mod runtime;

#[cfg(test)]
mod tests;
