#![forbid(unsafe_code)]
//! WebAssembly bridge exposing `prusik-core` and `prusik-sqlite` to Cloudflare
//! Workers (`worker/`) via `wasm-bindgen --target web`.

#[cfg(target_arch = "wasm32")]
mod bridge;
#[cfg(any(target_arch = "wasm32", test))]
mod do_bridge;
#[cfg(any(target_arch = "wasm32", test))]
mod dto;
#[cfg(target_arch = "wasm32")]
#[allow(clippy::needless_pass_by_value)]
pub mod exports;
#[cfg(target_arch = "wasm32")]
mod runtime;

#[cfg(test)]
mod tests;
