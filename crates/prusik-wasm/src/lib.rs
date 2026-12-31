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
mod exports;
#[cfg(any(target_arch = "wasm32", test))]
mod runtime;

#[cfg(target_arch = "wasm32")]
pub use exports::durable_object::{
    do_firehose_deliver, do_firehose_plan_replay, do_firehose_replay_batch, do_firehose_rpc,
    do_migrate_firehose, do_migrate_registry, do_migrate_repo, do_registry_rpc,
    do_repo_cleanup_staged_index, do_repo_ingest_staged_chunk, do_repo_preflight_push, do_repo_rpc,
    do_repo_snapshot_commits_page, do_repo_snapshot_header, do_repo_snapshot_objects_page,
};
#[cfg(target_arch = "wasm32")]
pub use exports::worker::{
    commit_streaming_receive_pack, handle_http, parse_firehose_cursor, parse_knot_settings_env,
    prepare_streaming_receive_pack, run_repo_maintenance_tick, sign_service_jwt,
};

#[cfg(test)]
mod tests;
