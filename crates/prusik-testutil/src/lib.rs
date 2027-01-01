#![forbid(unsafe_code)]
//! Internal dev-only test support shared across `prusik` workspace crates.

pub mod compute_codecs;
pub mod git_fixtures;
pub mod http;
pub mod mem_stores;
pub mod object_store;
pub mod runtime;

pub use compute_codecs::encode_git_snapshot_ndjson_gz;
pub use git_fixtures::{
    LfsScript, PktItem, encode_copy_insert_delta, encode_ofs_delta_offset,
    encode_pack_entry_header, encode_varint, split_pkt_turns, write_pack_from_objects,
};
pub use http::{MockHttpClient, ok_bytes_response, ok_json_response, status_response};
pub use mem_stores::{MemRegistry, MemRegistryTransport, MemRepoMetaStore, MemRepoTransport};
pub use object_store::MemObjectStore;
pub use prusik_sqlite;
pub use runtime::{ManualClock, SeededEntropy};
