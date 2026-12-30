#![forbid(unsafe_code)]
//! Internal dev-only test support shared across `prusik` workspace crates.

pub mod git_fixtures;
pub mod http;
pub mod mem_stores;
pub mod object_store;
pub mod runtime;

pub use git_fixtures::{
    UnpackedObject, encode_copy_insert_delta, encode_ofs_delta_offset, encode_varint, unpack_pack,
    write_pack_from_objects,
};
pub use http::{MockHttpClient, ok_bytes_response, ok_json_response};
pub use mem_stores::{MemRegistry, MemRepoMetaStore, MemRepoState, StoredVersionEntry};
pub use object_store::{MemObjectStore, collect_bounded};
pub use runtime::{ManualClock, SeededEntropy};
