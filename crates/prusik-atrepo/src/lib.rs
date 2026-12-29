#![forbid(unsafe_code)]
//! ATProto repository primitives: canonical DAG-CBOR, IPLD JSON conversion,
//! Merkle Search Tree (MST), CAR v1 encoding/decoding, signed v3 commits,
//! and binary `subscribeRepos` firehose frames.
//!
//! This crate is 100% `wasm32-unknown-unknown` compatible.

mod car;
mod commit;
mod frame;
mod json;
mod mst;

use std::collections::BTreeMap;

pub use car::{DecodedCar, car, decode_car, encode_car, export_repo_car};
pub use cid::Cid;
pub use commit::{Committed, SignedCommit, commit_records, diff, sign_commit};
pub use frame::{
    DecodedFrame, FrameOp, OpAction, PushEventEdit, account_frame, commit_frame, decode_frame,
    error_frame, identity_frame, info_frame, push_event_frame, sync_frame,
};
pub use ipld_core::ipld::Ipld;
pub use json::{ipld_to_json, json_to_ipld};
pub use mst::{MAX_MST_DEPTH, MAX_MST_KEY_BYTES, Tree, build, layer, proof, read_tree};
pub use prusik_types::dag_cbor_cid as cid_of;

#[derive(Debug, thiserror::Error)]
pub enum AtrepoError {
    #[error("invalid record data: {0}")]
    Record(String),
    #[error("dag-cbor encode failed: {0}")]
    Encode(String),
    #[error("dag-cbor decode failed: {0}")]
    Decode(String),
    #[error("CAR error: {0}")]
    Car(String),
    #[error("signing failed: {0}")]
    Sign(#[from] prusik_ports::PortError),
}

/// Encodes an [`Ipld`] value into canonical DAG-CBOR bytes.
pub fn encode(value: &Ipld) -> Result<Vec<u8>, AtrepoError> {
    serde_ipld_dagcbor::to_vec(value).map_err(|e| AtrepoError::Encode(e.to_string()))
}

/// Decodes a single DAG-CBOR value from `bytes`.
pub fn decode(bytes: &[u8]) -> Result<Ipld, AtrepoError> {
    serde_ipld_dagcbor::from_slice(bytes).map_err(|e| AtrepoError::Decode(e.to_string()))
}

pub(crate) fn fields<const N: usize>(entries: [(&str, Ipld); N]) -> BTreeMap<String, Ipld> {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

pub(crate) fn map<const N: usize>(entries: [(&str, Ipld); N]) -> Ipld {
    Ipld::Map(fields(entries))
}

pub(crate) fn link(cid: Option<Cid>) -> Ipld {
    cid.map(Ipld::Link).unwrap_or(Ipld::Null)
}
