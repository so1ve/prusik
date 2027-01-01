//! ATProto repository primitives: canonical DAG-CBOR, IPLD JSON conversion,
//! Merkle Search Tree (MST), CAR v1 encoding/decoding, signed v3 commits,
//! and binary `subscribeRepos` firehose frames.

mod car;
mod commit;
mod frame;
mod json;
mod mst;

use std::collections::BTreeMap;

pub use car::{DecodedCar, car, decode_car, export_repo_car};
pub use cid::Cid;
pub use commit::{Committed, SignedCommit, commit_records, diff};
pub use frame::{
    CommitFrameParams, DecodedFrame, FrameOp, OpAction, PushEventEdit, PushEventFrameParams,
    account_frame, commit_frame, decode_frame, error_frame, future_cursor_frame, identity_frame,
    info_frame, outdated_cursor_frame, push_event_frame, stamp_frame_seq, sync_frame,
};
pub use ipld_core::ipld::Ipld;
pub use json::{ipld_to_json, json_to_ipld};
pub use mst::{Tree, build, read_tree};

use crate::AtprotoError;

/// Encodes an [`Ipld`] value into canonical DAG-CBOR bytes.
pub fn encode(value: &Ipld) -> Result<Vec<u8>, AtprotoError> {
    serde_ipld_dagcbor::to_vec(value)
        .map_err(|e| AtprotoError::Internal(format!("encoding error: {e}")))
}

/// Decodes a single DAG-CBOR value from `bytes`.
pub fn decode(bytes: &[u8]) -> Result<Ipld, AtprotoError> {
    serde_ipld_dagcbor::from_slice(bytes)
        .map_err(|e| AtprotoError::Internal(format!("dag-cbor decode failed: {e}")))
}

fn encode_cbor<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, AtprotoError> {
    serde_ipld_dagcbor::to_vec(value)
        .map_err(|e| AtprotoError::Internal(format!("encoding error: {e}")))
}

fn fields<const N: usize>(entries: [(&str, Ipld); N]) -> BTreeMap<String, Ipld> {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

fn map<const N: usize>(entries: [(&str, Ipld); N]) -> Ipld {
    Ipld::Map(fields(entries))
}

fn link(cid: Option<Cid>) -> Ipld {
    cid.map(Ipld::Link).unwrap_or(Ipld::Null)
}
