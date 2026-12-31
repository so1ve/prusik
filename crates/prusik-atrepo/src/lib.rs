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

pub use car::{DecodedCar, car, decode_car, export_repo_car};
pub use cid::Cid;
pub use commit::{Committed, SignedCommit, commit_records, diff};
pub use frame::{
    CommitFrameParams, DecodedFrame, FrameOp, OpAction, PushEventEdit, PushEventFrameParams,
    account_frame, commit_frame, decode_frame, error_frame, identity_frame, info_frame,
    push_event_frame, stamp_frame_seq, sync_frame,
};
pub use ipld_core::ipld::Ipld;
pub use json::{ipld_to_json, json_to_ipld};
pub use mst::{Tree, build, read_tree};
use prusik_types::WireError;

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

impl From<AtrepoError> for WireError {
    fn from(error: AtrepoError) -> Self {
        match error {
            AtrepoError::Sign(port) => Self::from(port),
            other => Self::internal(other.to_string()),
        }
    }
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

#[cfg(test)]
pub(crate) struct TestSigner(k256::ecdsa::SigningKey);

#[cfg(test)]
impl TestSigner {
    pub(crate) fn new(seed: u8) -> Self {
        Self(k256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap())
    }
}

#[cfg(test)]
impl prusik_ports::Signer for TestSigner {
    fn sign_secp256k1(&self, message: &[u8]) -> Result<[u8; 64], prusik_ports::PortError> {
        use k256::ecdsa::signature::Signer;

        let sig: k256::ecdsa::Signature = self.0.sign(message);

        Ok(sig.normalize_s().to_bytes().into())
    }

    fn public_key_compressed(&self) -> [u8; 33] {
        self.0
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use prusik_ports::PortError;

    use super::*;

    #[test]
    fn atrepo_error_maps_to_wire_error() {
        let transient =
            WireError::from(AtrepoError::Sign(PortError::Unavailable("kms down".into())));
        assert_eq!(transient.status().as_u16(), 503);
        assert_eq!(transient.code(), "UpstreamUnavailable");

        let car_err = WireError::from(AtrepoError::Car("truncated".into()));
        assert_eq!(car_err.status().as_u16(), 500);
        assert_eq!(car_err.code(), "InternalError");
    }
}
