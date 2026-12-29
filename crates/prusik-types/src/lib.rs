#![forbid(unsafe_code)]
//! Strongly typed identifiers, Git primitives, ATProto keys/CIDs, capability
//! tokens, pack limits, and wire errors for `prusik`.
//!
//! This crate is 100% portable and compiles cleanly to
//! `wasm32-unknown-unknown`.

pub mod error;
pub mod git;
pub mod hex;
pub mod ids;
pub mod policy;
pub mod record;
pub mod tid;

pub use error::{ParseError, WireError, WireErrorDetail};
pub use git::{
    BranchName, ObjectFormat, ObjectKind, Oid, PackLimitExceeded, PackLimits, RefName,
    RefTransition, RepoName, RepoPath, TagName,
};
pub use hex::{decode_hex, decode_hex_byte, lowercase_hex};
pub use ids::{
    AccountDid, AtUri, ClonePath, DidRkey, Handle, KnotId, LabelKey, Nsid, RecordCollection,
    RecordRkey, RepoDid, RepoRkey, ServiceDid, UnixMicros, UnixSeconds,
};
pub use policy::{
    AdmissionPolicy, Capability, ContributionPolicy, HandoverPhase, ImportStatusKind, RepoRole,
    StorageQuota, StorageUsage, Visibility,
};
pub use record::{
    AddressParseError, BlobCid, MAX_RECORD_LEN, MST_KEY_MAX_BYTES, MstKey, MstKeyTooLong,
    RecordAddress, RecordBody, RecordBodyError, RecordCid, Sha256Digest, SubjectNumber,
    dag_cbor_cid, raw_blob_cid,
};
pub use tid::{Tid, TidClock, TidGenerator};

/// Constant-time byte-slice comparison avoiding early-return timing leaks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_compares_lengths_and_bytes() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(constant_time_eq(b"", b""));
    }
}
