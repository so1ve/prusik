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
pub use hex::{decode_hex, lowercase_hex};
pub use ids::{
    AccountDid, AtUri, ClonePath, DidRkey, Handle, KnotId, LabelKey, Nsid, RecordCollection,
    RecordRkey, RepoDid, RepoRkey, ServiceDid, UnixMicros, UnixSeconds,
};
pub use policy::{
    AdmissionPolicy, Capability, ContributionPolicy, HandoverPhase, ImportStatusKind, RepoRole,
    StorageQuota, StorageUsage, TokenScope, Visibility,
};
pub use record::{
    AddressParseError, BlobCid, MAX_RECORD_LEN, MST_KEY_MAX_BYTES, MstKey, MstKeyTooLong,
    RecordAddress, RecordBody, RecordBodyError, RecordCid, Sha256Digest, SubjectNumber,
    dag_cbor_cid, raw_blob_cid,
};
pub use tid::{Tid, TidClock, TidGenerator};
