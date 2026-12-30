//! Encoding for knot-managed `org.tangled.git.refs` (`rkey = "self"`).

use std::collections::BTreeMap;

use prusik_ports::RefSnapshot;
use prusik_types::{BranchName, Oid, RecordBody, RefName, WireError};
use serde::{Deserialize, Serialize};

use crate::{GIT_REFS_COLLECTION, SocialResult};

/// Encodes public Git refs (`refs/heads/*` and `refs/tags/*`) as sorted `<oid>
/// <ref>\n` bytes.
///
/// Hidden internal refs (`refs/tngl/*`, `refs/cobs/*`, etc.) are excluded.
pub fn encode_refs_bytes(refs: &BTreeMap<RefName, Oid>) -> Vec<u8> {
    let mut out = String::new();
    for (name, oid) in refs {
        if name.is_head() || name.is_tag() {
            out.push_str(&oid.to_hex());
            out.push(' ');
            out.push_str(name.as_str());
            out.push('\n');
        }
    }
    out.into_bytes()
}

/// Canonical `org.tangled.git.refs` record stored at `rkey = "self"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefsRecord {
    #[serde(rename = "$type")]
    record_type: String,
    #[serde(rename = "defaultBranch")]
    default_branch: BranchName,
    #[serde(with = "serde_bytes")]
    refs: Vec<u8>,
}

impl RefsRecord {
    pub fn new(default_branch: BranchName, refs: Vec<u8>) -> Self {
        Self {
            record_type: GIT_REFS_COLLECTION.to_owned(),
            default_branch,
            refs,
        }
    }

    pub fn from_snapshot(snapshot: &RefSnapshot) -> Self {
        Self::new(
            snapshot.default_branch.clone(),
            encode_refs_bytes(&snapshot.refs),
        )
    }

    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    pub fn default_branch(&self) -> &BranchName {
        &self.default_branch
    }

    /// Encodes the record to canonical DAG-CBOR.
    pub fn to_record_body(&self) -> SocialResult<RecordBody> {
        RecordBody::from_cbor(self).map_err(|err| WireError::internal(err.to_string()))
    }
}
