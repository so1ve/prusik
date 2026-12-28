//! Encoding and decoding for knot-managed `org.tangled.git.refs` (`rkey =
//! "self"`).

use std::collections::BTreeMap;

use prusik_ports::RefSnapshot;
use prusik_types::{BranchName, Oid, RecordBody, RefName};
use serde::{Deserialize, Serialize};

use crate::{GIT_REFS_COLLECTION, SocialError, SocialResult};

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

/// Decodes sorted `<oid> <ref>\n` bytes back into a ref map (supports both
/// SHA-1 and SHA-256).
pub fn decode_refs_bytes(bytes: &[u8]) -> SocialResult<BTreeMap<RefName, Oid>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|err| SocialError::invalid_request(format!("refs bytes are not UTF-8: {err}")))?;
    let mut map = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let (oid_hex, ref_str) = line.split_once(' ').ok_or_else(|| {
            SocialError::invalid_request(format!("malformed refs line {}: {line:?}", idx + 1))
        })?;
        let oid = Oid::from_hex(oid_hex).map_err(|err| {
            SocialError::invalid_request(format!("invalid OID on refs line {}: {err}", idx + 1))
        })?;
        let name = RefName::new(ref_str).map_err(|err| {
            SocialError::invalid_request(format!(
                "invalid ref name on refs line {}: {err}",
                idx + 1
            ))
        })?;
        map.insert(name, oid);
    }
    Ok(map)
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

    pub fn refs_bytes(&self) -> &[u8] {
        &self.refs
    }

    pub fn decode_refs(&self) -> SocialResult<BTreeMap<RefName, Oid>> {
        decode_refs_bytes(&self.refs)
    }

    pub fn has_branch(&self, branch: &BranchName) -> SocialResult<bool> {
        let wanted = branch.head_ref();
        Ok(self.decode_refs()?.contains_key(&wanted))
    }

    /// Encodes the record to canonical DAG-CBOR.
    pub fn to_record_body(&self) -> SocialResult<RecordBody> {
        RecordBody::from_cbor(self).map_err(|err| SocialError::internal(err.to_string()))
    }

    /// Decodes a canonical DAG-CBOR `org.tangled.git.refs` record.
    pub fn from_record_body(cbor: &[u8]) -> SocialResult<Self> {
        let record: Self = serde_ipld_dagcbor::from_slice(cbor).map_err(|err| {
            SocialError::invalid_request(format!("failed to decode {GIT_REFS_COLLECTION}: {err}"))
        })?;
        if record.record_type != GIT_REFS_COLLECTION {
            return Err(SocialError::invalid_request(format!(
                "expected $type {GIT_REFS_COLLECTION}, got {}",
                record.record_type
            )));
        }
        Ok(record)
    }
}
