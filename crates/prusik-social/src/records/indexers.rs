//! Private-space indexer governance records: `org.tangled.space.indexer.allow`
//! and `org.tangled.space.indexer.blocks`.

use std::collections::BTreeSet;

use prusik_types::{
    AccountDid, DidRkey, Nsid, RecordAddress, RecordBody, RecordRkey, ServiceDid, UnixSeconds,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

use super::common::{decode_record, encode_cbor, kind_matches};
use crate::{
    INDEXER_ALLOW_COLLECTION, INDEXER_BLOCKS_COLLECTION, SocialError, SocialResult,
    format_created_at, indexer_allow_collection,
};

/// Minimum allowed per-indexer lease TTL in seconds (1 day).
pub const MIN_INDEXER_TTL_SECS: u64 = 24 * 60 * 60;
/// Maximum allowed per-indexer lease TTL in seconds (30 days).
pub const MAX_INDEXER_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// The 9 official Tangled 1.0 (`knot2`) default read `lxm` NSIDs seeded into
/// `org.tangled.space.indexer.allow/<indexer>` for new private repositories.
pub const DEFAULT_INDEXER_READ_LXMS: &[&str] = &[
    "com.atproto.repo.describeRepo",
    "com.atproto.repo.getRecord",
    "com.atproto.repo.listRecords",
    "com.atproto.sync.getBlocks",
    "com.atproto.sync.getLatestCommit",
    "com.atproto.sync.getRepo",
    "org.tangled.space.listRepoOps",
    "org.tangled.space.listSpaces",
    "org.tangled.git.uploadPack",
];

/// Complete allowlist of read-only XRPC NSIDs an indexer may be granted in
/// `org.tangled.space.indexer.allow` (`knot2`'s `indexer_may_call`).
pub const INDEXER_READ_LXMS: &[&str] = &[
    "com.atproto.repo.describeRepo",
    "com.atproto.repo.getRecord",
    "com.atproto.repo.listRecords",
    "com.atproto.sync.getBlob",
    "com.atproto.sync.getBlocks",
    "com.atproto.sync.getLatestCommit",
    "com.atproto.sync.getRecord",
    "com.atproto.sync.getRepo",
    "com.atproto.sync.getRepoStatus",
    "com.atproto.sync.listBlobs",
    "org.tangled.git.getArchive",
    "org.tangled.git.getBlame",
    "org.tangled.git.getBlob",
    "org.tangled.git.getBranch",
    "org.tangled.git.getDiff",
    "org.tangled.git.getEntry",
    "org.tangled.git.getTag",
    "org.tangled.git.getTree",
    "org.tangled.git.listBranches",
    "org.tangled.git.listCommits",
    "org.tangled.git.listLanguages",
    "org.tangled.git.listRefs",
    "org.tangled.git.listTags",
    "org.tangled.git.uploadPack",
    "org.tangled.repo.listRecordVersions",
    "org.tangled.space.listRepoOps",
    "org.tangled.space.listSpaces",
];

/// Returns `true` if `method` is a read-only XRPC method permitted in an
/// `org.tangled.space.indexer.allow` record's `lxm` list.
pub fn is_indexer_read_lxm(method: &str) -> bool {
    INDEXER_READ_LXMS.contains(&method)
}

fn dedup_preserving_order<T: Ord + Clone>(items: Vec<T>) -> Vec<T> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

// ── org.tangled.space.indexer.allow ─────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexerAllowIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    lxm: Vec<Nsid>,
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated input draft for `org.tangled.space.indexer.allow`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerAllowDraft {
    pub lxm: Vec<Nsid>,
    pub ttl: Option<u64>,
}

impl IndexerAllowDraft {
    pub fn parse(value: Value) -> SocialResult<Self> {
        let raw: IndexerAllowIn = decode_record(value, INDEXER_ALLOW_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), INDEXER_ALLOW_COLLECTION)?;
        if raw.lxm.is_empty() {
            return Err(SocialError::invalid_request(
                "an indexer allow record must grant at least one read method in lxm",
            ));
        }
        for method in &raw.lxm {
            if !is_indexer_read_lxm(method.as_str()) {
                return Err(SocialError::invalid_request(format!(
                    "{method} is not a read-only method an indexer may call"
                )));
            }
        }
        if let Some(ttl) = raw.ttl
            && !(MIN_INDEXER_TTL_SECS..=MAX_INDEXER_TTL_SECS).contains(&ttl)
        {
            return Err(SocialError::invalid_request(format!(
                "indexer lease ttl {ttl} must be between {MIN_INDEXER_TTL_SECS} and {MAX_INDEXER_TTL_SECS} seconds"
            )));
        }
        Ok(Self {
            lxm: dedup_preserving_order(raw.lxm),
            ttl: raw.ttl,
        })
    }
}

/// Canonical `org.tangled.space.indexer.allow` record stored at
/// `rkey = <indexer_service_did>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerAllowRecord {
    pub lxm: Vec<Nsid>,
    pub ttl: Option<u64>,
    pub created_at: String,
    pub editor: AccountDid,
}

impl IndexerAllowRecord {
    /// Builds the default seeded allow record carrying
    /// [`DEFAULT_INDEXER_READ_LXMS`] and `ttl: None`.
    pub fn default_for_seeding(created_at: UnixSeconds, editor: AccountDid) -> SocialResult<Self> {
        let lxm = DEFAULT_INDEXER_READ_LXMS
            .iter()
            .map(|method| Nsid::new(*method))
            .collect::<Result<Vec<_>, _>>()
            .map_err(SocialError::from)?;
        Ok(Self {
            lxm,
            ttl: None,
            created_at: format_created_at(created_at)?,
            editor,
        })
    }

    pub fn from_draft(draft: IndexerAllowDraft, created_at: String, editor: AccountDid) -> Self {
        Self {
            lxm: draft.lxm,
            ttl: draft.ttl,
            created_at,
            editor,
        }
    }

    /// Parses and validates a caller-supplied indexer `rkey` (must be a valid
    /// [`DidRkey`] / [`ServiceDid`]).
    pub fn parse_indexer_rkey(rkey: Option<&str>) -> SocialResult<(RecordAddress, ServiceDid)> {
        let raw = rkey.ok_or_else(|| {
            SocialError::invalid_request(
                "an indexer allow entry's record key is the indexer's DID; send that DID as the \
                 rkey",
            )
        })?;
        let did_rkey = DidRkey::new(raw).map_err(|_| {
            SocialError::invalid_request(format!(
                "an indexer allow entry's record key is the indexer's DID, and {raw} isn't a \
                 valid DID rkey"
            ))
        })?;
        let indexer = ServiceDid::new(did_rkey.as_str()).map_err(SocialError::from)?;
        let address = RecordAddress::new(indexer_allow_collection(), RecordRkey::subject(did_rkey))
            .map_err(|err| SocialError::invalid_request(err.to_string()))?;
        Ok((address, indexer))
    }

    /// Builds a [`RecordRkey`] for storing an allow entry for `indexer`.
    pub fn rkey_for_indexer(indexer: &ServiceDid) -> SocialResult<RecordRkey> {
        let did_rkey = DidRkey::new(indexer.as_str()).map_err(|_| {
            SocialError::invalid_request(format!(
                "indexer DID {indexer} cannot be encoded as an ATProto DID rkey"
            ))
        })?;
        Ok(RecordRkey::subject(did_rkey))
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

impl Serialize for IndexerAllowRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Raw<'a> {
            #[serde(rename = "$type")]
            record_type: &'static str,
            lxm: &'a [Nsid],
            #[serde(skip_serializing_if = "Option::is_none")]
            ttl: Option<u64>,
            #[serde(rename = "createdAt")]
            created_at: &'a str,
            #[serde(rename = "x-tngl-editor")]
            editor: &'a AccountDid,
        }
        Raw {
            record_type: INDEXER_ALLOW_COLLECTION,
            lxm: &self.lxm,
            ttl: self.ttl,
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}

// ── org.tangled.space.indexer.blocks ────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexerBlocksIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    indexers: Vec<ServiceDid>,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated input draft for `org.tangled.space.indexer.blocks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerBlocksDraft {
    pub indexers: Vec<ServiceDid>,
}

impl IndexerBlocksDraft {
    pub fn parse(value: Value) -> SocialResult<Self> {
        let raw: IndexerBlocksIn = decode_record(value, INDEXER_BLOCKS_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), INDEXER_BLOCKS_COLLECTION)?;
        Ok(Self {
            indexers: dedup_preserving_order(raw.indexers),
        })
    }
}

/// Canonical `org.tangled.space.indexer.blocks` record stored at `rkey =
/// "self"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerBlocksRecord {
    pub indexers: Vec<ServiceDid>,
    pub created_at: String,
    pub editor: AccountDid,
}

impl IndexerBlocksRecord {
    pub fn empty(created_at: UnixSeconds, editor: AccountDid) -> SocialResult<Self> {
        Ok(Self {
            indexers: Vec::new(),
            created_at: format_created_at(created_at)?,
            editor,
        })
    }

    pub fn from_draft(draft: IndexerBlocksDraft, created_at: String, editor: AccountDid) -> Self {
        Self {
            indexers: draft.indexers,
            created_at,
            editor,
        }
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

impl Serialize for IndexerBlocksRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Raw<'a> {
            #[serde(rename = "$type")]
            record_type: &'static str,
            indexers: &'a [ServiceDid],
            #[serde(rename = "createdAt")]
            created_at: &'a str,
            #[serde(rename = "x-tngl-editor")]
            editor: &'a AccountDid,
        }
        Raw {
            record_type: INDEXER_BLOCKS_COLLECTION,
            indexers: &self.indexers,
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
struct StoredIndexerBlocks {
    #[serde(default)]
    indexers: Vec<ServiceDid>,
}

/// Decodes the `indexers` list from a stored DAG-CBOR
/// `org.tangled.space.indexer.blocks` record body.
pub fn decode_indexer_blocks(cbor_body: &[u8]) -> SocialResult<Vec<ServiceDid>> {
    let stored: StoredIndexerBlocks = serde_ipld_dagcbor::from_slice(cbor_body).map_err(|err| {
        SocialError::internal(format!("stored indexer blocks failed to decode: {err}"))
    })?;
    Ok(dedup_preserving_order(stored.indexers))
}
