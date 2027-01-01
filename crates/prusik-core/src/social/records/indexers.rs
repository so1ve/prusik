//! Private-space indexer governance records: `org.tangled.space.indexer.allow`
//! and `org.tangled.space.indexer.blocks`.

use std::collections::BTreeSet;

use prusik_protocol::xrpc::{default_indexer_read_lxms, is_indexer_read};
use prusik_types::{
    AccountDid, DidRkey, Nsid, RecordAddress, RecordRkey, ServiceDid, UnixSeconds, WireError,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

use super::super::{
    INDEXER_ALLOW_COLLECTION, INDEXER_BLOCKS_COLLECTION, SocialResult, indexer_allow_collection,
};
use super::common::{decode_record, kind_matches, parse_did_rkey};

/// Minimum allowed per-indexer lease TTL in seconds (1 day).
pub const MIN_INDEXER_TTL_SECS: u64 = 24 * 60 * 60;

/// Maximum allowed per-indexer lease TTL in seconds (30 days).
pub const MAX_INDEXER_TTL_SECS: u64 = 30 * 24 * 60 * 60;

fn dedup_preserving_order<T: Ord + Clone>(items: Vec<T>) -> Vec<T> {
    let mut seen = BTreeSet::new();

    items
        .into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

// org.tangled.space.indexer.allow

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IndexerAllowIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    lxm: Vec<Nsid>,
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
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
    pub fn default_for_seeding(created_at: UnixSeconds, editor: AccountDid) -> Self {
        let lxm = default_indexer_read_lxms()
            .map(|method| Nsid::new(method).unwrap())
            .collect();

        Self {
            lxm,
            ttl: None,
            created_at: created_at.to_rfc3339_utc(),
            editor,
        }
    }

    pub fn parse(value: Value, created_at: String, editor: AccountDid) -> SocialResult<Self> {
        let raw: IndexerAllowIn = decode_record(value, INDEXER_ALLOW_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), INDEXER_ALLOW_COLLECTION)?;

        if raw.lxm.is_empty() {
            return Err(WireError::invalid_request(
                "an indexer allow record must grant at least one read method in lxm",
            ));
        }

        for method in &raw.lxm {
            if !is_indexer_read(method.as_str()) {
                return Err(WireError::invalid_request(format!(
                    "{method} is not a read-only method an indexer may call"
                )));
            }
        }

        if let Some(ttl) = raw.ttl
            && !(MIN_INDEXER_TTL_SECS..=MAX_INDEXER_TTL_SECS).contains(&ttl)
        {
            return Err(WireError::invalid_request(format!(
                "indexer lease ttl {ttl} must be between {MIN_INDEXER_TTL_SECS} and {MAX_INDEXER_TTL_SECS} seconds"
            )));
        }

        Ok(Self {
            lxm: dedup_preserving_order(raw.lxm),
            ttl: raw.ttl,
            created_at,
            editor,
        })
    }

    pub fn parse_indexer_rkey(rkey: Option<&str>) -> SocialResult<(RecordAddress, ServiceDid)> {
        parse_did_rkey(
            indexer_allow_collection(),
            rkey,
            "an indexer allow entry",
            "the indexer",
            |raw| ServiceDid::new(raw),
        )
    }

    pub fn rkey_for_indexer(indexer: &ServiceDid) -> SocialResult<RecordRkey> {
        let did_rkey = DidRkey::new(indexer.as_str()).map_err(|_| {
            WireError::invalid_request(format!(
                "indexer DID {indexer} cannot be encoded as an ATProto DID rkey"
            ))
        })?;

        Ok(RecordRkey::subject(did_rkey))
    }
}

impl Serialize for IndexerAllowRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            INDEXER_ALLOW_COLLECTION,
            ("lxm" => self.lxm),
            ("ttl" => ? self.ttl),
            ("createdAt" => self.created_at),
            ("x-tngl-editor" => self.editor),
        )
    }
}

/// Tolerant decoded view of a stored `org.tangled.space.indexer.allow`
/// DAG-CBOR record body for ACL and lease evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct DecodedIndexerAllow {
    #[serde(default)]
    pub lxm: Option<Vec<String>>,
    #[serde(default)]
    pub ttl: Option<u64>,
}

pub fn decode_indexer_allow(cbor_body: &[u8]) -> Option<DecodedIndexerAllow> {
    serde_ipld_dagcbor::from_slice(cbor_body).ok()
}

// org.tangled.space.indexer.blocks

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IndexerBlocksIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    indexers: Vec<ServiceDid>,
    #[serde(default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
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
    pub fn empty(created_at: UnixSeconds, editor: AccountDid) -> Self {
        Self {
            indexers: Vec::new(),
            created_at: created_at.to_rfc3339_utc(),
            editor,
        }
    }

    pub fn parse(value: Value, created_at: String, editor: AccountDid) -> SocialResult<Self> {
        let raw: IndexerBlocksIn = decode_record(value, INDEXER_BLOCKS_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), INDEXER_BLOCKS_COLLECTION)?;

        Ok(Self {
            indexers: dedup_preserving_order(raw.indexers),
            created_at,
            editor,
        })
    }
}

impl Serialize for IndexerBlocksRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            INDEXER_BLOCKS_COLLECTION,
            ("indexers" => self.indexers),
            ("createdAt" => self.created_at),
            ("x-tngl-editor" => self.editor),
        )
    }
}

pub fn decode_indexer_blocks(cbor_body: &[u8]) -> SocialResult<Vec<ServiceDid>> {
    #[derive(Deserialize)]
    struct Stored {
        #[serde(default)]
        indexers: Vec<ServiceDid>,
    }

    let stored: Stored = serde_ipld_dagcbor::from_slice(cbor_body).map_err(|err| {
        WireError::internal(format!("stored indexer blocks failed to decode: {err}"))
    })?;

    Ok(dedup_preserving_order(stored.indexers))
}
