use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use cid::Cid;
use cid::multihash::Multihash;
use ipld_core::ipld::Ipld;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ParseError;
use crate::hex::{decode_hex, lowercase_hex};
use crate::ids::{AtUri, RecordCollection, RecordRkey, RepoDid};

/// Maximum ATProto MST key length in bytes.
pub const MST_KEY_MAX_BYTES: usize = 256;

/// Standard TID record key byte length.
pub(crate) const RECORD_RKEY_BYTES: usize = 13;

/// Maximum canonical DAG-CBOR record payload size in bytes.
pub const MAX_RECORD_LEN: usize = 1_000_000;

const DAG_CBOR_CODEC: u64 = 0x71;
const RAW_CODEC: u64 = 0x55;
const SHA2_256_CODE: u64 = 0x12;
const SHA2_256_BYTES: usize = 32;

fn sha2_256_multihash(digest: &[u8; SHA2_256_BYTES]) -> Multihash<64> {
    Multihash::<64>::wrap(SHA2_256_CODE, digest).unwrap()
}

/// Computes the CIDv1 (`dag-cbor`, `sha2-256`) of an encoded DAG-CBOR block.
pub fn dag_cbor_cid(block: &[u8]) -> Cid {
    Cid::new_v1(
        DAG_CBOR_CODEC,
        sha2_256_multihash(&Sha256::digest(block).into()),
    )
}

/// 32-byte SHA-256 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; SHA2_256_BYTES]);

impl Sha256Digest {
    pub const fn new(digest: [u8; SHA2_256_BYTES]) -> Self {
        Self(digest)
    }

    pub fn hash(data: &[u8]) -> Self {
        Self(Sha256::digest(data).into())
    }

    pub const fn bytes(self) -> [u8; SHA2_256_BYTES] {
        self.0
    }

    pub fn to_hex(self) -> String {
        lowercase_hex(&self.0)
    }

    pub fn from_hex(hex: &str) -> Result<Self, ParseError> {
        let bytes = decode_hex(hex).ok_or_else(|| ParseError::invalid("sha256 hex", hex))?;
        let arr: [u8; SHA2_256_BYTES] = bytes
            .try_into()
            .map_err(|_| ParseError::invalid("sha256 hex", hex))?;

        Ok(Self(arr))
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Sha256Digest {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let raw = String::deserialize(deserializer)?;
            Self::from_hex(&raw).map_err(serde::de::Error::custom)
        } else {
            <[u8; SHA2_256_BYTES]>::deserialize(deserializer).map(Self)
        }
    }
}

/// Content identifier for an ATProto DAG-CBOR record or MST/commit block
/// (CIDv1, codec `0x71`, SHA-256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordCid([u8; SHA2_256_BYTES]);

impl RecordCid {
    pub fn new(cid: Cid) -> Option<Self> {
        let hash = cid.hash();
        if cid.codec() != DAG_CBOR_CODEC || hash.code() != SHA2_256_CODE {
            return None;
        }
        let digest: [u8; SHA2_256_BYTES] = hash.digest().try_into().ok()?;

        Some(Self(digest))
    }

    pub fn parse(s: &str) -> Option<Self> {
        s.parse::<Cid>().ok().and_then(Self::new)
    }

    pub fn from_dag_cbor(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    pub fn of(body: &RecordBody) -> Self {
        Self::from_dag_cbor(body.as_bytes())
    }

    pub fn cid(self) -> Cid {
        Cid::new_v1(DAG_CBOR_CODEC, sha2_256_multihash(&self.0))
    }

    pub const fn digest(self) -> Sha256Digest {
        Sha256Digest(self.0)
    }
}

impl fmt::Display for RecordCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.cid(), f)
    }
}

impl FromStr for RecordCid {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| ParseError::invalid("record CID", s))
    }
}

impl Serialize for RecordCid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            self.cid().serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for RecordCid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let raw = String::deserialize(deserializer)?;
            Self::parse(&raw)
                .ok_or_else(|| serde::de::Error::custom("record CID must be dag-cbor sha2-256"))
        } else {
            let cid = Cid::deserialize(deserializer)?;
            Self::new(cid)
                .ok_or_else(|| serde::de::Error::custom("record CID must be dag-cbor sha2-256"))
        }
    }
}

/// Content identifier for an ATProto raw blob (CIDv1, codec `0x55`, SHA-256).
///
/// Serializes as `{"$link": "<cid>"}` in human-readable formats (JSON) and as a
/// native IPLD link in binary formats (DAG-CBOR). Deserializes from either
/// `"<cid>"` or `{"$link": "<cid>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobCid(Sha256Digest);

impl BlobCid {
    pub fn new(cid: Cid) -> Option<Self> {
        let hash = cid.hash();
        if cid.codec() != RAW_CODEC || hash.code() != SHA2_256_CODE {
            return None;
        }
        let digest: [u8; SHA2_256_BYTES] = hash.digest().try_into().ok()?;

        Some(Self(Sha256Digest::new(digest)))
    }

    pub fn parse(s: &str) -> Option<Self> {
        s.parse::<Cid>().ok().and_then(Self::new)
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(Sha256Digest::hash(bytes))
    }

    pub const fn from_digest(digest: Sha256Digest) -> Self {
        Self(digest)
    }

    pub fn cid(self) -> Cid {
        Cid::new_v1(RAW_CODEC, sha2_256_multihash(&self.0.bytes()))
    }

    pub const fn digest(self) -> Sha256Digest {
        self.0
    }
}

impl fmt::Display for BlobCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.cid(), f)
    }
}

impl FromStr for BlobCid {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| ParseError::invalid("blob CID", s))
    }
}

#[derive(Serialize, Deserialize)]
struct BlobLink {
    #[serde(rename = "$link")]
    link: String,
}

impl Serialize for BlobCid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            BlobLink {
                link: self.cid().to_string(),
            }
            .serialize(serializer)
        } else {
            self.cid().serialize(serializer)
        }
    }
}

struct BlobCidVisitor;

impl<'de> serde::de::Visitor<'de> for BlobCidVisitor {
    type Value = BlobCid;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a blob CID string or a `{\"$link\": \"...\"}` object")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        BlobCid::parse(value)
            .ok_or_else(|| E::custom("blob CID must be raw codec with sha2-256 hash"))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        let link = BlobLink::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
        BlobCid::parse(&link.link).ok_or_else(|| {
            serde::de::Error::custom("blob CID must be raw codec with sha2-256 hash")
        })
    }
}

impl<'de> Deserialize<'de> for BlobCid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(BlobCidVisitor)
        } else {
            Self::new(Cid::deserialize(deserializer)?).ok_or_else(|| {
                serde::de::Error::custom("blob CID must be raw codec with sha2-256 hash")
            })
        }
    }
}

/// Errors encountered while validating canonical DAG-CBOR record payloads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordBodyError {
    #[error("record body is not valid dag-cbor: {0}")]
    NotDagCbor(String),
    #[error("record body of {0} bytes is not canonical dag-cbor")]
    NotCanonical(usize),
    #[error("record body of {0} bytes exceeds limit of {MAX_RECORD_LEN}")]
    Oversized(usize),
}

/// Canonical DAG-CBOR encoded ATProto record body.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordBody(Vec<u8>);

impl RecordBody {
    pub fn new(data: Vec<u8>) -> Result<Self, RecordBodyError> {
        if data.len() > MAX_RECORD_LEN {
            return Err(RecordBodyError::Oversized(data.len()));
        }
        let value: Ipld = serde_ipld_dagcbor::from_slice(&data)
            .map_err(|e| RecordBodyError::NotDagCbor(e.to_string()))?;
        let canonical = serde_ipld_dagcbor::to_vec(&value)
            .map_err(|e| RecordBodyError::NotDagCbor(e.to_string()))?;
        if canonical == data {
            Ok(Self(data))
        } else {
            Err(RecordBodyError::NotCanonical(data.len()))
        }
    }

    pub fn from_cbor<T: Serialize>(value: &T) -> Result<Self, RecordBodyError> {
        let encoded = serde_ipld_dagcbor::to_vec(value)
            .map_err(|e| RecordBodyError::NotDagCbor(e.to_string()))?;
        if encoded.len() > MAX_RECORD_LEN {
            return Err(RecordBodyError::Oversized(encoded.len()));
        }

        Ok(Self(encoded))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn cid(&self) -> RecordCid {
        RecordCid::of(self)
    }
}

/// Error returned when an MST key exceeds 256 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("MST key of {0} bytes exceeds {MST_KEY_MAX_BYTES} byte limit")]
pub struct MstKeyTooLong(pub usize);

/// Validated ATProto MST key (`<collection>/<rkey>`, <= 256 bytes).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MstKey(String);

impl MstKey {
    pub fn new(key: String) -> Result<Self, MstKeyTooLong> {
        if key.len() > MST_KEY_MAX_BYTES {
            Err(MstKeyTooLong(key.len()))
        } else {
            Ok(Self(key))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MstKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

/// Error parsing a record address from a path or AT-URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressParseError {
    #[error("URI authority must be a repo DID")]
    Authority,
    #[error("collection is missing or invalid")]
    Collection,
    #[error("record key is missing or invalid")]
    RecordKey,
}

/// Validated `(collection, rkey)` address within a repository.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct RecordAddress {
    collection: RecordCollection,
    rkey: RecordRkey,
}

impl RecordAddress {
    pub fn new(collection: RecordCollection, rkey: RecordRkey) -> Result<Self, MstKeyTooLong> {
        let len = collection.as_str().len() + 1 + rkey.as_str().len();
        if len > MST_KEY_MAX_BYTES {
            Err(MstKeyTooLong(len))
        } else {
            Ok(Self { collection, rkey })
        }
    }

    pub const fn collection(&self) -> &RecordCollection {
        &self.collection
    }

    pub const fn rkey(&self) -> &RecordRkey {
        &self.rkey
    }

    pub fn parse_path(path: &str) -> Result<Self, AddressParseError> {
        let (col, rkey) = path.split_once('/').ok_or(AddressParseError::Collection)?;
        let collection = RecordCollection::new(col).map_err(|_| AddressParseError::Collection)?;
        let rkey = RecordRkey::new(rkey).map_err(|_| AddressParseError::RecordKey)?;
        Self::new(collection, rkey).map_err(|_| AddressParseError::RecordKey)
    }

    pub fn mst_key(&self) -> MstKey {
        MstKey(format!(
            "{}/{}",
            self.collection.as_str(),
            self.rkey.as_str()
        ))
    }

    pub fn at_uri(&self, repo: &RepoDid) -> AtUri {
        AtUri::from_parts(repo.as_str(), self.collection.as_str(), self.rkey.as_str()).unwrap()
    }

    pub fn parse_at_uri(uri: &AtUri) -> Result<(RepoDid, Self), AddressParseError> {
        let repo = RepoDid::new(uri.authority()).map_err(|_| AddressParseError::Authority)?;
        let collection = uri
            .collection()
            .and_then(|c| RecordCollection::new(c).ok())
            .ok_or(AddressParseError::Collection)?;
        let rkey = uri
            .rkey()
            .and_then(|r| RecordRkey::new(r).ok())
            .ok_or(AddressParseError::RecordKey)?;
        let addr = Self::new(collection, rkey).map_err(|_| AddressParseError::RecordKey)?;

        Ok((repo, addr))
    }
}

impl<'de> Deserialize<'de> for RecordAddress {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            collection: RecordCollection,
            rkey: RecordRkey,
        }
        let raw = Raw::deserialize(deserializer)?;
        Self::new(raw.collection, raw.rkey).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for RecordAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.mst_key().as_str())
    }
}

/// 1-indexed sequential number for repository issues/tickets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SubjectNumber(NonZeroU32);

impl SubjectNumber {
    pub const fn new(value: u32) -> Option<Self> {
        match NonZeroU32::new(value) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for SubjectNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_digest_from_str_and_serde_round_trips() {
        let digest = Sha256Digest::hash(b"prusik-sha256");
        let hex = digest.to_hex();
        assert_eq!(digest.to_string(), hex);
        assert_eq!(hex.parse::<Sha256Digest>().unwrap(), digest);
        assert!("not-hex".parse::<Sha256Digest>().is_err());

        let json = serde_json::to_value(digest).unwrap();
        assert_eq!(json, serde_json::Value::String(hex));
        assert_eq!(
            serde_json::from_value::<Sha256Digest>(json).unwrap(),
            digest
        );

        let cbor = serde_ipld_dagcbor::to_vec(&digest).unwrap();
        assert_eq!(
            serde_ipld_dagcbor::from_slice::<Sha256Digest>(&cbor).unwrap(),
            digest
        );
    }

    #[test]
    fn record_and_blob_cids_enforce_codecs() {
        let body = RecordBody::from_cbor(&"prusik").unwrap();
        let rec_cid = body.cid();
        assert_eq!(RecordCid::parse(&rec_cid.to_string()), Some(rec_cid));

        let blob_cid = BlobCid::from_bytes(b"hello blob");
        assert_eq!(BlobCid::parse(&blob_cid.to_string()), Some(blob_cid));

        // Wrong codecs are rejected
        assert_eq!(RecordCid::new(blob_cid.cid()), None);
        assert_eq!(BlobCid::new(rec_cid.cid()), None);

        // RecordCid JSON serializes as plain CID string and round-trips cleanly
        let rec_json = serde_json::to_value(rec_cid).unwrap();
        assert_eq!(rec_json, serde_json::Value::String(rec_cid.to_string()));
        assert_eq!(
            serde_json::from_value::<RecordCid>(rec_json).unwrap(),
            rec_cid
        );
        assert!(
            serde_json::from_value::<RecordCid>(serde_json::Value::String(blob_cid.to_string()))
                .is_err()
        );

        // RecordCid DAG-CBOR serializes as native IPLD CID link (tag 42) and
        // round-trips cleanly
        let rec_cbor = serde_ipld_dagcbor::to_vec(&rec_cid).unwrap();
        assert_eq!(
            serde_ipld_dagcbor::from_slice::<RecordCid>(&rec_cbor).unwrap(),
            rec_cid
        );
        let raw_blob_cbor = serde_ipld_dagcbor::to_vec(&blob_cid.cid()).unwrap();
        assert!(serde_ipld_dagcbor::from_slice::<RecordCid>(&raw_blob_cbor).is_err());

        // BlobCid JSON serializes as {"$link": "..."} and deserializes both
        // forms
        let json = serde_json::to_value(blob_cid).unwrap();
        assert_eq!(json, serde_json::json!({ "$link": blob_cid.to_string() }));
        assert_eq!(serde_json::from_value::<BlobCid>(json).unwrap(), blob_cid);
        assert_eq!(
            serde_json::from_value::<BlobCid>(serde_json::Value::String(blob_cid.to_string()))
                .unwrap(),
            blob_cid
        );

        // BlobCid DAG-CBOR round-trips as native IPLD CID link
        let blob_cbor = serde_ipld_dagcbor::to_vec(&blob_cid).unwrap();
        assert_eq!(
            serde_ipld_dagcbor::from_slice::<BlobCid>(&blob_cbor).unwrap(),
            blob_cid
        );
        assert!(serde_ipld_dagcbor::from_slice::<BlobCid>(&rec_cbor).is_err());
    }

    #[test]
    fn record_body_rejects_non_canonical_dag_cbor() {
        assert!(RecordBody::new(vec![0x05]).is_ok());
        // Strict `serde_ipld_dagcbor` 0.7+ rejects non-minimal integers and
        // unsorted map keys directly at decode time (`NotDagCbor`), with the
        // re-encode comparison (`NotCanonical`) as defense in depth.
        assert!(matches!(
            RecordBody::new(vec![0x18, 0x05]),
            Err(RecordBodyError::NotDagCbor(_) | RecordBodyError::NotCanonical(_))
        ));
        assert!(matches!(
            RecordBody::new(vec![0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x01]),
            Err(RecordBodyError::NotDagCbor(_) | RecordBodyError::NotCanonical(_))
        ));
        assert!(matches!(
            RecordBody::new(vec![0; MAX_RECORD_LEN + 1]),
            Err(RecordBodyError::Oversized(_))
        ));
    }

    #[test]
    fn record_address_round_trips() {
        let repo = RepoDid::new("did:plc:squid").unwrap();
        let addr = RecordAddress::parse_path("org.tangled.track.ticket/3lubrptx57d22").unwrap();
        let uri = addr.at_uri(&repo);
        assert_eq!(
            uri.as_str(),
            "at://did:plc:squid/org.tangled.track.ticket/3lubrptx57d22"
        );
        assert_eq!(RecordAddress::parse_at_uri(&uri), Ok((repo, addr)));
    }
}
