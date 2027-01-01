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

/// Maximum byte length of a validated ATProto record MST key
/// (`<collection>/<rkey>`).
///
/// This caps locally constructed [`RecordAddress`] keys; the
/// `prusik-atproto::repo` MST decoder enforces a larger structural ceiling
/// (`DECODE_MST_KEY_MAX_BYTES = 1024`) when reading arbitrary CAR/MST blocks.
pub const MST_KEY_MAX_BYTES: usize = 256;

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

macro_rules! sha256_cid_newtype {
    ($(#[$meta:meta])* $name:ident, $codec:expr, $label:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Sha256Digest);

        impl $name {
            pub fn new(cid: Cid) -> Option<Self> {
                let hash = cid.hash();
                if cid.codec() != $codec || hash.code() != SHA2_256_CODE {
                    return None;
                }

                hash.digest()
                    .try_into()
                    .ok()
                    .map(|d| Self(Sha256Digest::new(d)))
            }

            pub fn parse(s: &str) -> Option<Self> {
                s.parse::<Cid>().ok().and_then(Self::new)
            }

            pub fn cid(self) -> Cid {
                Cid::new_v1($codec, sha2_256_multihash(&self.0.bytes()))
            }

            pub const fn digest(self) -> Sha256Digest {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.cid(), f)
            }
        }

        impl FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s).ok_or_else(|| ParseError::invalid($label, s))
            }
        }
    };
}

sha256_cid_newtype!(
    /// Content identifier for an ATProto DAG-CBOR record or MST/commit block
    /// (CIDv1, codec `0x71`, SHA-256).
    RecordCid,
    DAG_CBOR_CODEC,
    "record CID"
);

impl RecordCid {
    pub fn from_dag_cbor(bytes: &[u8]) -> Self {
        Self(Sha256Digest::hash(bytes))
    }

    pub fn of(body: &RecordBody) -> Self {
        Self::from_dag_cbor(body.as_bytes())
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
        let parsed = if deserializer.is_human_readable() {
            Self::parse(&String::deserialize(deserializer)?)
        } else {
            Self::new(Cid::deserialize(deserializer)?)
        };

        parsed.ok_or_else(|| serde::de::Error::custom("record CID must be dag-cbor sha2-256"))
    }
}

sha256_cid_newtype!(
    /// Content identifier for an ATProto raw blob (CIDv1, codec `0x55`,
    /// SHA-256).
    ///
    /// Serializes as `{"$link": "<cid>"}` in human-readable formats (JSON) and
    /// as a native IPLD link in binary formats (DAG-CBOR). Deserializes from
    /// either `"<cid>"` or `{"$link": "<cid>"}`.
    BlobCid,
    RAW_CODEC,
    "blob CID"
);

impl BlobCid {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(Sha256Digest::hash(bytes))
    }

    pub const fn from_digest(digest: Sha256Digest) -> Self {
        Self(digest)
    }
}

#[derive(Serialize, Deserialize)]
struct BlobLink {
    #[serde(rename = "$link")]
    link: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BlobCidJson {
    Bare(String),
    Linked(BlobLink),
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

impl<'de> Deserialize<'de> for BlobCid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let parsed = if deserializer.is_human_readable() {
            match BlobCidJson::deserialize(deserializer)? {
                BlobCidJson::Bare(s) | BlobCidJson::Linked(BlobLink { link: s }) => Self::parse(&s),
            }
        } else {
            Self::new(Cid::deserialize(deserializer)?)
        };

        parsed.ok_or_else(|| {
            serde::de::Error::custom("blob CID must be raw codec with sha2-256 hash")
        })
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

/// Error parsing a record address from an AT-URI.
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

    pub fn mst_key(&self) -> String {
        format!("{}/{}", self.collection.as_str(), self.rkey.as_str())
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
    fn cids_digest_and_record_body_round_trips() {
        let digest = Sha256Digest::hash(b"prusik-sha256");
        assert_eq!(digest.to_hex().parse::<Sha256Digest>().unwrap(), digest);
        assert!("not-hex".parse::<Sha256Digest>().is_err());

        let d_json = serde_json::to_value(digest).unwrap();
        assert_eq!(d_json, serde_json::Value::String(digest.to_hex()));
        assert_eq!(
            serde_json::from_value::<Sha256Digest>(d_json).unwrap(),
            digest
        );

        let d_cbor = serde_ipld_dagcbor::to_vec(&digest).unwrap();
        assert_eq!(
            serde_ipld_dagcbor::from_slice::<Sha256Digest>(&d_cbor).unwrap(),
            digest
        );

        let rec_cid = RecordBody::from_cbor(&"prusik").unwrap().cid();
        let blob_cid = BlobCid::from_bytes(b"hello blob");
        assert_eq!(RecordCid::parse(&rec_cid.to_string()), Some(rec_cid));
        assert_eq!(BlobCid::parse(&blob_cid.to_string()), Some(blob_cid));
        assert_eq!(RecordCid::new(blob_cid.cid()), None);
        assert_eq!(BlobCid::new(rec_cid.cid()), None);

        let rec_json = serde_json::to_value(rec_cid).unwrap();
        assert_eq!(rec_json, serde_json::Value::String(rec_cid.to_string()));
        assert_eq!(
            serde_json::from_value::<RecordCid>(rec_json).unwrap(),
            rec_cid
        );
        assert!(
            serde_json::from_value::<RecordCid>(serde_json::json!(blob_cid.to_string())).is_err()
        );

        let rec_cbor = serde_ipld_dagcbor::to_vec(&rec_cid).unwrap();
        assert_eq!(
            serde_ipld_dagcbor::from_slice::<RecordCid>(&rec_cbor).unwrap(),
            rec_cid
        );

        let blob_json = serde_json::to_value(blob_cid).unwrap();
        assert_eq!(
            blob_json,
            serde_json::json!({ "$link": blob_cid.to_string() })
        );
        assert_eq!(
            serde_json::from_value::<BlobCid>(blob_json).unwrap(),
            blob_cid
        );
        assert_eq!(
            serde_json::from_value::<BlobCid>(serde_json::json!(blob_cid.to_string())).unwrap(),
            blob_cid
        );

        let blob_cbor = serde_ipld_dagcbor::to_vec(&blob_cid).unwrap();
        assert_eq!(
            serde_ipld_dagcbor::from_slice::<BlobCid>(&blob_cbor).unwrap(),
            blob_cid
        );
        assert!(serde_ipld_dagcbor::from_slice::<RecordCid>(&blob_cbor).is_err());
        assert!(serde_ipld_dagcbor::from_slice::<BlobCid>(&rec_cbor).is_err());

        assert!(RecordBody::new(vec![0x05]).is_ok());

        for bad in [
            vec![0x18, 0x05],
            vec![0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x01],
        ] {
            assert!(matches!(
                RecordBody::new(bad),
                Err(RecordBodyError::NotDagCbor(_) | RecordBodyError::NotCanonical(_))
            ));
        }

        assert!(matches!(
            RecordBody::new(vec![0; MAX_RECORD_LEN + 1]),
            Err(RecordBodyError::Oversized(_))
        ));

        let repo = RepoDid::new("did:plc:squid").unwrap();
        let addr = RecordAddress::new(
            RecordCollection::new("org.tangled.track.ticket").unwrap(),
            RecordRkey::new("3lubrptx57d22").unwrap(),
        )
        .unwrap();
        let uri = addr.at_uri(&repo);

        assert_eq!(
            uri.as_str(),
            "at://did:plc:squid/org.tangled.track.ticket/3lubrptx57d22"
        );
        assert_eq!(RecordAddress::parse_at_uri(&uri), Ok((repo, addr)));
    }
}
