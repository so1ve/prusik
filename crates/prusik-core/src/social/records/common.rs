//! Shared record validation constants, ATProto strong-ref helpers, Git OID
//! wrappers, mentions, and Markdown markup types.

use prusik_types::{
    AccountDid, AtUri, DidRkey, Handle, Oid, ParseError, RecordAddress, RecordBody, RecordCid,
    RecordCollection, RecordRkey, RepoDid, WireError,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use unicode_segmentation::UnicodeSegmentation;

use super::super::blobs::{ClaimedBlob, MarkupEmbed};
use super::super::{GIT_OID_TYPE, MARKDOWN_TYPE, STRONG_REF_TYPE, SocialResult};

pub const MAX_DESCRIPTION_GRAPHEMES: usize = 140;
pub const MAX_TOPICS: usize = 50;
pub const MAX_TOPIC_BYTES: usize = 50;
pub const MAX_TITLE_BYTES: usize = 1_024;
pub const MAX_TITLE_GRAPHEMES: usize = 256;
pub const MAX_BODY_BYTES: usize = 262_144;
pub const MAX_BODY_GRAPHEMES: usize = 65_536;
pub const MAX_ASSIGNEES: usize = 10;
pub const MAX_TARGET_BRANCH_BYTES: usize = 244;
pub const MAX_MENTIONS: usize = 256;
pub const MAX_MENTION_LABEL_BYTES: usize = 512;
pub const MAX_REACTION_BYTES: usize = 64;
pub const MAX_LABEL_GRAPHEMES: usize = 64;
pub const MAX_LABEL_BYTES: usize = 640;

/// Serializes a CBOR/JSON map with a constant `"$type"` tag and required or
/// optional (`?`) fields directly through [`serde::Serializer::serialize_map`].
///
/// Unlike `#[serde(flatten)]`, entries serialize directly without intermediate
/// content buffering, preserving native DAG-CBOR tag-42 CID links on
/// [`prusik_types::BlobCid`] and [`ClaimedBlob`].
macro_rules! serialize_tagged_map {
    ($serializer:expr, $type_tag:expr, $( $entry:tt ),* $(,)?) => {{
        let mut map = serde::Serializer::serialize_map($serializer, None)?;
        serde::ser::SerializeMap::serialize_entry(&mut map, "$type", $type_tag)?;
        $(
            $crate::social::records::common::serialize_tagged_map!(@entry map, $entry);
        )*
        serde::ser::SerializeMap::end(map)
    }};
    (@entry $map:ident, ($key:expr => ? $val:expr)) => {
        if let Some(value) = &$val {
            serde::ser::SerializeMap::serialize_entry(&mut $map, $key, value)?;
        }
    };
    (@entry $map:ident, ($key:expr => $val:expr)) => {
        serde::ser::SerializeMap::serialize_entry(&mut $map, $key, &$val)?;
    };
}

pub(crate) use serialize_tagged_map;

pub(super) fn graphemes(text: &str) -> usize {
    text.graphemes(true).count()
}

pub(super) fn kind_matches(declared: Option<&str>, expected: &str) -> SocialResult<()> {
    match declared {
        Some(declared) if declared != expected => Err(WireError::invalid_request(format!(
            "the record's $type is {declared}, and this collection is {expected}"
        ))),
        _ => Ok(()),
    }
}

pub(super) fn on_this_repo(repo: &RepoDid, named: &RepoDid, what: &str) -> SocialResult<()> {
    if repo == named {
        Ok(())
    } else {
        Err(WireError::invalid_request(format!(
            "the write is for {}, but the {what}'s repo is {}",
            repo.as_str(),
            named.as_str()
        )))
    }
}

pub(super) fn decode_record<T: DeserializeOwned>(
    value: Value,
    collection: &str,
) -> SocialResult<T> {
    serde_json::from_value(value).map_err(|err| {
        WireError::invalid_request(format!("Record for {collection} is unusable: {err}"))
    })
}

pub(crate) fn encode_cbor<T: Serialize>(value: &T) -> SocialResult<RecordBody> {
    RecordBody::from_cbor(value).map_err(|err| WireError::invalid_request(err.to_string()))
}

/// Parses a DID-keyed social record `rkey` (shared by collaborator grants and
/// private-space indexer allow entries).
pub(super) fn parse_did_rkey<D>(
    collection: RecordCollection,
    rkey: Option<&str>,
    record_label: &str,
    did_label: &str,
    parse_did: impl FnOnce(&str) -> Result<D, ParseError>,
) -> SocialResult<(RecordAddress, D)> {
    let raw = rkey.ok_or_else(|| {
        WireError::invalid_request(format!(
            "{record_label}'s record key is {did_label}'s DID; send that DID as the rkey"
        ))
    })?;
    let did_rkey = DidRkey::new(raw).map_err(|_| {
        WireError::invalid_request(format!(
            "{record_label}'s record key is {did_label}'s DID, and {raw} isn't a valid DID rkey"
        ))
    })?;
    let did = parse_did(did_rkey.as_str())?;
    let address = RecordAddress::new(collection, RecordRkey::subject(did_rkey))
        .map_err(|err| WireError::invalid_request(err.to_string()))?;

    Ok((address, did))
}

/// Serializes a [`RecordCid`] as a plain text string in BOTH JSON and DAG-CBOR,
/// matching ATProto Lexicon `string (format: cid)` (e.g. `strongRef.cid`).
fn serialize_cid_str<S: Serializer>(cid: &RecordCid, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(cid)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CidString(RecordCid);

impl Serialize for CidString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_cid_str(&self.0, serializer)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StrongCidIn {
    Bare(String),
    Linked {
        #[serde(rename = "$link")]
        link: String,
    },
}

impl StrongCidIn {
    fn into_cid(self, what: &str) -> SocialResult<RecordCid> {
        let raw = match self {
            Self::Bare(s) | Self::Linked { link: s } => s,
        };
        RecordCid::parse(&raw).ok_or_else(|| {
            WireError::invalid_request(format!(
                "a record CID is dag-cbor sha2-256, and {what}'s strongRef cid isn't"
            ))
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StrongRefIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    uri: AtUri,
    cid: StrongCidIn,
}

impl StrongRefIn {
    pub(crate) fn into_stored(self) -> SocialResult<StrongRef> {
        let (_, address) = RecordAddress::parse_at_uri(&self.uri)
            .map_err(|err| WireError::internal(format!("stored strongRef URI invalid: {err}")))?;
        let cid = self
            .cid
            .into_cid("stored")
            .map_err(|_| WireError::internal("stored strongRef CID invalid"))?;

        Ok(StrongRef { address, cid })
    }
}

/// Validated `com.atproto.repo.strongRef` targeting a record within the same
/// repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrongRef {
    pub address: RecordAddress,
    pub cid: RecordCid,
}

impl StrongRef {
    pub(super) fn parse_in(
        raw: StrongRefIn,
        repo: &RepoDid,
        what: &str,
        allowed_collections: &[RecordCollection],
    ) -> SocialResult<Self> {
        if let Some(kind) = raw.kind.as_deref()
            && kind != STRONG_REF_TYPE
        {
            return Err(WireError::invalid_request(format!(
                "the {what}'s strongRef `$type` is {kind}, expected {STRONG_REF_TYPE}"
            )));
        }
        let (target_repo, address) = RecordAddress::parse_at_uri(&raw.uri).map_err(|err| {
            WireError::invalid_request(format!("the {what}'s uri isn't a valid record URI: {err}"))
        })?;
        on_this_repo(repo, &target_repo, what)?;
        if !allowed_collections.is_empty() && !allowed_collections.contains(address.collection()) {
            let expected = allowed_collections
                .iter()
                .map(RecordCollection::as_str)
                .collect::<Vec<_>>()
                .join(" or ");
            return Err(WireError::invalid_request(format!(
                "the {what}'s collection is {}, expected {expected}",
                address.collection()
            )));
        }
        let cid = raw.cid.into_cid(what)?;

        Ok(Self { address, cid })
    }
}

pub(super) struct TaggedStrongRef<'a>(pub(super) &'a StrongRef, pub(super) &'a RepoDid);

impl Serialize for TaggedStrongRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            STRONG_REF_TYPE,
            ("uri" => self.0.address.at_uri(self.1)),
            ("cid" => CidString(self.0.cid)),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidInput {
    #[serde(rename = "$type", default)]
    pub kind: Option<String>,
    pub oid: Oid,
}

impl OidInput {
    pub fn validate(self) -> SocialResult<Oid> {
        if let Some(kind) = self.kind.as_deref()
            && kind != GIT_OID_TYPE
        {
            return Err(WireError::invalid_request(format!(
                "expected `$type` {GIT_OID_TYPE}, got {kind}"
            )));
        }

        Ok(self.oid)
    }
}

pub(crate) struct TaggedOid(pub(crate) Oid);

impl Serialize for TaggedOid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(serializer, GIT_OID_TYPE, ("oid" => self.0))
    }
}

/// Record reference inside a markdown `#mentionRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MentionRef {
    pub uri: AtUri,
    #[serde(serialize_with = "serialize_cid_str")]
    pub cid: RecordCid,
}

impl<'de> Deserialize<'de> for MentionRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            uri: AtUri,
            cid: String,
        }
        let raw = Raw::deserialize(deserializer)?;
        let cid = RecordCid::parse(&raw.cid).ok_or_else(|| {
            serde::de::Error::custom("mention record CID must be dag-cbor sha2-256")
        })?;

        Ok(Self { uri: raw.uri, cid })
    }
}

/// Validated mention item in `org.tangled.markup.markdown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type", deny_unknown_fields)]
pub enum Mention {
    #[serde(rename = "org.tangled.markup.markdown#mentionUser")]
    User { handle: Handle, did: AccountDid },
    #[serde(rename = "org.tangled.markup.markdown#mentionRecord")]
    Record {
        #[serde(deserialize_with = "deserialize_mention_label")]
        label: String,
        record: MentionRef,
    },
}

fn deserialize_mention_label<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    let label = String::deserialize(deserializer)?;
    if label.len() > MAX_MENTION_LABEL_BYTES {
        return Err(serde::de::Error::custom(format!(
            "mention label is over the {MAX_MENTION_LABEL_BYTES}-byte limit"
        )));
    }

    Ok(label)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MarkupIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    text: String,
    #[serde(default)]
    blobs: Option<Vec<MarkupEmbed>>,
    #[serde(default)]
    mentions: Option<Vec<Mention>>,
}

/// Validated `org.tangled.markup.markdown` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkdownMarkup {
    pub text: String,
    pub blobs: Option<Vec<MarkupEmbed>>,
    pub mentions: Option<Vec<Mention>>,
}

impl MarkdownMarkup {
    pub fn claimed_blobs(&self) -> Vec<ClaimedBlob> {
        self.blobs
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|embed| embed.blob().clone())
            .collect()
    }

    pub(super) fn parse(raw: MarkupIn, whose: &str, require_non_empty: bool) -> SocialResult<Self> {
        kind_matches(raw.kind.as_deref(), MARKDOWN_TYPE)?;
        if require_non_empty
            && raw.text.trim().is_empty()
            && raw.blobs.as_ref().is_none_or(Vec::is_empty)
        {
            return Err(WireError::invalid_request(format!(
                "{whose} text is unusable: empty, with no attachments"
            )));
        }
        validate_markdown_text(&raw.text, whose)?;
        if let Some(mentions) = &raw.mentions
            && mentions.len() > MAX_MENTIONS
        {
            return Err(WireError::invalid_request(format!(
                "{whose} mentions are unusable: {} mentions are over the {MAX_MENTIONS} limit",
                mentions.len()
            )));
        }
        let blobs = raw.blobs.filter(|b| !b.is_empty());
        let mentions = raw.mentions.filter(|m| !m.is_empty());

        Ok(Self {
            text: raw.text,
            blobs,
            mentions,
        })
    }
}

impl Serialize for MarkdownMarkup {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            MARKDOWN_TYPE,
            ("text" => self.text),
            ("blobs" => ? self.blobs),
            ("mentions" => ? self.mentions),
        )
    }
}

pub(super) fn validate_markdown_text(text: &str, whose: &str) -> SocialResult<()> {
    if text.len() > MAX_BODY_BYTES {
        return Err(WireError::invalid_request(format!(
            "{whose} text is unusable: body of {} bytes is over the {MAX_BODY_BYTES} byte limit",
            text.len()
        )));
    }
    let count = graphemes(text);
    if count > MAX_BODY_GRAPHEMES {
        return Err(WireError::invalid_request(format!(
            "{whose} text is unusable: body of {count} graphemes is over the {MAX_BODY_GRAPHEMES} \
             grapheme limit"
        )));
    }

    Ok(())
}
