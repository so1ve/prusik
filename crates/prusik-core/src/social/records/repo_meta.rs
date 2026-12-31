//! Repository metadata social records: `org.tangled.graph.collaborator`,
//! `org.tangled.label.definition`, and `org.tangled.repo.artifact`.

use prusik_types::{
    AccountDid, Oid, RecordAddress, RecordBody, RecordRkey, UnixSeconds, WireError,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use super::super::blobs::{ClaimedBlob, MAX_ARTIFACT_BYTES, validate_blob_mime};
use super::super::{
    ARTIFACT_COLLECTION, COLLABORATOR_COLLECTION, LABEL_DEF_COLLECTION, SocialResult,
    collaborator_collection,
};
use super::common::{
    MAX_LABEL_BYTES, MAX_LABEL_GRAPHEMES, OidInput, TaggedOid, decode_record, encode_cbor,
    graphemes, kind_matches, parse_did_rkey, serialize_tagged_map,
};

// org.tangled.graph.collaborator

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CollaboratorIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    #[serde(default)]
    _created_at: Option<IgnoredAny>,
}

/// Canonical `org.tangled.graph.collaborator` record stored at `rkey =
/// <subject_did>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorRecord {
    pub created_at: String,
}

impl CollaboratorRecord {
    pub fn new(created_at: UnixSeconds) -> Self {
        Self {
            created_at: created_at.to_rfc3339_utc(),
        }
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }

    /// Validates a collaborator `createRecord` input, rejecting self-grant and
    /// invalid DID rkeys.
    pub fn validate_create(
        repo_owner: &AccountDid,
        rkey: Option<&str>,
        record: Value,
        created_at: UnixSeconds,
    ) -> SocialResult<(RecordAddress, AccountDid, RecordBody)> {
        let draft: CollaboratorIn = decode_record(record, COLLABORATOR_COLLECTION)?;
        kind_matches(draft.kind.as_deref(), COLLABORATOR_COLLECTION)?;
        let (address, subject) = Self::parse_subject_rkey(rkey)?;
        if &subject == repo_owner {
            return Err(WireError::invalid_request(
                "the repository owner already has access, so a collaborator grant cannot target the owner",
            ));
        }
        let body = Self::new(created_at).body()?;

        Ok((address, subject, body))
    }

    /// Parses and validates a collaborator subject `rkey` (must be a valid
    /// [`prusik_types::DidRkey`] fitting MST).
    pub fn parse_subject_rkey(rkey: Option<&str>) -> SocialResult<(RecordAddress, AccountDid)> {
        parse_did_rkey(
            collaborator_collection(),
            rkey,
            "a collaborator grant",
            "the subject",
            |raw| AccountDid::new(raw),
        )
    }
}

impl Serialize for CollaboratorRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            COLLABORATOR_COLLECTION,
            ("createdAt" => self.created_at),
        )
    }
}

// org.tangled.label.definition

/// Validated label display name (`1..=64` graphemes, `<= 640` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct LabelName(String);

impl LabelName {
    pub fn new(value: impl Into<String>) -> SocialResult<Self> {
        let value = value.into();
        let count = graphemes(&value);
        if count == 0 {
            return Err(WireError::invalid_request("Label name is empty"));
        }
        if value.len() > MAX_LABEL_BYTES {
            return Err(WireError::invalid_request(format!(
                "Label name of {} bytes is over the {MAX_LABEL_BYTES} byte limit",
                value.len()
            )));
        }
        if count > MAX_LABEL_GRAPHEMES {
            return Err(WireError::invalid_request(format!(
                "Label name of {count} graphemes is over the {MAX_LABEL_GRAPHEMES} grapheme limit"
            )));
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for LabelName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(|err| serde::de::Error::custom(err.message()))
    }
}

/// Validated uppercase hex color (`#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct LabelColor(String);

impl LabelColor {
    pub fn new(value: impl Into<String>) -> SocialResult<Self> {
        let value = value.into();
        let valid = matches!(value.len(), 4 | 5 | 7 | 9)
            && value.starts_with('#')
            && value[1..].bytes().all(|b| b.is_ascii_hexdigit());
        if !valid {
            return Err(WireError::invalid_request(
                "Color must read as a hex value like #79FFE1, of three, four, six or eight digits",
            ));
        }

        Ok(Self(value.to_ascii_uppercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for LabelColor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(|err| serde::de::Error::custom(err.message()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LabelDefIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    name: LabelName,
    #[serde(default)]
    color: Option<LabelColor>,
    #[serde(default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated input draft for `org.tangled.label.definition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LabelDefDraft {
    pub name: LabelName,
    pub color: Option<LabelColor>,
}

impl LabelDefDraft {
    pub(crate) fn parse(value: Value) -> SocialResult<Self> {
        let raw: LabelDefIn = decode_record(value, LABEL_DEF_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), LABEL_DEF_COLLECTION)?;

        Ok(Self {
            name: raw.name,
            color: raw.color,
        })
    }

    /// Parses a caller-supplied label slug `rkey` (must be a
    /// [`prusik_types::LabelKey`], never a DID).
    pub(crate) fn parse_slug_rkey(rkey: Option<&str>) -> SocialResult<RecordRkey> {
        rkey.and_then(|s| RecordRkey::new(s).ok())
            .and_then(|rk| rk.as_label_key())
            .map(RecordRkey::composed)
            .ok_or_else(|| {
                WireError::invalid_request(
                    "a label def's record key is the slug the owner chooses; send that slug as \
                     the rkey",
                )
            })
    }
}

/// Canonical `org.tangled.label.definition` record ready for DAG-CBOR encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelDefRecord {
    pub name: LabelName,
    pub color: Option<LabelColor>,
    pub created_at: String,
    pub editor: AccountDid,
}

impl LabelDefRecord {
    pub(crate) fn from_draft(draft: LabelDefDraft, created_at: String, editor: AccountDid) -> Self {
        Self {
            name: draft.name,
            color: draft.color,
            created_at,
            editor,
        }
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

impl Serialize for LabelDefRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            LABEL_DEF_COLLECTION,
            ("name" => self.name),
            ("color" => ? self.color),
            ("createdAt" => self.created_at),
            ("x-tngl-editor" => self.editor),
        )
    }
}

// org.tangled.repo.artifact

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ArtifactIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    subject: OidInput,
    name: String,
    artifact: ClaimedBlob,
    #[serde(default)]
    _created_at: Option<IgnoredAny>,
}

/// Validated input draft for `org.tangled.repo.artifact`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArtifactDraft {
    pub subject: Oid,
    pub name: String,
    pub artifact: ClaimedBlob,
}

impl ArtifactDraft {
    pub(crate) fn parse(value: Value) -> SocialResult<Self> {
        let raw: ArtifactIn = decode_record(value, ARTIFACT_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), ARTIFACT_COLLECTION)?;
        let subject = raw.subject.validate()?;
        if raw.artifact.size > MAX_ARTIFACT_BYTES {
            return Err(WireError::invalid_request(format!(
                "An artifact of {} bytes is over the {MAX_ARTIFACT_BYTES}-byte limit.",
                raw.artifact.size
            )));
        }
        validate_blob_mime(&raw.artifact.mime_type, "artifact")?;

        Ok(Self {
            subject,
            name: raw.name,
            artifact: raw.artifact,
        })
    }
}

/// Canonical `org.tangled.repo.artifact` record ready for DAG-CBOR encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub subject: Oid,
    pub name: String,
    pub artifact: ClaimedBlob,
    pub created_at: String,
    pub editor: AccountDid,
}

impl ArtifactRecord {
    pub(crate) fn from_draft(draft: ArtifactDraft, created_at: String, editor: AccountDid) -> Self {
        Self {
            subject: draft.subject,
            name: draft.name,
            artifact: draft.artifact,
            created_at,
            editor,
        }
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

impl Serialize for ArtifactRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            ARTIFACT_COLLECTION,
            ("subject" => TaggedOid(self.subject)),
            ("name" => self.name),
            ("artifact" => self.artifact),
            ("createdAt" => self.created_at),
            ("x-tngl-editor" => self.editor),
        )
    }
}
