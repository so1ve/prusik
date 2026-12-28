//! Tangled 1.0 social record types, input validators, normalizers, and
//! canonical DAG-CBOR encoders.

use std::collections::BTreeSet;
use std::fmt;

use prusik_types::{
    AccountDid, AtUri, BranchName, ContributionPolicy, DidRkey, Handle, LabelKey, Oid,
    RecordAddress, RecordBody, RecordCid, RecordCollection, RecordRkey, RefName, RepoDid, RepoName,
    UnixSeconds, Visibility,
};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use unicode_segmentation::UnicodeSegmentation;
use url::Url;

use crate::blobs::{ClaimedBlob, MAX_ARTIFACT_BYTES, MarkupEmbed, validate_blob_mime};
use crate::{
    ARTIFACT_COLLECTION, COLLABORATOR_COLLECTION, COMMENT_COLLECTION, COMMIT_EMBED_TYPE,
    GIT_OID_TYPE, INLINE_MARKUP_TYPE, LABEL_DEF_COLLECTION, LABEL_TOKEN_TYPE, MANIFEST_COLLECTION,
    MANIFEST_DECLARATION_TYPE, MARKDOWN_TYPE, MENTION_RECORD_TYPE, MENTION_USER_TYPE,
    PATCH_COLLECTION, REACTION_COLLECTION, SOURCE_EXTERNAL_TYPE, SOURCE_TANGLED_TYPE,
    STRONG_REF_TYPE, SocialError, SocialResult, TICKET_COLLECTION, collaborator_collection,
    comment_collection, format_created_at, patch_collection, ticket_collection,
};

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

fn graphemes(text: &str) -> usize {
    text.graphemes(true).count()
}

pub(crate) fn kind_matches(declared: Option<&str>, expected: &str) -> SocialResult<()> {
    match declared {
        Some(declared) if declared != expected => Err(SocialError::invalid_request(format!(
            "the record's $type is {declared}, and this collection is {expected}"
        ))),
        _ => Ok(()),
    }
}

pub(crate) fn on_this_repo(repo: &RepoDid, named: &RepoDid, what: &str) -> SocialResult<()> {
    if repo == named {
        Ok(())
    } else {
        Err(SocialError::invalid_request(format!(
            "the write is for {}, but the {what}'s repo is {}",
            repo.as_str(),
            named.as_str()
        )))
    }
}

fn decode_record<T: DeserializeOwned>(value: Value, collection: &str) -> SocialResult<T> {
    serde_json::from_value(value).map_err(|err| {
        SocialError::invalid_request(format!("Record for {collection} is unusable: {err}"))
    })
}

pub(crate) fn encode_cbor<T: Serialize>(value: &T) -> SocialResult<RecordBody> {
    RecordBody::from_cbor(value).map_err(|err| SocialError::invalid_request(err.to_string()))
}

/// Serializes a [`RecordCid`] as a plain text string in BOTH JSON and DAG-CBOR,
/// matching ATProto Lexicon `string (format: cid)` (e.g. `strongRef.cid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CidString(pub(crate) RecordCid);

impl Serialize for CidString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

// ── Shared sub-types: StrongRef, OidInput, Mention, MarkdownMarkup
// ────────────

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
            SocialError::invalid_request(format!(
                "a record CID is dag-cbor sha2-256, and {what}'s strongRef cid isn't"
            ))
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrongRefIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    uri: AtUri,
    cid: StrongCidIn,
}

/// Validated `com.atproto.repo.strongRef` targeting a record within the same
/// repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrongRef {
    pub address: RecordAddress,
    pub cid: RecordCid,
}

impl StrongRef {
    pub fn new(address: RecordAddress, cid: RecordCid) -> Self {
        Self { address, cid }
    }

    fn parse_in(
        raw: StrongRefIn,
        repo: &RepoDid,
        what: &str,
        allowed_collections: &[RecordCollection],
    ) -> SocialResult<Self> {
        if let Some(kind) = raw.kind.as_deref()
            && kind != STRONG_REF_TYPE
        {
            return Err(SocialError::invalid_request(format!(
                "the {what}'s strongRef `$type` is {kind}, expected {STRONG_REF_TYPE}"
            )));
        }
        let (target_repo, address) = RecordAddress::parse_at_uri(&raw.uri).map_err(|err| {
            SocialError::invalid_request(format!(
                "the {what}'s uri isn't a valid record URI: {err}"
            ))
        })?;
        on_this_repo(repo, &target_repo, what)?;
        if !allowed_collections.is_empty() && !allowed_collections.contains(address.collection()) {
            let expected = allowed_collections
                .iter()
                .map(RecordCollection::as_str)
                .collect::<Vec<_>>()
                .join(" or ");
            return Err(SocialError::invalid_request(format!(
                "the {what}'s collection is {}, expected {expected}",
                address.collection()
            )));
        }
        let cid = raw.cid.into_cid(what)?;
        Ok(Self { address, cid })
    }
}

#[derive(Serialize)]
struct StrongRefEncoding {
    #[serde(rename = "$type")]
    kind: &'static str,
    uri: AtUri,
    cid: CidString,
}

fn encode_strong_ref(r: &StrongRef, repo: &RepoDid) -> StrongRefEncoding {
    StrongRefEncoding {
        kind: STRONG_REF_TYPE,
        uri: r.address.at_uri(repo),
        cid: CidString(r.cid),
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
            return Err(SocialError::invalid_request(format!(
                "expected `$type` {GIT_OID_TYPE}, got {kind}"
            )));
        }
        Ok(self.oid)
    }
}

#[derive(Serialize)]
pub(crate) struct OidEncoding<'a> {
    #[serde(rename = "$type")]
    pub(crate) kind: &'static str,
    pub(crate) oid: &'a Oid,
}

/// Record reference inside a markdown `#mentionRecord`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MentionRef {
    pub uri: AtUri,
    pub cid: RecordCid,
}

impl Serialize for MentionRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Raw<'a> {
            uri: &'a AtUri,
            cid: CidString,
        }
        Raw {
            uri: &self.uri,
            cid: CidString(self.cid),
        }
        .serialize(serializer)
    }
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
struct MarkupIn {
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

    fn parse(raw: MarkupIn, whose: &str, require_non_empty: bool) -> SocialResult<Self> {
        kind_matches(raw.kind.as_deref(), MARKDOWN_TYPE)?;
        if require_non_empty
            && raw.text.trim().is_empty()
            && raw.blobs.as_ref().is_none_or(Vec::is_empty)
        {
            return Err(SocialError::invalid_request(format!(
                "{whose} text is unusable: empty, with no attachments"
            )));
        }
        validate_markdown_text(&raw.text, whose)?;
        if let Some(mentions) = &raw.mentions
            && mentions.len() > MAX_MENTIONS
        {
            return Err(SocialError::invalid_request(format!(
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

#[derive(Serialize)]
struct MarkdownEncoding<'a> {
    #[serde(rename = "$type")]
    markup_type: &'static str,
    text: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    blobs: &'a Option<Vec<MarkupEmbed>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mentions: &'a Option<Vec<Mention>>,
}

fn validate_markdown_text(text: &str, whose: &str) -> SocialResult<()> {
    if text.len() > MAX_BODY_BYTES {
        return Err(SocialError::invalid_request(format!(
            "{whose} text is unusable: body of {} bytes is over the {MAX_BODY_BYTES} byte limit",
            text.len()
        )));
    }
    let count = graphemes(text);
    if count > MAX_BODY_GRAPHEMES {
        return Err(SocialError::invalid_request(format!(
            "{whose} text is unusable: body of {count} graphemes is over the {MAX_BODY_GRAPHEMES} \
             grapheme limit"
        )));
    }
    Ok(())
}

// ── 1. org.tangled.repo.manifest
// ──────────────────────────────────────────────

/// Upstream fork/mirror source declared on a repository manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type", deny_unknown_fields)]
pub enum ManifestSource {
    #[serde(rename = "org.tangled.repo.defs#sourceTangled")]
    Tangled { did: RepoDid },
    #[serde(rename = "org.tangled.repo.defs#sourceExternal")]
    External { uri: Url },
}

/// Optional mutable fields on `org.tangled.repo.manifest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestMeta {
    pub spindle: Option<AccountDid>,
    pub description: Option<String>,
    pub website: Option<Url>,
    pub topics: Option<Vec<String>>,
    pub source: Option<ManifestSource>,
    pub contribution_policy: Option<ContributionPolicy>,
    pub visibility: Option<Visibility>,
}

impl ManifestMeta {
    pub fn validate(&self) -> SocialResult<()> {
        if let Some(desc) = &self.description {
            let count = graphemes(desc);
            if count == 0 {
                return Err(SocialError::invalid_request("Description is empty"));
            }
            if count > MAX_DESCRIPTION_GRAPHEMES {
                return Err(SocialError::invalid_request(format!(
                    "Description of {count} graphemes is over the {MAX_DESCRIPTION_GRAPHEMES} \
                     grapheme limit"
                )));
            }
        }
        if let Some(topics) = &self.topics {
            if topics.len() > MAX_TOPICS {
                return Err(SocialError::invalid_request(format!(
                    "{} topics are over the {MAX_TOPICS} limit",
                    topics.len()
                )));
            }
            for topic in topics {
                if topic.len() > MAX_TOPIC_BYTES {
                    return Err(SocialError::invalid_request(format!(
                        "Topic of {} bytes is over the {MAX_TOPIC_BYTES} byte limit",
                        topic.len()
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Side-effects derived when applying a validated `org.tangled.repo.manifest`
/// update.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestEffects {
    /// New contribution policy if changed.
    pub policy: Option<ContributionPolicy>,
    /// `true` when transitioning a private repository to public.
    pub publish: bool,
    /// Updated description value if changed.
    pub description: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestDeclarationIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    owner: AccountDid,
    name: RepoName,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestDraftIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    declaration: ManifestDeclarationIn,
    #[serde(default)]
    spindle: Option<AccountDid>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    website: Option<Url>,
    #[serde(default)]
    topics: Option<Vec<String>>,
    #[serde(default)]
    source: Option<ManifestSource>,
    #[serde(rename = "contributionPolicy", default)]
    contribution_policy: Option<ContributionPolicy>,
    #[serde(default)]
    visibility: Option<Visibility>,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated `org.tangled.repo.manifest` update draft before comparison with
/// current repo state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestUpdateInput {
    pub owner: AccountDid,
    pub name: RepoName,
    pub meta: ManifestMeta,
}

impl ManifestUpdateInput {
    pub fn parse(value: Value) -> SocialResult<Self> {
        let draft: ManifestDraftIn = decode_record(value, MANIFEST_COLLECTION)?;
        kind_matches(draft.kind.as_deref(), MANIFEST_COLLECTION)?;
        if let Some(decl_kind) = draft.declaration.kind.as_deref()
            && decl_kind != MANIFEST_DECLARATION_TYPE
        {
            return Err(SocialError::invalid_request(format!(
                "manifest declaration `$type` is {decl_kind}, expected {MANIFEST_DECLARATION_TYPE}"
            )));
        }
        let meta = ManifestMeta {
            spindle: draft.spindle,
            description: draft.description,
            website: draft.website,
            topics: draft.topics,
            source: draft.source,
            contribution_policy: draft.contribution_policy,
            visibility: draft.visibility,
        };
        meta.validate()?;
        Ok(Self {
            owner: draft.declaration.owner,
            name: draft.declaration.name,
            meta,
        })
    }

    /// Validates this draft against the existing immutable declaration,
    /// visibility, and contribution policy, returning computed
    /// [`ManifestEffects`].
    pub fn validate_against(
        &self,
        expected_owner: &AccountDid,
        expected_name: &RepoName,
        current_visibility: Visibility,
        current_policy: Option<ContributionPolicy>,
        current_description: Option<&str>,
    ) -> SocialResult<ManifestEffects> {
        if &self.owner != expected_owner || &self.name != expected_name {
            return Err(SocialError::invalid_request(format!(
                "a manifest's declaration is immutable: expected ({}, {}), got ({}, {})",
                expected_owner.as_str(),
                expected_name.as_str(),
                self.owner.as_str(),
                self.name.as_str()
            )));
        }
        let mut effects = ManifestEffects::default();
        match (current_policy, self.meta.contribution_policy) {
            (Some(_), None) => {
                return Err(SocialError::invalid_request(
                    "clearing the manifest's contributionPolicy isn't supported; set it to a policy",
                ));
            }
            (old, Some(new)) if old != Some(new) => {
                effects.policy = Some(new);
            }
            _ => {}
        }
        match (current_visibility, self.meta.visibility) {
            (Visibility::Public, Some(Visibility::Private)) => {
                return Err(SocialError::invalid_request(
                    "a public repo can't be made private because its data is already out on the \
                     firehose",
                ));
            }
            (Visibility::Private, None) => {
                return Err(SocialError::invalid_request(
                    "a private repo's manifest has to say its visibility, and setting it to \
                     public publishes the repo",
                ));
            }
            (Visibility::Private, Some(Visibility::Public)) => {
                effects.publish = true;
            }
            _ => {}
        }
        if self.meta.description.as_deref() != current_description {
            effects.description = Some(self.meta.description.clone());
        }
        Ok(effects)
    }
}

/// Canonical `org.tangled.repo.manifest` record ready for DAG-CBOR encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRecord {
    pub owner: AccountDid,
    pub name: RepoName,
    pub meta: ManifestMeta,
    pub created_at: String,
    pub editor: AccountDid,
}

impl ManifestRecord {
    pub fn new(
        owner: AccountDid,
        name: RepoName,
        meta: ManifestMeta,
        created_at: UnixSeconds,
        editor: AccountDid,
    ) -> SocialResult<Self> {
        meta.validate()?;
        Ok(Self {
            owner,
            name,
            meta,
            created_at: format_created_at(created_at)?,
            editor,
        })
    }

    pub fn with_created_at(
        owner: AccountDid,
        name: RepoName,
        meta: ManifestMeta,
        created_at: String,
        editor: AccountDid,
    ) -> SocialResult<Self> {
        meta.validate()?;
        Ok(Self {
            owner,
            name,
            meta,
            created_at,
            editor,
        })
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

#[derive(Serialize)]
struct DeclarationEncoding<'a> {
    #[serde(rename = "$type")]
    kind: &'static str,
    owner: &'a AccountDid,
    name: &'a RepoName,
}

#[derive(Serialize)]
struct ManifestEncoding<'a> {
    #[serde(rename = "$type")]
    record_type: &'static str,
    declaration: DeclarationEncoding<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spindle: &'a Option<AccountDid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    website: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    topics: &'a Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: &'a Option<ManifestSource>,
    #[serde(rename = "contributionPolicy", skip_serializing_if = "Option::is_none")]
    contribution_policy: Option<ContributionPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    visibility: Option<Visibility>,
    #[serde(rename = "createdAt")]
    created_at: &'a str,
    #[serde(rename = "x-tngl-editor")]
    editor: &'a AccountDid,
}

impl Serialize for ManifestRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ManifestEncoding {
            record_type: MANIFEST_COLLECTION,
            declaration: DeclarationEncoding {
                kind: MANIFEST_DECLARATION_TYPE,
                owner: &self.owner,
                name: &self.name,
            },
            spindle: &self.meta.spindle,
            description: &self.meta.description,
            website: self.meta.website.as_ref().map(Url::as_str),
            topics: &self.meta.topics,
            source: &self.meta.source,
            contribution_policy: self.meta.contribution_policy,
            visibility: self.meta.visibility,
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}

// ── 2. org.tangled.graph.collaborator
// ─────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollaboratorIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
}

/// Canonical `org.tangled.graph.collaborator` record stored at `rkey =
/// <subject_did>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorRecord {
    pub created_at: String,
}

impl CollaboratorRecord {
    pub fn new(created_at: UnixSeconds) -> SocialResult<Self> {
        Ok(Self {
            created_at: format_created_at(created_at)?,
        })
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
            return Err(SocialError::invalid_request(
                "the repository owner already has access, so a collaborator grant cannot target the owner",
            ));
        }
        let body = Self::new(created_at)?.body()?;
        Ok((address, subject, body))
    }

    /// Parses and validates a collaborator subject `rkey` (must be a valid
    /// [`DidRkey`] fitting MST).
    pub fn parse_subject_rkey(rkey: Option<&str>) -> SocialResult<(RecordAddress, AccountDid)> {
        let raw = rkey.ok_or_else(|| {
            SocialError::invalid_request(
                "a collaborator grant's record key is the subject's DID; send that DID as the rkey",
            )
        })?;
        let did_rkey = DidRkey::new(raw).map_err(|_| {
            SocialError::invalid_request(format!(
                "a collaborator grant's record key is the subject's DID, and {raw} isn't a valid DID rkey"
            ))
        })?;
        let subject = AccountDid::new(did_rkey.as_str()).map_err(SocialError::from)?;
        let address = RecordAddress::new(collaborator_collection(), RecordRkey::subject(did_rkey))
            .map_err(|err| SocialError::invalid_request(err.to_string()))?;
        Ok((address, subject))
    }
}

impl Serialize for CollaboratorRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Raw<'a> {
            #[serde(rename = "$type")]
            record_type: &'static str,
            #[serde(rename = "createdAt")]
            created_at: &'a str,
        }
        Raw {
            record_type: COLLABORATOR_COLLECTION,
            created_at: &self.created_at,
        }
        .serialize(serializer)
    }
}

// ── 3. org.tangled.track.ticket
// ───────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TicketState {
    Open,
    Closed,
    Completed,
}

impl TicketState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Completed => "completed",
        }
    }
}

impl fmt::Display for TicketState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bare target branch name (`<= 244` bytes, no `refs/` prefix).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct TargetBranch(BranchName);

impl TargetBranch {
    pub fn new(value: impl Into<String>) -> SocialResult<Self> {
        let value = value.into();
        if value.starts_with("refs/") {
            return Err(SocialError::invalid_request(
                "target branch is the bare branch name, without the refs/ prefix",
            ));
        }
        if value.len() > MAX_TARGET_BRANCH_BYTES {
            return Err(SocialError::invalid_request(format!(
                "target branch of {} bytes is over the {MAX_TARGET_BRANCH_BYTES} byte limit",
                value.len()
            )));
        }
        let branch = BranchName::new(&value).map_err(|err| {
            SocialError::invalid_request(format!("target branch isn't a valid branch name: {err}"))
        })?;
        Ok(Self(branch))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn head_ref(&self) -> RefName {
        self.0.head_ref()
    }

    pub fn branch(&self) -> &BranchName {
        &self.0
    }
}

impl<'de> Deserialize<'de> for TargetBranch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(|err| serde::de::Error::custom(&err.message))
    }
}

/// Token referencing a repository `org.tangled.label.definition` slug.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LabelToken {
    pub key: LabelKey,
}

impl LabelToken {
    pub fn new(key: LabelKey) -> Self {
        Self { key }
    }
}

impl Serialize for LabelToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Raw<'a> {
            #[serde(rename = "$type")]
            kind: &'static str,
            key: &'a LabelKey,
        }
        Raw {
            kind: LABEL_TOKEN_TYPE,
            key: &self.key,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LabelToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(rename = "$type", default)]
            kind: Option<String>,
            key: LabelKey,
        }
        let raw = Raw::deserialize(deserializer)?;
        if let Some(kind) = raw.kind.as_deref()
            && kind != LABEL_TOKEN_TYPE
        {
            return Err(serde::de::Error::custom(format!(
                "label token `$type` is {kind}, expected {LABEL_TOKEN_TYPE}"
            )));
        }
        Ok(Self { key: raw.key })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TitleIn {
    Text(String),
    Inline(InlineTitleIn),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InlineTitleIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    text: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BodyIn {
    Text(String),
    Markup(MarkupIn),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    #[serde(default)]
    repo: Option<RepoDid>,
    title: TitleIn,
    #[serde(default)]
    body: Option<BodyIn>,
    #[serde(default)]
    state: Option<String>,
    #[serde(rename = "tangledLabels", default)]
    tangled_labels: Option<Vec<LabelToken>>,
    #[serde(default)]
    assignees: Option<Vec<AccountDid>>,
    #[serde(rename = "targetBranch", default)]
    target_branch: Option<TargetBranch>,
    #[serde(default)]
    labels: Option<IgnoredAny>,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated input draft for creating or editing an `org.tangled.track.ticket`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketDraft {
    pub title: String,
    pub body: Option<MarkdownMarkup>,
    pub state: Option<TicketState>,
    pub tangled_labels: Option<Vec<LabelToken>>,
    pub assignees: Option<Vec<AccountDid>>,
    pub target_branch: Option<TargetBranch>,
}

impl TicketDraft {
    pub fn parse(repo: &RepoDid, value: Value, opening: bool) -> SocialResult<Self> {
        let raw: TicketIn = decode_record(value, TICKET_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), TICKET_COLLECTION)?;
        if raw.labels.is_some() {
            return Err(SocialError::invalid_request(
                "labels are atproto self-labels this knot doesn't store; please leave labels out",
            ));
        }
        if let Some(echoed) = &raw.repo {
            on_this_repo(repo, echoed, "record")?;
        }

        let title = match raw.title {
            TitleIn::Text(text) => text,
            TitleIn::Inline(inline) => {
                if let Some(declared) = inline.kind.as_deref()
                    && declared != INLINE_MARKUP_TYPE
                {
                    return Err(SocialError::invalid_request(format!(
                        "a ticket's title is {INLINE_MARKUP_TYPE}, and this one declares {declared}"
                    )));
                }
                inline.text
            }
        };
        validate_title(&title)?;

        let state = match raw.state.as_deref() {
            None if opening => Some(TicketState::Open),
            None => None,
            Some("open") => Some(TicketState::Open),
            Some("closed" | "completed") if opening => {
                return Err(SocialError::invalid_request(
                    "a ticket opens in the open state; close or complete it with putRecord",
                ));
            }
            Some("closed") => Some(TicketState::Closed),
            Some("completed") => Some(TicketState::Completed),
            Some(other) => {
                return Err(SocialError::invalid_request(format!(
                    "a ticket's state is open, closed or completed, and this one is {other}"
                )));
            }
        };

        let body = match raw.body {
            Some(BodyIn::Text(text)) => {
                validate_markdown_text(&text, "Ticket body's")?;
                Some(MarkdownMarkup {
                    text,
                    blobs: None,
                    mentions: None,
                })
            }
            Some(BodyIn::Markup(markup)) => {
                Some(MarkdownMarkup::parse(markup, "Ticket body's", true)?)
            }
            None => None,
        };

        let assignees = raw.assignees.filter(|list| !list.is_empty());
        if let Some(assignees) = &assignees {
            if assignees.len() > MAX_ASSIGNEES {
                return Err(SocialError::invalid_request(format!(
                    "{} assignees are over the {MAX_ASSIGNEES} limit",
                    assignees.len()
                )));
            }
            if assignees.iter().collect::<BTreeSet<_>>().len() != assignees.len() {
                return Err(SocialError::invalid_request(
                    "assignees lists someone twice",
                ));
            }
        }

        Ok(Self {
            title,
            body,
            state,
            tangled_labels: raw.tangled_labels,
            assignees,
            target_branch: raw.target_branch,
        })
    }

    pub fn claimed_blobs(&self) -> Vec<ClaimedBlob> {
        self.body
            .as_ref()
            .map(MarkdownMarkup::claimed_blobs)
            .unwrap_or_default()
    }
}

fn validate_title(text: &str) -> SocialResult<()> {
    if text.trim().is_empty() {
        return Err(SocialError::invalid_request(
            "title is unusable: title is empty",
        ));
    }
    if text.len() > MAX_TITLE_BYTES {
        return Err(SocialError::invalid_request(format!(
            "title is unusable: title of {} bytes is over the {MAX_TITLE_BYTES} byte limit",
            text.len()
        )));
    }
    let count = graphemes(text);
    if count > MAX_TITLE_GRAPHEMES {
        return Err(SocialError::invalid_request(format!(
            "title is unusable: title of {count} graphemes is over the {MAX_TITLE_GRAPHEMES} \
             grapheme limit"
        )));
    }
    Ok(())
}

/// Canonical `org.tangled.track.ticket` record ready for DAG-CBOR encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketRecord {
    pub title: String,
    pub body: Option<MarkdownMarkup>,
    pub state: TicketState,
    pub tangled_labels: Option<Vec<LabelToken>>,
    pub assignees: Option<Vec<AccountDid>>,
    pub target_branch: Option<TargetBranch>,
    pub created_at: String,
    pub editor: AccountDid,
}

impl TicketRecord {
    pub fn from_draft(
        draft: TicketDraft,
        state: TicketState,
        created_at: String,
        editor: AccountDid,
    ) -> Self {
        Self {
            title: draft.title,
            body: draft.body,
            state,
            tangled_labels: draft.tangled_labels,
            assignees: draft.assignees,
            target_branch: draft.target_branch,
            created_at,
            editor,
        }
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

impl Serialize for TicketRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct InlineTitleEncoding<'a> {
            #[serde(rename = "$type")]
            markup_type: &'static str,
            text: &'a str,
        }
        #[derive(Serialize)]
        struct TicketEncoding<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            body: Option<MarkdownEncoding<'a>>,
            #[serde(rename = "$type")]
            record_type: &'static str,
            title: InlineTitleEncoding<'a>,
            state: TicketState,
            #[serde(rename = "tangledLabels", skip_serializing_if = "Option::is_none")]
            tangled_labels: &'a Option<Vec<LabelToken>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            assignees: &'a Option<Vec<AccountDid>>,
            #[serde(rename = "targetBranch", skip_serializing_if = "Option::is_none")]
            target_branch: &'a Option<TargetBranch>,
            #[serde(rename = "createdAt")]
            created_at: &'a str,
            #[serde(rename = "x-tngl-editor")]
            editor: &'a AccountDid,
        }
        TicketEncoding {
            body: self.body.as_ref().map(|b| MarkdownEncoding {
                markup_type: MARKDOWN_TYPE,
                text: &b.text,
                blobs: &b.blobs,
                mentions: &b.mentions,
            }),
            record_type: TICKET_COLLECTION,
            title: InlineTitleEncoding {
                markup_type: INLINE_MARKUP_TYPE,
                text: &self.title,
            },
            state: self.state,
            tangled_labels: &self.tangled_labels,
            assignees: &self.assignees,
            target_branch: &self.target_branch,
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}

// ── 4. org.tangled.feed.comment
// ───────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitEmbedIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    repo: RepoDid,
    commit: OidInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommentIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    subject: StrongRefIn,
    #[serde(rename = "replyTo", default)]
    reply_to: Option<StrongRefIn>,
    body: MarkupIn,
    #[serde(default)]
    embed: Option<CommitEmbedIn>,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated input draft for creating or editing an `org.tangled.feed.comment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentDraft {
    pub subject: StrongRef,
    pub reply_to: Option<StrongRef>,
    pub body: MarkdownMarkup,
    pub embed: Option<Oid>,
}

impl CommentDraft {
    pub fn parse(repo: &RepoDid, value: Value) -> SocialResult<Self> {
        let raw: CommentIn = decode_record(value, COMMENT_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), COMMENT_COLLECTION)?;
        let allowed_subjects = [ticket_collection(), patch_collection()];
        let subject = StrongRef::parse_in(raw.subject, repo, "subject", &allowed_subjects)?;
        let reply_to = raw
            .reply_to
            .map(|reply| StrongRef::parse_in(reply, repo, "reply", &[comment_collection()]))
            .transpose()?;
        let body = MarkdownMarkup::parse(raw.body, "Comment body's", true)?;
        let embed = raw
            .embed
            .map(|embed| -> SocialResult<Oid> {
                if let Some(kind) = embed.kind.as_deref()
                    && kind != COMMIT_EMBED_TYPE
                {
                    return Err(SocialError::invalid_request(format!(
                        "this knot takes {COMMIT_EMBED_TYPE} as a comment embed, and the embed's \
                         $type is {kind}"
                    )));
                }
                on_this_repo(repo, &embed.repo, "embedded commit")?;
                embed.commit.validate()
            })
            .transpose()?;
        Ok(Self {
            subject,
            reply_to,
            body,
            embed,
        })
    }

    pub fn claimed_blobs(&self) -> Vec<ClaimedBlob> {
        self.body.claimed_blobs()
    }
}

/// Canonical `org.tangled.feed.comment` record ready for DAG-CBOR encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentRecord {
    pub repo: RepoDid,
    pub subject: StrongRef,
    pub body: MarkdownMarkup,
    pub reply_to: Option<StrongRef>,
    pub embed: Option<Oid>,
    pub created_at: String,
    pub editor: AccountDid,
}

impl CommentRecord {
    pub fn from_draft(
        repo: RepoDid,
        draft: CommentDraft,
        created_at: String,
        editor: AccountDid,
    ) -> Self {
        Self {
            repo,
            subject: draft.subject,
            body: draft.body,
            reply_to: draft.reply_to,
            embed: draft.embed,
            created_at,
            editor,
        }
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

impl Serialize for CommentRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct CommitEmbedEncoding<'a> {
            #[serde(rename = "$type")]
            embed_type: &'static str,
            repo: &'a RepoDid,
            commit: OidEncoding<'a>,
        }
        #[derive(Serialize)]
        struct CommentEncoding<'a> {
            #[serde(rename = "$type")]
            record_type: &'static str,
            subject: StrongRefEncoding,
            body: MarkdownEncoding<'a>,
            #[serde(rename = "createdAt")]
            created_at: &'a str,
            #[serde(rename = "replyTo", skip_serializing_if = "Option::is_none")]
            reply_to: Option<StrongRefEncoding>,
            #[serde(skip_serializing_if = "Option::is_none")]
            embed: Option<CommitEmbedEncoding<'a>>,
            #[serde(rename = "x-tngl-editor")]
            editor: &'a AccountDid,
        }
        CommentEncoding {
            record_type: COMMENT_COLLECTION,
            subject: encode_strong_ref(&self.subject, &self.repo),
            body: MarkdownEncoding {
                markup_type: MARKDOWN_TYPE,
                text: &self.body.text,
                blobs: &self.body.blobs,
                mentions: &self.body.mentions,
            },
            created_at: &self.created_at,
            reply_to: self
                .reply_to
                .as_ref()
                .map(|r| encode_strong_ref(r, &self.repo)),
            embed: self.embed.as_ref().map(|oid| CommitEmbedEncoding {
                embed_type: COMMIT_EMBED_TYPE,
                repo: &self.repo,
                commit: OidEncoding {
                    kind: GIT_OID_TYPE,
                    oid,
                },
            }),
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}

// ── 5. org.tangled.feed.reaction
// ──────────────────────────────────────────────

/// Validated reaction value: non-empty, `<= 1` extended grapheme cluster, `<=
/// 64` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct ReactionKind(String);

impl ReactionKind {
    pub fn new(value: impl Into<String>) -> SocialResult<Self> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_REACTION_BYTES {
            return Err(SocialError::invalid_request(format!(
                "reaction {value:?} isn't one emoji of at most {MAX_REACTION_BYTES} bytes"
            )));
        }
        if graphemes(&value) > 1 {
            return Err(SocialError::invalid_request(format!(
                "reaction {value:?} is longer than one grapheme"
            )));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ReactionKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(|err| serde::de::Error::custom(&err.message))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReactionIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    subject: StrongRefIn,
    reaction: ReactionKind,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
}

/// Validated input draft for `org.tangled.feed.reaction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactionDraft {
    pub subject: StrongRef,
    pub reaction: ReactionKind,
}

impl ReactionDraft {
    pub fn parse(repo: &RepoDid, value: Value) -> SocialResult<Self> {
        let raw: ReactionIn = decode_record(value, REACTION_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), REACTION_COLLECTION)?;
        let subject = StrongRef::parse_in(raw.subject, repo, "subject", &[])?;
        Ok(Self {
            subject,
            reaction: raw.reaction,
        })
    }
}

/// Canonical `org.tangled.feed.reaction` record ready for DAG-CBOR encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactionRecord {
    pub repo: RepoDid,
    pub subject: StrongRef,
    pub reaction: ReactionKind,
    pub created_at: String,
    pub editor: AccountDid,
}

impl ReactionRecord {
    pub fn from_draft(
        repo: RepoDid,
        draft: ReactionDraft,
        created_at: String,
        editor: AccountDid,
    ) -> Self {
        Self {
            repo,
            subject: draft.subject,
            reaction: draft.reaction,
            created_at,
            editor,
        }
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

impl Serialize for ReactionRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Raw<'a> {
            #[serde(rename = "$type")]
            record_type: &'static str,
            subject: StrongRefEncoding,
            reaction: &'a ReactionKind,
            #[serde(rename = "createdAt")]
            created_at: &'a str,
            #[serde(rename = "x-tngl-editor")]
            editor: &'a AccountDid,
        }
        Raw {
            record_type: REACTION_COLLECTION,
            subject: encode_strong_ref(&self.subject, &self.repo),
            reaction: &self.reaction,
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}

// ── 6. org.tangled.label.definition
// ───────────────────────────────────────────

/// Validated label display name (`1..=64` graphemes, `<= 640` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct LabelName(String);

impl LabelName {
    pub fn new(value: impl Into<String>) -> SocialResult<Self> {
        let value = value.into();
        let count = graphemes(&value);
        if count == 0 {
            return Err(SocialError::invalid_request("Label name is empty"));
        }
        if value.len() > MAX_LABEL_BYTES {
            return Err(SocialError::invalid_request(format!(
                "Label name of {} bytes is over the {MAX_LABEL_BYTES} byte limit",
                value.len()
            )));
        }
        if count > MAX_LABEL_GRAPHEMES {
            return Err(SocialError::invalid_request(format!(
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
        Self::new(raw).map_err(|err| serde::de::Error::custom(&err.message))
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
            return Err(SocialError::invalid_request(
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
        Self::new(raw).map_err(|err| serde::de::Error::custom(&err.message))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelDefIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    name: LabelName,
    #[serde(default)]
    color: Option<LabelColor>,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated input draft for `org.tangled.label.definition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelDefDraft {
    pub name: LabelName,
    pub color: Option<LabelColor>,
}

impl LabelDefDraft {
    pub fn parse(value: Value) -> SocialResult<Self> {
        let raw: LabelDefIn = decode_record(value, LABEL_DEF_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), LABEL_DEF_COLLECTION)?;
        Ok(Self {
            name: raw.name,
            color: raw.color,
        })
    }

    /// Parses a caller-supplied label slug `rkey` (must be a [`LabelKey`],
    /// never a DID).
    pub fn parse_slug_rkey(rkey: Option<&str>) -> SocialResult<RecordRkey> {
        rkey.and_then(|s| RecordRkey::new(s).ok())
            .and_then(|rk| rk.as_label_key())
            .map(RecordRkey::composed)
            .ok_or_else(|| {
                SocialError::invalid_request(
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
    pub fn from_draft(draft: LabelDefDraft, created_at: String, editor: AccountDid) -> Self {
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
        #[derive(Serialize)]
        struct Raw<'a> {
            name: &'a LabelName,
            #[serde(skip_serializing_if = "Option::is_none")]
            color: &'a Option<LabelColor>,
            #[serde(rename = "$type")]
            record_type: &'static str,
            #[serde(rename = "createdAt")]
            created_at: &'a str,
            #[serde(rename = "x-tngl-editor")]
            editor: &'a AccountDid,
        }
        Raw {
            name: &self.name,
            color: &self.color,
            record_type: LABEL_DEF_COLLECTION,
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}

// ── 7. org.tangled.repo.artifact
// ──────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    subject: OidInput,
    name: String,
    artifact: ClaimedBlob,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
}

/// Validated input draft for `org.tangled.repo.artifact`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDraft {
    pub subject: Oid,
    pub name: String,
    pub artifact: ClaimedBlob,
}

impl ArtifactDraft {
    pub fn parse(value: Value) -> SocialResult<Self> {
        let raw: ArtifactIn = decode_record(value, ARTIFACT_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), ARTIFACT_COLLECTION)?;
        let subject = raw.subject.validate()?;
        if raw.artifact.size > MAX_ARTIFACT_BYTES {
            return Err(SocialError::invalid_request(format!(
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
    pub fn from_draft(draft: ArtifactDraft, created_at: String, editor: AccountDid) -> Self {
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
        #[derive(Serialize)]
        struct Raw<'a> {
            #[serde(rename = "$type")]
            record_type: &'static str,
            subject: OidEncoding<'a>,
            name: &'a str,
            artifact: &'a ClaimedBlob,
            #[serde(rename = "createdAt")]
            created_at: &'a str,
            #[serde(rename = "x-tngl-editor")]
            editor: &'a AccountDid,
        }
        Raw {
            record_type: ARTIFACT_COLLECTION,
            subject: OidEncoding {
                kind: GIT_OID_TYPE,
                oid: &self.subject,
            },
            name: &self.name,
            artifact: &self.artifact,
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}

// Compile-time check that lexicon constants stay aligned with serde tags.
const _: () = {
    assert!(!SOURCE_TANGLED_TYPE.is_empty());
    assert!(!SOURCE_EXTERNAL_TYPE.is_empty());
    assert!(!MENTION_USER_TYPE.is_empty());
    assert!(!MENTION_RECORD_TYPE.is_empty());
    assert!(!PATCH_COLLECTION.is_empty());
};
