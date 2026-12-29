//! `org.tangled.feed.comment` and `org.tangled.feed.reaction` record schemas
//! and validation.

use prusik_types::{AccountDid, Oid, RecordBody, RepoDid};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use super::common::{
    MAX_REACTION_BYTES, MarkdownEncoding, MarkdownMarkup, MarkupIn, OidEncoding, OidInput,
    StrongRef, StrongRefEncoding, StrongRefIn, decode_record, encode_cbor, encode_strong_ref,
    graphemes, kind_matches, on_this_repo,
};
use crate::blobs::ClaimedBlob;
use crate::{
    COMMENT_COLLECTION, COMMIT_EMBED_TYPE, GIT_OID_TYPE, MARKDOWN_TYPE, REACTION_COLLECTION,
    SocialError, SocialResult, comment_collection, patch_collection, ticket_collection,
};

// ── org.tangled.feed.comment ────────────────────────────────────────────────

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

// ── org.tangled.feed.reaction ───────────────────────────────────────────────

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
