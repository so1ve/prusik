//! `org.tangled.track.ticket` record schema, target branch, label tokens, and
//! validation.

use std::collections::BTreeSet;
use std::fmt;

use prusik_types::{AccountDid, BranchName, LabelKey, RecordBody, RefName, RepoDid, WireError};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use super::super::blobs::ClaimedBlob;
use super::super::{INLINE_MARKUP_TYPE, LABEL_TOKEN_TYPE, SocialResult, TICKET_COLLECTION};
use super::common::{
    MAX_ASSIGNEES, MAX_TARGET_BRANCH_BYTES, MAX_TITLE_BYTES, MAX_TITLE_GRAPHEMES, MarkdownMarkup,
    MarkupIn, decode_record, encode_cbor, graphemes, kind_matches, on_this_repo,
    serialize_tagged_map, validate_markdown_text,
};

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
            return Err(WireError::invalid_request(
                "target branch is the bare branch name, without the refs/ prefix",
            ));
        }
        if value.len() > MAX_TARGET_BRANCH_BYTES {
            return Err(WireError::invalid_request(format!(
                "target branch of {} bytes is over the {MAX_TARGET_BRANCH_BYTES} byte limit",
                value.len()
            )));
        }
        let branch = BranchName::new(&value).map_err(|err| {
            WireError::invalid_request(format!("target branch isn't a valid branch name: {err}"))
        })?;

        Ok(Self(branch))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn head_ref(&self) -> RefName {
        self.0.head_ref()
    }
}

impl<'de> Deserialize<'de> for TargetBranch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(|err| serde::de::Error::custom(err.message()))
    }
}

/// Token referencing a repository `org.tangled.label.definition` slug.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LabelToken {
    pub key: LabelKey,
}

impl Serialize for LabelToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(serializer, LABEL_TOKEN_TYPE, ("key" => self.key))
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
#[serde(deny_unknown_fields, rename_all = "camelCase")]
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
    #[serde(default)]
    tangled_labels: Option<Vec<LabelToken>>,
    #[serde(default)]
    assignees: Option<Vec<AccountDid>>,
    #[serde(default)]
    target_branch: Option<TargetBranch>,
    #[serde(default)]
    labels: Option<IgnoredAny>,
    #[serde(default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated input draft for creating or editing an `org.tangled.track.ticket`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TicketDraft {
    pub title: String,
    pub body: Option<MarkdownMarkup>,
    pub state: Option<TicketState>,
    pub tangled_labels: Option<Vec<LabelToken>>,
    pub assignees: Option<Vec<AccountDid>>,
    pub target_branch: Option<TargetBranch>,
}

impl TicketDraft {
    pub(crate) fn parse(repo: &RepoDid, value: Value, opening: bool) -> SocialResult<Self> {
        let raw: TicketIn = decode_record(value, TICKET_COLLECTION)?;
        kind_matches(raw.kind.as_deref(), TICKET_COLLECTION)?;
        if raw.labels.is_some() {
            return Err(WireError::invalid_request(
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
                    return Err(WireError::invalid_request(format!(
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
                return Err(WireError::invalid_request(
                    "a ticket opens in the open state; close or complete it with putRecord",
                ));
            }
            Some("closed") => Some(TicketState::Closed),
            Some("completed") => Some(TicketState::Completed),
            Some(other) => {
                return Err(WireError::invalid_request(format!(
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
                return Err(WireError::invalid_request(format!(
                    "{} assignees are over the {MAX_ASSIGNEES} limit",
                    assignees.len()
                )));
            }
            if assignees.iter().collect::<BTreeSet<_>>().len() != assignees.len() {
                return Err(WireError::invalid_request("assignees lists someone twice"));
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

    pub(crate) fn claimed_blobs(&self) -> Vec<ClaimedBlob> {
        self.body
            .as_ref()
            .map(MarkdownMarkup::claimed_blobs)
            .unwrap_or_default()
    }
}

fn validate_title(text: &str) -> SocialResult<()> {
    if text.trim().is_empty() {
        return Err(WireError::invalid_request(
            "title is unusable: title is empty",
        ));
    }
    if text.len() > MAX_TITLE_BYTES {
        return Err(WireError::invalid_request(format!(
            "title is unusable: title of {} bytes is over the {MAX_TITLE_BYTES} byte limit",
            text.len()
        )));
    }
    let count = graphemes(text);
    if count > MAX_TITLE_GRAPHEMES {
        return Err(WireError::invalid_request(format!(
            "title is unusable: title of {count} graphemes is over the {MAX_TITLE_GRAPHEMES} \
             grapheme limit"
        )));
    }

    Ok(())
}

struct InlineTitle<'a>(&'a str);

impl Serialize for InlineTitle<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(serializer, INLINE_MARKUP_TYPE, ("text" => self.0))
    }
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
    pub(crate) fn from_draft(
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
        serialize_tagged_map!(
            serializer,
            TICKET_COLLECTION,
            ("title" => InlineTitle(&self.title)),
            ("body" => ? self.body),
            ("state" => self.state),
            ("tangledLabels" => ? self.tangled_labels),
            ("assignees" => ? self.assignees),
            ("targetBranch" => ? self.target_branch),
            ("createdAt" => self.created_at),
            ("x-tngl-editor" => self.editor),
        )
    }
}
