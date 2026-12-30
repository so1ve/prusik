//! Repository social ACL, standing evaluation, and `swapRecord`/`swapCommit`
//! enforcement.

use prusik_ports::SocialStanding;
use prusik_types::{RecordCid, RepoRole, WireError};
use serde_json::Value;

use crate::{
    ARTIFACT_COLLECTION, COLLABORATOR_COLLECTION, COMMENT_COLLECTION, INDEXER_ALLOW_COLLECTION,
    INDEXER_BLOCKS_COLLECTION, LABEL_DEF_COLLECTION, MANIFEST_COLLECTION, PATCH_COLLECTION,
    REACTION_COLLECTION, REMEDY, SocialResult, TICKET_COLLECTION,
};

pub const NOT_STATE_AUTHORITY: &str = "State changes belong to the ticket's author or a maintainer";
pub const NOT_ASSIGN_AUTHORITY: &str = "Assignees belong to a maintainer";
pub const NOT_PATCH_AUTHORITY: &str = "Patches on a ticket belong to its author or a maintainer";
pub const SETTINGS_DENIED: &str = "settings belong to the repository's owner alone";
pub const NOT_LABEL_COLLABORATOR: &str =
    "only the repository's owner and collaborators can add, change or remove label defs";

/// Authority model governing open, edit, and erase operations on a Tangled
/// social collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opening {
    /// Tickets, comments, patches: contributors open; author (while still
    /// contributing) or moderator edits; moderators erase.
    Contribution,
    /// Reactions: contributors open; never edited; author or moderator erases.
    Reaction,
    /// Repository manifest and collaborator grants: owner alone.
    Ownership,
    /// Label definitions: repository owner and collaborators open, edit, and
    /// erase.
    Collaboration,
    /// Artifacts: owner and collaborators open; never edited; author or
    /// moderator erases.
    Triage,
    /// Private-repo indexer allow entries: repo members with access open;
    /// owner alone edits; never deleted directly.
    IndexerAllow,
}

/// Lifecycle operation evaluated against an [`Opening`] and actor
/// [`SocialStanding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocialAction {
    Open,
    Edit,
    Erase,
}

pub const fn contributes(standing: &SocialStanding) -> bool {
    !standing.blocked && standing.contribution_policy.allows(standing.role)
}

pub const fn moderates(standing: &SocialStanding) -> bool {
    !standing.blocked && standing.role.can_moderate()
}

pub const fn is_owner(standing: &SocialStanding) -> bool {
    !standing.blocked && matches!(standing.role, RepoRole::Owner)
}

pub const fn is_collaborator_or_owner(standing: &SocialStanding) -> bool {
    !standing.blocked && matches!(standing.role, RepoRole::Owner | RepoRole::Collaborator)
}

impl Opening {
    /// Maps a Tangled 1.0 collection NSID to its [`Opening`] authority model.
    pub fn for_collection(collection: &str) -> Option<Self> {
        match collection {
            TICKET_COLLECTION | COMMENT_COLLECTION | PATCH_COLLECTION => Some(Self::Contribution),
            REACTION_COLLECTION => Some(Self::Reaction),
            MANIFEST_COLLECTION | COLLABORATOR_COLLECTION | INDEXER_BLOCKS_COLLECTION => {
                Some(Self::Ownership)
            }
            LABEL_DEF_COLLECTION => Some(Self::Collaboration),
            ARTIFACT_COLLECTION => Some(Self::Triage),
            INDEXER_ALLOW_COLLECTION => Some(Self::IndexerAllow),
            _ => None,
        }
    }

    pub const fn admits_open(self, standing: &SocialStanding) -> bool {
        match self {
            Self::Contribution | Self::Reaction => contributes(standing),
            Self::Ownership => is_owner(standing),
            Self::Collaboration | Self::Triage => is_collaborator_or_owner(standing),
            Self::IndexerAllow => moderates(standing),
        }
    }

    pub const fn admits_edit(self, standing: &SocialStanding, is_author: bool) -> bool {
        let own = is_author && !standing.blocked;
        match self {
            Self::Contribution => (own && contributes(standing)) || moderates(standing),
            Self::Ownership | Self::IndexerAllow => is_owner(standing),
            Self::Collaboration => is_collaborator_or_owner(standing),
            Self::Reaction | Self::Triage => false,
        }
    }

    pub const fn admits_erase(self, standing: &SocialStanding, is_author: bool) -> bool {
        let own = is_author && !standing.blocked;
        match self {
            Self::Contribution => moderates(standing),
            Self::Reaction | Self::Triage => own || moderates(standing),
            Self::Ownership => is_owner(standing),
            Self::Collaboration => is_collaborator_or_owner(standing),
            Self::IndexerAllow => false,
        }
    }

    pub const fn admits(
        self,
        standing: &SocialStanding,
        action: SocialAction,
        is_author: bool,
    ) -> bool {
        match action {
            SocialAction::Open => self.admits_open(standing),
            SocialAction::Edit => self.admits_edit(standing, is_author),
            SocialAction::Erase => self.admits_erase(standing, is_author),
        }
    }
}

/// Evaluates whether the actor may perform `action` on `collection`,
/// returning a canonical `403 Forbidden` (or `400 InvalidRequest` for
/// unknown collections or uneditable/undeletable operations) on denial.
pub fn authorize(
    standing: &SocialStanding,
    collection: &str,
    action: SocialAction,
    is_author: bool,
) -> SocialResult<()> {
    let opening = Opening::for_collection(collection).ok_or_else(|| {
        WireError::invalid_request(format!(
            "{collection} isn't a collection this knot takes contributed records for"
        ))
    })?;
    if opening.admits(standing, action, is_author) {
        return Ok(());
    }

    Err(denial_error(opening, action, collection, standing))
}

fn denial_error(
    opening: Opening,
    action: SocialAction,
    collection: &str,
    standing: &SocialStanding,
) -> WireError {
    let noun = collection_noun(collection);
    let verb = match action {
        SocialAction::Open => "open",
        SocialAction::Edit => "edit",
        SocialAction::Erase => "erase",
    };

    match (opening, action) {
        (Opening::Ownership, _) => {
            if matches!(collection, MANIFEST_COLLECTION | INDEXER_BLOCKS_COLLECTION) {
                WireError::forbidden(SETTINGS_DENIED)
            } else {
                WireError::forbidden("only the repository owner may manage collaborators")
            }
        }
        (Opening::IndexerAllow, SocialAction::Open) => {
            WireError::forbidden("only repository members may add an indexer allow entry")
        }
        (Opening::IndexerAllow, SocialAction::Edit) => {
            WireError::forbidden("only the repository owner may edit an indexer allow entry")
        }
        (Opening::IndexerAllow, SocialAction::Erase) => {
            WireError::invalid_request("block the indexer instead of deleting its entry")
        }
        (Opening::Collaboration, _) => WireError::forbidden(NOT_LABEL_COLLABORATOR),
        (Opening::Triage, SocialAction::Open) => WireError::forbidden(format!(
            "only the repository's owner and collaborators can add an {noun}"
        )),
        (Opening::Triage, SocialAction::Edit) => {
            WireError::invalid_request(format!("an {noun} is never edited"))
        }
        (Opening::Reaction, SocialAction::Edit) => {
            WireError::invalid_request(format!("a {noun} is never edited"))
        }
        (Opening::Contribution, SocialAction::Erase) => {
            WireError::forbidden(format!("Sorry, only a moderator can erase this {noun}"))
        }
        (_, SocialAction::Open) => WireError::forbidden(format!(
            "This repo's policy ({}) leaves you out of opening a {noun}. {REMEDY}",
            standing.contribution_policy
        )),
        (_, SocialAction::Edit | SocialAction::Erase) if !contributes(standing) => {
            WireError::forbidden(format!(
                "This repo's policy ({}) leaves you out of trying to {verb} this {noun}. {REMEDY}",
                standing.contribution_policy
            ))
        }
        _ => WireError::forbidden(format!(
            "Sorry, only the author or a moderator can {verb} this {noun}"
        )),
    }
}

pub(crate) fn collection_noun(collection: &str) -> &'static str {
    match collection {
        MANIFEST_COLLECTION => "manifest",
        COLLABORATOR_COLLECTION => "collaborator",
        TICKET_COLLECTION => "ticket",
        COMMENT_COLLECTION => "comment",
        REACTION_COLLECTION => "reaction",
        LABEL_DEF_COLLECTION => "label def",
        ARTIFACT_COLLECTION => "artifact",
        PATCH_COLLECTION => "patch",
        INDEXER_ALLOW_COLLECTION => "indexer allow entry",
        INDEXER_BLOCKS_COLLECTION => "indexer blocks",
        _ => "record",
    }
}

/// Rejects any non-null `swapCommit` field with `400 InvalidRequest`.
pub(crate) fn reject_swap_commit(swap_commit: Option<&Value>) -> SocialResult<()> {
    if swap_commit.is_some_and(|v| !v.is_null()) {
        return Err(WireError::invalid_request(
            "this knot compares the record version in swapRecord and never the commit in swapCommit",
        ));
    }

    Ok(())
}

/// Parses a required `swapRecord` field as a canonical DAG-CBOR [`RecordCid`].
pub(crate) fn require_swap_record(swap_record: Option<&Value>) -> SocialResult<RecordCid> {
    swap_record
        .and_then(Value::as_str)
        .and_then(RecordCid::parse)
        .ok_or_else(|| {
            WireError::invalid_request("swapRecord must be the dag-cbor CID of a record version")
        })
}

/// Parses an optional `swapRecord` field (returns `Ok(None)` if absent or
/// `null`).
pub(crate) fn optional_swap_record(swap_record: Option<&Value>) -> SocialResult<Option<RecordCid>> {
    match swap_record {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => RecordCid::parse(s).map(Some).ok_or_else(|| {
            WireError::invalid_request("swapRecord must be the dag-cbor CID of a record version")
        }),
        Some(_) => Err(WireError::invalid_request(
            "swapRecord must be the dag-cbor CID of a record version",
        )),
    }
}

/// Enforces `swapRecord == current_cid`, returning `409 InvalidSwap` carrying
/// `{uri, cid}`.
pub(crate) fn verify_swap_cid(
    uri: &str,
    expected: RecordCid,
    current: RecordCid,
) -> SocialResult<()> {
    if expected != current {
        return Err(WireError::invalid_swap(
            uri,
            current,
            format!("{uri} is at version {current}, not {expected}"),
        ));
    }

    Ok(())
}
