//! Async Tangled 1.0 social record write planning over [`RepoMetaStore`] and
//! [`ObjectStore`].

use std::collections::{BTreeSet, VecDeque};

use bytes::Bytes;
use prusik_ports::{
    HostedRepo, ObjectStore, RecordWrite, RecordWriteKind, RepoMetaStore, SocialIndexEntry,
    SocialRecordMeta, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, AtUri, ContributionPolicy, Oid, RecordAddress, RecordBody, RecordCid,
    RecordCollection, RecordRkey, RefName, RepoDid, RepoName, SubjectNumber, Tid, UnixSeconds,
};
use serde::Deserialize;
use serde_json::Value;

use crate::acl::{
    NOT_ASSIGN_AUTHORITY, NOT_PATCH_AUTHORITY, NOT_STATE_AUTHORITY, Opening, Permission,
    SocialAction, collection_noun, optional_swap_record, reject_swap_commit, require_swap_record,
    verify_swap_cid,
};
use crate::blobs::verify_blob_admission;
use crate::patch::{
    PatchRecord, PatchSource, SubmitPatchInput, ValidatedSubmitPatch, patch_keep_refs,
};
use crate::records::{
    ArtifactDraft, ArtifactRecord, CollaboratorRecord, CommentDraft, CommentRecord, LabelDefDraft,
    LabelDefRecord, LabelToken, ManifestEffects, ManifestRecord, ManifestUpdateInput,
    ReactionDraft, ReactionRecord, StrongRef, TargetBranch, TicketDraft, TicketRecord, TicketState,
};
use crate::{
    ARTIFACT_COLLECTION, COLLABORATOR_COLLECTION, COMMENT_COLLECTION, GIT_REFS_COLLECTION,
    LABEL_DEF_COLLECTION, MANIFEST_COLLECTION, PATCH_COLLECTION, REACTION_COLLECTION, SELF_RKEY,
    SocialError, SocialResult, TICKET_COLLECTION, artifact_collection, comment_collection,
    format_created_at, label_def_collection, manifest_collection, reaction_collection,
    ticket_collection,
};

const MAX_ANCESTRY_WALK: usize = 100_000;

/// Decoded JSON envelope for
/// `com.atproto.repo.{createRecord,putRecord,deleteRecord}`.
#[derive(Debug, Clone, Deserialize)]
pub struct WriteRecordInput {
    pub repo: RepoDid,
    pub collection: String,
    #[serde(default)]
    pub rkey: Option<String>,
    #[serde(default)]
    pub record: Option<Value>,
    #[serde(rename = "swapRecord", default)]
    pub swap_record: Option<Value>,
    #[serde(rename = "swapCommit", default)]
    pub swap_commit: Option<Value>,
}

/// Concrete validated mutation ready to commit via
/// [`RepoMetaStore::commit_records`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordWritePlan {
    pub address: RecordAddress,
    pub cid: Option<RecordCid>,
    pub write: RecordWrite,
    pub manifest_effects: Option<ManifestEffects>,
    pub keep_refs: Vec<(RefName, Oid)>,
}

/// Output of planning a social record mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedRecordWrite {
    /// Persist this record mutation and optional side-effects.
    Write(Box<RecordWritePlan>),
    /// Idempotent replay (existing reaction, no-op edit, or already-live
    /// patch).
    NoOpExisting {
        address: RecordAddress,
        cid: RecordCid,
    },
}

// ── Stored DAG-CBOR inspection helpers
// ────────────────────────────────────────

#[derive(Deserialize)]
struct StoredCreatedAt {
    #[serde(rename = "createdAt")]
    created_at: String,
}

#[derive(Deserialize)]
struct StoredTicketFields {
    state: TicketState,
    #[serde(default)]
    assignees: Option<Vec<AccountDid>>,
    #[serde(rename = "createdAt")]
    created_at: String,
}

#[derive(Deserialize)]
struct StoredStrongRef {
    uri: AtUri,
    cid: String,
}

impl StoredStrongRef {
    fn into_ref(self) -> SocialResult<StrongRef> {
        let (_, address) = RecordAddress::parse_at_uri(&self.uri)
            .map_err(|err| SocialError::internal(format!("stored strongRef URI invalid: {err}")))?;
        let cid = RecordCid::parse(&self.cid)
            .ok_or_else(|| SocialError::internal("stored strongRef CID invalid"))?;
        Ok(StrongRef { address, cid })
    }
}

#[derive(Deserialize)]
struct StoredCommentFields {
    subject: StoredStrongRef,
    #[serde(rename = "replyTo", default)]
    reply_to: Option<StoredStrongRef>,
    #[serde(rename = "createdAt")]
    created_at: String,
}

#[derive(Deserialize)]
struct StoredReactionFields {
    reaction: String,
}

#[derive(Deserialize)]
struct StoredManifestDeclaration {
    owner: AccountDid,
    name: RepoName,
}

#[derive(Deserialize)]
struct StoredManifestFields {
    declaration: StoredManifestDeclaration,
    #[serde(rename = "contributionPolicy", default)]
    contribution_policy: Option<ContributionPolicy>,
    #[serde(default)]
    description: Option<String>,
    #[serde(rename = "createdAt")]
    created_at: String,
}

fn read_created_at(body: &[u8], fallback_now: UnixSeconds) -> SocialResult<String> {
    match serde_ipld_dagcbor::from_slice::<StoredCreatedAt>(body) {
        Ok(parsed) => Ok(parsed.created_at),
        Err(_) => format_created_at(fallback_now),
    }
}

// ── Meta store lookup helpers
// ─────────────────────────────────────────────────

async fn load_repo(meta: &dyn RepoMetaStore, repo: &RepoDid) -> SocialResult<HostedRepo> {
    meta.get_repo(repo)
        .await
        .map_err(SocialError::from)?
        .ok_or_else(|| SocialError::not_found("No such repository on this knot"))
}

async fn load_permission(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    actor: &AccountDid,
) -> SocialResult<Permission> {
    let standing = meta
        .social_standing(repo, actor)
        .await
        .map_err(SocialError::from)?;
    Ok(Permission::from_standing(&standing))
}

async fn load_live_social(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    collection: &RecordCollection,
    rkey: &RecordRkey,
    missing_as_invalid: bool,
) -> SocialResult<(StoredRecord, Option<SocialIndexEntry>)> {
    let uri = format!("at://{}/{collection}/{rkey}", repo.as_str());
    let fail = |msg: String| {
        if missing_as_invalid {
            SocialError::invalid_request(msg)
        } else {
            SocialError::not_found(msg)
        }
    };
    let entry = meta
        .get_social_entry(repo, collection, rkey)
        .await
        .map_err(SocialError::from)?;
    if let Some(ref e) = entry
        && e.erased
    {
        return Err(fail(format!(
            "{} at {uri} was deleted",
            collection_noun(collection.as_str())
        )));
    }
    let stored = meta
        .record(repo, collection, rkey)
        .await
        .map_err(SocialError::from)?
        .ok_or_else(|| fail(format!("no record at {uri}")))?;
    Ok((stored, entry))
}

async fn verify_strong_ref_live(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    reference: &StrongRef,
    what: &str,
) -> SocialResult<()> {
    let (stored, _) = load_live_social(
        meta,
        repo,
        reference.address.collection(),
        reference.address.rkey(),
        true,
    )
    .await?;
    if stored.cid != reference.cid {
        return Err(SocialError::invalid_request(format!(
            "The {what}'s strongRef CID is {}, but the record at {} now has version {}",
            reference.cid,
            reference.address.at_uri(repo),
            stored.cid
        )));
    }
    Ok(())
}

async fn vet_ticket_scope(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    target_branch: Option<&TargetBranch>,
    tangled_labels: Option<&[LabelToken]>,
) -> SocialResult<()> {
    if let Some(branch) = target_branch {
        let refs = meta.list_refs(repo).await.map_err(SocialError::from)?;
        if !refs.refs.contains_key(&branch.head_ref()) {
            return Err(SocialError::invalid_request(format!(
                "a ticket's targetBranch opens onto a branch in this repository, and {} isn't one \
                 of them",
                branch.as_str()
            )));
        }
    }
    if let Some(tokens) = tangled_labels {
        let col = label_def_collection();
        for token in tokens {
            let rkey = RecordRkey::composed(token.key.clone());
            if let Some(entry) = meta
                .get_social_entry(repo, &col, &rkey)
                .await
                .map_err(SocialError::from)?
                && entry.erased
            {
                return Err(SocialError::invalid_request(format!(
                    "tangledLabels cites {}, whose label def was deleted",
                    token.key.as_str()
                )));
            }
            if meta
                .record(repo, &col, &rkey)
                .await
                .map_err(SocialError::from)?
                .is_none()
            {
                return Err(SocialError::invalid_request(format!(
                    "tangledLabels cites {}, which isn't a label def on this repository",
                    token.key.as_str()
                )));
            }
        }
    }
    Ok(())
}

async fn next_ticket_rkey(meta: &dyn RepoMetaStore, repo: &RepoDid) -> SocialResult<RecordRkey> {
    let entries = meta
        .list_social_entries(repo, &ticket_collection())
        .await
        .map_err(SocialError::from)?;
    let max_num = entries
        .iter()
        .filter_map(|e| e.rkey.as_str().parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    let next = max_num
        .checked_add(1)
        .and_then(SubjectNumber::new)
        .ok_or_else(|| SocialError::internal("repository ticket sequence overflow"))?;
    RecordRkey::new(next.get().to_string()).map_err(SocialError::from)
}

fn assignee_set(list: Option<&[AccountDid]>) -> BTreeSet<&str> {
    list.unwrap_or(&[]).iter().map(AccountDid::as_str).collect()
}

fn build_put_plan(
    address: RecordAddress,
    body: RecordBody,
    swap: SwapCondition,
    social: Option<SocialRecordMeta>,
    manifest_effects: Option<ManifestEffects>,
    keep_refs: Vec<(RefName, Oid)>,
) -> PreparedRecordWrite {
    let cid = body.cid();
    let write = RecordWrite {
        collection: address.collection().clone(),
        rkey: address.rkey().clone(),
        swap,
        kind: RecordWriteKind::Put {
            cid,
            body: Bytes::from(body.into_bytes()),
        },
        social,
    };
    PreparedRecordWrite::Write(Box::new(RecordWritePlan {
        address,
        cid: Some(cid),
        write,
        manifest_effects,
        keep_refs,
    }))
}

// ── 1. createRecord
// ───────────────────────────────────────────────────────────

/// Validates and plans a `com.atproto.repo.createRecord` mutation for Tangled
/// 1.0 collections.
pub async fn plan_create_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    now: UnixSeconds,
    mint_tid: impl FnOnce() -> Tid,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    reject_swap_commit(input.swap_commit.as_ref())?;

    let collection = input.collection.as_str();
    match collection {
        MANIFEST_COLLECTION => {
            return Err(SocialError::invalid_request(
                "the repository manifest already exists at rkey self; edit it with putRecord",
            ));
        }
        GIT_REFS_COLLECTION => {
            return Err(SocialError::invalid_request(
                "org.tangled.git.refs is knot-managed and cannot be created directly",
            ));
        }
        PATCH_COLLECTION => {
            return Err(SocialError::invalid_request(
                "submitPatch makes a patch and deleteRecord removes it",
            ));
        }
        TICKET_COLLECTION | COMMENT_COLLECTION | REACTION_COLLECTION | ARTIFACT_COLLECTION => {
            if input.rkey.is_some() {
                return Err(SocialError::invalid_request(format!(
                    "this knot mints the record key for {collection}; please leave rkey out"
                )));
            }
        }
        COLLABORATOR_COLLECTION | LABEL_DEF_COLLECTION => {}
        other => {
            return Err(SocialError::invalid_request(format!(
                "{other} isn't a collection this knot takes contributed records for"
            )));
        }
    }

    let record_val = input
        .record
        .ok_or_else(|| SocialError::invalid_request("missing record"))?;
    let hosted = load_repo(meta, &input.repo).await?;
    let perm = load_permission(meta, &input.repo, actor).await?;
    perm.authorize(collection, SocialAction::Open, true)?;

    let created_at = format_created_at(now)?;

    match collection {
        COLLABORATOR_COLLECTION => {
            let (address, _subject, body) = CollaboratorRecord::validate_create(
                &hosted.owner,
                input.rkey.as_deref(),
                record_val,
                now,
            )?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::Any,
                None,
                None,
                Vec::new(),
            ))
        }
        TICKET_COLLECTION => {
            let draft = TicketDraft::parse(&input.repo, record_val, true)?;
            if draft.assignees.is_some() && !perm.moderates() {
                return Err(SocialError::forbidden(NOT_ASSIGN_AUTHORITY));
            }
            verify_blob_admission(&input.repo, &draft.claimed_blobs(), objects, meta).await?;
            vet_ticket_scope(
                meta,
                &input.repo,
                draft.target_branch.as_ref(),
                draft.tangled_labels.as_deref(),
            )
            .await?;
            let rkey = next_ticket_rkey(meta, &input.repo).await?;
            let address = RecordAddress::new(ticket_collection(), rkey)
                .map_err(|err| SocialError::internal(err.to_string()))?;
            let state = draft.state.unwrap_or(TicketState::Open);
            let record = TicketRecord::from_draft(draft, state, created_at, actor.clone());
            let body = record.body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                Some(SocialRecordMeta {
                    author: actor.clone(),
                    parent: None,
                    erased: false,
                }),
                None,
                Vec::new(),
            ))
        }
        COMMENT_COLLECTION => {
            let draft = CommentDraft::parse(&input.repo, record_val)?;
            verify_blob_admission(&input.repo, &draft.claimed_blobs(), objects, meta).await?;
            verify_strong_ref_live(meta, &input.repo, &draft.subject, "subject").await?;
            if let Some(reply) = &draft.reply_to {
                verify_strong_ref_live(meta, &input.repo, reply, "reply").await?;
            }
            let parent = draft.subject.address.mst_key().as_str().to_owned();
            let rkey = RecordRkey::minted(mint_tid());
            let address = RecordAddress::new(comment_collection(), rkey)
                .map_err(|err| SocialError::internal(err.to_string()))?;
            let record =
                CommentRecord::from_draft(input.repo.clone(), draft, created_at, actor.clone());
            let body = record.body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                Some(SocialRecordMeta {
                    author: actor.clone(),
                    parent: Some(parent),
                    erased: false,
                }),
                None,
                Vec::new(),
            ))
        }
        REACTION_COLLECTION => {
            let draft = ReactionDraft::parse(&input.repo, record_val)?;
            verify_strong_ref_live(meta, &input.repo, &draft.subject, "subject").await?;
            let parent = draft.subject.address.mst_key().as_str().to_owned();

            // Idempotency: same actor + same emoji on the same subject returns
            // existing record.
            let existing_entries = meta
                .list_social_entries(&input.repo, &reaction_collection())
                .await
                .map_err(SocialError::from)?;
            for entry in existing_entries {
                if !entry.erased
                    && entry.author == *actor
                    && entry.parent.as_deref() == Some(parent.as_str())
                    && let Some(stored) = meta
                        .record(&input.repo, &reaction_collection(), &entry.rkey)
                        .await
                        .map_err(SocialError::from)?
                    && let Ok(decoded) =
                        serde_ipld_dagcbor::from_slice::<StoredReactionFields>(&stored.body)
                    && decoded.reaction == draft.reaction.as_str()
                {
                    let address = RecordAddress::new(reaction_collection(), entry.rkey)
                        .map_err(|err| SocialError::internal(err.to_string()))?;
                    return Ok(PreparedRecordWrite::NoOpExisting {
                        address,
                        cid: stored.cid,
                    });
                }
            }

            let rkey = RecordRkey::minted(mint_tid());
            let address = RecordAddress::new(reaction_collection(), rkey)
                .map_err(|err| SocialError::internal(err.to_string()))?;
            let record =
                ReactionRecord::from_draft(input.repo.clone(), draft, created_at, actor.clone());
            let body = record.body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                Some(SocialRecordMeta {
                    author: actor.clone(),
                    parent: Some(parent),
                    erased: false,
                }),
                None,
                Vec::new(),
            ))
        }
        LABEL_DEF_COLLECTION => {
            let rkey = LabelDefDraft::parse_slug_rkey(input.rkey.as_deref())?;
            let draft = LabelDefDraft::parse(record_val)?;
            let col = label_def_collection();
            let address = RecordAddress::new(col.clone(), rkey.clone())
                .map_err(|err| SocialError::invalid_request(err.to_string()))?;
            let uri = address.at_uri(&input.repo);
            match meta
                .get_social_entry(&input.repo, &col, &rkey)
                .await
                .map_err(SocialError::from)?
            {
                Some(entry) if !entry.erased => {
                    return Err(SocialError::conflict(format!(
                        "a label def already stands at {uri}"
                    )));
                }
                Some(_) => {
                    return Err(SocialError::conflict(format!(
                        "a label def was erased at {uri}, and an erased def's slug stays retired"
                    )));
                }
                None => {
                    if meta
                        .record(&input.repo, &col, &rkey)
                        .await
                        .map_err(SocialError::from)?
                        .is_some()
                    {
                        return Err(SocialError::conflict(format!(
                            "a label def already stands at {uri}"
                        )));
                    }
                }
            }
            let record = LabelDefRecord::from_draft(draft, created_at, actor.clone());
            let body = record.body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                Some(SocialRecordMeta {
                    author: actor.clone(),
                    parent: None,
                    erased: false,
                }),
                None,
                Vec::new(),
            ))
        }
        ARTIFACT_COLLECTION => {
            let draft = ArtifactDraft::parse(record_val)?;
            verify_blob_admission(
                &input.repo,
                std::slice::from_ref(&draft.artifact),
                objects,
                meta,
            )
            .await?;
            let rkey = RecordRkey::minted(mint_tid());
            let address = RecordAddress::new(artifact_collection(), rkey)
                .map_err(|err| SocialError::internal(err.to_string()))?;
            let record = ArtifactRecord::from_draft(draft, created_at, actor.clone());
            let body = record.body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                Some(SocialRecordMeta {
                    author: actor.clone(),
                    parent: None,
                    erased: false,
                }),
                None,
                Vec::new(),
            ))
        }
        _ => unreachable!("checked above"),
    }
}

// ── 2. putRecord
// ──────────────────────────────────────────────────────────────

/// Validates and plans a `com.atproto.repo.putRecord` mutation with strict
/// `swapRecord` CAS.
pub async fn plan_put_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    now: UnixSeconds,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    reject_swap_commit(input.swap_commit.as_ref())?;

    let collection = input.collection.as_str();
    match collection {
        REACTION_COLLECTION => {
            return Err(SocialError::invalid_request(
                "createRecord makes a reaction and deleteRecord removes it; a reaction is never edited",
            ));
        }
        PATCH_COLLECTION => {
            return Err(SocialError::invalid_request(
                "submitPatch makes a patch and deleteRecord removes it; a patch is immutable, so \
                 resubmit a new patch with submitPatch",
            ));
        }
        COLLABORATOR_COLLECTION => {
            return Err(SocialError::invalid_request(
                "a grant is never edited; delete and recreate",
            ));
        }
        ARTIFACT_COLLECTION => {
            return Err(SocialError::invalid_request(
                "an artifact is never edited; delete it and create a new one",
            ));
        }
        GIT_REFS_COLLECTION => {
            return Err(SocialError::invalid_request(
                "org.tangled.git.refs is knot-managed and cannot be edited directly",
            ));
        }
        MANIFEST_COLLECTION | TICKET_COLLECTION | COMMENT_COLLECTION | LABEL_DEF_COLLECTION => {}
        other => {
            return Err(SocialError::invalid_request(format!(
                "{other} isn't a collection this knot takes contributed records for"
            )));
        }
    }

    let rkey_raw = input
        .rkey
        .as_deref()
        .ok_or_else(|| SocialError::invalid_request("missing rkey"))?;
    let from = require_swap_record(input.swap_record.as_ref())?;
    let record_val = input
        .record
        .ok_or_else(|| SocialError::invalid_request("missing record"))?;

    let hosted = load_repo(meta, &input.repo).await?;
    let perm = load_permission(meta, &input.repo, actor).await?;

    match collection {
        MANIFEST_COLLECTION => {
            if rkey_raw != SELF_RKEY {
                return Err(SocialError::invalid_request(format!(
                    "the manifest's record key is `{SELF_RKEY}`, and this knot won't write it as \
                     {rkey_raw}"
                )));
            }
            let draft = ManifestUpdateInput::parse(record_val)?;
            perm.authorize(MANIFEST_COLLECTION, SocialAction::Edit, true)?;
            let col = manifest_collection();
            let rkey = RecordRkey::self_key();
            let address = RecordAddress::new(col.clone(), rkey.clone())
                .map_err(|err| SocialError::internal(err.to_string()))?;
            let uri = address.at_uri(&input.repo);
            let current = meta
                .record(&input.repo, &col, &rkey)
                .await
                .map_err(SocialError::from)?
                .ok_or_else(|| SocialError::not_found(format!("no record at {uri}")))?;
            verify_swap_cid(uri.as_str(), from, current.cid)?;

            let stored: StoredManifestFields = serde_ipld_dagcbor::from_slice(&current.body)
                .map_err(|err| {
                    SocialError::internal(format!("stored manifest failed to decode: {err}"))
                })?;
            let effects = draft.validate_against(
                &stored.declaration.owner,
                &stored.declaration.name,
                hosted.visibility,
                stored.contribution_policy,
                stored.description.as_deref(),
            )?;

            let record = ManifestRecord::with_created_at(
                stored.declaration.owner,
                stored.declaration.name,
                draft.meta,
                stored.created_at,
                actor.clone(),
            )?;
            let body = record.body()?;
            if body.cid() == current.cid && !effects.publish {
                return Ok(PreparedRecordWrite::NoOpExisting {
                    address,
                    cid: current.cid,
                });
            }
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::Matches(from),
                None,
                Some(effects),
                Vec::new(),
            ))
        }
        TICKET_COLLECTION => {
            let rkey = RecordRkey::new(rkey_raw).map_err(SocialError::from)?;
            let col = ticket_collection();
            let address = RecordAddress::new(col.clone(), rkey.clone())
                .map_err(|err| SocialError::invalid_request(err.to_string()))?;
            let uri = address.at_uri(&input.repo);
            let draft = TicketDraft::parse(&input.repo, record_val, false)?;

            let (current, entry) = load_live_social(meta, &input.repo, &col, &rkey, false).await?;
            let is_author = entry.as_ref().is_some_and(|e| e.author == *actor);
            perm.authorize(TICKET_COLLECTION, SocialAction::Edit, is_author)?;
            verify_swap_cid(uri.as_str(), from, current.cid)?;

            let stored: StoredTicketFields = serde_ipld_dagcbor::from_slice(&current.body)
                .map_err(|err| {
                    SocialError::internal(format!("stored ticket failed to decode: {err}"))
                })?;
            let wanted_state = draft.state.unwrap_or(stored.state);
            let state_changed = draft.state.is_some_and(|sent| sent != stored.state);
            if state_changed && !(is_author && !perm.is_blocked()) && !perm.moderates() {
                return Err(SocialError::forbidden(NOT_STATE_AUTHORITY));
            }
            if assignee_set(draft.assignees.as_deref()) != assignee_set(stored.assignees.as_deref())
                && !perm.moderates()
            {
                return Err(SocialError::forbidden(NOT_ASSIGN_AUTHORITY));
            }
            verify_blob_admission(&input.repo, &draft.claimed_blobs(), objects, meta).await?;
            vet_ticket_scope(
                meta,
                &input.repo,
                draft.target_branch.as_ref(),
                draft.tangled_labels.as_deref(),
            )
            .await?;

            let explicit_same_state = draft.state.is_some_and(|sent| sent == stored.state);
            let record =
                TicketRecord::from_draft(draft, wanted_state, stored.created_at, actor.clone());
            let body = record.body()?;
            if body.cid() == current.cid {
                if explicit_same_state {
                    return Err(SocialError::conflict(format!(
                        "ticket at {uri} is already {wanted_state}"
                    )));
                }
                return Ok(PreparedRecordWrite::NoOpExisting {
                    address,
                    cid: current.cid,
                });
            }
            let social = entry.map(|e| SocialRecordMeta {
                author: e.author,
                parent: e.parent,
                erased: false,
            });
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::Matches(from),
                social,
                None,
                Vec::new(),
            ))
        }
        COMMENT_COLLECTION => {
            let rkey = RecordRkey::new(rkey_raw).map_err(SocialError::from)?;
            let col = comment_collection();
            let address = RecordAddress::new(col.clone(), rkey.clone())
                .map_err(|err| SocialError::invalid_request(err.to_string()))?;
            let uri = address.at_uri(&input.repo);
            let draft = CommentDraft::parse(&input.repo, record_val)?;

            let (current, entry) = load_live_social(meta, &input.repo, &col, &rkey, false).await?;
            let is_author = entry.as_ref().is_some_and(|e| e.author == *actor);
            perm.authorize(COMMENT_COLLECTION, SocialAction::Edit, is_author)?;
            verify_swap_cid(uri.as_str(), from, current.cid)?;

            let stored: StoredCommentFields = serde_ipld_dagcbor::from_slice(&current.body)
                .map_err(|err| {
                    SocialError::internal(format!("stored comment failed to decode: {err}"))
                })?;
            let stored_subject = stored.subject.into_ref()?;
            let stored_reply = stored.reply_to.map(StoredStrongRef::into_ref).transpose()?;
            if draft.subject != stored_subject {
                return Err(SocialError::invalid_request(
                    "a comment's subject is set at creation, and this edit names another",
                ));
            }
            if draft.reply_to != stored_reply {
                return Err(SocialError::invalid_request(
                    "a comment's replyTo is set at creation, and this edit names another",
                ));
            }
            verify_blob_admission(&input.repo, &draft.claimed_blobs(), objects, meta).await?;

            let record = CommentRecord::from_draft(
                input.repo.clone(),
                draft,
                stored.created_at,
                actor.clone(),
            );
            let body = record.body()?;
            if body.cid() == current.cid {
                return Ok(PreparedRecordWrite::NoOpExisting {
                    address,
                    cid: current.cid,
                });
            }
            let social = entry.map(|e| SocialRecordMeta {
                author: e.author,
                parent: e.parent,
                erased: false,
            });
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::Matches(from),
                social,
                None,
                Vec::new(),
            ))
        }
        LABEL_DEF_COLLECTION => {
            let rkey = LabelDefDraft::parse_slug_rkey(Some(rkey_raw))?;
            let col = label_def_collection();
            let address = RecordAddress::new(col.clone(), rkey.clone())
                .map_err(|err| SocialError::invalid_request(err.to_string()))?;
            let uri = address.at_uri(&input.repo);
            let draft = LabelDefDraft::parse(record_val)?;

            let (current, entry) = load_live_social(meta, &input.repo, &col, &rkey, false).await?;
            let is_author = entry.as_ref().is_some_and(|e| e.author == *actor);
            perm.authorize(LABEL_DEF_COLLECTION, SocialAction::Edit, is_author)?;
            verify_swap_cid(uri.as_str(), from, current.cid)?;

            let created_at = read_created_at(&current.body, now)?;
            let record = LabelDefRecord::from_draft(draft, created_at, actor.clone());
            let body = record.body()?;
            if body.cid() == current.cid {
                return Ok(PreparedRecordWrite::NoOpExisting {
                    address,
                    cid: current.cid,
                });
            }
            let social = entry.map(|e| SocialRecordMeta {
                author: e.author,
                parent: e.parent,
                erased: false,
            });
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::Matches(from),
                social,
                None,
                Vec::new(),
            ))
        }
        _ => unreachable!("checked above"),
    }
}

// ── 3. deleteRecord
// ───────────────────────────────────────────────────────────

/// Validates and plans a `com.atproto.repo.deleteRecord` mutation.
pub async fn plan_delete_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    meta: &dyn RepoMetaStore,
) -> SocialResult<PreparedRecordWrite> {
    reject_swap_commit(input.swap_commit.as_ref())?;

    let collection_str = input.collection.as_str();
    match collection_str {
        MANIFEST_COLLECTION | GIT_REFS_COLLECTION => {
            return Err(SocialError::invalid_request(format!(
                "{collection_str} cannot be deleted"
            )));
        }
        COLLABORATOR_COLLECTION
        | TICKET_COLLECTION
        | COMMENT_COLLECTION
        | REACTION_COLLECTION
        | LABEL_DEF_COLLECTION
        | ARTIFACT_COLLECTION
        | PATCH_COLLECTION => {}
        other => {
            return Err(SocialError::invalid_request(format!(
                "{other} isn't a collection this knot takes contributed records for"
            )));
        }
    }

    let _hosted = load_repo(meta, &input.repo).await?;
    let perm = load_permission(meta, &input.repo, actor).await?;

    if collection_str == COLLABORATOR_COLLECTION {
        perm.authorize(COLLABORATOR_COLLECTION, SocialAction::Erase, true)?;
        let (address, _subject) = CollaboratorRecord::parse_subject_rkey(input.rkey.as_deref())?;
        let swap = match optional_swap_record(input.swap_record.as_ref())? {
            Some(expected) => {
                if let Some(current) = meta
                    .record(&input.repo, address.collection(), address.rkey())
                    .await
                    .map_err(SocialError::from)?
                {
                    verify_swap_cid(address.at_uri(&input.repo).as_str(), expected, current.cid)?;
                }
                SwapCondition::Matches(expected)
            }
            None => SwapCondition::Any,
        };
        return Ok(PreparedRecordWrite::Write(Box::new(RecordWritePlan {
            write: RecordWrite {
                collection: address.collection().clone(),
                rkey: address.rkey().clone(),
                swap,
                kind: RecordWriteKind::Delete,
                social: None,
            },
            address,
            cid: None,
            manifest_effects: None,
            keep_refs: Vec::new(),
        })));
    }

    let rkey_raw = input
        .rkey
        .as_deref()
        .ok_or_else(|| SocialError::invalid_request("missing rkey"))?;
    let from = require_swap_record(input.swap_record.as_ref())?;
    let collection = RecordCollection::new(collection_str).map_err(SocialError::from)?;
    let rkey = RecordRkey::new(rkey_raw).map_err(SocialError::from)?;
    let address = RecordAddress::new(collection.clone(), rkey.clone())
        .map_err(|err| SocialError::invalid_request(err.to_string()))?;
    let uri = address.at_uri(&input.repo);

    let (current, entry) = load_live_social(meta, &input.repo, &collection, &rkey, false).await?;
    let is_author = entry.as_ref().is_some_and(|e| e.author == *actor);
    perm.authorize(collection_str, SocialAction::Erase, is_author)?;
    verify_swap_cid(uri.as_str(), from, current.cid)?;

    let social = Some(SocialRecordMeta {
        author: entry
            .as_ref()
            .map(|e| e.author.clone())
            .unwrap_or_else(|| actor.clone()),
        parent: entry.and_then(|e| e.parent),
        erased: true,
    });

    Ok(PreparedRecordWrite::Write(Box::new(RecordWritePlan {
        write: RecordWrite {
            collection,
            rkey,
            swap: SwapCondition::Matches(from),
            kind: RecordWriteKind::Delete,
            social,
        },
        address,
        cid: None,
        manifest_effects: None,
        keep_refs: Vec::new(),
    })))
}

// ── 4. submitPatch & Commit-Graph Ancestry
// ────────────────────────────────────

/// Checks whether `ancestor` is reachable from `descendant` by walking
/// commit-graph parent edges indexed in [`RepoMetaStore::get_commit`].
pub async fn is_ancestor_in_meta(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    ancestor: Oid,
    descendant: Oid,
    max_commits: usize,
) -> SocialResult<bool> {
    if ancestor == descendant {
        return Ok(meta
            .get_commit(repo, descendant)
            .await
            .map_err(SocialError::from)?
            .is_some());
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(descendant);
    queue.push_back(descendant);
    let mut walked = 0usize;

    while let Some(current) = queue.pop_front() {
        walked += 1;
        if walked > max_commits {
            return Ok(false);
        }
        let Some(row) = meta
            .get_commit(repo, current)
            .await
            .map_err(SocialError::from)?
        else {
            continue;
        };
        for parent in row.parents {
            if parent == ancestor {
                return Ok(true);
            }
            if visited.insert(parent) {
                queue.push_back(parent);
            }
        }
    }
    Ok(false)
}

/// Validates and plans an `org.tangled.review.submitPatch` operation against
/// [`RepoMetaStore`].
pub async fn plan_submit_patch(
    input: SubmitPatchInput,
    actor: &AccountDid,
    now: UnixSeconds,
    meta: &dyn RepoMetaStore,
) -> SocialResult<PreparedRecordWrite> {
    let repo = input.repo;
    let validated: ValidatedSubmitPatch = input.patch.validate()?;
    let hosted = load_repo(meta, &repo).await?;
    let perm = load_permission(meta, &repo, actor).await?;
    perm.authorize(PATCH_COLLECTION, SocialAction::Open, true)?;

    if validated.base.format() != hosted.object_format {
        return Err(SocialError::invalid_request(format!(
            "patch commits use {}, but repository uses {}",
            validated.base.format(),
            hosted.object_format
        )));
    }

    let ticket_col = ticket_collection();
    let (_ticket_record, ticket_entry) =
        load_live_social(meta, &repo, &ticket_col, &validated.ticket, true).await?;
    if let Some(ref entry) = ticket_entry
        && entry.parent.is_some()
    {
        return Err(SocialError::invalid_request(format!(
            "a patch's ticket must be a top-level ticket, and at://{}/{}/{} isn't",
            repo.as_str(),
            TICKET_COLLECTION,
            validated.ticket.as_str()
        )));
    }
    let is_ticket_author = ticket_entry.as_ref().is_some_and(|e| e.author == *actor);
    if !Opening::Contribution.admits_edit(perm, is_ticket_author) {
        return Err(SocialError::forbidden(NOT_PATCH_AUTHORITY));
    }

    if meta
        .get_commit(&repo, validated.base)
        .await
        .map_err(SocialError::from)?
        .is_none()
    {
        return Err(SocialError::invalid_request(format!(
            "the patch's base {} isn't a commit in this repository",
            validated.base
        )));
    }
    if meta
        .get_commit(&repo, validated.head)
        .await
        .map_err(SocialError::from)?
        .is_none()
    {
        return Err(SocialError::invalid_request(format!(
            "the patch's head {} isn't a commit in this repository",
            validated.head
        )));
    }
    if !is_ancestor_in_meta(
        meta,
        &repo,
        validated.base,
        validated.head,
        MAX_ANCESTRY_WALK,
    )
    .await?
    {
        return Err(SocialError::invalid_request(format!(
            "a patch is the range {}..{}, and its base isn't an ancestor of its head",
            validated.base, validated.head
        )));
    }

    if validated.source_repo == repo
        && let Some(branch) = &validated.source_branch
    {
        let refs = meta.list_refs(&repo).await.map_err(SocialError::from)?;
        let Some(&tip) = refs.refs.get(&branch.head_ref()) else {
            return Err(SocialError::invalid_request(format!(
                "the patch's source branch {} isn't a branch of this repository",
                branch.as_str()
            )));
        };
        if !is_ancestor_in_meta(meta, &repo, validated.head, tip, MAX_ANCESTRY_WALK).await? {
            return Err(SocialError::invalid_request(format!(
                "the patch's head {} isn't on its source branch {}",
                validated.head,
                branch.as_str()
            )));
        }
    }

    let source = validated.source_branch.map(|branch| PatchSource {
        repo: validated.source_repo,
        branch,
    });
    let record = PatchRecord::new(
        validated.ticket.clone(),
        validated.base,
        validated.head,
        source,
        now,
        actor.clone(),
    )?;
    let (address, body, cid) = record.encode_addressed()?;

    match meta
        .get_social_entry(&repo, address.collection(), address.rkey())
        .await
        .map_err(SocialError::from)?
    {
        Some(entry) if !entry.erased => {
            return Ok(PreparedRecordWrite::NoOpExisting { address, cid });
        }
        Some(_) => {
            return Err(SocialError::conflict(format!(
                "a patch was erased at {}, and an erased patch's key stays retired",
                address.at_uri(&repo)
            )));
        }
        None => {}
    }

    let keep_refs = patch_keep_refs(&repo, address.rkey(), validated.base, validated.head)?;
    let parent = format!("{TICKET_COLLECTION}/{}", validated.ticket.as_str());
    Ok(build_put_plan(
        address,
        body,
        SwapCondition::MustNotExist,
        Some(SocialRecordMeta {
            author: actor.clone(),
            parent: Some(parent),
            erased: false,
        }),
        None,
        keep_refs,
    ))
}
