//! Async Tangled 1.0 social record write planning over [`RepoMetaStore`] and
//! [`ObjectStore`].

use std::collections::{BTreeSet, VecDeque};

use bytes::Bytes;
use prusik_ports::{
    HostedRepo, ObjectStore, RecordWrite, RecordWriteKind, RepoMetaStore, SocialIndexEntry,
    SocialRecordMeta, SocialStanding, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, AtUri, ContributionPolicy, Oid, RecordAddress, RecordBody, RecordCid,
    RecordCollection, RecordRkey, RefName, RepoDid, RepoName, SubjectNumber, Tid, UnixSeconds,
    Visibility,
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
    ArtifactDraft, ArtifactRecord, CollaboratorRecord, CommentDraft, CommentRecord,
    IndexerAllowDraft, IndexerAllowRecord, IndexerBlocksDraft, IndexerBlocksRecord, LabelDefDraft,
    LabelDefRecord, LabelToken, ManifestEffects, ManifestRecord, ManifestUpdateInput,
    ReactionDraft, ReactionRecord, StrongRef, TargetBranch, TicketDraft, TicketRecord, TicketState,
    decode_indexer_blocks,
};
use crate::{
    ARTIFACT_COLLECTION, COLLABORATOR_COLLECTION, COMMENT_COLLECTION, GIT_REFS_COLLECTION,
    INDEXER_ALLOW_COLLECTION, INDEXER_BLOCKS_COLLECTION, LABEL_DEF_COLLECTION, MANIFEST_COLLECTION,
    PATCH_COLLECTION, REACTION_COLLECTION, SELF_RKEY, SocialError, SocialResult, TICKET_COLLECTION,
    artifact_collection, comment_collection, format_created_at, indexer_blocks_collection,
    label_def_collection, manifest_collection, reaction_collection, ticket_collection,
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
        version: None,
    };
    PreparedRecordWrite::Write(Box::new(RecordWritePlan {
        address,
        cid: Some(cid),
        write,
        manifest_effects,
        keep_refs,
    }))
}

#[derive(Clone, Copy)]
enum CreatableCollection {
    Collaborator,
    Ticket,
    Comment,
    Reaction,
    LabelDef,
    Artifact,
    IndexerAllow,
}

#[derive(Clone, Copy)]
enum EditableCollection {
    Manifest,
    Ticket,
    Comment,
    LabelDef,
    IndexerAllow,
    IndexerBlocks,
}

fn classify_creatable_collection(
    collection: &str,
    rkey_present: bool,
) -> SocialResult<CreatableCollection> {
    let kind = match collection {
        MANIFEST_COLLECTION => {
            return Err(SocialError::invalid_request(
                "the repository manifest already exists at rkey self; edit it with putRecord",
            ));
        }
        INDEXER_BLOCKS_COLLECTION => {
            return Err(SocialError::invalid_request(
                "a private repo already has its indexer blocks, edit them with putRecord",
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
        TICKET_COLLECTION => CreatableCollection::Ticket,
        COMMENT_COLLECTION => CreatableCollection::Comment,
        REACTION_COLLECTION => CreatableCollection::Reaction,
        ARTIFACT_COLLECTION => CreatableCollection::Artifact,
        COLLABORATOR_COLLECTION => CreatableCollection::Collaborator,
        LABEL_DEF_COLLECTION => CreatableCollection::LabelDef,
        INDEXER_ALLOW_COLLECTION => CreatableCollection::IndexerAllow,
        other => {
            return Err(SocialError::invalid_request(format!(
                "{other} isn't a collection this knot takes contributed records for"
            )));
        }
    };
    if rkey_present
        && matches!(
            kind,
            CreatableCollection::Ticket
                | CreatableCollection::Comment
                | CreatableCollection::Reaction
                | CreatableCollection::Artifact
        )
    {
        return Err(SocialError::invalid_request(format!(
            "this knot mints the record key for {collection}; please leave rkey out"
        )));
    }
    Ok(kind)
}

fn classify_editable_collection(collection: &str) -> SocialResult<EditableCollection> {
    match collection {
        REACTION_COLLECTION => Err(SocialError::invalid_request(
            "createRecord makes a reaction and deleteRecord removes it; a reaction is never edited",
        )),
        PATCH_COLLECTION => Err(SocialError::invalid_request(
            "submitPatch makes a patch and deleteRecord removes it; a patch is immutable, so \
             resubmit a new patch with submitPatch",
        )),
        COLLABORATOR_COLLECTION => Err(SocialError::invalid_request(
            "a grant is never edited; delete and recreate",
        )),
        ARTIFACT_COLLECTION => Err(SocialError::invalid_request(
            "an artifact is never edited; delete it and create a new one",
        )),
        GIT_REFS_COLLECTION => Err(SocialError::invalid_request(
            "org.tangled.git.refs is knot-managed and cannot be edited directly",
        )),
        MANIFEST_COLLECTION => Ok(EditableCollection::Manifest),
        TICKET_COLLECTION => Ok(EditableCollection::Ticket),
        COMMENT_COLLECTION => Ok(EditableCollection::Comment),
        LABEL_DEF_COLLECTION => Ok(EditableCollection::LabelDef),
        INDEXER_ALLOW_COLLECTION => Ok(EditableCollection::IndexerAllow),
        INDEXER_BLOCKS_COLLECTION => Ok(EditableCollection::IndexerBlocks),
        other => Err(SocialError::invalid_request(format!(
            "{other} isn't a collection this knot takes contributed records for"
        ))),
    }
}

struct AuthorizedSocialTarget {
    address: RecordAddress,
    current: StoredRecord,
    entry: Option<SocialIndexEntry>,
    is_author: bool,
}

async fn load_authorized_social_target(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    address: RecordAddress,
    actor: &AccountDid,
    perm: Permission,
    action: SocialAction,
    expected_cid: RecordCid,
) -> SocialResult<AuthorizedSocialTarget> {
    let uri = address.at_uri(repo);
    let (current, entry) =
        load_live_social(meta, repo, address.collection(), address.rkey(), false).await?;
    let is_author = entry.as_ref().is_some_and(|e| e.author == *actor);
    perm.authorize(address.collection().as_str(), action, is_author)?;
    verify_swap_cid(uri.as_str(), expected_cid, current.cid)?;
    Ok(AuthorizedSocialTarget {
        address,
        current,
        entry,
        is_author,
    })
}

fn finish_social_edit(
    target: AuthorizedSocialTarget,
    body: RecordBody,
    from: RecordCid,
) -> PreparedRecordWrite {
    if body.cid() == target.current.cid {
        return PreparedRecordWrite::NoOpExisting {
            address: target.address,
            cid: target.current.cid,
        };
    }
    let social = target.entry.map(|e| SocialRecordMeta {
        author: e.author,
        parent: e.parent,
        erased: false,
    });
    build_put_plan(
        target.address,
        body,
        SwapCondition::Matches(from),
        social,
        None,
        Vec::new(),
    )
}

async fn find_existing_reaction(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    actor: &AccountDid,
    parent: &str,
    reaction: &str,
) -> SocialResult<Option<(RecordAddress, RecordCid)>> {
    let col = reaction_collection();
    let existing_entries = meta
        .list_social_entries(repo, &col)
        .await
        .map_err(SocialError::from)?;
    for entry in existing_entries {
        if entry.erased || entry.author != *actor || entry.parent.as_deref() != Some(parent) {
            continue;
        }
        let Some(stored) = meta
            .record(repo, &col, &entry.rkey)
            .await
            .map_err(SocialError::from)?
        else {
            continue;
        };
        if let Ok(decoded) = serde_ipld_dagcbor::from_slice::<StoredReactionFields>(&stored.body)
            && decoded.reaction == reaction
        {
            let address = RecordAddress::new(col, entry.rkey)
                .map_err(|err| SocialError::internal(err.to_string()))?;
            return Ok(Some((address, stored.cid)));
        }
    }
    Ok(None)
}

async fn ensure_label_def_slot_available(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    address: &RecordAddress,
) -> SocialResult<()> {
    let uri = address.at_uri(repo);
    match meta
        .get_social_entry(repo, address.collection(), address.rkey())
        .await
        .map_err(SocialError::from)?
    {
        Some(entry) if !entry.erased => Err(SocialError::conflict(format!(
            "a label def already stands at {uri}"
        ))),
        Some(_) => Err(SocialError::conflict(format!(
            "a label def was erased at {uri}, and an erased def's slug stays retired"
        ))),
        None => {
            if meta
                .record(repo, address.collection(), address.rkey())
                .await
                .map_err(SocialError::from)?
                .is_some()
            {
                return Err(SocialError::conflict(format!(
                    "a label def already stands at {uri}"
                )));
            }
            Ok(())
        }
    }
}

// ── 1. createRecord
// ───────────────────────────────────────────────────────────

/// Validates and plans a `com.atproto.repo.createRecord` mutation for Tangled
/// 1.0 collections.
pub async fn plan_create_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    standing: SocialStanding,
    now: UnixSeconds,
    mint_tid: impl FnOnce() -> Tid,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    reject_swap_commit(input.swap_commit.as_ref())?;

    let kind = classify_creatable_collection(&input.collection, input.rkey.is_some())?;
    let record_val = input
        .record
        .ok_or_else(|| SocialError::invalid_request("missing record"))?;
    let hosted = load_repo(meta, &input.repo).await?;
    if matches!(kind, CreatableCollection::IndexerAllow) && hosted.visibility != Visibility::Private
    {
        return Err(SocialError::invalid_request(
            "only private repositories have indexer allow lists",
        ));
    }
    let perm = Permission::from_standing(&standing);
    perm.authorize(&input.collection, SocialAction::Open, true)?;

    let created_at = format_created_at(now)?;
    let new_social = |parent: Option<String>| {
        Some(SocialRecordMeta {
            author: actor.clone(),
            parent,
            erased: false,
        })
    };

    match kind {
        CreatableCollection::Collaborator => {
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
        CreatableCollection::Ticket => {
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
            let body = TicketRecord::from_draft(draft, state, created_at, actor.clone()).body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                new_social(None),
                None,
                Vec::new(),
            ))
        }
        CreatableCollection::Comment => {
            let draft = CommentDraft::parse(&input.repo, record_val)?;
            verify_blob_admission(&input.repo, &draft.claimed_blobs(), objects, meta).await?;
            verify_strong_ref_live(meta, &input.repo, &draft.subject, "subject").await?;
            if let Some(reply) = &draft.reply_to {
                verify_strong_ref_live(meta, &input.repo, reply, "reply").await?;
            }
            let parent = draft.subject.address.mst_key().as_str().to_owned();
            let address = RecordAddress::new(comment_collection(), RecordRkey::minted(mint_tid()))
                .map_err(|err| SocialError::internal(err.to_string()))?;
            let body =
                CommentRecord::from_draft(input.repo.clone(), draft, created_at, actor.clone())
                    .body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                new_social(Some(parent)),
                None,
                Vec::new(),
            ))
        }
        CreatableCollection::Reaction => {
            let draft = ReactionDraft::parse(&input.repo, record_val)?;
            verify_strong_ref_live(meta, &input.repo, &draft.subject, "subject").await?;
            let parent = draft.subject.address.mst_key().as_str().to_owned();

            // Idempotency: same actor + same emoji on the same subject returns
            // existing record.
            if let Some((address, cid)) =
                find_existing_reaction(meta, &input.repo, actor, &parent, draft.reaction.as_str())
                    .await?
            {
                return Ok(PreparedRecordWrite::NoOpExisting { address, cid });
            }

            let address = RecordAddress::new(reaction_collection(), RecordRkey::minted(mint_tid()))
                .map_err(|err| SocialError::internal(err.to_string()))?;
            let body =
                ReactionRecord::from_draft(input.repo.clone(), draft, created_at, actor.clone())
                    .body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                new_social(Some(parent)),
                None,
                Vec::new(),
            ))
        }
        CreatableCollection::LabelDef => {
            let rkey = LabelDefDraft::parse_slug_rkey(input.rkey.as_deref())?;
            let draft = LabelDefDraft::parse(record_val)?;
            let address = RecordAddress::new(label_def_collection(), rkey)
                .map_err(|err| SocialError::invalid_request(err.to_string()))?;
            ensure_label_def_slot_available(meta, &input.repo, &address).await?;
            let body = LabelDefRecord::from_draft(draft, created_at, actor.clone()).body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                new_social(None),
                None,
                Vec::new(),
            ))
        }
        CreatableCollection::Artifact => {
            let draft = ArtifactDraft::parse(record_val)?;
            verify_blob_admission(
                &input.repo,
                std::slice::from_ref(&draft.artifact),
                objects,
                meta,
            )
            .await?;
            let address = RecordAddress::new(artifact_collection(), RecordRkey::minted(mint_tid()))
                .map_err(|err| SocialError::internal(err.to_string()))?;
            let body = ArtifactRecord::from_draft(draft, created_at, actor.clone()).body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                new_social(None),
                None,
                Vec::new(),
            ))
        }
        CreatableCollection::IndexerAllow => {
            let (address, indexer_did) =
                IndexerAllowRecord::parse_indexer_rkey(input.rkey.as_deref())?;
            let draft = IndexerAllowDraft::parse(record_val)?;
            if let Some(blocks_rec) = meta
                .record(
                    &input.repo,
                    &indexer_blocks_collection(),
                    &RecordRkey::self_key(),
                )
                .await
                .map_err(SocialError::from)?
            {
                let blocked = decode_indexer_blocks(&blocks_rec.body)?;
                if blocked.contains(&indexer_did) {
                    return Err(SocialError::forbidden(format!(
                        "{indexer_did} is blocked on this repository"
                    )));
                }
            }
            if meta
                .record(&input.repo, address.collection(), address.rkey())
                .await
                .map_err(SocialError::from)?
                .is_some()
            {
                return Err(SocialError::conflict(format!(
                    "an indexer allow entry already exists at {}",
                    address.at_uri(&input.repo)
                )));
            }
            let body = IndexerAllowRecord::from_draft(draft, created_at, actor.clone()).body()?;
            Ok(build_put_plan(
                address,
                body,
                SwapCondition::MustNotExist,
                None,
                None,
                Vec::new(),
            ))
        }
    }
}

// ── 2. putRecord
// ──────────────────────────────────────────────────────────────

/// Validates and plans a `com.atproto.repo.putRecord` mutation with strict
/// `swapRecord` CAS.
pub async fn plan_put_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    standing: SocialStanding,
    now: UnixSeconds,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    reject_swap_commit(input.swap_commit.as_ref())?;

    let kind = classify_editable_collection(&input.collection)?;
    let rkey_raw = input
        .rkey
        .as_deref()
        .ok_or_else(|| SocialError::invalid_request("missing rkey"))?;
    let from = require_swap_record(input.swap_record.as_ref())?;
    let record_val = input
        .record
        .ok_or_else(|| SocialError::invalid_request("missing record"))?;

    let hosted = load_repo(meta, &input.repo).await?;
    let perm = Permission::from_standing(&standing);

    match kind {
        EditableCollection::Manifest => {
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

            let body = ManifestRecord::with_created_at(
                stored.declaration.owner,
                stored.declaration.name,
                draft.meta,
                stored.created_at,
                actor.clone(),
            )?
            .body()?;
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
        EditableCollection::Ticket => {
            let rkey = RecordRkey::new(rkey_raw).map_err(SocialError::from)?;
            let address = RecordAddress::new(ticket_collection(), rkey)
                .map_err(|err| SocialError::invalid_request(err.to_string()))?;
            let draft = TicketDraft::parse(&input.repo, record_val, false)?;
            let target = load_authorized_social_target(
                meta,
                &input.repo,
                address,
                actor,
                perm,
                SocialAction::Edit,
                from,
            )
            .await?;

            let stored: StoredTicketFields = serde_ipld_dagcbor::from_slice(&target.current.body)
                .map_err(|err| {
                SocialError::internal(format!("stored ticket failed to decode: {err}"))
            })?;
            let wanted_state = draft.state.unwrap_or(stored.state);
            let state_changed = draft.state.is_some_and(|sent| sent != stored.state);
            if state_changed && !(target.is_author && !perm.is_blocked()) && !perm.moderates() {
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
            let body =
                TicketRecord::from_draft(draft, wanted_state, stored.created_at, actor.clone())
                    .body()?;
            if body.cid() == target.current.cid && explicit_same_state {
                return Err(SocialError::conflict(format!(
                    "ticket at {} is already {wanted_state}",
                    target.address.at_uri(&input.repo)
                )));
            }
            Ok(finish_social_edit(target, body, from))
        }
        EditableCollection::Comment => {
            let rkey = RecordRkey::new(rkey_raw).map_err(SocialError::from)?;
            let address = RecordAddress::new(comment_collection(), rkey)
                .map_err(|err| SocialError::invalid_request(err.to_string()))?;
            let draft = CommentDraft::parse(&input.repo, record_val)?;
            let target = load_authorized_social_target(
                meta,
                &input.repo,
                address,
                actor,
                perm,
                SocialAction::Edit,
                from,
            )
            .await?;

            let stored: StoredCommentFields = serde_ipld_dagcbor::from_slice(&target.current.body)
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

            let body = CommentRecord::from_draft(
                input.repo.clone(),
                draft,
                stored.created_at,
                actor.clone(),
            )
            .body()?;
            Ok(finish_social_edit(target, body, from))
        }
        EditableCollection::LabelDef => {
            let rkey = LabelDefDraft::parse_slug_rkey(Some(rkey_raw))?;
            let address = RecordAddress::new(label_def_collection(), rkey)
                .map_err(|err| SocialError::invalid_request(err.to_string()))?;
            let draft = LabelDefDraft::parse(record_val)?;
            let target = load_authorized_social_target(
                meta,
                &input.repo,
                address,
                actor,
                perm,
                SocialAction::Edit,
                from,
            )
            .await?;

            let created_at = read_created_at(&target.current.body, now)?;
            let body = LabelDefRecord::from_draft(draft, created_at, actor.clone()).body()?;
            Ok(finish_social_edit(target, body, from))
        }
        EditableCollection::IndexerAllow => {
            if hosted.visibility != Visibility::Private {
                return Err(SocialError::invalid_request(
                    "only private repositories have indexer allow lists",
                ));
            }
            let (address, _indexer_did) = IndexerAllowRecord::parse_indexer_rkey(Some(rkey_raw))?;
            let draft = IndexerAllowDraft::parse(record_val)?;
            perm.authorize(INDEXER_ALLOW_COLLECTION, SocialAction::Edit, true)?;
            let uri = address.at_uri(&input.repo);
            let current = meta
                .record(&input.repo, address.collection(), address.rkey())
                .await
                .map_err(SocialError::from)?
                .ok_or_else(|| SocialError::not_found(format!("no record at {uri}")))?;
            verify_swap_cid(uri.as_str(), from, current.cid)?;

            let created_at = read_created_at(&current.body, now)?;
            let body = IndexerAllowRecord::from_draft(draft, created_at, actor.clone()).body()?;
            if body.cid() == current.cid {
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
                None,
                Vec::new(),
            ))
        }
        EditableCollection::IndexerBlocks => {
            if hosted.visibility != Visibility::Private {
                return Err(SocialError::invalid_request(
                    "only private repositories have indexer blocks",
                ));
            }
            if rkey_raw != SELF_RKEY {
                return Err(SocialError::invalid_request(format!(
                    "indexer blocks' record key is `{SELF_RKEY}`, and this knot won't write it as \
                     {rkey_raw}"
                )));
            }
            let draft = IndexerBlocksDraft::parse(record_val)?;
            perm.authorize(INDEXER_BLOCKS_COLLECTION, SocialAction::Edit, true)?;
            let col = indexer_blocks_collection();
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

            let created_at = read_created_at(&current.body, now)?;
            let body = IndexerBlocksRecord::from_draft(draft, created_at, actor.clone()).body()?;
            if body.cid() == current.cid {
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
                None,
                Vec::new(),
            ))
        }
    }
}

// ── 3. deleteRecord
// ───────────────────────────────────────────────────────────

/// Validates and plans a `com.atproto.repo.deleteRecord` mutation.
pub async fn plan_delete_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    standing: SocialStanding,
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
        INDEXER_ALLOW_COLLECTION => {
            return Err(SocialError::invalid_request(
                "block the indexer instead of deleting its entry",
            ));
        }
        INDEXER_BLOCKS_COLLECTION => {
            return Err(SocialError::invalid_request(
                "a private repo always has its indexer blocks, put an empty list to unblock every \
                 indexer",
            ));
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
    let perm = Permission::from_standing(&standing);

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
                version: None,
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
    let target = load_authorized_social_target(
        meta,
        &input.repo,
        address,
        actor,
        perm,
        SocialAction::Erase,
        from,
    )
    .await?;

    let social = Some(SocialRecordMeta {
        author: target
            .entry
            .as_ref()
            .map(|e| e.author.clone())
            .unwrap_or_else(|| actor.clone()),
        parent: target.entry.and_then(|e| e.parent),
        erased: true,
    });

    Ok(PreparedRecordWrite::Write(Box::new(RecordWritePlan {
        write: RecordWrite {
            collection,
            rkey,
            swap: SwapCondition::Matches(from),
            kind: RecordWriteKind::Delete,
            social,
            version: None,
        },
        address: target.address,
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
    standing: SocialStanding,
    now: UnixSeconds,
    meta: &dyn RepoMetaStore,
) -> SocialResult<PreparedRecordWrite> {
    let repo = input.repo;
    let validated: ValidatedSubmitPatch = input.patch.validate()?;
    let hosted = load_repo(meta, &repo).await?;
    let perm = Permission::from_standing(&standing);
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
