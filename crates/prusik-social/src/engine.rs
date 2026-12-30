//! Async Tangled 1.0 social record write planning over [`RepoMetaStore`] and
//! [`ObjectStore`].

use std::collections::BTreeSet;

use bytes::Bytes;
use futures::future::{try_join, try_join_all};
use prusik_ports::{
    HostedRepo, ObjectStore, RecordWrite, RecordWriteKind, RepoMetaStore, SocialIndexEntry,
    SocialRecordMeta, SocialStanding, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, ContributionPolicy, Oid, RecordAddress, RecordBody, RecordCid, RecordCollection,
    RecordRkey, RefName, RepoDid, RepoName, SubjectNumber, Tid, UnixSeconds, Visibility, WireError,
};
use serde::Deserialize;
use serde_json::Value;

use crate::acl::{
    NOT_ASSIGN_AUTHORITY, NOT_PATCH_AUTHORITY, NOT_STATE_AUTHORITY, Opening, SocialAction,
    authorize, collection_noun, moderates, optional_swap_record, reject_swap_commit,
    require_swap_record, verify_swap_cid,
};
use crate::blobs::{ClaimedBlob, verify_blob_admission};
use crate::patch::{
    PatchRecord, PatchSource, SubmitPatchInput, ValidatedSubmitPatch, patch_keep_refs,
};
use crate::records::{
    ArtifactDraft, ArtifactRecord, CollaboratorRecord, CommentDraft, CommentRecord,
    IndexerAllowDraft, IndexerAllowRecord, IndexerBlocksDraft, IndexerBlocksRecord, LabelDefDraft,
    LabelDefRecord, LabelToken, ManifestEffects, ManifestRecord, ManifestUpdateInput,
    ReactionDraft, ReactionRecord, StrongRef, StrongRefIn, TargetBranch, TicketDraft, TicketRecord,
    TicketState, decode_indexer_blocks,
};
use crate::{
    ARTIFACT_COLLECTION, COLLABORATOR_COLLECTION, COMMENT_COLLECTION, GIT_REFS_COLLECTION,
    INDEXER_ALLOW_COLLECTION, INDEXER_BLOCKS_COLLECTION, LABEL_DEF_COLLECTION, MANIFEST_COLLECTION,
    PATCH_COLLECTION, REACTION_COLLECTION, SELF_RKEY, SocialResult, TICKET_COLLECTION,
    artifact_collection, comment_collection, indexer_blocks_collection, label_def_collection,
    manifest_collection, reaction_collection, ticket_collection,
};

const MAX_ANCESTRY_WALK: usize = 100_000;

/// Decoded JSON envelope for
/// `com.atproto.repo.{createRecord,putRecord,deleteRecord}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteRecordInput {
    pub repo: RepoDid,
    pub collection: String,
    #[serde(default)]
    pub rkey: Option<String>,
    #[serde(default)]
    pub record: Option<Value>,
    #[serde(default)]
    pub swap_record: Option<Value>,
    #[serde(default)]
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

// Stored DAG-CBOR inspection helpers

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredCreatedAt {
    created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredTicketFields {
    state: TicketState,
    #[serde(default)]
    assignees: Option<Vec<AccountDid>>,
    created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredCommentFields {
    subject: StrongRefIn,
    #[serde(default)]
    reply_to: Option<StrongRefIn>,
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
#[serde(rename_all = "camelCase")]
struct StoredManifestFields {
    declaration: StoredManifestDeclaration,
    #[serde(default)]
    contribution_policy: Option<ContributionPolicy>,
    #[serde(default)]
    description: Option<String>,
    created_at: String,
}

fn read_created_at(body: &[u8], fallback_now: UnixSeconds) -> String {
    match serde_ipld_dagcbor::from_slice::<StoredCreatedAt>(body) {
        Ok(parsed) => parsed.created_at,
        Err(_) => fallback_now.to_rfc3339_utc(),
    }
}

// Meta store lookup helpers

async fn load_repo(meta: &dyn RepoMetaStore, repo: &RepoDid) -> SocialResult<HostedRepo> {
    meta.get_repo(repo)
        .await?
        .ok_or_else(|| WireError::not_found("No such repository on this knot"))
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
            WireError::invalid_request(msg)
        } else {
            WireError::not_found(msg)
        }
    };
    let entry = meta.get_social_entry(repo, collection, rkey).await?;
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
        .await?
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
        return Err(WireError::invalid_request(format!(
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
        let refs = meta.list_refs(repo).await?;
        if !refs.refs.contains_key(&branch.head_ref()) {
            return Err(WireError::invalid_request(format!(
                "a ticket's targetBranch opens onto a branch in this repository, and {} isn't one \
                 of them",
                branch.as_str()
            )));
        }
    }
    if let Some(tokens) = tangled_labels {
        let col = label_def_collection();
        let checked = try_join_all(tokens.iter().map(|token| {
            let col = &col;
            async move {
                let rkey = RecordRkey::composed(token.key.clone());
                try_join(
                    meta.get_social_entry(repo, col, &rkey),
                    meta.record(repo, col, &rkey),
                )
                .await
            }
        }))
        .await?;

        for (token, (entry, record)) in tokens.iter().zip(checked) {
            if let Some(entry) = entry
                && entry.erased
            {
                return Err(WireError::invalid_request(format!(
                    "tangledLabels cites {}, whose label def was deleted",
                    token.key.as_str()
                )));
            }
            if record.is_none() {
                return Err(WireError::invalid_request(format!(
                    "tangledLabels cites {}, which isn't a label def on this repository",
                    token.key.as_str()
                )));
            }
        }
    }

    Ok(())
}

async fn next_ticket_rkey(meta: &dyn RepoMetaStore, repo: &RepoDid) -> SocialResult<RecordRkey> {
    let max_num = meta
        .max_numeric_social_rkey(repo, &ticket_collection())
        .await?;
    let next = max_num
        .checked_add(1)
        .and_then(SubjectNumber::new)
        .ok_or_else(|| WireError::internal("repository ticket sequence overflow"))?;

    Ok(RecordRkey::new(next.get().to_string())?)
}

fn assignee_set(list: Option<&[AccountDid]>) -> BTreeSet<&str> {
    list.unwrap_or(&[]).iter().map(AccountDid::as_str).collect()
}

fn parse_rkey_address(collection: RecordCollection, rkey: &str) -> SocialResult<RecordAddress> {
    RecordAddress::new(collection, RecordRkey::new(rkey)?)
        .map_err(|err| WireError::invalid_request(err.to_string()))
}

fn parse_self_address(
    collection: RecordCollection,
    rkey_raw: &str,
    possessive: &str,
) -> SocialResult<RecordAddress> {
    if rkey_raw != SELF_RKEY {
        return Err(WireError::invalid_request(format!(
            "{possessive} record key is `{SELF_RKEY}`, and this knot won't write it as {rkey_raw}"
        )));
    }

    RecordAddress::new(collection, RecordRkey::self_key())
        .map_err(|err| WireError::internal(err.to_string()))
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

fn build_delete_plan(
    address: RecordAddress,
    swap: SwapCondition,
    social: Option<SocialRecordMeta>,
) -> PreparedRecordWrite {
    let write = RecordWrite {
        collection: address.collection().clone(),
        rkey: address.rkey().clone(),
        swap,
        kind: RecordWriteKind::Delete,
        social,
        version: None,
    };

    PreparedRecordWrite::Write(Box::new(RecordWritePlan {
        address,
        cid: None,
        write,
        manifest_effects: None,
        keep_refs: Vec::new(),
    }))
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
    standing: &SocialStanding,
    action: SocialAction,
    expected_cid: RecordCid,
) -> SocialResult<AuthorizedSocialTarget> {
    let uri = address.at_uri(repo);
    let (current, entry) =
        load_live_social(meta, repo, address.collection(), address.rkey(), false).await?;
    let is_author = entry.as_ref().is_some_and(|e| e.author == *actor);
    authorize(standing, address.collection().as_str(), action, is_author)?;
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
    let existing_entries = meta.list_social_entries(repo, &col).await?;
    for entry in existing_entries {
        if entry.erased || entry.author != *actor || entry.parent.as_deref() != Some(parent) {
            continue;
        }
        let Some(stored) = meta.record(repo, &col, &entry.rkey).await? else {
            continue;
        };
        if let Ok(decoded) = serde_ipld_dagcbor::from_slice::<StoredReactionFields>(&stored.body)
            && decoded.reaction == reaction
        {
            let address = RecordAddress::new(col, entry.rkey)
                .map_err(|err| WireError::internal(err.to_string()))?;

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
        .await?
    {
        Some(entry) if !entry.erased => Err(WireError::conflict(format!(
            "a label def already stands at {uri}"
        ))),
        Some(_) => Err(WireError::conflict(format!(
            "a label def was erased at {uri}, and an erased def's slug stays retired"
        ))),
        None => {
            if meta
                .record(repo, address.collection(), address.rkey())
                .await?
                .is_some()
            {
                return Err(WireError::conflict(format!(
                    "a label def already stands at {uri}"
                )));
            }

            Ok(())
        }
    }
}

// Shared planner for createRecord and putRecord

enum WriteMode<'a, F> {
    Create { rkey: Option<&'a str>, mint_tid: F },
    Put { rkey: &'a str, from: RecordCid },
}

impl<'a, F> WriteMode<'a, F> {
    const fn rkey(&self) -> Option<&'a str> {
        match self {
            Self::Create { rkey, .. } => *rkey,
            Self::Put { rkey, .. } => Some(rkey),
        }
    }
}

fn validate_write_collection(
    collection: &str,
    is_create: bool,
    rkey: Option<&str>,
) -> SocialResult<()> {
    match (collection, is_create) {
        (MANIFEST_COLLECTION, true) => Err(WireError::invalid_request(
            "the repository manifest already exists at rkey self; edit it with putRecord",
        )),
        (INDEXER_BLOCKS_COLLECTION, true) => Err(WireError::invalid_request(
            "a private repo already has its indexer blocks, edit them with putRecord",
        )),
        (GIT_REFS_COLLECTION, true) => Err(WireError::invalid_request(
            "org.tangled.git.refs is knot-managed and cannot be created directly",
        )),
        (GIT_REFS_COLLECTION, false) => Err(WireError::invalid_request(
            "org.tangled.git.refs is knot-managed and cannot be edited directly",
        )),
        (PATCH_COLLECTION, true) => Err(WireError::invalid_request(
            "submitPatch makes a patch and deleteRecord removes it",
        )),
        (PATCH_COLLECTION, false) => Err(WireError::invalid_request(
            "submitPatch makes a patch and deleteRecord removes it; a patch is immutable, so \
             resubmit a new patch with submitPatch",
        )),
        (REACTION_COLLECTION, false) => Err(WireError::invalid_request(
            "createRecord makes a reaction and deleteRecord removes it; a reaction is never edited",
        )),
        (COLLABORATOR_COLLECTION, false) => Err(WireError::invalid_request(
            "a grant is never edited; delete and recreate",
        )),
        (ARTIFACT_COLLECTION, false) => Err(WireError::invalid_request(
            "an artifact is never edited; delete it and create a new one",
        )),
        (
            TICKET_COLLECTION | COMMENT_COLLECTION | REACTION_COLLECTION | ARTIFACT_COLLECTION,
            true,
        ) if rkey.is_some() => Err(WireError::invalid_request(format!(
            "this knot mints the record key for {collection}; please leave rkey out"
        ))),
        (
            MANIFEST_COLLECTION
            | COLLABORATOR_COLLECTION
            | TICKET_COLLECTION
            | COMMENT_COLLECTION
            | REACTION_COLLECTION
            | LABEL_DEF_COLLECTION
            | ARTIFACT_COLLECTION
            | INDEXER_ALLOW_COLLECTION
            | INDEXER_BLOCKS_COLLECTION,
            _,
        ) => Ok(()),
        (other, _) => Err(WireError::invalid_request(format!(
            "{other} isn't a collection this knot takes contributed records for"
        ))),
    }
}

struct WriteCtx<'a> {
    repo: RepoDid,
    actor: &'a AccountDid,
    standing: SocialStanding,
    now: UnixSeconds,
    meta: &'a dyn RepoMetaStore,
    objects: &'a dyn ObjectStore,
}

impl WriteCtx<'_> {
    fn created_at(&self) -> String {
        self.now.to_rfc3339_utc()
    }

    fn build_social_create(
        &self,
        address: RecordAddress,
        body: RecordBody,
        parent: Option<String>,
    ) -> PreparedRecordWrite {
        build_put_plan(
            address,
            body,
            SwapCondition::MustNotExist,
            Some(SocialRecordMeta {
                author: self.actor.clone(),
                parent,
                erased: false,
            }),
            None,
            Vec::new(),
        )
    }

    async fn verify_blobs(&self, claimed: &[ClaimedBlob]) -> SocialResult<()> {
        verify_blob_admission(&self.repo, claimed, self.objects, self.meta).await
    }

    async fn load_edit_target(
        &self,
        address: RecordAddress,
        from: RecordCid,
    ) -> SocialResult<AuthorizedSocialTarget> {
        load_authorized_social_target(
            self.meta,
            &self.repo,
            address,
            self.actor,
            &self.standing,
            SocialAction::Edit,
            from,
        )
        .await
    }

    async fn plan_direct_put(
        &self,
        address: RecordAddress,
        from: RecordCid,
        build: impl FnOnce(&StoredRecord) -> SocialResult<(RecordBody, Option<ManifestEffects>)>,
    ) -> SocialResult<PreparedRecordWrite> {
        authorize(
            &self.standing,
            address.collection().as_str(),
            SocialAction::Edit,
            true,
        )?;
        let uri = address.at_uri(&self.repo);
        let current = self
            .meta
            .record(&self.repo, address.collection(), address.rkey())
            .await?
            .ok_or_else(|| WireError::not_found(format!("no record at {uri}")))?;
        verify_swap_cid(uri.as_str(), from, current.cid)?;

        let (body, manifest_effects) = build(&current)?;
        let force_write = manifest_effects.as_ref().is_some_and(|e| e.publish);
        if body.cid() == current.cid && !force_write {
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
            manifest_effects,
            Vec::new(),
        ))
    }

    async fn plan_ticket<F>(
        &self,
        record_val: Value,
        mode: WriteMode<'_, F>,
    ) -> SocialResult<PreparedRecordWrite> {
        let edit_address = match mode {
            WriteMode::Create { .. } => None,
            WriteMode::Put { rkey, from } => {
                Some((parse_rkey_address(ticket_collection(), rkey)?, from))
            }
        };
        let draft = TicketDraft::parse(&self.repo, record_val, edit_address.is_none())?;

        let (edit, wanted_state, created_at, explicit_same_state) = match edit_address {
            None => {
                if draft.assignees.is_some() && !moderates(&self.standing) {
                    return Err(WireError::forbidden(NOT_ASSIGN_AUTHORITY));
                }
                let state = draft.state.unwrap_or(TicketState::Open);
                (None, state, self.created_at(), false)
            }
            Some((address, from)) => {
                let edit = self.load_edit_target(address, from).await?;
                let stored: StoredTicketFields = serde_ipld_dagcbor::from_slice(&edit.current.body)
                    .map_err(|err| {
                        WireError::internal(format!("stored ticket failed to decode: {err}"))
                    })?;
                let wanted_state = draft.state.unwrap_or(stored.state);
                let state_changed = draft.state.is_some_and(|sent| sent != stored.state);
                if state_changed
                    && !(edit.is_author && !self.standing.blocked)
                    && !moderates(&self.standing)
                {
                    return Err(WireError::forbidden(NOT_STATE_AUTHORITY));
                }
                if assignee_set(draft.assignees.as_deref())
                    != assignee_set(stored.assignees.as_deref())
                    && !moderates(&self.standing)
                {
                    return Err(WireError::forbidden(NOT_ASSIGN_AUTHORITY));
                }
                let explicit_same_state = draft.state.is_some_and(|sent| sent == stored.state);
                (
                    Some((edit, from)),
                    wanted_state,
                    stored.created_at,
                    explicit_same_state,
                )
            }
        };

        self.verify_blobs(&draft.claimed_blobs()).await?;
        vet_ticket_scope(
            self.meta,
            &self.repo,
            draft.target_branch.as_ref(),
            draft.tangled_labels.as_deref(),
        )
        .await?;

        let body =
            TicketRecord::from_draft(draft, wanted_state, created_at, self.actor.clone()).body()?;

        match edit {
            Some((edit, from)) => {
                if body.cid() == edit.current.cid && explicit_same_state {
                    return Err(WireError::conflict(format!(
                        "ticket at {} is already {wanted_state}",
                        edit.address.at_uri(&self.repo)
                    )));
                }

                Ok(finish_social_edit(edit, body, from))
            }
            None => {
                let rkey = next_ticket_rkey(self.meta, &self.repo).await?;
                let address = RecordAddress::new(ticket_collection(), rkey)
                    .map_err(|err| WireError::internal(err.to_string()))?;

                Ok(self.build_social_create(address, body, None))
            }
        }
    }

    async fn plan_comment<F: FnOnce() -> Tid>(
        &self,
        record_val: Value,
        mode: WriteMode<'_, F>,
    ) -> SocialResult<PreparedRecordWrite> {
        match mode {
            WriteMode::Create { mint_tid, .. } => {
                let draft = CommentDraft::parse(&self.repo, record_val)?;
                self.verify_blobs(&draft.claimed_blobs()).await?;
                verify_strong_ref_live(self.meta, &self.repo, &draft.subject, "subject").await?;
                if let Some(reply) = &draft.reply_to {
                    verify_strong_ref_live(self.meta, &self.repo, reply, "reply").await?;
                }

                let parent = draft.subject.address.mst_key().as_str().to_owned();
                let address =
                    RecordAddress::new(comment_collection(), RecordRkey::minted(mint_tid()))
                        .map_err(|err| WireError::internal(err.to_string()))?;
                let body = CommentRecord::from_draft(
                    self.repo.clone(),
                    draft,
                    self.created_at(),
                    self.actor.clone(),
                )
                .body()?;

                Ok(self.build_social_create(address, body, Some(parent)))
            }
            WriteMode::Put { rkey, from } => {
                let address = parse_rkey_address(comment_collection(), rkey)?;
                let draft = CommentDraft::parse(&self.repo, record_val)?;
                let edit = self.load_edit_target(address, from).await?;

                let stored: StoredCommentFields =
                    serde_ipld_dagcbor::from_slice(&edit.current.body).map_err(|err| {
                        WireError::internal(format!("stored comment failed to decode: {err}"))
                    })?;
                let stored_subject = stored.subject.into_stored()?;
                let stored_reply = stored.reply_to.map(StrongRefIn::into_stored).transpose()?;
                if draft.subject != stored_subject {
                    return Err(WireError::invalid_request(
                        "a comment's subject is set at creation, and this edit names another",
                    ));
                }
                if draft.reply_to != stored_reply {
                    return Err(WireError::invalid_request(
                        "a comment's replyTo is set at creation, and this edit names another",
                    ));
                }
                self.verify_blobs(&draft.claimed_blobs()).await?;

                let body = CommentRecord::from_draft(
                    self.repo.clone(),
                    draft,
                    stored.created_at,
                    self.actor.clone(),
                )
                .body()?;

                Ok(finish_social_edit(edit, body, from))
            }
        }
    }

    async fn plan_label_def<F>(
        &self,
        record_val: Value,
        mode: WriteMode<'_, F>,
    ) -> SocialResult<PreparedRecordWrite> {
        let rkey = LabelDefDraft::parse_slug_rkey(mode.rkey())?;
        let address = RecordAddress::new(label_def_collection(), rkey)
            .map_err(|err| WireError::invalid_request(err.to_string()))?;
        let draft = LabelDefDraft::parse(record_val)?;

        let (edit, created_at) = match mode {
            WriteMode::Create { .. } => {
                ensure_label_def_slot_available(self.meta, &self.repo, &address).await?;
                (None, self.created_at())
            }
            WriteMode::Put { from, .. } => {
                let edit = self.load_edit_target(address.clone(), from).await?;
                let created_at = read_created_at(&edit.current.body, self.now);
                (Some((edit, from)), created_at)
            }
        };

        let body = LabelDefRecord::from_draft(draft, created_at, self.actor.clone()).body()?;
        let plan = match edit {
            Some((edit, from)) => finish_social_edit(edit, body, from),
            None => self.build_social_create(address, body, None),
        };

        Ok(plan)
    }

    async fn plan_indexer_allow<F>(
        &self,
        record_val: Value,
        mode: WriteMode<'_, F>,
    ) -> SocialResult<PreparedRecordWrite> {
        let (address, indexer_did) = IndexerAllowRecord::parse_indexer_rkey(mode.rkey())?;
        let draft = IndexerAllowDraft::parse(record_val)?;

        match mode {
            WriteMode::Create { .. } => {
                if let Some(blocks_rec) = self
                    .meta
                    .record(
                        &self.repo,
                        &indexer_blocks_collection(),
                        &RecordRkey::self_key(),
                    )
                    .await?
                {
                    let blocked = decode_indexer_blocks(&blocks_rec.body)?;
                    if blocked.contains(&indexer_did) {
                        return Err(WireError::forbidden(format!(
                            "{indexer_did} is blocked on this repository"
                        )));
                    }
                }
                if self
                    .meta
                    .record(&self.repo, address.collection(), address.rkey())
                    .await?
                    .is_some()
                {
                    return Err(WireError::conflict(format!(
                        "an indexer allow entry already exists at {}",
                        address.at_uri(&self.repo)
                    )));
                }
                let body =
                    IndexerAllowRecord::from_draft(draft, self.created_at(), self.actor.clone())
                        .body()?;

                Ok(build_put_plan(
                    address,
                    body,
                    SwapCondition::MustNotExist,
                    None,
                    None,
                    Vec::new(),
                ))
            }
            WriteMode::Put { from, .. } => {
                self.plan_direct_put(address, from, |current| {
                    let created_at = read_created_at(&current.body, self.now);
                    let body =
                        IndexerAllowRecord::from_draft(draft, created_at, self.actor.clone())
                            .body()?;

                    Ok((body, None))
                })
                .await
            }
        }
    }

    async fn plan_reaction_create(
        &self,
        record_val: Value,
        mint_tid: impl FnOnce() -> Tid,
    ) -> SocialResult<PreparedRecordWrite> {
        let draft = ReactionDraft::parse(&self.repo, record_val)?;
        verify_strong_ref_live(self.meta, &self.repo, &draft.subject, "subject").await?;
        let parent = draft.subject.address.mst_key().as_str().to_owned();

        // Idempotency: same actor + same emoji on the same subject returns
        // existing record.
        if let Some((address, cid)) = find_existing_reaction(
            self.meta,
            &self.repo,
            self.actor,
            &parent,
            draft.reaction.as_str(),
        )
        .await?
        {
            return Ok(PreparedRecordWrite::NoOpExisting { address, cid });
        }

        let address = RecordAddress::new(reaction_collection(), RecordRkey::minted(mint_tid()))
            .map_err(|err| WireError::internal(err.to_string()))?;
        let body = ReactionRecord::from_draft(
            self.repo.clone(),
            draft,
            self.created_at(),
            self.actor.clone(),
        )
        .body()?;

        Ok(self.build_social_create(address, body, Some(parent)))
    }

    async fn plan_manifest_put(
        &self,
        visibility: Visibility,
        rkey_raw: &str,
        record_val: Value,
        from: RecordCid,
    ) -> SocialResult<PreparedRecordWrite> {
        let address = parse_self_address(manifest_collection(), rkey_raw, "the manifest's")?;
        let draft = ManifestUpdateInput::parse(record_val)?;

        self.plan_direct_put(address, from, |current| {
            let stored: StoredManifestFields = serde_ipld_dagcbor::from_slice(&current.body)
                .map_err(|err| {
                    WireError::internal(format!("stored manifest failed to decode: {err}"))
                })?;
            let effects = draft.validate_against(
                &stored.declaration.owner,
                &stored.declaration.name,
                visibility,
                stored.contribution_policy,
                stored.description.as_deref(),
            )?;
            let body = ManifestRecord::with_created_at(
                stored.declaration.owner,
                stored.declaration.name,
                draft.meta,
                stored.created_at,
                self.actor.clone(),
            )?
            .body()?;

            Ok((body, Some(effects)))
        })
        .await
    }
}

async fn plan_write_record<F: FnOnce() -> Tid>(
    input: WriteRecordInput,
    actor: &AccountDid,
    standing: SocialStanding,
    now: UnixSeconds,
    mint_tid: Option<F>,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    let WriteRecordInput {
        repo,
        collection,
        rkey,
        record,
        swap_record,
        swap_commit,
    } = input;

    reject_swap_commit(swap_commit.as_ref())?;
    validate_write_collection(&collection, mint_tid.is_some(), rkey.as_deref())?;

    let mode = match mint_tid {
        Some(mint_tid) => WriteMode::Create {
            rkey: rkey.as_deref(),
            mint_tid,
        },
        None => {
            let rkey = rkey
                .as_deref()
                .ok_or_else(|| WireError::invalid_request("missing rkey"))?;
            let from = require_swap_record(swap_record.as_ref())?;
            WriteMode::Put { rkey, from }
        }
    };
    let record_val = record.ok_or_else(|| WireError::invalid_request("missing record"))?;
    let hosted = load_repo(meta, &repo).await?;

    if hosted.visibility != Visibility::Private {
        match collection.as_str() {
            INDEXER_ALLOW_COLLECTION => {
                return Err(WireError::invalid_request(
                    "only private repositories have indexer allow lists",
                ));
            }
            INDEXER_BLOCKS_COLLECTION => {
                return Err(WireError::invalid_request(
                    "only private repositories have indexer blocks",
                ));
            }
            _ => {}
        }
    }

    if matches!(mode, WriteMode::Create { .. }) {
        authorize(&standing, &collection, SocialAction::Open, true)?;
    }

    let ctx = WriteCtx {
        repo,
        actor,
        standing,
        now,
        meta,
        objects,
    };

    match (collection.as_str(), mode) {
        (TICKET_COLLECTION, mode) => ctx.plan_ticket(record_val, mode).await,
        (COMMENT_COLLECTION, mode) => ctx.plan_comment(record_val, mode).await,
        (LABEL_DEF_COLLECTION, mode) => ctx.plan_label_def(record_val, mode).await,
        (INDEXER_ALLOW_COLLECTION, mode) => ctx.plan_indexer_allow(record_val, mode).await,
        (COLLABORATOR_COLLECTION, WriteMode::Create { rkey, .. }) => {
            let (address, _subject, body) =
                CollaboratorRecord::validate_create(&hosted.owner, rkey, record_val, now)?;

            Ok(build_put_plan(
                address,
                body,
                SwapCondition::Any,
                None,
                None,
                Vec::new(),
            ))
        }
        (REACTION_COLLECTION, WriteMode::Create { mint_tid, .. }) => {
            ctx.plan_reaction_create(record_val, mint_tid).await
        }
        (ARTIFACT_COLLECTION, WriteMode::Create { mint_tid, .. }) => {
            let draft = ArtifactDraft::parse(record_val)?;
            ctx.verify_blobs(std::slice::from_ref(&draft.artifact))
                .await?;
            let address = RecordAddress::new(artifact_collection(), RecordRkey::minted(mint_tid()))
                .map_err(|err| WireError::internal(err.to_string()))?;
            let body = ArtifactRecord::from_draft(draft, ctx.created_at(), actor.clone()).body()?;

            Ok(ctx.build_social_create(address, body, None))
        }
        (MANIFEST_COLLECTION, WriteMode::Put { rkey, from }) => {
            ctx.plan_manifest_put(hosted.visibility, rkey, record_val, from)
                .await
        }
        (INDEXER_BLOCKS_COLLECTION, WriteMode::Put { rkey, from }) => {
            let address = parse_self_address(indexer_blocks_collection(), rkey, "indexer blocks'")?;
            let draft = IndexerBlocksDraft::parse(record_val)?;

            ctx.plan_direct_put(address, from, |current| {
                let created_at = read_created_at(&current.body, now);
                let body =
                    IndexerBlocksRecord::from_draft(draft, created_at, actor.clone()).body()?;

                Ok((body, None))
            })
            .await
        }
        (other, _) => Err(WireError::invalid_request(format!(
            "{other} isn't a collection this knot takes contributed records for"
        ))),
    }
}

// createRecord / putRecord entrypoints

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
    plan_write_record(input, actor, standing, now, Some(mint_tid), meta, objects).await
}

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
    plan_write_record(
        input,
        actor,
        standing,
        now,
        None::<fn() -> Tid>,
        meta,
        objects,
    )
    .await
}

// deleteRecord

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
            return Err(WireError::invalid_request(format!(
                "{collection_str} cannot be deleted"
            )));
        }
        INDEXER_ALLOW_COLLECTION => {
            return Err(WireError::invalid_request(
                "block the indexer instead of deleting its entry",
            ));
        }
        INDEXER_BLOCKS_COLLECTION => {
            return Err(WireError::invalid_request(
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
            return Err(WireError::invalid_request(format!(
                "{other} isn't a collection this knot takes contributed records for"
            )));
        }
    }

    let _hosted = load_repo(meta, &input.repo).await?;

    if collection_str == COLLABORATOR_COLLECTION {
        authorize(
            &standing,
            COLLABORATOR_COLLECTION,
            SocialAction::Erase,
            true,
        )?;
        let (address, _subject) = CollaboratorRecord::parse_subject_rkey(input.rkey.as_deref())?;
        let swap = match optional_swap_record(input.swap_record.as_ref())? {
            Some(expected) => {
                if let Some(current) = meta
                    .record(&input.repo, address.collection(), address.rkey())
                    .await?
                {
                    verify_swap_cid(address.at_uri(&input.repo).as_str(), expected, current.cid)?;
                }
                SwapCondition::Matches(expected)
            }
            None => SwapCondition::Any,
        };

        return Ok(build_delete_plan(address, swap, None));
    }

    let rkey_raw = input
        .rkey
        .as_deref()
        .ok_or_else(|| WireError::invalid_request("missing rkey"))?;
    let from = require_swap_record(input.swap_record.as_ref())?;
    let address = parse_rkey_address(RecordCollection::new(collection_str)?, rkey_raw)?;
    let target = load_authorized_social_target(
        meta,
        &input.repo,
        address,
        actor,
        &standing,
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

    Ok(build_delete_plan(
        target.address,
        SwapCondition::Matches(from),
        social,
    ))
}

// submitPatch & commit-graph ancestry

/// Checks whether `ancestor` is reachable from `descendant` by walking
/// commit-graph parent edges indexed in
/// [`RepoMetaStore::prefetch_commit_graph`].
pub async fn is_ancestor_in_meta(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    ancestor: Oid,
    descendant: Oid,
    max_commits: usize,
) -> SocialResult<bool> {
    let limit = if ancestor == descendant {
        1
    } else {
        max_commits
    };
    if limit == 0 {
        return Ok(false);
    }
    let rows = meta
        .prefetch_commit_graph(repo, &[descendant], &[ancestor], limit)
        .await?;

    Ok(rows
        .iter()
        .any(|row| row.oid == ancestor || row.parents.contains(&ancestor)))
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
    authorize(&standing, PATCH_COLLECTION, SocialAction::Open, true)?;

    if validated.base.format() != hosted.object_format {
        return Err(WireError::invalid_request(format!(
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
        return Err(WireError::invalid_request(format!(
            "a patch's ticket must be a top-level ticket, and at://{}/{}/{} isn't",
            repo.as_str(),
            TICKET_COLLECTION,
            validated.ticket.as_str()
        )));
    }
    let is_ticket_author = ticket_entry.as_ref().is_some_and(|e| e.author == *actor);
    if !Opening::Contribution.admits_edit(&standing, is_ticket_author) {
        return Err(WireError::forbidden(NOT_PATCH_AUTHORITY));
    }

    if meta.get_commit(&repo, validated.base).await?.is_none() {
        return Err(WireError::invalid_request(format!(
            "the patch's base {} isn't a commit in this repository",
            validated.base
        )));
    }
    if meta.get_commit(&repo, validated.head).await?.is_none() {
        return Err(WireError::invalid_request(format!(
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
        return Err(WireError::invalid_request(format!(
            "a patch is the range {}..{}, and its base isn't an ancestor of its head",
            validated.base, validated.head
        )));
    }

    if validated.source_repo == repo
        && let Some(branch) = &validated.source_branch
    {
        let refs = meta.list_refs(&repo).await?;
        let Some(&tip) = refs.refs.get(&branch.head_ref()) else {
            return Err(WireError::invalid_request(format!(
                "the patch's source branch {} isn't a branch of this repository",
                branch.as_str()
            )));
        };
        if !is_ancestor_in_meta(meta, &repo, validated.head, tip, MAX_ANCESTRY_WALK).await? {
            return Err(WireError::invalid_request(format!(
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
    );
    let (address, body, cid) = record.encode_addressed()?;

    match meta
        .get_social_entry(&repo, address.collection(), address.rkey())
        .await?
    {
        Some(entry) if !entry.erased => {
            return Ok(PreparedRecordWrite::NoOpExisting { address, cid });
        }
        Some(_) => {
            return Err(WireError::conflict(format!(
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
