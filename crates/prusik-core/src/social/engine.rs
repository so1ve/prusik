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

use super::acl::{
    NOT_ASSIGN_AUTHORITY, SocialAction, authorize, authorize_collection, collection_noun,
    moderates, optional_swap_record, reject_swap_commit, require_swap_record, verify_swap_cid,
};
use super::blobs::{ClaimedBlob, verify_blob_admission};
use super::records::{
    ArtifactDraft, ArtifactRecord, CollaboratorRecord, CommentDraft, CommentRecord,
    IndexerAllowDraft, IndexerAllowRecord, IndexerBlocksDraft, IndexerBlocksRecord, LabelDefDraft,
    LabelDefRecord, LabelToken, ManifestEffects, ManifestRecord, ManifestUpdateInput,
    ReactionDraft, ReactionRecord, StrongRef, StrongRefIn, TargetBranch, TicketDraft, TicketRecord,
    TicketState, decode_indexer_blocks,
};
use super::{
    SELF_RKEY, SocialCollection, SocialResult, artifact_collection, comment_collection,
    indexer_blocks_collection, label_def_collection, manifest_collection, reaction_collection,
    ticket_collection,
};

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

/// Authenticated actor and their resolved repository standing for a social
/// record write operation.
#[derive(Debug, Clone, Copy)]
pub struct SocialActor<'a> {
    pub did: &'a AccountDid,
    pub standing: SocialStanding,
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

impl RecordWritePlan {
    fn new(
        address: RecordAddress,
        cid: Option<RecordCid>,
        swap: SwapCondition,
        kind: RecordWriteKind,
    ) -> Self {
        let write = RecordWrite {
            collection: address.collection().clone(),
            rkey: address.rkey().clone(),
            swap,
            kind,
            social: None,
            version: None,
        };

        Self {
            address,
            cid,
            write,
            manifest_effects: None,
            keep_refs: Vec::new(),
        }
    }

    pub(crate) fn put(address: RecordAddress, body: RecordBody, swap: SwapCondition) -> Self {
        let cid = body.cid();
        Self::new(
            address,
            Some(cid),
            swap,
            RecordWriteKind::Put {
                cid,
                body: Bytes::from(body.into_bytes()),
            },
        )
    }

    pub(crate) fn delete(address: RecordAddress, swap: SwapCondition) -> Self {
        Self::new(address, None, swap, RecordWriteKind::Delete)
    }

    pub(crate) fn with_social(mut self, social: Option<SocialRecordMeta>) -> Self {
        self.write.social = social;
        self
    }

    pub(crate) fn with_manifest_effects(mut self, effects: Option<ManifestEffects>) -> Self {
        self.manifest_effects = effects;
        self
    }

    pub(crate) fn with_keep_refs(mut self, keep_refs: Vec<(RefName, Oid)>) -> Self {
        self.keep_refs = keep_refs;
        self
    }

    pub(crate) fn into_prepared(self) -> PreparedRecordWrite {
        PreparedRecordWrite::Write(Box::new(self))
    }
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

pub(super) async fn load_live_social(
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

struct AuthorizedSocialTarget {
    address: RecordAddress,
    current: StoredRecord,
    entry: Option<SocialIndexEntry>,
}

async fn load_authorized_social_target(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    address: RecordAddress,
    actor: SocialActor<'_>,
    action: SocialAction,
    expected_cid: RecordCid,
) -> SocialResult<AuthorizedSocialTarget> {
    let uri = address.at_uri(repo);
    let (current, entry) =
        load_live_social(meta, repo, address.collection(), address.rkey(), false).await?;
    let is_author = entry.as_ref().is_some_and(|e| e.author == *actor.did);
    authorize(
        &actor.standing,
        address.collection().as_str(),
        action,
        is_author,
    )?;
    verify_swap_cid(uri.as_str(), expected_cid, current.cid)?;

    Ok(AuthorizedSocialTarget {
        address,
        current,
        entry,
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

    RecordWritePlan::put(target.address, body, SwapCondition::Matches { cid: from })
        .with_social(social)
        .into_prepared()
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

// Collection write planners

#[derive(Clone, Copy)]
enum WriteTarget<'a> {
    Create { rkey: Option<&'a str> },
    Put { rkey: &'a str, from: RecordCid },
}

impl<'a> WriteTarget<'a> {
    const fn rkey(self) -> Option<&'a str> {
        match self {
            Self::Create { rkey } => rkey,
            Self::Put { rkey, .. } => Some(rkey),
        }
    }
}

struct WriteCtx<'a> {
    repo: &'a RepoDid,
    actor: &'a AccountDid,
    standing: SocialStanding,
    now: UnixSeconds,
    meta: &'a dyn RepoMetaStore,
    objects: &'a dyn ObjectStore,
}

impl<'a> WriteCtx<'a> {
    fn new(
        hosted: &'a HostedRepo,
        actor: SocialActor<'a>,
        now: UnixSeconds,
        meta: &'a dyn RepoMetaStore,
        objects: &'a dyn ObjectStore,
    ) -> Self {
        Self {
            repo: &hosted.did,
            actor: actor.did,
            standing: actor.standing,
            now,
            meta,
            objects,
        }
    }

    fn created_at(&self) -> String {
        self.now.to_rfc3339_utc()
    }

    fn build_social_create(
        &self,
        address: RecordAddress,
        body: RecordBody,
        parent: Option<String>,
    ) -> PreparedRecordWrite {
        RecordWritePlan::put(address, body, SwapCondition::MustNotExist)
            .with_social(Some(SocialRecordMeta {
                author: self.actor.clone(),
                parent,
                erased: false,
            }))
            .into_prepared()
    }

    async fn verify_blobs(&self, claimed: &[ClaimedBlob]) -> SocialResult<()> {
        verify_blob_admission(self.repo, claimed, self.objects, self.meta).await
    }

    async fn load_edit_target(
        &self,
        address: RecordAddress,
        from: RecordCid,
    ) -> SocialResult<AuthorizedSocialTarget> {
        load_authorized_social_target(
            self.meta,
            self.repo,
            address,
            SocialActor {
                did: self.actor,
                standing: self.standing,
            },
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
        let uri = address.at_uri(self.repo);
        let current = self
            .meta
            .record(self.repo, address.collection(), address.rkey())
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

        Ok(
            RecordWritePlan::put(address, body, SwapCondition::Matches { cid: from })
                .with_manifest_effects(manifest_effects)
                .into_prepared(),
        )
    }

    async fn plan_ticket(
        &self,
        record_val: Value,
        target: WriteTarget<'_>,
    ) -> SocialResult<PreparedRecordWrite> {
        let edit_address = match target {
            WriteTarget::Create { .. } => None,
            WriteTarget::Put { rkey, from } => {
                Some((parse_rkey_address(ticket_collection(), rkey)?, from))
            }
        };
        let draft = TicketDraft::parse(self.repo, record_val, edit_address.is_none())?;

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
            self.repo,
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
                        edit.address.at_uri(self.repo)
                    )));
                }

                Ok(finish_social_edit(edit, body, from))
            }
            None => {
                let rkey = next_ticket_rkey(self.meta, self.repo).await?;
                let address = RecordAddress::new(ticket_collection(), rkey)
                    .map_err(|err| WireError::internal(err.to_string()))?;

                Ok(self.build_social_create(address, body, None))
            }
        }
    }

    async fn plan_comment_create(
        &self,
        record_val: Value,
        mint_tid: impl FnOnce() -> Tid,
    ) -> SocialResult<PreparedRecordWrite> {
        let draft = CommentDraft::parse(self.repo, record_val)?;
        self.verify_blobs(&draft.claimed_blobs()).await?;
        verify_strong_ref_live(self.meta, self.repo, &draft.subject, "subject").await?;
        if let Some(reply) = &draft.reply_to {
            verify_strong_ref_live(self.meta, self.repo, reply, "reply").await?;
        }

        let parent = draft.subject.address.mst_key().as_str().to_owned();
        let address = RecordAddress::new(comment_collection(), RecordRkey::minted(mint_tid()))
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

    async fn plan_comment_put(
        &self,
        rkey: &str,
        record_val: Value,
        from: RecordCid,
    ) -> SocialResult<PreparedRecordWrite> {
        let address = parse_rkey_address(comment_collection(), rkey)?;
        let draft = CommentDraft::parse(self.repo, record_val)?;
        let edit = self.load_edit_target(address, from).await?;

        let stored: StoredCommentFields = serde_ipld_dagcbor::from_slice(&edit.current.body)
            .map_err(|err| {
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

    async fn plan_label_def(
        &self,
        record_val: Value,
        target: WriteTarget<'_>,
    ) -> SocialResult<PreparedRecordWrite> {
        let rkey = LabelDefDraft::parse_slug_rkey(target.rkey())?;
        let address = RecordAddress::new(label_def_collection(), rkey)
            .map_err(|err| WireError::invalid_request(err.to_string()))?;
        let draft = LabelDefDraft::parse(record_val)?;

        let (edit, created_at) = match target {
            WriteTarget::Create { .. } => {
                ensure_label_def_slot_available(self.meta, self.repo, &address).await?;
                (None, self.created_at())
            }
            WriteTarget::Put { from, .. } => {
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

    async fn plan_indexer_allow(
        &self,
        record_val: Value,
        target: WriteTarget<'_>,
    ) -> SocialResult<PreparedRecordWrite> {
        let (address, indexer_did) = IndexerAllowRecord::parse_indexer_rkey(target.rkey())?;
        let draft = IndexerAllowDraft::parse(record_val)?;

        match target {
            WriteTarget::Create { .. } => {
                if let Some(blocks_rec) = self
                    .meta
                    .record(
                        self.repo,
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
                    .record(self.repo, address.collection(), address.rkey())
                    .await?
                    .is_some()
                {
                    return Err(WireError::conflict(format!(
                        "an indexer allow entry already exists at {}",
                        address.at_uri(self.repo)
                    )));
                }
                let body =
                    IndexerAllowRecord::from_draft(draft, self.created_at(), self.actor.clone())
                        .body()?;

                Ok(
                    RecordWritePlan::put(address, body, SwapCondition::MustNotExist)
                        .into_prepared(),
                )
            }
            WriteTarget::Put { from, .. } => {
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

    fn plan_collaborator_create(
        &self,
        repo_owner: &AccountDid,
        rkey: Option<&str>,
        record_val: Value,
    ) -> SocialResult<PreparedRecordWrite> {
        let (address, _subject, body) =
            CollaboratorRecord::validate_create(repo_owner, rkey, record_val, self.now)?;

        Ok(RecordWritePlan::put(address, body, SwapCondition::Any).into_prepared())
    }

    async fn plan_reaction_create(
        &self,
        record_val: Value,
        mint_tid: impl FnOnce() -> Tid,
    ) -> SocialResult<PreparedRecordWrite> {
        let draft = ReactionDraft::parse(self.repo, record_val)?;
        verify_strong_ref_live(self.meta, self.repo, &draft.subject, "subject").await?;
        let parent = draft.subject.address.mst_key().as_str().to_owned();

        // Idempotency: same actor + same emoji on the same subject returns
        // existing record.
        if let Some((address, cid)) = find_existing_reaction(
            self.meta,
            self.repo,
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

    async fn plan_artifact_create(
        &self,
        record_val: Value,
        mint_tid: impl FnOnce() -> Tid,
    ) -> SocialResult<PreparedRecordWrite> {
        let draft = ArtifactDraft::parse(record_val)?;
        self.verify_blobs(std::slice::from_ref(&draft.artifact))
            .await?;
        let address = RecordAddress::new(artifact_collection(), RecordRkey::minted(mint_tid()))
            .map_err(|err| WireError::internal(err.to_string()))?;
        let body =
            ArtifactRecord::from_draft(draft, self.created_at(), self.actor.clone()).body()?;

        Ok(self.build_social_create(address, body, None))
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

    async fn plan_indexer_blocks_put(
        &self,
        rkey_raw: &str,
        record_val: Value,
        from: RecordCid,
    ) -> SocialResult<PreparedRecordWrite> {
        let address = parse_self_address(indexer_blocks_collection(), rkey_raw, "indexer blocks'")?;
        let draft = IndexerBlocksDraft::parse(record_val)?;

        self.plan_direct_put(address, from, |current| {
            let created_at = read_created_at(&current.body, self.now);
            let body =
                IndexerBlocksRecord::from_draft(draft, created_at, self.actor.clone()).body()?;

            Ok((body, None))
        })
        .await
    }
}

fn parse_write_collection(
    input: &WriteRecordInput,
    is_create: bool,
) -> SocialResult<SocialCollection> {
    reject_swap_commit(input.swap_commit.as_ref())?;
    let collection = SocialCollection::parse_or_err(&input.collection)?;
    collection.validate_write(is_create, input.rkey.as_deref())?;

    Ok(collection)
}

// createRecord / putRecord / deleteRecord entrypoints

/// Validates and plans a `com.atproto.repo.createRecord` mutation for Tangled
/// 1.0 collections.
pub async fn plan_create_record(
    hosted: &HostedRepo,
    input: WriteRecordInput,
    actor: SocialActor<'_>,
    now: UnixSeconds,
    mint_tid: impl FnOnce() -> Tid,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    let collection = parse_write_collection(&input, true)?;
    let record_val = input
        .record
        .ok_or_else(|| WireError::invalid_request("missing record"))?;
    collection.validate_visibility(hosted.visibility)?;
    authorize_collection(&actor.standing, collection, SocialAction::Open, true)?;

    let ctx = WriteCtx::new(hosted, actor, now, meta, objects);
    let target = WriteTarget::Create {
        rkey: input.rkey.as_deref(),
    };

    match collection {
        SocialCollection::Ticket => ctx.plan_ticket(record_val, target).await,
        SocialCollection::Comment => ctx.plan_comment_create(record_val, mint_tid).await,
        SocialCollection::LabelDef => ctx.plan_label_def(record_val, target).await,
        SocialCollection::IndexerAllow => ctx.plan_indexer_allow(record_val, target).await,
        SocialCollection::Collaborator => {
            ctx.plan_collaborator_create(&hosted.owner, input.rkey.as_deref(), record_val)
        }
        SocialCollection::Reaction => ctx.plan_reaction_create(record_val, mint_tid).await,
        SocialCollection::Artifact => ctx.plan_artifact_create(record_val, mint_tid).await,
        SocialCollection::Manifest
        | SocialCollection::IndexerBlocks
        | SocialCollection::GitRefs
        | SocialCollection::Patch => {
            unreachable!("validate_write rejected unsupported create collection")
        }
    }
}

/// Validates and plans a `com.atproto.repo.putRecord` mutation with strict
/// `swapRecord` CAS.
pub async fn plan_put_record(
    hosted: &HostedRepo,
    input: WriteRecordInput,
    actor: SocialActor<'_>,
    now: UnixSeconds,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    let collection = parse_write_collection(&input, false)?;
    let rkey = input
        .rkey
        .as_deref()
        .ok_or_else(|| WireError::invalid_request("missing rkey"))?;
    let from = require_swap_record(input.swap_record.as_ref())?;
    let record_val = input
        .record
        .ok_or_else(|| WireError::invalid_request("missing record"))?;
    collection.validate_visibility(hosted.visibility)?;

    let ctx = WriteCtx::new(hosted, actor, now, meta, objects);
    let target = WriteTarget::Put { rkey, from };

    match collection {
        SocialCollection::Ticket => ctx.plan_ticket(record_val, target).await,
        SocialCollection::Comment => ctx.plan_comment_put(rkey, record_val, from).await,
        SocialCollection::LabelDef => ctx.plan_label_def(record_val, target).await,
        SocialCollection::IndexerAllow => ctx.plan_indexer_allow(record_val, target).await,
        SocialCollection::Manifest => {
            ctx.plan_manifest_put(hosted.visibility, rkey, record_val, from)
                .await
        }
        SocialCollection::IndexerBlocks => {
            ctx.plan_indexer_blocks_put(rkey, record_val, from).await
        }
        SocialCollection::Collaborator
        | SocialCollection::Reaction
        | SocialCollection::Artifact
        | SocialCollection::GitRefs
        | SocialCollection::Patch => {
            unreachable!("validate_write rejected unsupported put collection")
        }
    }
}

/// Validates and plans a `com.atproto.repo.deleteRecord` mutation.
pub async fn plan_delete_record(
    hosted: &HostedRepo,
    input: WriteRecordInput,
    actor: SocialActor<'_>,
    meta: &dyn RepoMetaStore,
) -> SocialResult<PreparedRecordWrite> {
    reject_swap_commit(input.swap_commit.as_ref())?;

    let collection = SocialCollection::parse_or_err(&input.collection)?;
    collection.validate_delete()?;

    let repo = &hosted.did;

    if collection == SocialCollection::Collaborator {
        authorize_collection(
            &actor.standing,
            SocialCollection::Collaborator,
            SocialAction::Erase,
            true,
        )?;
        let (address, _subject) = CollaboratorRecord::parse_subject_rkey(input.rkey.as_deref())?;
        let swap = match optional_swap_record(input.swap_record.as_ref())? {
            Some(expected) => {
                if let Some(current) = meta
                    .record(repo, address.collection(), address.rkey())
                    .await?
                {
                    verify_swap_cid(address.at_uri(repo).as_str(), expected, current.cid)?;
                }
                SwapCondition::Matches { cid: expected }
            }
            None => SwapCondition::Any,
        };

        return Ok(RecordWritePlan::delete(address, swap).into_prepared());
    }

    let rkey_raw = input
        .rkey
        .as_deref()
        .ok_or_else(|| WireError::invalid_request("missing rkey"))?;
    let from = require_swap_record(input.swap_record.as_ref())?;
    let address = parse_rkey_address(collection.to_collection(), rkey_raw)?;
    let target =
        load_authorized_social_target(meta, repo, address, actor, SocialAction::Erase, from)
            .await?;

    let social = Some(SocialRecordMeta {
        author: target
            .entry
            .as_ref()
            .map(|e| e.author.clone())
            .unwrap_or_else(|| actor.did.clone()),
        parent: target.entry.and_then(|e| e.parent),
        erased: true,
    });

    Ok(
        RecordWritePlan::delete(target.address, SwapCondition::Matches { cid: from })
            .with_social(social)
            .into_prepared(),
    )
}
