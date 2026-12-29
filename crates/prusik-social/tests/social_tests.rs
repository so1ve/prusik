use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::executor::block_on;
use http::StatusCode;
use prusik_ports::{
    BlobListPage, BoxFuture, CommitGraphPage, CommitGraphQuery, CommitRow, GitMetaReader,
    HostedRepo, ListRecordsQuery, ObjectStore, OutboxEntry, PackLocation, PackMeta, PortError,
    PrivateOpsPage, PushCommitResult, PushCommitTx, RecordCommitResult, RecordCommitTx,
    RefSnapshot, RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding,
    StoredBlobMeta, StoredRecord,
};
use prusik_social::acl::{reject_swap_commit, require_swap_record, verify_swap_cid};
use prusik_social::{
    ARTIFACT_COLLECTION, COLLABORATOR_COLLECTION, COMMENT_COLLECTION, GIT_REFS_COLLECTION,
    IMAGE_EMBED_TYPE, LABEL_DEF_COLLECTION, MANIFEST_COLLECTION, MarkupEmbed, Opening,
    PATCH_COLLECTION, PatchRecord, PatchSource, Permission, PreparedRecordWrite,
    REACTION_COLLECTION, ReactionKind, ReactionRecord, RefsRecord, SELF_RKEY, SocialAction,
    SocialResult, StrongRef, SubmitPatchInput, TICKET_COLLECTION, TicketRecord, TicketState,
    VIDEO_EMBED_TYPE, WriteRecordInput, blob_object_key, comment_collection, decode_refs_bytes,
    detect_mime, encode_ref_component, encode_refs_bytes, is_html_mime, keep_ref,
    label_def_collection, manifest_collection, patch_collection, patch_keep_refs,
    reaction_collection, sniff_mime, ticket_collection, validate_upload_blob,
    verify_blob_admission,
};
use prusik_testutil::MemObjectStore;
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, LabelKey, ObjectFormat, Oid,
    RecordAddress, RecordBody, RecordCid, RecordCollection, RecordRkey, RefName, RepoDid, RepoName,
    RepoRkey, RepoRole, Tid, TidGenerator, UnixSeconds, Visibility, WireErrorDetail, dag_cbor_cid,
    decode_hex,
};
use serde_json::{Value, json};

// ── In-memory test doubles for ObjectStore and RepoMetaStore
// ──────────────────

async fn plan_create_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    now: UnixSeconds,
    mint_tid: impl FnOnce() -> Tid,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    let standing = meta.social_standing(&input.repo, actor).await?;
    prusik_social::plan_create_record(input, actor, standing, now, mint_tid, meta, objects).await
}

async fn plan_put_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    now: UnixSeconds,
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
) -> SocialResult<PreparedRecordWrite> {
    let standing = meta.social_standing(&input.repo, actor).await?;
    prusik_social::plan_put_record(input, actor, standing, now, meta, objects).await
}

async fn plan_delete_record(
    input: WriteRecordInput,
    actor: &AccountDid,
    meta: &dyn RepoMetaStore,
) -> SocialResult<PreparedRecordWrite> {
    let standing = meta.social_standing(&input.repo, actor).await?;
    prusik_social::plan_delete_record(input, actor, standing, meta).await
}

async fn plan_submit_patch(
    input: SubmitPatchInput,
    actor: &AccountDid,
    now: UnixSeconds,
    meta: &dyn RepoMetaStore,
) -> SocialResult<PreparedRecordWrite> {
    let standing = meta.social_standing(&input.repo, actor).await?;
    prusik_social::plan_submit_patch(input, actor, standing, now, meta).await
}

type MemObjects = MemObjectStore;

#[derive(Default)]
struct MemMetaState {
    repos: HashMap<RepoDid, HostedRepo>,
    refs: HashMap<RepoDid, RefSnapshot>,
    commits: HashMap<(RepoDid, Oid), CommitRow>,
    records: HashMap<(RepoDid, RecordCollection, RecordRkey), StoredRecord>,
    social: HashMap<(RepoDid, RecordCollection, RecordRkey), SocialIndexEntry>,
    standings: HashMap<(RepoDid, AccountDid), SocialStanding>,
    blobs: HashMap<(RepoDid, BlobCid), StoredBlobMeta>,
}

#[derive(Default)]
struct MemMeta {
    state: Mutex<MemMetaState>,
}

impl MemMeta {
    fn add_repo(&self, repo: HostedRepo) {
        let did = repo.did.clone();
        let owner = repo.owner.clone();
        let policy = repo.contribution_policy;
        let default_branch = repo.default_branch.clone();
        let mut s = self.state.lock().unwrap();
        s.repos.insert(did.clone(), repo);
        s.refs.insert(
            did.clone(),
            RefSnapshot {
                default_branch,
                refs: BTreeMap::new(),
            },
        );
        s.standings.insert(
            (did, owner),
            SocialStanding {
                role: RepoRole::Owner,
                blocked: false,
                contribution_policy: policy,
            },
        );
    }

    fn set_standing(&self, repo: &RepoDid, actor: &AccountDid, standing: SocialStanding) {
        self.state
            .lock()
            .unwrap()
            .standings
            .insert((repo.clone(), actor.clone()), standing);
    }

    fn set_ref(&self, repo: &RepoDid, name: RefName, oid: Oid) {
        self.state
            .lock()
            .unwrap()
            .refs
            .get_mut(repo)
            .unwrap()
            .refs
            .insert(name, oid);
    }

    fn add_commit(&self, repo: &RepoDid, row: CommitRow) {
        self.state
            .lock()
            .unwrap()
            .commits
            .insert((repo.clone(), row.oid), row);
    }

    fn put_record(&self, repo: &RepoDid, record: StoredRecord, social: Option<SocialIndexEntry>) {
        let mut s = self.state.lock().unwrap();
        if let Some(entry) = social {
            s.social.insert(
                (repo.clone(), entry.collection.clone(), entry.rkey.clone()),
                entry,
            );
        }
        s.records.insert(
            (repo.clone(), record.collection.clone(), record.rkey.clone()),
            record,
        );
    }

    fn apply_plan(&self, repo: &RepoDid, plan: &prusik_social::RecordWritePlan) {
        let mut s = self.state.lock().unwrap();
        let key = (
            repo.clone(),
            plan.write.collection.clone(),
            plan.write.rkey.clone(),
        );
        match &plan.write.kind {
            prusik_ports::RecordWriteKind::Put { cid, body } => {
                s.records.insert(
                    key.clone(),
                    StoredRecord {
                        collection: plan.write.collection.clone(),
                        rkey: plan.write.rkey.clone(),
                        cid: *cid,
                        body: body.clone(),
                    },
                );
            }
            prusik_ports::RecordWriteKind::Delete => {
                s.records.remove(&key);
            }
        }
        if let Some(meta) = &plan.write.social {
            s.social.insert(
                key,
                SocialIndexEntry {
                    collection: plan.write.collection.clone(),
                    rkey: plan.write.rkey.clone(),
                    author: meta.author.clone(),
                    parent: meta.parent.clone(),
                    erased: meta.erased,
                },
            );
        }
    }

    fn register_blob_sync(&self, repo: &RepoDid, blob: StoredBlobMeta) {
        self.state
            .lock()
            .unwrap()
            .blobs
            .insert((repo.clone(), blob.cid), blob);
    }
}

impl GitMetaReader for MemMeta {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        let snap = self
            .state
            .lock()
            .unwrap()
            .refs
            .get(repo)
            .cloned()
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { snap })
    }

    fn lookup_objects<'a>(
        &'a self,
        _repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        let n = oids.len();
        Box::pin(async move { Ok(vec![None; n]) })
    }

    fn list_packs<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        let found = self
            .state
            .lock()
            .unwrap()
            .commits
            .get(&(repo.clone(), oid))
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn query_commits<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        Box::pin(async { Ok(CommitGraphPage::default()) })
    }
}

impl RepoMetaStore for MemMeta {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        self.add_repo(repo);
        Box::pin(async { Ok(()) })
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let found = self.state.lock().unwrap().repos.get(repo).cloned();
        Box::pin(async move { Ok(found) })
    }

    fn update_repo<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("update_repo".into())) })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        self.state.lock().unwrap().repos.remove(repo);
        Box::pin(async { Ok(()) })
    }

    fn commit_push<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("commit_push".into())) })
    }

    fn commit_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("commit_records".into())) })
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        let found = self
            .state
            .lock()
            .unwrap()
            .records
            .get(&(repo.clone(), collection.clone(), rkey.clone()))
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn list_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn all_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn collections<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn head<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        Box::pin(async { Ok(None) })
    }

    fn export_car<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async { Ok(None) })
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.register_blob_sync(repo, blob);
        Box::pin(async { Ok(()) })
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        let found = self
            .state
            .lock()
            .unwrap()
            .blobs
            .get(&(repo.clone(), cid))
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn list_blobs<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _since: Option<&'a Tid>,
        _cursor: Option<&'a str>,
        _limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        Box::pin(async { Ok(BlobListPage::default()) })
    }

    fn admit_jti<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _issuer: &'a AccountDid,
        _jti: &'a str,
        _expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async { Ok(true) })
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        let s = self.state.lock().unwrap();
        let standing = s
            .standings
            .get(&(repo.clone(), actor.clone()))
            .cloned()
            .unwrap_or_else(|| {
                let policy = s
                    .repos
                    .get(repo)
                    .map(|r| r.contribution_policy)
                    .unwrap_or_default();
                SocialStanding {
                    role: RepoRole::Stranger,
                    blocked: false,
                    contribution_policy: policy,
                }
            });
        Box::pin(async move { Ok(standing) })
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        let found = self
            .state
            .lock()
            .unwrap()
            .social
            .get(&(repo.clone(), collection.clone(), rkey.clone()))
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        let list = self
            .state
            .lock()
            .unwrap()
            .social
            .iter()
            .filter(|((r, c, _), _)| r == repo && c == collection)
            .map(|(_, entry)| entry.clone())
            .collect();
        Box::pin(async move { Ok(list) })
    }

    fn list_private_ops<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _since: Option<&'a Tid>,
        _limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        Box::pin(async { Ok(PrivateOpsPage::default()) })
    }

    fn schedule_compaction<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }

    fn outbox_pending<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }
}

// ── Shared test fixtures
// ──────────────────────────────────────────────────────

fn repo_did() -> RepoDid {
    RepoDid::new("did:plc:squid").unwrap()
}

fn owner_did() -> AccountDid {
    AccountDid::new("did:plc:owner1111111111111111111").unwrap()
}

fn collab_did() -> AccountDid {
    AccountDid::new("did:plc:collab111111111111111111").unwrap()
}

fn stranger_did() -> AccountDid {
    AccountDid::new("did:plc:stranger1111111111111111").unwrap()
}

fn other_did() -> AccountDid {
    AccountDid::new("did:plc:other1111111111111111111").unwrap()
}

fn setup_repo(
    visibility: Visibility,
    policy: ContributionPolicy,
) -> (Arc<MemMeta>, Arc<MemObjects>) {
    let meta = Arc::new(MemMeta::default());
    let objects = Arc::new(MemObjects::default());
    let did = repo_did();
    let owner = owner_did();
    let repo = HostedRepo {
        did: did.clone(),
        owner: owner.clone(),
        rkey: RepoRkey::new("anemone").unwrap(),
        name: RepoName::new("Anemone").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility,
        contribution_policy: policy,
        default_branch: BranchName::new("main").unwrap(),
        description: Some("tidepool".into()),
        created_at_secs: 1_755_090_096,
    };
    meta.add_repo(repo);
    meta.set_standing(
        &did,
        &collab_did(),
        SocialStanding {
            role: RepoRole::Collaborator,
            blocked: false,
            contribution_policy: policy,
        },
    );
    let manifest_body = prusik_social::ManifestRecord::new(
        owner.clone(),
        RepoName::new("Anemone").unwrap(),
        prusik_social::ManifestMeta {
            description: Some("tidepool".into()),
            contribution_policy: Some(policy),
            visibility: Some(visibility),
            ..Default::default()
        },
        UnixSeconds::new(1_755_090_096),
        owner,
    )
    .unwrap()
    .body()
    .unwrap();
    let cid = manifest_body.cid();
    meta.put_record(
        &did,
        StoredRecord {
            collection: manifest_collection(),
            rkey: RecordRkey::self_key(),
            cid,
            body: Bytes::from(manifest_body.into_bytes()),
        },
        None,
    );
    (meta, objects)
}

fn write_input(
    collection: &str,
    rkey: Option<&str>,
    record: Option<Value>,
    swap_record: Option<RecordCid>,
) -> WriteRecordInput {
    WriteRecordInput {
        repo: repo_did(),
        collection: collection.to_owned(),
        rkey: rkey.map(str::to_owned),
        record,
        swap_record: swap_record.map(|c| Value::String(c.to_string())),
        swap_commit: None,
    }
}

// ── 1. Frozen DAG-CBOR byte parity with Tangled 1.0 knot2
// ─────────────────────

#[test]
fn frozen_dag_cbor_vectors_match_knot2_byte_for_byte() {
    let editor = AccountDid::new("did:plc:3fwecdnvtcscjnrx2p4n7alz").unwrap();
    let squid = RepoDid::new("did:plc:squid").unwrap();
    let subject = StrongRef::new(
        RecordAddress::new(
            ticket_collection(),
            RecordRkey::new("3lubrptx57d22").unwrap(),
        )
        .unwrap(),
        RecordCid::new(dag_cbor_cid(b"subject")).unwrap(),
    );

    // Ticket frozen vector from knot2/crates/knot-record/src/ticket.rs
    let ticket = TicketRecord {
        title: "kelp".into(),
        body: Some(prusik_social::MarkdownMarkup {
            text: "forest".into(),
            blobs: None,
            mentions: None,
        }),
        state: TicketState::Open,
        tangled_labels: None,
        assignees: None,
        target_branch: None,
        created_at: "2025-08-13T13:01:36Z".into(),
        editor: editor.clone(),
    };
    let expected_ticket = decode_hex(
        "a664626f6479a2647465787466666f72657374652474797065781b6f72672e74616e676c65642e6d61726b75702e6d61726b646f776e65247479706578186f72672e74616e676c65642e747261636b2e7469636b6574657374617465646f70656e657469746c65a26474657874646b656c7065247479706578226f72672e74616e676c65642e6d61726b75702e6d61726b646f776e23696e6c696e656963726561746564417474323032352d30382d31335431333a30313a33365a6d782d746e676c2d656469746f7278206469643a706c633a3366776563646e76746373636a6e72783270346e37616c7a",
    )
    .unwrap();
    assert_eq!(
        ticket.body().unwrap().as_bytes(),
        expected_ticket.as_slice()
    );

    // Comment frozen vector from knot2/crates/knot-record/src/comment.rs
    let comment = prusik_social::CommentRecord {
        repo: squid.clone(),
        subject: subject.clone(),
        body: prusik_social::MarkdownMarkup {
            text: "kelp".into(),
            blobs: None,
            mentions: None,
        },
        reply_to: None,
        embed: None,
        created_at: "1970-01-01T00:00:01Z".into(),
        editor: editor.clone(),
    };
    let expected_comment = decode_hex(
        "a564626f6479a26474657874646b656c70652474797065781b6f72672e74616e676c65642e6d61726b75702e6d61726b646f776e65247479706578186f72672e74616e676c65642e666565642e636f6d6d656e74677375626a656374a363636964783b62616679726569666a6a6570757967377877646837786c6f6c756c6e793661756f6a6d3773717a366c6c687137686966346466757068726973696963757269783961743a2f2f6469643a706c633a73717569642f6f72672e74616e676c65642e747261636b2e7469636b65742f336c7562727074783537643232652474797065781a636f6d2e617470726f746f2e7265706f2e7374726f6e675265666963726561746564417474313937302d30312d30315430303a30303a30315a6d782d746e676c2d656469746f7278206469643a706c633a3366776563646e76746373636a6e72783270346e37616c7a",
    )
    .unwrap();
    assert_eq!(
        comment.body().unwrap().as_bytes(),
        expected_comment.as_slice()
    );

    // Reaction frozen vector from knot2/crates/knot-record/src/reaction.rs
    let reaction = ReactionRecord {
        repo: squid,
        subject,
        reaction: ReactionKind::new("❤️").unwrap(),
        created_at: "1970-01-01T00:00:01Z".into(),
        editor: editor.clone(),
    };
    let expected_reaction = decode_hex(
        "a565247479706578196f72672e74616e676c65642e666565642e7265616374696f6e677375626a656374a363636964783b62616679726569666a6a6570757967377877646837786c6f6c756c6e793661756f6a6d3773717a366c6c687137686966346466757068726973696963757269783961743a2f2f6469643a706c633a73717569642f6f72672e74616e676c65642e747261636b2e7469636b65742f336c7562727074783537643232652474797065781a636f6d2e617470726f746f2e7265706f2e7374726f6e67526566687265616374696f6e66e29da4efb88f6963726561746564417474313937302d30312d30315430303a30303a30315a6d782d746e676c2d656469746f7278206469643a706c633a3366776563646e76746373636a6e72783270346e37616c7a",
    )
    .unwrap();
    assert_eq!(
        reaction.body().unwrap().as_bytes(),
        expected_reaction.as_slice()
    );

    // Patch frozen vector from knot2/crates/knot-record/src/pull.rs
    let patch = PatchRecord::new(
        RecordRkey::new("3lubrptx57d22").unwrap(),
        Oid::from_hex(&"a".repeat(40)).unwrap(),
        Oid::from_hex(&"b".repeat(40)).unwrap(),
        None,
        UnixSeconds::new(1),
        editor,
    )
    .unwrap();
    let expected_patch = decode_hex(
        "a66462617365a2636f6964782861616161616161616161616161616161616161616161616161616161616161616161616161616161652474797065736f72672e74616e676c65642e6769742e6f69646468656164a2636f6964782862626262626262626262626262626262626262626262626262626262626262626262626262626262652474797065736f72672e74616e676c65642e6769742e6f696465247479706578186f72672e74616e676c65642e7265766965772e7061746368667469636b65746d336c75627270747835376432326963726561746564417474313937302d30312d30315430303a30303a30315a6d782d746e676c2d656469746f7278206469643a706c633a3366776563646e76746373636a6e72783270346e37616c7a",
    )
    .unwrap();
    assert_eq!(patch.body().unwrap().as_bytes(), expected_patch.as_slice());

    // Patch with source serializes $type: org.tangled.review.patch#source
    let sourced_patch = PatchRecord::new(
        RecordRkey::new("3lubrptx57d22").unwrap(),
        Oid::from_hex(&"a".repeat(40)).unwrap(),
        Oid::from_hex(&"b".repeat(40)).unwrap(),
        Some(PatchSource {
            repo: RepoDid::new("did:plc:3fwecdnvtcscjnrx2p4n7alz").unwrap(),
            branch: BranchName::new("feat/kelp").unwrap(),
        }),
        UnixSeconds::new(1),
        AccountDid::new("did:plc:3fwecdnvtcscjnrx2p4n7alz").unwrap(),
    )
    .unwrap();
    let sourced_val: Value =
        serde_ipld_dagcbor::from_slice(sourced_patch.body().unwrap().as_bytes()).unwrap();
    assert_eq!(
        sourced_val["source"]["$type"],
        "org.tangled.review.patch#source"
    );
    assert_eq!(sourced_val["source"]["branch"], "feat/kelp");
}

// ── 2. Manifest rules
// ─────────────────────────────────────────────────────────

#[test]
fn manifest_enforces_owner_self_rkey_immutable_declaration_and_visibility() {
    block_on(async {
        let (meta, objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);
        let current = meta
            .record(&repo_did(), &manifest_collection(), &RecordRkey::self_key())
            .await
            .unwrap()
            .unwrap();

        let valid_manifest = |overrides: Value| {
            let mut base = json!({
                "$type": MANIFEST_COLLECTION,
                "declaration": {
                    "$type": "org.tangled.repo.manifest#declaration",
                    "owner": owner_did().as_str(),
                    "name": "Anemone"
                },
                "description": "updated description",
                "topics": ["git", "rust"],
                "contributionPolicy": "members",
                "visibility": "public",
                "createdAt": "2025-08-13T13:01:36Z"
            });
            for (k, v) in overrides.as_object().unwrap() {
                base[k] = v.clone();
            }
            base
        };

        // Collaborator cannot edit manifest
        let err = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(valid_manifest(json!({}))),
                Some(current.cid),
            ),
            &collab_did(),
            UnixSeconds::new(100),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Wrong rkey rejected
        let err = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some("other"),
                Some(valid_manifest(json!({}))),
                Some(current.cid),
            ),
            &owner_did(),
            UnixSeconds::new(100),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Immutable declaration: changing name or owner rejected
        let err = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(valid_manifest(json!({
                    "declaration": { "owner": owner_did().as_str(), "name": "Renamed" }
                }))),
                Some(current.cid),
            ),
            &owner_did(),
            UnixSeconds::new(100),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Public -> Private downgrade forbidden
        let err = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(valid_manifest(json!({ "visibility": "private" }))),
                Some(current.cid),
            ),
            &owner_did(),
            UnixSeconds::new(100),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Description > 140 graphemes rejected, == 140 combining graphemes
        // accepted
        let err = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(valid_manifest(
                    json!({ "description": "e\u{301}".repeat(141) }),
                )),
                Some(current.cid),
            ),
            &owner_did(),
            UnixSeconds::new(100),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Topics > 50 or topic > 50B rejected
        let err = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(valid_manifest(json!({ "topics": vec!["git"; 51] }))),
                Some(current.cid),
            ),
            &owner_did(),
            UnixSeconds::new(100),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let err = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(valid_manifest(json!({ "topics": ["é".repeat(26)] }))),
                Some(current.cid),
            ),
            &owner_did(),
            UnixSeconds::new(100),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Valid update by owner succeeds with effects
        let prepared = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(valid_manifest(
                    json!({ "description": "e\u{301}".repeat(140) }),
                )),
                Some(current.cid),
            ),
            &owner_did(),
            UnixSeconds::new(200),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap();
        let PreparedRecordWrite::Write(plan) = prepared else {
            panic!("expected Write plan");
        };
        let effects = plan.manifest_effects.unwrap();
        assert_eq!(effects.policy, Some(ContributionPolicy::Members));
        assert!(!effects.publish);

        // Private -> Public transition publishes repo; omitting visibility on
        // private repo fails
        let (priv_meta, priv_objects) =
            setup_repo(Visibility::Private, ContributionPolicy::Collaborators);
        let priv_cur = priv_meta
            .record(&repo_did(), &manifest_collection(), &RecordRkey::self_key())
            .await
            .unwrap()
            .unwrap();
        let mut without_vis = valid_manifest(json!({ "contributionPolicy": "collaborators" }));
        without_vis.as_object_mut().unwrap().remove("visibility");
        let err = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(without_vis),
                Some(priv_cur.cid),
            ),
            &owner_did(),
            UnixSeconds::new(300),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let PreparedRecordWrite::Write(pub_plan) = plan_put_record(
            write_input(
                MANIFEST_COLLECTION,
                Some(SELF_RKEY),
                Some(valid_manifest(json!({
                    "contributionPolicy": "collaborators",
                    "visibility": "public"
                }))),
                Some(priv_cur.cid),
            ),
            &owner_did(),
            UnixSeconds::new(300),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write plan");
        };
        assert!(pub_plan.manifest_effects.unwrap().publish);
    });
}

// ── 3. org.tangled.git.refs encoding & decoding
// ───────────────────────────────

#[test]
fn git_refs_encode_decode_filters_internal_and_supports_sha1_and_sha256() {
    let sha1 = Oid::from_hex(&"1".repeat(40)).unwrap();
    let sha256 = Oid::from_hex(&"2".repeat(64)).unwrap();
    let mut map = BTreeMap::new();
    map.insert(RefName::new("refs/tags/v1.0").unwrap(), sha1);
    map.insert(RefName::new("refs/heads/main").unwrap(), sha256);
    map.insert(
        RefName::new("refs/tngl/keep/did%3aplc%3asquid/org.tangled.review.patch/abc/111").unwrap(),
        sha1,
    );

    let encoded = encode_refs_bytes(&map);
    let expected = format!("{sha256} refs/heads/main\n{sha1} refs/tags/v1.0\n");
    assert_eq!(std::str::from_utf8(&encoded).unwrap(), expected);

    let decoded = decode_refs_bytes(&encoded).unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[&RefName::new("refs/heads/main").unwrap()], sha256);
    assert_eq!(decoded[&RefName::new("refs/tags/v1.0").unwrap()], sha1);

    let record = RefsRecord::new(BranchName::new("main").unwrap(), encoded);
    let body = record.to_record_body().unwrap();
    let back = RefsRecord::from_record_body(body.as_bytes()).unwrap();
    assert_eq!(back, record);
    assert!(back.has_branch(&BranchName::new("main").unwrap()).unwrap());
    assert!(!back.has_branch(&BranchName::new("dev").unwrap()).unwrap());

    // Direct user writes to org.tangled.git.refs are forbidden
    block_on(async {
        let (meta, objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);
        let mut tids = TidGenerator::new(1);
        let err = plan_create_record(
            write_input(GIT_REFS_COLLECTION, Some(SELF_RKEY), Some(json!({})), None),
            &owner_did(),
            UnixSeconds::new(1),
            || tids.next(1_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    });
}

// ── 4. Collaborator grants
// ────────────────────────────────────────────────────

#[test]
fn collaborator_owner_only_and_rejects_self() {
    block_on(async {
        let (meta, objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);
        let mut tids = TidGenerator::new(1);

        // Owner adding self rejected
        let err = plan_create_record(
            write_input(
                COLLABORATOR_COLLECTION,
                Some(owner_did().as_str()),
                Some(json!({ "$type": COLLABORATOR_COLLECTION })),
                None,
            ),
            &owner_did(),
            UnixSeconds::new(10),
            || tids.next(1_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Non-owner rejected
        let err = plan_create_record(
            write_input(
                COLLABORATOR_COLLECTION,
                Some(stranger_did().as_str()),
                Some(json!({ "$type": COLLABORATOR_COLLECTION })),
                None,
            ),
            &collab_did(),
            UnixSeconds::new(10),
            || tids.next(2_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Owner adds valid collaborator
        let PreparedRecordWrite::Write(plan) = plan_create_record(
            write_input(
                COLLABORATOR_COLLECTION,
                Some(stranger_did().as_str()),
                Some(json!({ "$type": COLLABORATOR_COLLECTION })),
                None,
            ),
            &owner_did(),
            UnixSeconds::new(10),
            || tids.next(3_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        assert_eq!(plan.address.rkey().as_str(), stranger_did().as_str());

        // Editing collaborator grant is rejected
        let err = plan_put_record(
            write_input(
                COLLABORATOR_COLLECTION,
                Some(stranger_did().as_str()),
                Some(json!({ "$type": COLLABORATOR_COLLECTION })),
                plan.cid,
            ),
            &owner_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Owner deletes without swapRecord
        let PreparedRecordWrite::Write(del) = plan_delete_record(
            write_input(
                COLLABORATOR_COLLECTION,
                Some(stranger_did().as_str()),
                None,
                None,
            ),
            &owner_did(),
            meta.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Delete");
        };
        assert_eq!(del.write.kind, prusik_ports::RecordWriteKind::Delete);
    });
}

// ── 5. Label definitions & retired slugs
// ──────────────────────────────────────

#[test]
fn label_def_normalizes_color_allows_collaborators_and_retires_erased_slug() {
    block_on(async {
        let (meta, objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);
        let mut tids = TidGenerator::new(2);

        // Stranger denied
        let err = plan_create_record(
            write_input(
                LABEL_DEF_COLLECTION,
                Some("bug"),
                Some(json!({ "name": "Bug", "color": "#ff00aa" })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(10),
            || tids.next(1_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Collaborator creates label with lowercase hex color -> normalized
        // uppercase
        let PreparedRecordWrite::Write(plan) = plan_create_record(
            write_input(
                LABEL_DEF_COLLECTION,
                Some("bug"),
                Some(json!({ "name": "Bug", "color": "#79ffe1" })),
                None,
            ),
            &collab_did(),
            UnixSeconds::new(10),
            || tids.next(2_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        let cid = plan.cid.unwrap();
        let prusik_ports::RecordWriteKind::Put { ref body, .. } = plan.write.kind else {
            panic!("expected Put");
        };
        let decoded: Value = serde_ipld_dagcbor::from_slice(body).unwrap();
        assert_eq!(decoded["color"], "#79FFE1");
        meta.apply_plan(&repo_did(), &plan);

        // Duplicate live slug -> 409 Conflict
        let err = plan_create_record(
            write_input(
                LABEL_DEF_COLLECTION,
                Some("bug"),
                Some(json!({ "name": "Bug 2" })),
                None,
            ),
            &owner_did(),
            UnixSeconds::new(20),
            || tids.next(3_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);

        // Delete label def with swapRecord
        let PreparedRecordWrite::Write(del) = plan_delete_record(
            write_input(LABEL_DEF_COLLECTION, Some("bug"), None, Some(cid)),
            &collab_did(),
            meta.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Delete");
        };
        meta.apply_plan(&repo_did(), &del);

        // Re-creating erased slug fails with 409 Conflict (retired slug!)
        let err = plan_create_record(
            write_input(
                LABEL_DEF_COLLECTION,
                Some("bug"),
                Some(json!({ "name": "Bug Resurrected" })),
                None,
            ),
            &owner_did(),
            UnixSeconds::new(30),
            || tids.next(4_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert!(err.message.contains("retired"));
    });
}

// ── 6. Tickets, Comments, Reactions, swapRecord, swapCommit
// ───────────────────

#[test]
fn ticket_lifecycle_labels_branches_assignees_and_swap_errors() {
    block_on(async {
        let (meta, objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);
        let mut tids = TidGenerator::new(3);
        let main_oid = Oid::from_hex(&"a".repeat(40)).unwrap();
        meta.set_ref(
            &repo_did(),
            RefName::new("refs/heads/main").unwrap(),
            main_oid,
        );

        // Create a live label "good" and an erased label "old"
        let PreparedRecordWrite::Write(l1) = plan_create_record(
            write_input(
                LABEL_DEF_COLLECTION,
                Some("good"),
                Some(json!({ "name": "Good", "color": "#0f0" })),
                None,
            ),
            &owner_did(),
            UnixSeconds::new(1),
            || tids.next(1_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected write");
        };
        meta.apply_plan(&repo_did(), &l1);
        meta.put_record(
            &repo_did(),
            StoredRecord {
                collection: label_def_collection(),
                rkey: RecordRkey::composed(LabelKey::new("old").unwrap()),
                cid: RecordCid::new(dag_cbor_cid(b"old")).unwrap(),
                body: Bytes::new(),
            },
            Some(SocialIndexEntry {
                collection: label_def_collection(),
                rkey: RecordRkey::composed(LabelKey::new("old").unwrap()),
                author: owner_did(),
                parent: None,
                erased: true,
            }),
        );

        // Caller rkey on ticket create forbidden
        let err = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                Some("99"),
                Some(json!({ "title": "Fix bug" })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(10),
            || tids.next(2_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Non-moderator setting assignees rejected (403)
        let err = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                None,
                Some(json!({
                    "title": "Fix bug",
                    "assignees": [owner_did().as_str()]
                })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(10),
            || tids.next(3_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Nonexistent targetBranch rejected
        let err = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                None,
                Some(json!({ "title": "Fix bug", "targetBranch": "missing" })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(10),
            || tids.next(4_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Erased label rejected
        let err = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                None,
                Some(json!({
                    "title": "Fix bug",
                    "tangledLabels": [{ "key": "old" }]
                })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(10),
            || tids.next(5_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Valid ticket creation mints rkey "1"
        let PreparedRecordWrite::Write(t1) = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                None,
                Some(json!({
                    "title": "Fix bug",
                    "body": "Details",
                    "targetBranch": "main",
                    "tangledLabels": [{ "key": "good" }]
                })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(10),
            || tids.next(6_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        assert_eq!(t1.address.rkey().as_str(), "1");
        let t1_cid = t1.cid.unwrap();
        meta.apply_plan(&repo_did(), &t1);

        // Wrong swapRecord returns 409 InvalidSwap with uri & cid detail
        let wrong_cid = RecordCid::new(dag_cbor_cid(b"stale")).unwrap();
        let err = plan_put_record(
            write_input(
                TICKET_COLLECTION,
                Some("1"),
                Some(json!({ "title": "Edited" })),
                Some(wrong_cid),
            ),
            &stranger_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.error.as_ref(), "InvalidSwap");
        assert_eq!(
            err.detail,
            Some(WireErrorDetail::InvalidSwap {
                uri: format!("at://{}/{TICKET_COLLECTION}/1", repo_did().as_str()),
                cid: t1_cid,
            })
        );

        // swapCommit is always rejected
        let mut with_swap_commit = write_input(
            TICKET_COLLECTION,
            Some("1"),
            Some(json!({ "title": "Edited" })),
            Some(t1_cid),
        );
        with_swap_commit.swap_commit = Some(json!(t1_cid.to_string()));
        let err = plan_put_record(
            with_swap_commit,
            &stranger_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Author closes ticket
        let PreparedRecordWrite::Write(t1_closed) = plan_put_record(
            write_input(
                TICKET_COLLECTION,
                Some("1"),
                Some(json!({
                    "title": "Fix bug",
                    "body": "Details",
                    "state": "closed",
                    "targetBranch": "main",
                    "tangledLabels": [{ "key": "good" }]
                })),
                Some(t1_cid),
            ),
            &stranger_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        let t1_closed_cid = t1_closed.cid.unwrap();
        meta.apply_plan(&repo_did(), &t1_closed);

        // Closing again with identical state/content -> 409 Conflict
        let err = plan_put_record(
            write_input(
                TICKET_COLLECTION,
                Some("1"),
                Some(json!({
                    "title": "Fix bug",
                    "body": "Details",
                    "state": "closed",
                    "targetBranch": "main",
                    "tangledLabels": [{ "key": "good" }]
                })),
                Some(t1_closed_cid),
            ),
            &stranger_did(),
            UnixSeconds::new(25),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);

        // Non-moderator author cannot erase ticket, moderator can; erased
        // sequence never reused
        let err = plan_delete_record(
            write_input(TICKET_COLLECTION, Some("1"), None, Some(t1_closed_cid)),
            &stranger_did(),
            meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        let PreparedRecordWrite::Write(del) = plan_delete_record(
            write_input(TICKET_COLLECTION, Some("1"), None, Some(t1_closed_cid)),
            &collab_did(),
            meta.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Delete");
        };
        meta.apply_plan(&repo_did(), &del);

        // Next ticket mints "2", not "1"
        let PreparedRecordWrite::Write(t2) = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                None,
                Some(json!({ "title": "Second ticket" })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(30),
            || tids.next(7_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        assert_eq!(t2.address.rkey().as_str(), "2");
    });
}

#[test]
fn comment_immutability_and_reaction_idempotency() {
    block_on(async {
        let (meta, objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);
        let mut tids = TidGenerator::new(4);

        // Create ticket 1 and ticket 2
        let PreparedRecordWrite::Write(t1) = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                None,
                Some(json!({ "title": "One" })),
                None,
            ),
            &owner_did(),
            UnixSeconds::new(1),
            || tids.next(1_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!()
        };
        let t1_cid = t1.cid.unwrap();
        meta.apply_plan(&repo_did(), &t1);

        let PreparedRecordWrite::Write(t2) = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                None,
                Some(json!({ "title": "Two" })),
                None,
            ),
            &owner_did(),
            UnixSeconds::new(2),
            || tids.next(2_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!()
        };
        let t2_cid = t2.cid.unwrap();
        meta.apply_plan(&repo_did(), &t2);

        // Create comment on ticket 1 with commit embed
        let oid = "b".repeat(40);
        let PreparedRecordWrite::Write(c1) = plan_create_record(
            write_input(
                COMMENT_COLLECTION,
                None,
                Some(json!({
                    "subject": {
                        "uri": format!("at://{}/{TICKET_COLLECTION}/1", repo_did().as_str()),
                        "cid": { "$link": t1_cid.to_string() }
                    },
                    "body": { "text": "hello world" },
                    "embed": {
                        "$type": "org.tangled.embed.commit",
                        "repo": repo_did().as_str(),
                        "commit": { "oid": oid }
                    }
                })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(5),
            || tids.next(3_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(c1.address.collection(), &comment_collection());
        let c1_rkey = c1.address.rkey().as_str().to_owned();
        let c1_cid = c1.cid.unwrap();
        meta.apply_plan(&repo_did(), &c1);

        // Attempting to change subject on comment edit is rejected
        let err = plan_put_record(
            write_input(
                COMMENT_COLLECTION,
                Some(&c1_rkey),
                Some(json!({
                    "subject": {
                        "uri": format!("at://{}/{TICKET_COLLECTION}/2", repo_did().as_str()),
                        "cid": t2_cid.to_string()
                    },
                    "body": { "text": "retargeted" }
                })),
                Some(c1_cid),
            ),
            &stranger_did(),
            UnixSeconds::new(6),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Reaction create & idempotency
        let react_body = json!({
            "subject": {
                "uri": format!("at://{}/{TICKET_COLLECTION}/1", repo_did().as_str()),
                "cid": t1_cid.to_string()
            },
            "reaction": "🔥"
        });
        let PreparedRecordWrite::Write(r1) = plan_create_record(
            write_input(REACTION_COLLECTION, None, Some(react_body.clone()), None),
            &stranger_did(),
            UnixSeconds::new(10),
            || tids.next(4_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(r1.address.collection(), &reaction_collection());
        let r1_cid = r1.cid.unwrap();
        meta.apply_plan(&repo_did(), &r1);

        // Same actor + same emoji -> idempotent NoOpExisting returning original
        // address & cid
        let replay = plan_create_record(
            write_input(REACTION_COLLECTION, None, Some(react_body), None),
            &stranger_did(),
            UnixSeconds::new(11),
            || tids.next(5_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap();
        assert_eq!(
            replay,
            PreparedRecordWrite::NoOpExisting {
                address: r1.address.clone(),
                cid: r1_cid,
            }
        );

        // Two-grapheme reaction rejected
        let err = plan_create_record(
            write_input(
                REACTION_COLLECTION,
                None,
                Some(json!({
                    "subject": {
                        "uri": format!("at://{}/{TICKET_COLLECTION}/1", repo_did().as_str()),
                        "cid": t1_cid.to_string()
                    },
                    "reaction": "🔥🔥"
                })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(12),
            || tids.next(6_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Author can erase their own reaction
        let del = plan_delete_record(
            write_input(
                REACTION_COLLECTION,
                Some(r1.address.rkey().as_str()),
                None,
                Some(r1_cid),
            ),
            &stranger_did(),
            meta.as_ref(),
        )
        .await
        .unwrap();
        assert!(matches!(del, PreparedRecordWrite::Write(_)));

        // Reply comment referencing c1, and rejecting edit that changes replyTo
        let PreparedRecordWrite::Write(reply_c) = plan_create_record(
            write_input(
                COMMENT_COLLECTION,
                None,
                Some(json!({
                    "subject": {
                        "uri": format!("at://{}/{TICKET_COLLECTION}/1", repo_did().as_str()),
                        "cid": t1_cid.to_string()
                    },
                    "replyTo": {
                        "uri": format!("at://{}/{COMMENT_COLLECTION}/{c1_rkey}", repo_did().as_str()),
                        "cid": c1_cid.to_string()
                    },
                    "body": {
                        "text": "replying to @alice",
                        "mentions": [{
                            "$type": "org.tangled.markup.markdown#mentionUser",
                            "handle": "alice.bsky.social",
                            "did": owner_did().as_str()
                        }]
                    }
                })),
                None,
            ),
            &owner_did(),
            UnixSeconds::new(15),
            || tids.next(7_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap()
        else {
            panic!()
        };
        let reply_rkey = reply_c.address.rkey().as_str().to_owned();
        let reply_cid = reply_c.cid.unwrap();
        meta.apply_plan(&repo_did(), &reply_c);

        // Removing replyTo on edit is rejected (replyTo is immutable)
        let err = plan_put_record(
            write_input(
                COMMENT_COLLECTION,
                Some(&reply_rkey),
                Some(json!({
                    "subject": {
                        "uri": format!("at://{}/{TICKET_COLLECTION}/1", repo_did().as_str()),
                        "cid": t1_cid.to_string()
                    },
                    "body": { "text": "edited without replyTo" }
                })),
                Some(reply_cid),
            ),
            &owner_did(),
            UnixSeconds::new(16),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    });
}

// ── 7. Patch keep_ref & submitPatch
// ───────────────────────────────────────────

#[test]
fn keep_ref_encoding_and_submit_patch_validation() {
    assert_eq!(encode_ref_component("a:b~c%d"), "a%3ab%7ec%25d");
    assert_eq!(encode_ref_component("a%3ab"), "a%253ab");

    let addr = RecordAddress::new(
        patch_collection(),
        RecordRkey::new("3jzfcijpj2z2a").unwrap(),
    )
    .unwrap();
    let oid = Oid::from_hex("81158e200ff7e520a20b5e7505960cee4f35e4b3").unwrap();
    assert_eq!(
        keep_ref(&repo_did(), &addr, oid).unwrap().as_str(),
        "refs/tngl/keep/did%3aplc%3asquid/org.tangled.review.patch/3jzfcijpj2z2a/81158e200ff7e520a20b5e7505960cee4f35e4b3"
    );

    // Deduplicated when base == head
    let pins_same = patch_keep_refs(&repo_did(), addr.rkey(), oid, oid).unwrap();
    assert_eq!(pins_same.len(), 1);

    block_on(async {
        let (meta, objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);
        let mut tids = TidGenerator::new(5);

        let base = Oid::from_hex(&"1".repeat(40)).unwrap();
        let head = Oid::from_hex(&"2".repeat(40)).unwrap();
        let tip = Oid::from_hex(&"3".repeat(40)).unwrap();
        let unrelated = Oid::from_hex(&"4".repeat(40)).unwrap();
        let tree = Oid::from_hex(&"9".repeat(40)).unwrap();

        let mk_commit = |oid, parents| CommitRow {
            oid,
            tree_oid: tree,
            parents,
            author_time: 100,
            committer_time: 100,
            author_line: "Alice <a@example.com>".into(),
            summary: "commit".into(),
        };
        meta.add_commit(&repo_did(), mk_commit(base, vec![]));
        meta.add_commit(&repo_did(), mk_commit(head, vec![base]));
        meta.add_commit(&repo_did(), mk_commit(tip, vec![head]));
        meta.add_commit(&repo_did(), mk_commit(unrelated, vec![]));
        meta.set_ref(&repo_did(), RefName::new("refs/heads/feat").unwrap(), tip);

        // Stranger opens ticket 1
        let PreparedRecordWrite::Write(t1) = plan_create_record(
            write_input(
                TICKET_COLLECTION,
                None,
                Some(json!({ "title": "PR" })),
                None,
            ),
            &stranger_did(),
            UnixSeconds::new(10),
            || tids.next(1_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!()
        };
        meta.apply_plan(&repo_did(), &t1);

        let mk_submit = |b: Oid, h: Oid, branch: Option<&str>| -> SubmitPatchInput {
            serde_json::from_value(json!({
                "repo": repo_did().as_str(),
                "patch": {
                    "ticket": "1",
                    "base": { "oid": b.to_hex() },
                    "head": { "oid": h.to_hex() },
                    "sourceRepo": repo_did().as_str(),
                    "sourceBranch": branch
                }
            }))
            .unwrap()
        };

        // Unrelated contributor cannot submit patch on stranger's ticket (403)
        let err = plan_submit_patch(
            mk_submit(base, head, Some("feat")),
            &other_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Non-ancestor base rejected (400)
        let err = plan_submit_patch(
            mk_submit(unrelated, head, Some("feat")),
            &stranger_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Valid submitPatch by ticket author succeeds with rkey = record_cid
        // and 2 keep_refs
        let PreparedRecordWrite::Write(patch_plan) = plan_submit_patch(
            mk_submit(base, head, Some("feat")),
            &stranger_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        let patch_cid = patch_plan.cid.unwrap();
        assert_eq!(patch_plan.address.rkey().as_str(), patch_cid.to_string());
        assert_eq!(patch_plan.keep_refs.len(), 2);
        assert!(
            patch_plan.keep_refs[0]
                .0
                .as_str()
                .contains("refs/tngl/keep/did%3aplc%3asquid/org.tangled.review.patch/")
        );
        meta.apply_plan(&repo_did(), &patch_plan);

        // Duplicate live submitPatch at same timestamp is idempotent
        let replay = plan_submit_patch(
            mk_submit(base, head, Some("feat")),
            &stranger_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
        )
        .await
        .unwrap();
        assert_eq!(
            replay,
            PreparedRecordWrite::NoOpExisting {
                address: patch_plan.address.clone(),
                cid: patch_cid,
            }
        );

        // Erased patch key stays retired -> 409 Conflict
        let PreparedRecordWrite::Write(del) = plan_delete_record(
            write_input(
                PATCH_COLLECTION,
                Some(patch_plan.address.rkey().as_str()),
                None,
                Some(patch_cid),
            ),
            &owner_did(),
            meta.as_ref(),
        )
        .await
        .unwrap() else {
            panic!()
        };
        meta.apply_plan(&repo_did(), &del);

        let err = plan_submit_patch(
            mk_submit(base, head, Some("feat")),
            &stranger_did(),
            UnixSeconds::new(20),
            meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
    });
}

// ── 8. Blob MIME sniffing, HTML rejection, & async admission verifier
// ─────────

#[test]
fn blob_sniffing_html_rejection_and_admission_verifier() {
    // Magic byte sniffing & truncation rejection
    let cases: [(&[u8], &str, usize); 8] = [
        (
            &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a],
            "image/png",
            4,
        ),
        (&[0xFF, 0xD8, 0xFF, 0xE0], "image/jpeg", 3),
        (b"GIF89a", "image/gif", 4),
        (b"RIFF\x01\x02\x03\x04WEBP", "image/webp", 12),
        (&[b'B', b'M', 1, 2, 3, 4], "image/bmp", 6),
        (b"%PDF-1.7\n", "application/pdf", 4),
        (b"\0\0\0\x10ftypisom\0\0\0\0", "video/mp4", 16),
        (
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            "image/svg+xml",
            4,
        ),
    ];
    for (sample, mime, min_len) in cases {
        assert_eq!(sniff_mime(sample), Some(mime));
        for cut in 1..min_len {
            assert_eq!(sniff_mime(&sample[..cut]), None);
        }
    }
    assert_eq!(
        sniff_mime(b"\xEF\xBB\xBF  <?xml version=\"1.0\"?><svg/>"),
        Some("image/svg+xml")
    );
    assert_eq!(sniff_mime(b"<html><body>xss</body></html>"), None);

    // HTML MIME rejection & sanitization
    assert!(is_html_mime("text/html"));
    assert!(is_html_mime("TEXT/HTML; charset=utf-8"));
    assert!(is_html_mime("application/xhtml+xml"));
    assert!(!is_html_mime("image/png"));
    assert_eq!(
        detect_mime(b"<html>hi</html>", Some("text/html; charset=utf-8")),
        "application/octet-stream"
    );
    assert_eq!(
        detect_mime(b"<html>hi</html>", Some("application/xhtml+xml")),
        "application/octet-stream"
    );

    // Embed limits: image <= 1 MB, video/mp4 <= 5 MB
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-body";
    let uploaded = validate_upload_blob(png_bytes, Some("text/html")).unwrap();
    assert_eq!(uploaded.mime_type, "image/png");
    assert_eq!(uploaded.size, png_bytes.len() as u64);

    assert!(
        serde_json::from_value::<MarkupEmbed>(json!({
            "$type": IMAGE_EMBED_TYPE,
            "image": {
                "ref": { "$link": uploaded.cid.to_string() },
                "mimeType": "image/png",
                "size": 1_000_001
            }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<MarkupEmbed>(json!({
            "$type": VIDEO_EMBED_TYPE,
            "video": {
                "ref": { "$link": uploaded.cid.to_string() },
                "mimeType": "video/mp4",
                "size": 5_000_001
            }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<MarkupEmbed>(json!({
            "$type": IMAGE_EMBED_TYPE,
            "image": {
                "ref": { "$link": uploaded.cid.to_string() },
                "mimeType": "text/html",
                "size": 10
            }
        }))
        .is_err()
    );

    // Async admission verification against ObjectStore & RepoMetaStore
    block_on(async {
        let (meta, objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);

        // Missing blob rejected
        let err = verify_blob_admission(
            &repo_did(),
            std::slice::from_ref(&uploaded),
            objects.as_ref(),
            meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Upload to ObjectStore & register in RepoMetaStore
        objects.insert(blob_object_key(&repo_did(), uploaded.cid), &png_bytes[..]);
        meta.register_blob_sync(
            &repo_did(),
            StoredBlobMeta {
                cid: uploaded.cid,
                mime_type: "image/png".into(),
                size: uploaded.size,
                rev: None,
                created_at_secs: 100,
            },
        );

        // Matching size & sniffed MIME succeeds
        verify_blob_admission(
            &repo_did(),
            std::slice::from_ref(&uploaded),
            objects.as_ref(),
            meta.as_ref(),
        )
        .await
        .unwrap();

        // Spoofed MIME rejected (stored bytes are PNG, claim says JPEG)
        let mut spoofed = uploaded.clone();
        spoofed.mime_type = "image/jpeg".into();
        let err = verify_blob_admission(
            &repo_did(),
            std::slice::from_ref(&spoofed),
            objects.as_ref(),
            meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("reads as image/png"));

        // Size mismatch rejected
        let mut wrong_size = uploaded.clone();
        wrong_size.size += 1;
        let err = verify_blob_admission(
            &repo_did(),
            std::slice::from_ref(&wrong_size),
            objects.as_ref(),
            meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Artifact HTML rejection & valid creation by collaborator
        let mut tids = TidGenerator::new(6);
        let oid = "c".repeat(40);
        let err = plan_create_record(
            write_input(
                ARTIFACT_COLLECTION,
                None,
                Some(json!({
                    "subject": { "oid": oid },
                    "name": "evil.html",
                    "artifact": {
                        "ref": { "$link": uploaded.cid.to_string() },
                        "mimeType": "text/html",
                        "size": uploaded.size
                    }
                })),
                None,
            ),
            &collab_did(),
            UnixSeconds::new(100),
            || tids.next(1_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let PreparedRecordWrite::Write(art) = plan_create_record(
            write_input(
                ARTIFACT_COLLECTION,
                None,
                Some(json!({
                    "subject": { "oid": oid },
                    "name": "logo.png",
                    "artifact": {
                        "ref": { "$link": uploaded.cid.to_string() },
                        "mimeType": "image/png",
                        "size": uploaded.size
                    }
                })),
                None,
            ),
            &collab_did(),
            UnixSeconds::new(100),
            || tids.next(2_000),
            meta.as_ref(),
            objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        assert_eq!(art.address.collection().as_str(), ARTIFACT_COLLECTION);
    });
}

// ── 9. ACL & Standing Matrix + swap helpers
// ───────────────────────────────────

#[test]
fn acl_standing_matrix_and_swap_helpers() {
    let owner = Permission::new(RepoRole::Owner, false, ContributionPolicy::Collaborators);
    let blocked_owner = Permission::new(RepoRole::Owner, true, ContributionPolicy::Anyone);
    let collab = Permission::new(
        RepoRole::Collaborator,
        false,
        ContributionPolicy::Collaborators,
    );
    let admin_outsider = Permission::new(
        RepoRole::KnotAdmin { is_member: false },
        false,
        ContributionPolicy::Members,
    );
    let admin_member = Permission::new(
        RepoRole::KnotAdmin { is_member: true },
        false,
        ContributionPolicy::Members,
    );
    let member = Permission::new(RepoRole::Member, false, ContributionPolicy::Members);
    let stranger = Permission::new(RepoRole::Stranger, false, ContributionPolicy::Anyone);

    // Blocked owner loses all rights
    assert!(!blocked_owner.is_owner());
    assert!(!blocked_owner.contributes());
    assert!(!blocked_owner.moderates());
    assert!(!blocked_owner.allows(Opening::Ownership, SocialAction::Edit, true));
    assert!(!blocked_owner.allows(Opening::Reaction, SocialAction::Erase, true));

    // Ownership: owner alone
    assert!(owner.allows(Opening::Ownership, SocialAction::Edit, false));
    assert!(!collab.allows(Opening::Ownership, SocialAction::Edit, false));

    // Collaboration (LabelDef): owner & collaborator, NOT knot admin
    assert!(owner.allows(Opening::Collaboration, SocialAction::Open, false));
    assert!(collab.allows(Opening::Collaboration, SocialAction::Erase, false));
    assert!(!admin_member.allows(Opening::Collaboration, SocialAction::Open, false));

    // Triage (Artifact): owner/collab open, never edit, author/moderator erase
    assert!(collab.allows(Opening::Triage, SocialAction::Open, false));
    assert!(!collab.allows(Opening::Triage, SocialAction::Edit, true));
    assert!(admin_outsider.allows(Opening::Triage, SocialAction::Erase, false));
    assert!(member.allows(Opening::Triage, SocialAction::Erase, true));
    assert!(!member.allows(Opening::Triage, SocialAction::Erase, false));

    // Contribution policy Members distinguishes KnotAdmin membership
    assert!(!admin_outsider.contributes());
    assert!(admin_outsider.moderates());
    assert!(admin_member.contributes());
    assert!(member.contributes());
    assert!(stranger.allows(Opening::Contribution, SocialAction::Open, false));
    assert!(stranger.allows(Opening::Contribution, SocialAction::Edit, true));
    assert!(!stranger.allows(Opening::Contribution, SocialAction::Edit, false));
    assert!(!stranger.allows(Opening::Contribution, SocialAction::Erase, true));
    assert!(admin_outsider.allows(Opening::Contribution, SocialAction::Erase, false));

    // Swap helpers
    let c1 = RecordBody::from_cbor(&"v1").unwrap().cid();
    let c2 = RecordBody::from_cbor(&"v2").unwrap().cid();
    let uri = "at://did:plc:squid/org.tangled.track.ticket/1";
    assert!(reject_swap_commit(None).is_ok());
    assert!(reject_swap_commit(Some(&Value::Null)).is_ok());
    assert!(reject_swap_commit(Some(&json!(c1.to_string()))).is_err());
    assert!(verify_swap_cid(uri, c1, c1).is_ok());
    let mismatch = verify_swap_cid(uri, c1, c2).unwrap_err();
    assert_eq!(mismatch.status, StatusCode::CONFLICT);
    assert_eq!(
        require_swap_record(Some(&json!(c1.to_string()))).unwrap(),
        c1
    );
}

// ── 10. Private-space indexer allow & blocks records
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn indexer_allow_and_blocks_validation_cbor_and_write_rules() {
    block_on(async {
        let (priv_meta, priv_objects) =
            setup_repo(Visibility::Private, ContributionPolicy::Collaborators);
        let (pub_meta, pub_objects) = setup_repo(Visibility::Public, ContributionPolicy::Anyone);
        let now = UnixSeconds::new(1_755_090_096);
        let mut tids = TidGenerator::new(10);

        let mirror = prusik_types::ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let other_idx = prusik_types::ServiceDid::new("did:web:idx2.example.com").unwrap();

        // Seed initial blocks/self on private repo (mirrors createRepo
        // seeding).
        let blocks_init = prusik_social::IndexerBlocksRecord::empty(now, owner_did())
            .unwrap()
            .body()
            .unwrap();
        let blocks_init_cid = blocks_init.cid();
        let blocks_cbor_val: Value =
            serde_ipld_dagcbor::from_slice(blocks_init.as_bytes()).unwrap();
        assert_eq!(
            blocks_cbor_val["$type"],
            prusik_social::INDEXER_BLOCKS_COLLECTION
        );
        assert_eq!(blocks_cbor_val["indexers"], json!([]));
        assert_eq!(blocks_cbor_val["x-tngl-editor"], owner_did().as_str());
        assert_eq!(blocks_cbor_val["createdAt"], "2025-08-13T13:01:36Z");
        priv_meta.put_record(
            &repo_did(),
            StoredRecord {
                collection: prusik_social::indexer_blocks_collection(),
                rkey: RecordRkey::self_key(),
                cid: blocks_init_cid,
                body: Bytes::from(blocks_init.into_bytes()),
            },
            None,
        );

        // Seeded default allow record omits `ttl` in canonical DAG-CBOR and
        // contains all 9 official DEFAULT_INDEXER_READ_LXMS.
        let seeded_allow = prusik_social::IndexerAllowRecord::default_for_seeding(now, owner_did())
            .unwrap()
            .body()
            .unwrap();
        let seeded_val: Value = serde_ipld_dagcbor::from_slice(seeded_allow.as_bytes()).unwrap();
        assert_eq!(seeded_val["$type"], prusik_social::INDEXER_ALLOW_COLLECTION);
        assert!(seeded_val.get("ttl").is_none());
        assert_eq!(
            seeded_val["lxm"].as_array().unwrap().len(),
            prusik_social::DEFAULT_INDEXER_READ_LXMS.len()
        );
        assert_eq!(seeded_val["lxm"].as_array().unwrap().len(), 9);
        assert_eq!(seeded_val["x-tngl-editor"], owner_did().as_str());

        // Public repo rejects both allow and blocks mutations with 400.
        let err = plan_create_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                Some(json!({
                    "$type": prusik_social::INDEXER_ALLOW_COLLECTION,
                    "lxm": ["com.atproto.sync.getRepo"],
                })),
                None,
            ),
            &owner_did(),
            now,
            || tids.next(1_000),
            pub_meta.as_ref(),
            pub_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // createRecord on blocks -> 400; deleteRecord on blocks/allow -> 400.
        let err = plan_create_record(
            write_input(
                prusik_social::INDEXER_BLOCKS_COLLECTION,
                Some(SELF_RKEY),
                Some(json!({ "indexers": [] })),
                None,
            ),
            &owner_did(),
            now,
            || tids.next(2_000),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let err = plan_delete_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                None,
                None,
            ),
            &owner_did(),
            priv_meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("block the indexer instead"));

        let err = plan_delete_record(
            write_input(
                prusik_social::INDEXER_BLOCKS_COLLECTION,
                Some(SELF_RKEY),
                None,
                None,
            ),
            &owner_did(),
            priv_meta.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Validation rejections on allow: empty lxm, write lxm, ttl out of
        // range, ported did:web rkey.
        for bad_record in [
            json!({ "lxm": [] }),
            json!({ "lxm": ["com.atproto.repo.createRecord"] }),
            json!({ "lxm": ["org.tangled.git.receivePack"] }),
            json!({ "lxm": ["org.tangled.space.refreshLease"] }),
            json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 0 }),
            json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 86_399 }),
            json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 2_592_001 }),
        ] {
            let err = plan_create_record(
                write_input(
                    prusik_social::INDEXER_ALLOW_COLLECTION,
                    Some(mirror.as_str()),
                    Some(bad_record),
                    None,
                ),
                &owner_did(),
                now,
                || tids.next(3_000),
                priv_meta.as_ref(),
                priv_objects.as_ref(),
            )
            .await
            .unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
        }

        let err = plan_create_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some("did:web:localhost%3A3000"),
                Some(json!({ "lxm": ["com.atproto.sync.getRepo"] })),
                None,
            ),
            &owner_did(),
            now,
            || tids.next(3_100),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Stranger cannot create allow entry (403); collaborator CAN!
        let err = plan_create_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                Some(json!({
                    "lxm": ["com.atproto.sync.getRepo", "com.atproto.sync.getRepo"],
                    "ttl": 86_400,
                })),
                None,
            ),
            &stranger_did(),
            now,
            || tids.next(4_000),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        let PreparedRecordWrite::Write(allow_plan) = plan_create_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                Some(json!({
                    "lxm": ["com.atproto.sync.getRepo", "com.atproto.sync.getRepo"],
                    "ttl": 86_400,
                })),
                None,
            ),
            &collab_did(),
            now,
            || tids.next(4_100),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        let allow_cid = allow_plan.cid.unwrap();
        priv_meta.apply_plan(&repo_did(), &allow_plan);

        // Verify stored allow CBOR deduplicated lxm and preserved ttl.
        let stored_allow = priv_meta
            .record(
                &repo_did(),
                &prusik_social::indexer_allow_collection(),
                &RecordRkey::new(mirror.as_str()).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let stored_allow_val: Value = serde_ipld_dagcbor::from_slice(&stored_allow.body).unwrap();
        assert_eq!(stored_allow_val["lxm"], json!(["com.atproto.sync.getRepo"]));
        assert_eq!(stored_allow_val["ttl"], json!(86_400));
        assert_eq!(stored_allow_val["x-tngl-editor"], collab_did().as_str());

        // Duplicate createRecord -> 409 Conflict.
        let err = plan_create_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                Some(json!({ "lxm": ["com.atproto.sync.getRepo"] })),
                None,
            ),
            &owner_did(),
            now,
            || tids.next(4_200),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);

        // putRecord on allow: collaborator -> 403; owner with wrong swapRecord
        // -> 409 InvalidSwap; owner with valid swapRecord -> succeeds &
        // preserves createdAt.
        let err = plan_put_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                Some(json!({ "lxm": ["org.tangled.space.listSpaces"] })),
                Some(allow_cid),
            ),
            &collab_did(),
            UnixSeconds::new(now.get() + 60),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        let err = plan_put_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                Some(json!({ "lxm": ["org.tangled.space.listSpaces"] })),
                Some(blocks_init_cid),
            ),
            &owner_did(),
            UnixSeconds::new(now.get() + 60),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);

        let PreparedRecordWrite::Write(allow_edit) = plan_put_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                Some(json!({ "lxm": ["org.tangled.space.listSpaces"] })),
                Some(allow_cid),
            ),
            &owner_did(),
            UnixSeconds::new(now.get() + 60),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        priv_meta.apply_plan(&repo_did(), &allow_edit);
        let edited_allow = priv_meta
            .record(
                &repo_did(),
                &prusik_social::indexer_allow_collection(),
                &RecordRkey::new(mirror.as_str()).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let edited_val: Value = serde_ipld_dagcbor::from_slice(&edited_allow.body).unwrap();
        assert!(edited_val.get("ttl").is_none());
        assert_eq!(edited_val["createdAt"], "2025-08-13T13:01:36Z");
        assert_eq!(edited_val["x-tngl-editor"], owner_did().as_str());

        // putRecord on blocks/self: wrong rkey -> 400; collaborator -> 403;
        // owner with valid swapRecord deduplicates indexers.
        let err = plan_put_record(
            write_input(
                prusik_social::INDEXER_BLOCKS_COLLECTION,
                Some("other"),
                Some(json!({ "indexers": [other_idx.as_str()] })),
                Some(blocks_init_cid),
            ),
            &owner_did(),
            now,
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let err = plan_put_record(
            write_input(
                prusik_social::INDEXER_BLOCKS_COLLECTION,
                Some(SELF_RKEY),
                Some(json!({ "indexers": [other_idx.as_str()] })),
                Some(blocks_init_cid),
            ),
            &collab_did(),
            now,
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        let PreparedRecordWrite::Write(blocks_edit) = plan_put_record(
            write_input(
                prusik_social::INDEXER_BLOCKS_COLLECTION,
                Some(SELF_RKEY),
                Some(json!({
                    "indexers": [other_idx.as_str(), other_idx.as_str()]
                })),
                Some(blocks_init_cid),
            ),
            &owner_did(),
            UnixSeconds::new(now.get() + 120),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap() else {
            panic!("expected Write");
        };
        priv_meta.apply_plan(&repo_did(), &blocks_edit);
        let stored_blocks = priv_meta
            .record(
                &repo_did(),
                &prusik_social::indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            prusik_social::decode_indexer_blocks(&stored_blocks.body).unwrap(),
            vec![other_idx.clone()]
        );

        // Creating an allow entry for a blocked indexer -> 403 Forbidden.
        let err = plan_create_record(
            write_input(
                prusik_social::INDEXER_ALLOW_COLLECTION,
                Some(other_idx.as_str()),
                Some(json!({ "lxm": ["com.atproto.sync.getRepo"] })),
                None,
            ),
            &owner_did(),
            now,
            || tids.next(5_000),
            priv_meta.as_ref(),
            priv_objects.as_ref(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
    });
}
