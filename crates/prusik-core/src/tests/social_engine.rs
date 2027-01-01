use std::collections::BTreeMap;

use bytes::Bytes;
use futures::executor::block_on;
use http::StatusCode;
use prusik_ports::{
    CommitRow, HostedRepo, RecordWriteKind, RepoMetaStore, SocialIndexEntry, SocialStanding,
    StoredBlobMeta, StoredRecord,
};
use prusik_testutil::{MemObjectStore, MemRepoMetaStore};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, LabelKey, ObjectFormat, Oid, RecordAddress,
    RecordCid, RecordCollection, RecordRkey, RefName, RepoDid, RepoName, RepoRkey, RepoRole,
    ServiceDid, TidClock, UnixSeconds, Visibility, WireError, WireErrorDetail, dag_cbor_cid,
    decode_hex,
};
use serde_json::{Value, json};

use crate::social::{
    ARTIFACT_COLLECTION, COLLABORATOR_COLLECTION, COMMENT_COLLECTION, ClaimedBlob, CommentRecord,
    DecodedIndexerAllow, GIT_REFS_COLLECTION, IMAGE_EMBED_TYPE, INDEXER_ALLOW_COLLECTION,
    INDEXER_BLOCKS_COLLECTION, IndexerAllowRecord, IndexerBlocksRecord, LABEL_DEF_COLLECTION,
    MANIFEST_COLLECTION, ManifestMeta, ManifestRecord, MarkdownMarkup, MarkupEmbed, Opening,
    PATCH_COLLECTION, PatchRecord, PatchSource, PreparedRecordWrite, REACTION_COLLECTION,
    ReactionKind, ReactionRecord, RecordWritePlan, RefsRecord, SELF_RKEY, SocialAction,
    SocialActor, SocialResult, StrongRef, SubmitPatchInput, TICKET_COLLECTION, TicketRecord,
    TicketState, VIDEO_EMBED_TYPE, WriteRecordInput, blob_object_key, comment_collection,
    decode_indexer_allow, decode_indexer_blocks, decode_manifest_spindle, detect_mime,
    encode_ref_component, encode_refs_bytes, indexer_allow_collection, indexer_blocks_collection,
    is_html_mime, keep_ref, label_def_collection, manifest_collection, patch_collection,
    patch_keep_refs, plan_create_record, plan_delete_record, plan_put_record, plan_submit_patch,
    reaction_collection, sniff_mime, ticket_collection, validate_upload_blob,
    verify_blob_admission,
};

fn repo_did() -> RepoDid {
    RepoDid::new("did:plc:squid").unwrap()
}

fn did(s: &str) -> AccountDid {
    AccountDid::new(s).unwrap()
}

fn owner_did() -> AccountDid {
    did("did:plc:owner1111111111111111111")
}

fn collab_did() -> AccountDid {
    did("did:plc:collab111111111111111111")
}

fn stranger_did() -> AccountDid {
    did("did:plc:stranger1111111111111111")
}

fn other_did() -> AccountDid {
    did("did:plc:other1111111111111111111")
}

fn write_input(
    col: &str,
    rkey: Option<&str>,
    record: Option<Value>,
    swap: Option<RecordCid>,
) -> WriteRecordInput {
    WriteRecordInput {
        repo: repo_did(),
        collection: col.to_owned(),
        rkey: rkey.map(str::to_owned),
        record,
        swap_record: swap.map(|c| Value::String(c.to_string())),
        swap_commit: None,
    }
}

fn unwrap_plan(p: PreparedRecordWrite) -> Box<RecordWritePlan> {
    match p {
        PreparedRecordWrite::Write(plan) => plan,
        PreparedRecordWrite::NoOpExisting { .. } => panic!("expected Write"),
    }
}

fn cbor_val(bytes: &[u8]) -> Value {
    serde_ipld_dagcbor::from_slice(bytes).unwrap()
}

struct Env {
    hosted: HostedRepo,
    meta: MemRepoMetaStore,
    objects: MemObjectStore,
    tids: TidClock,
    now: i64,
}

impl Env {
    fn new(visibility: Visibility, policy: ContributionPolicy) -> Self {
        let meta = MemRepoMetaStore::default();
        let did = repo_did();
        let owner = owner_did();
        let ts = UnixSeconds::new(1_755_090_096);

        let hosted = HostedRepo {
            did: did.clone(),
            owner: owner.clone(),
            rkey: RepoRkey::new("anemone").unwrap(),
            name: RepoName::new("Anemone").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility,
            contribution_policy: policy,
            default_branch: BranchName::new("main").unwrap(),
            description: Some("tidepool".into()),
            created_at_secs: ts,
        };

        meta.add_repo(hosted.clone());
        let cb = prusik_types::RecordBody::from_cbor(&"collab").unwrap();
        let crec = StoredRecord {
            collection: RecordCollection::new(COLLABORATOR_COLLECTION).unwrap(),
            rkey: RecordRkey::new(collab_did().as_str()).unwrap(),
            cid: cb.cid(),
            body: Bytes::from(cb.into_bytes()),
        };
        meta.put_record(&did, &crec, None);

        let mm = ManifestMeta {
            description: Some("tidepool".into()),
            contribution_policy: Some(policy),
            visibility: Some(visibility),
            ..Default::default()
        };

        let mb = ManifestRecord::new(
            owner.clone(),
            RepoName::new("Anemone").unwrap(),
            mm,
            ts,
            owner,
        )
        .unwrap()
        .body()
        .unwrap();

        let mrec = StoredRecord {
            collection: manifest_collection(),
            rkey: RecordRkey::self_key(),
            cid: mb.cid(),
            body: Bytes::from(mb.into_bytes()),
        };
        meta.put_record(&did, &mrec, None);

        Self {
            hosted,
            meta,
            objects: MemObjectStore::new(),
            tids: TidClock::new(1),
            now: 1_755_090_096,
        }
    }

    fn apply(&self, plan: &RecordWritePlan) {
        self.meta
            .apply_record_write(&repo_did(), plan.write.clone());
    }

    async fn rec(&self, col: &RecordCollection, rkey: &str) -> StoredRecord {
        let rk = RecordRkey::new(rkey).unwrap();

        self.meta
            .record(&repo_did(), col, &rk)
            .await
            .unwrap()
            .unwrap()
    }

    async fn actor<'a>(&self, did: &'a AccountDid) -> SocialResult<SocialActor<'a>> {
        let standing = self.meta.social_standing(&repo_did(), did).await?;
        Ok(SocialActor { did, standing })
    }

    async fn create(
        &self,
        who: &AccountDid,
        col: &str,
        rk: Option<&str>,
        rec: Value,
    ) -> SocialResult<PreparedRecordWrite> {
        let inp = write_input(col, rk, Some(rec), None);
        let actor = self.actor(who).await?;
        let now = UnixSeconds::new(self.now);

        plan_create_record(
            &self.hosted,
            inp,
            actor,
            now,
            || self.tids.next(1_000),
            &self.meta,
            &self.objects,
        )
        .await
    }

    async fn c_ok(
        &self,
        who: &AccountDid,
        col: &str,
        rk: Option<&str>,
        rec: Value,
    ) -> Box<RecordWritePlan> {
        let plan = unwrap_plan(self.create(who, col, rk, rec).await.unwrap());
        self.apply(&plan);

        plan
    }

    async fn c_err(&self, who: &AccountDid, col: &str, rk: Option<&str>, rec: Value) -> WireError {
        self.create(who, col, rk, rec).await.unwrap_err()
    }

    async fn put(
        &self,
        who: &AccountDid,
        col: &str,
        rk: &str,
        rec: Value,
        swap: RecordCid,
    ) -> SocialResult<PreparedRecordWrite> {
        let inp = write_input(col, Some(rk), Some(rec), Some(swap));
        let actor = self.actor(who).await?;

        plan_put_record(
            &self.hosted,
            inp,
            actor,
            UnixSeconds::new(self.now),
            &self.meta,
            &self.objects,
        )
        .await
    }

    async fn p_ok(
        &self,
        who: &AccountDid,
        col: &str,
        rk: &str,
        rec: Value,
        swap: RecordCid,
    ) -> Box<RecordWritePlan> {
        let plan = unwrap_plan(self.put(who, col, rk, rec, swap).await.unwrap());
        self.apply(&plan);

        plan
    }

    async fn p_err(
        &self,
        who: &AccountDid,
        col: &str,
        rk: &str,
        rec: Value,
        swap: RecordCid,
    ) -> WireError {
        self.put(who, col, rk, rec, swap).await.unwrap_err()
    }

    async fn del(
        &self,
        who: &AccountDid,
        col: &str,
        rk: &str,
        swap: Option<RecordCid>,
    ) -> SocialResult<PreparedRecordWrite> {
        let inp = write_input(col, Some(rk), None, swap);
        plan_delete_record(&self.hosted, inp, self.actor(who).await?, &self.meta).await
    }

    async fn d_ok(
        &self,
        who: &AccountDid,
        col: &str,
        rk: &str,
        swap: Option<RecordCid>,
    ) -> Box<RecordWritePlan> {
        let plan = unwrap_plan(self.del(who, col, rk, swap).await.unwrap());
        self.apply(&plan);

        plan
    }

    async fn patch(
        &self,
        who: &AccountDid,
        input: SubmitPatchInput,
    ) -> SocialResult<PreparedRecordWrite> {
        plan_submit_patch(
            &self.hosted,
            input,
            self.actor(who).await?,
            UnixSeconds::new(self.now),
            &self.meta,
        )
        .await
    }
}

// Frozen DAG-CBOR byte parity with Tangled 1.0 knot2

#[test]
fn frozen_dag_cbor_vectors_match_knot2_byte_for_byte() {
    let ed = did("did:plc:3fwecdnvtcscjnrx2p4n7alz");
    let squid = repo_did();
    let rkey = RecordRkey::new("3lubrptx57d22").unwrap();
    let subject = StrongRef {
        address: RecordAddress::new(ticket_collection(), rkey.clone()).unwrap(),
        cid: RecordCid::new(dag_cbor_cid(b"subject")).unwrap(),
    };
    let md = |t: &str| MarkdownMarkup {
        text: t.into(),
        blobs: None,
        mentions: None,
    };

    let ticket = TicketRecord {
        title: "kelp".into(),
        body: Some(md("forest")),
        state: TicketState::Open,
        tangled_labels: None,
        assignees: None,
        target_branch: None,
        created_at: "2025-08-13T13:01:36Z".into(),
        editor: ed.clone(),
    };

    let exp_ticket = decode_hex(
        "a664626f6479a2647465787466666f72657374652474797065781b6f72672e74616e676c65642e6d61726b75702e6d61726b646f776e65247479706578186f72672e74616e676c65642e747261636b2e7469636b6574657374617465646f70656e657469746c65a26474657874646b656c7065247479706578226f72672e74616e676c65642e6d61726b75702e6d61726b646f776e23696e6c696e656963726561746564417474323032352d30382d31335431333a30313a33365a6d782d746e676c2d656469746f7278206469643a706c633a3366776563646e76746373636a6e72783270346e37616c7a",
    )
    .unwrap();
    assert_eq!(ticket.body().unwrap().as_bytes(), exp_ticket.as_slice());

    let comment = CommentRecord {
        repo: squid.clone(),
        subject: subject.clone(),
        body: md("kelp"),
        reply_to: None,
        embed: None,
        created_at: "1970-01-01T00:00:01Z".into(),
        editor: ed.clone(),
    };
    let exp_comment = decode_hex(
        "a564626f6479a26474657874646b656c70652474797065781b6f72672e74616e676c65642e6d61726b75702e6d61726b646f776e65247479706578186f72672e74616e676c65642e666565642e636f6d6d656e74677375626a656374a363636964783b62616679726569666a6a6570757967377877646837786c6f6c756c6e793661756f6a6d3773717a366c6c687137686966346466757068726973696963757269783961743a2f2f6469643a706c633a73717569642f6f72672e74616e676c65642e747261636b2e7469636b65742f336c7562727074783537643232652474797065781a636f6d2e617470726f746f2e7265706f2e7374726f6e675265666963726561746564417474313937302d30312d30315430303a30303a30315a6d782d746e676c2d656469746f7278206469643a706c633a3366776563646e76746373636a6e72783270346e37616c7a",
    )
    .unwrap();
    assert_eq!(comment.body().unwrap().as_bytes(), exp_comment.as_slice());

    let reaction = ReactionRecord {
        repo: squid,
        subject,
        reaction: ReactionKind::new("❤️").unwrap(),
        created_at: "1970-01-01T00:00:01Z".into(),
        editor: ed.clone(),
    };
    let exp_reaction = decode_hex(
        "a565247479706578196f72672e74616e676c65642e666565642e7265616374696f6e677375626a656374a363636964783b62616679726569666a6a6570757967377877646837786c6f6c756c6e793661756f6a6d3773717a366c6c687137686966346466757068726973696963757269783961743a2f2f6469643a706c633a73717569642f6f72672e74616e676c65642e747261636b2e7469636b65742f336c7562727074783537643232652474797065781a636f6d2e617470726f746f2e7265706f2e7374726f6e67526566687265616374696f6e66e29da4efb88f6963726561746564417474313937302d30312d30315430303a30303a30315a6d782d746e676c2d656469746f7278206469643a706c633a3366776563646e76746373636a6e72783270346e37616c7a",
    )
    .unwrap();
    assert_eq!(reaction.body().unwrap().as_bytes(), exp_reaction.as_slice());

    let (oa, ob) = (
        Oid::from_hex(&"a".repeat(40)).unwrap(),
        Oid::from_hex(&"b".repeat(40)).unwrap(),
    );
    let patch = PatchRecord::new(rkey.clone(), oa, ob, None, UnixSeconds::new(1), ed.clone());
    let exp_patch = decode_hex(
        "a66462617365a2636f6964782861616161616161616161616161616161616161616161616161616161616161616161616161616161652474797065736f72672e74616e676c65642e6769742e6f69646468656164a2636f6964782862626262626262626262626262626262626262626262626262626262626262626262626262626262652474797065736f72672e74616e676c65642e6769742e6f696465247479706578186f72672e74616e676c65642e7265766965772e7061746368667469636b65746d336c75627270747835376432326963726561746564417474313937302d30312d30315430303a30303a30315a6d782d746e676c2d656469746f7278206469643a706c633a3366776563646e76746373636a6e72783270346e37616c7a",
    )
    .unwrap();
    assert_eq!(patch.body().unwrap().as_bytes(), exp_patch.as_slice());

    let src = PatchSource {
        repo: RepoDid::new(ed.as_str()).unwrap(),
        branch: BranchName::new("feat/kelp").unwrap(),
    };
    let val = cbor_val(
        PatchRecord::new(rkey, oa, ob, Some(src), UnixSeconds::new(1), ed)
            .body()
            .unwrap()
            .as_bytes(),
    );

    assert_eq!(val["source"]["$type"], "org.tangled.review.patch#source");
    assert_eq!(val["source"]["branch"], "feat/kelp");
}

#[test]
fn claimed_blob_preserves_dag_cbor_tag42_and_json_link_encoding() {
    let png = b"\x89PNG\r\n\x1a\ntag42-check";
    let blob = validate_upload_blob(png, None).unwrap();

    let jv = serde_json::to_value(&blob).unwrap();
    assert_eq!(
        jv,
        json!({ "$type": "blob", "ref": { "$link": blob.cid.to_string() }, "mimeType": "image/png", "size": png.len() })
    );
    assert_eq!(serde_json::from_value::<ClaimedBlob>(jv).unwrap(), blob);

    let cbor = serde_ipld_dagcbor::to_vec(&blob).unwrap();
    assert!(cbor.windows(2).any(|w| w == [0xd8, 0x2a]));
    assert_eq!(
        serde_ipld_dagcbor::from_slice::<ClaimedBlob>(&cbor).unwrap(),
        blob
    );

    let body = MarkdownMarkup {
        text: "look".into(),
        blobs: Some(vec![MarkupEmbed::Image(blob)]),
        mentions: None,
    };

    let ticket = TicketRecord {
        title: "with image".into(),
        body: Some(body),
        state: TicketState::Open,
        tangled_labels: None,
        assignees: None,
        target_branch: None,
        created_at: "2025-08-13T13:01:36Z".into(),
        editor: owner_did(),
    };

    assert!(
        ticket
            .body()
            .unwrap()
            .as_bytes()
            .windows(2)
            .any(|w| w == [0xd8, 0x2a])
    );
}

#[test]
fn shared_cbor_decoders_handle_valid_partial_and_corrupt_inputs() {
    let enc = |v: Value| serde_ipld_dagcbor::to_vec(&v).unwrap();
    let sp = enc(json!({ "spindle": "did:web:spindle.example.com#tangled_spindle" }));
    assert_eq!(
        decode_manifest_spindle(&sp).as_deref(),
        Some("did:web:spindle.example.com#tangled_spindle")
    );
    assert_eq!(
        decode_manifest_spindle(&enc(json!({ "spindle": "" }))),
        None
    );
    assert_eq!(decode_manifest_spindle(&[0xff]), None);

    let full = IndexerAllowRecord::default_for_seeding(UnixSeconds::new(10), owner_did())
        .body()
        .unwrap();
    let dec = decode_indexer_allow(full.as_bytes()).unwrap();
    assert_eq!(dec.ttl, None);
    assert_eq!(dec.lxm.as_ref().map(Vec::len), Some(9));
    assert_eq!(
        decode_indexer_allow(&enc(json!({ "ttl": 86_400 }))),
        Some(DecodedIndexerAllow {
            lxm: None,
            ttl: Some(86_400)
        })
    );
    assert_eq!(decode_indexer_allow(&[0xff]), None);
}

#[test]
fn manifest_enforces_owner_self_rkey_immutable_declaration_and_visibility() {
    block_on(async {
        let env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let cur = env.rec(&manifest_collection(), SELF_RKEY).await;
        let (owner, collab) = (owner_did(), collab_did());
        let col = MANIFEST_COLLECTION;

        let mk = |ov: Value| {
            let mut b = json!({
                "$type": col,
                "declaration": { "$type": "org.tangled.repo.manifest#declaration", "owner": owner.as_str(), "name": "Anemone" },
                "description": "updated description",
                "topics": ["git", "rust"],
                "contributionPolicy": "members",
                "visibility": "public",
                "createdAt": "2025-08-13T13:01:36Z"
            });
            for (k, v) in ov.as_object().unwrap() {
                b[k] = v.clone();
            }

            b
        };

        let cases = [
            (&collab, SELF_RKEY, mk(json!({})), StatusCode::FORBIDDEN),
            (&owner, "other", mk(json!({})), StatusCode::BAD_REQUEST),
            (
                &owner,
                SELF_RKEY,
                mk(json!({ "declaration": { "owner": owner.as_str(), "name": "Renamed" } })),
                StatusCode::BAD_REQUEST,
            ),
            (
                &owner,
                SELF_RKEY,
                mk(json!({ "visibility": "private" })),
                StatusCode::BAD_REQUEST,
            ),
            (
                &owner,
                SELF_RKEY,
                mk(json!({ "description": "e\u{301}".repeat(141) })),
                StatusCode::BAD_REQUEST,
            ),
            (
                &owner,
                SELF_RKEY,
                mk(json!({ "topics": vec!["git"; 51] })),
                StatusCode::BAD_REQUEST,
            ),
            (
                &owner,
                SELF_RKEY,
                mk(json!({ "topics": ["é".repeat(26)] })),
                StatusCode::BAD_REQUEST,
            ),
        ];

        for (who, rk, body, status) in cases {
            assert_eq!(
                env.p_err(who, col, rk, body, cur.cid).await.status(),
                status
            );
        }

        let body = mk(json!({ "description": "e\u{301}".repeat(140) }));
        let plan = env.p_ok(&owner, col, SELF_RKEY, body, cur.cid).await;
        let fx = plan.manifest_effects.unwrap();
        assert_eq!(
            (fx.policy, fx.publish),
            (Some(ContributionPolicy::Members), false)
        );

        let penv = Env::new(Visibility::Private, ContributionPolicy::Collaborators);
        let pcur = penv.rec(&manifest_collection(), SELF_RKEY).await;
        let mut no_vis = mk(json!({ "contributionPolicy": "collaborators" }));
        no_vis.as_object_mut().unwrap().remove("visibility");
        assert_eq!(
            penv.p_err(&owner, col, SELF_RKEY, no_vis, pcur.cid)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        let pub_b = mk(json!({ "contributionPolicy": "collaborators", "visibility": "public" }));
        assert!(
            penv.p_ok(&owner, col, SELF_RKEY, pub_b, pcur.cid)
                .await
                .manifest_effects
                .unwrap()
                .publish
        );
    });
}

#[test]
fn git_refs_encode_filters_internal_supports_sha1_sha256_and_blocks_direct_writes() {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WireRefs {
        #[serde(rename = "$type")]
        record_type: String,
        default_branch: String,
        #[serde(with = "serde_bytes")]
        refs: Vec<u8>,
    }

    let sha1 = Oid::from_hex(&"1".repeat(40)).unwrap();
    let sha256 = Oid::from_hex(&"2".repeat(64)).unwrap();
    let keep =
        RefName::new("refs/tngl/keep/did%3aplc%3asquid/org.tangled.review.patch/abc/111").unwrap();
    let map = BTreeMap::from([
        (RefName::new("refs/tags/v1.0").unwrap(), sha1),
        (RefName::new("refs/heads/main").unwrap(), sha256),
        (keep, sha1),
    ]);
    let encoded = encode_refs_bytes(&map);
    let expected = format!("{sha256} refs/heads/main\n{sha1} refs/tags/v1.0\n");
    assert_eq!(std::str::from_utf8(&encoded).unwrap(), expected);

    let record = RefsRecord::new(BranchName::new("main").unwrap(), encoded);
    let body = record.to_record_body().unwrap();
    assert_eq!(
        serde_ipld_dagcbor::from_slice::<RefsRecord>(body.as_bytes()).unwrap(),
        record
    );

    let wire: WireRefs = serde_ipld_dagcbor::from_slice(body.as_bytes()).unwrap();
    assert_eq!(wire.record_type, GIT_REFS_COLLECTION);
    assert_eq!(wire.default_branch, "main");
    assert_eq!(wire.refs.as_slice(), expected.as_bytes());

    block_on(async {
        let env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let err = env
            .c_err(
                &owner_did(),
                GIT_REFS_COLLECTION,
                Some(SELF_RKEY),
                json!({}),
            )
            .await;

        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    });
}

#[test]
fn collaborator_owner_only_and_rejects_self() {
    block_on(async {
        let env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let (owner, collab, stranger) = (owner_did(), collab_did(), stranger_did());
        let col = COLLABORATOR_COLLECTION;
        let grant = json!({ "$type": col });

        for (who, subj, st) in [
            (&owner, &owner, StatusCode::BAD_REQUEST),
            (&collab, &stranger, StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                env.c_err(who, col, Some(subj.as_str()), grant.clone())
                    .await
                    .status(),
                st
            );
        }

        let plan = env
            .c_ok(&owner, col, Some(stranger.as_str()), grant.clone())
            .await;
        assert_eq!(plan.address.rkey().as_str(), stranger.as_str());
        assert_eq!(
            env.p_err(&owner, col, stranger.as_str(), grant, plan.cid.unwrap())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            env.d_ok(&owner, col, stranger.as_str(), None)
                .await
                .write
                .kind,
            RecordWriteKind::Delete
        );
    });
}

#[test]
fn label_def_normalizes_color_allows_collaborators_and_retires_erased_slug() {
    block_on(async {
        let env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let (owner, collab, stranger) = (owner_did(), collab_did(), stranger_did());
        let col = LABEL_DEF_COLLECTION;
        let b1 = json!({ "name": "Bug", "color": "#ff00aa" });
        assert_eq!(
            env.c_err(&stranger, col, Some("bug"), b1).await.status(),
            StatusCode::FORBIDDEN
        );

        let b2 = json!({ "name": "Bug", "color": "#79ffe1" });
        let plan = env.c_ok(&collab, col, Some("bug"), b2).await;
        let cid = plan.cid.unwrap();

        let RecordWriteKind::Put { ref body, .. } = plan.write.kind else {
            panic!("Put")
        };

        assert_eq!(cbor_val(body)["color"], "#79FFE1");

        let dup = env
            .c_err(&owner, col, Some("bug"), json!({ "name": "Bug 2" }))
            .await;
        assert_eq!(
            (dup.status(), dup.code()),
            (StatusCode::CONFLICT, "Conflict")
        );

        env.d_ok(&collab, col, "bug", Some(cid)).await;
        let res = env
            .c_err(&owner, col, Some("bug"), json!({ "name": "Resurrected" }))
            .await;
        assert_eq!(
            (res.status(), res.code()),
            (StatusCode::CONFLICT, "Conflict")
        );
    });
}

#[test]
fn ticket_lifecycle_labels_branches_assignees_and_swap_errors() {
    block_on(async {
        let env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let (owner, collab, stranger) = (owner_did(), collab_did(), stranger_did());
        let col = TICKET_COLLECTION;
        let main_ref = RefName::new("refs/heads/main").unwrap();
        env.meta.set_ref(
            &repo_did(),
            &main_ref,
            Oid::from_hex(&"a".repeat(40)).unwrap(),
        );

        let good = json!({ "name": "Good", "color": "#0f0" });
        env.c_ok(&owner, LABEL_DEF_COLLECTION, Some("good"), good)
            .await;

        let old_rk = RecordRkey::composed(LabelKey::new("old").unwrap());
        let old_rec = StoredRecord {
            collection: label_def_collection(),
            rkey: old_rk.clone(),
            cid: RecordCid::new(dag_cbor_cid(b"old")).unwrap(),
            body: Bytes::new(),
        };
        let old_idx = SocialIndexEntry {
            collection: label_def_collection(),
            rkey: old_rk,
            author: owner.clone(),
            parent: None,
            erased: true,
        };
        env.meta.put_record(&repo_did(), &old_rec, Some(&old_idx));

        let cases = [
            (
                Some("99"),
                json!({ "title": "Fix bug" }),
                StatusCode::BAD_REQUEST,
            ),
            (
                None,
                json!({ "title": "Fix bug", "assignees": [owner.as_str()] }),
                StatusCode::FORBIDDEN,
            ),
            (
                None,
                json!({ "title": "Fix bug", "targetBranch": "missing" }),
                StatusCode::BAD_REQUEST,
            ),
            (
                None,
                json!({ "title": "Fix bug", "tangledLabels": [{ "key": "old" }] }),
                StatusCode::BAD_REQUEST,
            ),
        ];

        for (rk, rec, st) in cases {
            assert_eq!(env.c_err(&stranger, col, rk, rec).await.status(), st);
        }

        // Deterministic label error ordering.
        for (keys, n1, n2) in [
            (vec!["good", "old", "nope"], "old", "deleted"),
            (vec!["nope", "old"], "nope", "isn't a label def"),
        ] {
            let labels: Vec<Value> = keys.into_iter().map(|k| json!({ "key": k })).collect();
            let err = env
                .c_err(
                    &stranger,
                    col,
                    None,
                    json!({ "title": "Ord", "tangledLabels": labels }),
                )
                .await;
            assert_eq!(err.status(), StatusCode::BAD_REQUEST);
            assert!(err.message().contains(n1) && err.message().contains(n2));
        }

        let open = json!({ "title": "Fix bug", "body": "Details", "targetBranch": "main", "tangledLabels": [{ "key": "good" }] });
        let t1 = env.c_ok(&stranger, col, None, open).await;
        assert_eq!(t1.address.rkey().as_str(), "1");

        let t1_cid = t1.cid.unwrap();

        let wrong_cid = RecordCid::new(dag_cbor_cid(b"stale")).unwrap();
        let err = env
            .p_err(&stranger, col, "1", json!({ "title": "Edited" }), wrong_cid)
            .await;
        assert_eq!(
            (err.status(), err.code()),
            (StatusCode::CONFLICT, "InvalidSwap")
        );

        let exp_uri = format!("at://{}/{col}/1", repo_did().as_str());
        assert_eq!(
            err.detail(),
            Some(&WireErrorDetail::InvalidSwap {
                uri: exp_uri,
                cid: t1_cid
            })
        );

        let mut with_sc = write_input(
            col,
            Some("1"),
            Some(json!({ "title": "Edited" })),
            Some(t1_cid),
        );
        with_sc.swap_commit = Some(json!(t1_cid.to_string()));

        let actor = env.actor(&stranger).await.unwrap();
        let sc = plan_put_record(
            &env.hosted,
            with_sc,
            actor,
            UnixSeconds::new(20),
            &env.meta,
            &env.objects,
        )
        .await;
        assert_eq!(sc.unwrap_err().status(), StatusCode::BAD_REQUEST);

        let closed = json!({ "title": "Fix bug", "body": "Details", "state": "closed", "targetBranch": "main", "tangledLabels": [{ "key": "good" }] });
        let t1c = env.p_ok(&stranger, col, "1", closed.clone(), t1_cid).await;
        let t1c_cid = t1c.cid.unwrap();
        assert_eq!(
            env.p_err(&stranger, col, "1", closed, t1c_cid)
                .await
                .status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            env.del(&stranger, col, "1", Some(t1c_cid))
                .await
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );

        env.d_ok(&collab, col, "1", Some(t1c_cid)).await;
        let t2 = env
            .c_ok(&stranger, col, None, json!({ "title": "Second" }))
            .await;
        assert_eq!(t2.address.rkey().as_str(), "2");
    });
}

#[test]
fn comment_immutability_and_reaction_idempotency() {
    block_on(async {
        let env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let (owner, stranger) = (owner_did(), stranger_did());
        let (cc, rc) = (COMMENT_COLLECTION, REACTION_COLLECTION);
        let t1 = env
            .c_ok(&owner, TICKET_COLLECTION, None, json!({ "title": "One" }))
            .await;
        let t2 = env
            .c_ok(&owner, TICKET_COLLECTION, None, json!({ "title": "Two" }))
            .await;
        let (t1_cid, t2_cid) = (t1.cid.unwrap(), t2.cid.unwrap());
        let t1_uri = format!("at://{}/{TICKET_COLLECTION}/1", repo_did().as_str());
        let t2_uri = format!("at://{}/{TICKET_COLLECTION}/2", repo_did().as_str());
        let t1_ref = json!({ "uri": t1_uri, "cid": t1_cid.to_string() });

        let c1_rec = json!({
            "subject": { "uri": t1_uri, "cid": { "$link": t1_cid.to_string() } },
            "body": { "text": "hello world" },
            "embed": { "$type": "org.tangled.embed.commit", "repo": repo_did().as_str(), "commit": { "oid": "b".repeat(40) } }
        });
        let c1 = env.c_ok(&stranger, cc, None, c1_rec).await;
        assert_eq!(c1.address.collection(), &comment_collection());

        let (c1_rk, c1_cid) = (c1.address.rkey().as_str().to_owned(), c1.cid.unwrap());

        let retarget = json!({ "subject": { "uri": t2_uri, "cid": t2_cid.to_string() }, "body": { "text": "retargeted" } });
        assert_eq!(
            env.p_err(&stranger, cc, &c1_rk, retarget, c1_cid)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        let react = json!({ "subject": t1_ref, "reaction": "🔥" });
        let r1 = env.c_ok(&stranger, rc, None, react.clone()).await;
        assert_eq!(r1.address.collection(), &reaction_collection());

        let r1_cid = r1.cid.unwrap();
        let dup = env
            .create(&stranger, rc, None, react.clone())
            .await
            .unwrap();
        assert_eq!(
            dup,
            PreparedRecordWrite::NoOpExisting {
                address: r1.address.clone(),
                cid: r1_cid
            }
        );

        let bad = json!({ "subject": t1_ref, "reaction": "🔥🔥" });
        assert_eq!(
            env.c_err(&stranger, rc, None, bad).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            env.p_err(&stranger, rc, r1.address.rkey().as_str(), react, r1_cid)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(matches!(
            env.del(&stranger, rc, r1.address.rkey().as_str(), Some(r1_cid))
                .await
                .unwrap(),
            PreparedRecordWrite::Write(_)
        ));

        let c1_uri = format!("at://{}/{cc}/{c1_rk}", repo_did().as_str());
        let reply_rec = json!({
            "subject": t1_ref,
            "replyTo": { "uri": c1_uri, "cid": c1_cid.to_string() },
            "body": { "text": "replying to @alice", "mentions": [{ "$type": "org.tangled.markup.markdown#mentionUser", "handle": "alice.bsky.social", "did": owner.as_str() }] }
        });
        let reply = env.c_ok(&owner, cc, None, reply_rec).await;
        let (rrk, rcid) = (reply.address.rkey().as_str().to_owned(), reply.cid.unwrap());
        let drop_rt = json!({ "subject": t1_ref, "body": { "text": "dropped replyTo" } });

        assert_eq!(
            env.p_err(&owner, cc, &rrk, drop_rt, rcid).await.status(),
            StatusCode::BAD_REQUEST
        );
    });
}

#[test]
fn keep_ref_encoding_submit_patch_and_batched_ancestry() {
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
    assert_eq!(
        patch_keep_refs(&repo_did(), addr.rkey(), oid, oid)
            .unwrap()
            .len(),
        1
    );

    block_on(async {
        let env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let (owner, stranger, other) = (owner_did(), stranger_did(), other_did());
        let [base, mid, head, tip, unrelated, tree] =
            ["1", "2", "3", "4", "5", "9"].map(|c| Oid::from_hex(&c.repeat(40)).unwrap());

        for (o, parents) in [
            (base, vec![]),
            (mid, vec![base]),
            (head, vec![mid]),
            (tip, vec![head]),
            (unrelated, vec![]),
        ] {
            let row = CommitRow {
                oid: o,
                tree_oid: tree,
                parents,
                author_time: 100,
                committer_time: 100,
                author_line: "Alice <a@example.com>".into(),
                summary: "c".into(),
            };
            env.meta.add_commit(&repo_did(), &row);
        }

        env.meta
            .set_ref(&repo_did(), &RefName::new("refs/heads/feat").unwrap(), tip);
        env.c_ok(&stranger, TICKET_COLLECTION, None, json!({ "title": "PR" }))
            .await;

        let mk = |b: Oid, h: Oid| -> SubmitPatchInput {
            let v = json!({
                "repo": repo_did().as_str(),
                "patch": { "ticket": "1", "base": { "oid": b.to_hex() }, "head": { "oid": h.to_hex() }, "sourceRepo": repo_did().as_str(), "sourceBranch": "feat" }
            });

            serde_json::from_value(v).unwrap()
        };

        for (who, b, st) in [
            (&other, base, StatusCode::FORBIDDEN),
            (&stranger, unrelated, StatusCode::BAD_REQUEST),
        ] {
            assert_eq!(env.patch(who, mk(b, head)).await.unwrap_err().status(), st);
        }

        let plan = unwrap_plan(env.patch(&stranger, mk(base, head)).await.unwrap());
        let pcid = plan.cid.unwrap();
        assert_eq!(plan.address.rkey().as_str(), pcid.to_string());
        assert_eq!(plan.keep_refs.len(), 2);
        assert!(
            plan.keep_refs[0]
                .0
                .as_str()
                .contains("refs/tngl/keep/did%3aplc%3asquid/org.tangled.review.patch/")
        );

        env.apply(&plan);

        let dup = env.patch(&stranger, mk(base, head)).await.unwrap();
        assert_eq!(
            dup,
            PreparedRecordWrite::NoOpExisting {
                address: plan.address.clone(),
                cid: pcid
            }
        );

        env.d_ok(
            &owner,
            PATCH_COLLECTION,
            plan.address.rkey().as_str(),
            Some(pcid),
        )
        .await;

        assert_eq!(
            env.patch(&stranger, mk(base, head))
                .await
                .unwrap_err()
                .status(),
            StatusCode::CONFLICT
        );
    });
}

#[test]
fn sniff_bmff_detects_avif_heic_heif_and_64bit_boxes() {
    let ftyp = |major: &[u8; 4], compat: &[[u8; 4]], is_64: bool| {
        let mut out = Vec::new();
        if is_64 {
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(b"ftyp");
            out.extend_from_slice(&((24 + compat.len() * 4) as u64).to_be_bytes());
        } else {
            out.extend_from_slice(&((16 + compat.len() * 4) as u32).to_be_bytes());
            out.extend_from_slice(b"ftyp");
        }

        out.extend_from_slice(major);
        out.extend_from_slice(&0u32.to_be_bytes());

        for b in compat {
            out.extend_from_slice(b);
        }

        out
    };

    for (bytes, expected) in [
        (ftyp(b"avif", &[], false), Some("image/avif")),
        (ftyp(b"avis", &[], false), Some("image/avif")),
        (ftyp(b"heic", &[], false), Some("image/heic")),
        (ftyp(b"heix", &[], false), Some("image/heic")),
        (ftyp(b"hevc", &[], false), Some("image/heic-sequence")),
        (ftyp(b"hevx", &[], false), Some("image/heic-sequence")),
        (ftyp(b"mif1", &[], false), Some("image/heif")),
        (ftyp(b"msf1", &[], false), Some("image/heif-sequence")),
        (ftyp(b"mif1", &[*b"avif"], false), Some("image/avif")),
        (ftyp(b"mif1", &[*b"heic"], false), Some("image/heic")),
        (ftyp(b"isom", &[*b"mif1"], false), Some("image/heif")),
        (ftyp(b"iso5", &[], false), Some("video/mp4")),
        (ftyp(b"mp42", &[], false), Some("video/mp4")),
        (ftyp(b"M4V ", &[], false), Some("video/mp4")),
        (ftyp(b"qt  ", &[], false), None),
        (ftyp(b"avif", &[], true), Some("image/avif")),
        (ftyp(b"mif1", &[*b"heic"], true), Some("image/heic")),
        (ftyp(b"msf1", &[], true), Some("image/heif-sequence")),
        (b"\0\0\0\x01ftyp\0\0\0\0".to_vec(), None),
        (b"\0\0\0\x01ftyp\0\0\0\0\0\0\0\x18avif".to_vec(), None),
        (b"\0\0\0\0ftypavif\0\0\0\0".to_vec(), Some("image/avif")),
    ] {
        assert_eq!(sniff_mime(&bytes), expected, "bytes={bytes:?}");
    }

    let mut bounded = ftyp(b"qt  ", &[], false);
    bounded.extend_from_slice(b"avif");

    assert_eq!(sniff_mime(&bounded), None);
}

#[test]
fn blob_sniffing_html_rejection_and_admission_verifier() {
    let png_hdr = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>";

    for (sample, mime, min_len) in [
        (&png_hdr[..], "image/png", 4),
        (&[0xFF, 0xD8, 0xFF, 0xE0], "image/jpeg", 3),
        (b"GIF89a", "image/gif", 4),
        (b"RIFF\x01\x02\x03\x04WEBP", "image/webp", 12),
        (&[b'B', b'M', 1, 2, 3, 4], "image/bmp", 6),
        (b"%PDF-1.7\n", "application/pdf", 4),
        (b"\0\0\0\x10ftypisom\0\0\0\0", "video/mp4", 16),
        (svg, "image/svg+xml", 4),
    ] {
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
    assert!(is_html_mime("text/html") && is_html_mime("TEXT/HTML; charset=utf-8"));
    assert!(is_html_mime("application/xhtml+xml") && !is_html_mime("image/png"));

    for hint in ["text/html; charset=utf-8", "application/xhtml+xml"] {
        assert_eq!(
            detect_mime(b"<html>hi</html>", Some(hint)),
            "application/octet-stream"
        );
    }

    let png = b"\x89PNG\r\n\x1a\nfake-png-body";
    let uploaded = validate_upload_blob(png, Some("text/html")).unwrap();
    assert_eq!(
        (uploaded.mime_type.as_str(), uploaded.size),
        ("image/png", png.len() as u64)
    );

    let link = json!({ "$link": uploaded.cid.to_string() });
    for bad in [
        json!({ "$type": IMAGE_EMBED_TYPE, "image": { "ref": link, "mimeType": "image/png", "size": 1_000_001 } }),
        json!({ "$type": VIDEO_EMBED_TYPE, "video": { "ref": link, "mimeType": "video/mp4", "size": 5_000_001 } }),
        json!({ "$type": IMAGE_EMBED_TYPE, "image": { "ref": link, "mimeType": "text/html", "size": 10 } }),
    ] {
        assert!(serde_json::from_value::<MarkupEmbed>(bad).is_err());
    }

    block_on(async {
        let env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let did = repo_did();
        let verify = |b: &ClaimedBlob| {
            let (env, did, b) = (&env, &did, b.clone());
            async move { verify_blob_admission(did, &[b], &env.objects, &env.meta).await }
        };
        assert_eq!(
            verify(&uploaded).await.unwrap_err().status(),
            StatusCode::BAD_REQUEST
        );

        env.objects
            .insert(blob_object_key(&did, uploaded.cid), &png[..]);

        let bm = StoredBlobMeta {
            cid: uploaded.cid,
            mime_type: "image/png".into(),
            size: uploaded.size,
            rev: None,
            created_at_secs: UnixSeconds::new(100),
        };
        env.meta.register_blob_sync(&did, &bm);
        verify(&uploaded).await.unwrap();

        let (mut spoofed, mut wrong_size) = (uploaded.clone(), uploaded.clone());
        spoofed.mime_type = "image/jpeg".into();
        wrong_size.size += 1;
        for bad in [spoofed, wrong_size] {
            let err = verify(&bad).await.unwrap_err();
            assert_eq!(
                (err.status(), err.code()),
                (StatusCode::BAD_REQUEST, "InvalidRequest")
            );
        }

        let (collab, ac, oid) = (collab_did(), ARTIFACT_COLLECTION, "c".repeat(40));
        let art = |name: &str, mime: &str| json!({ "subject": { "oid": oid }, "name": name, "artifact": { "ref": link, "mimeType": mime, "size": uploaded.size } });
        assert_eq!(
            env.c_err(&collab, ac, None, art("evil.html", "text/html"))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            env.c_ok(&collab, ac, None, art("logo.png", "image/png"))
                .await
                .address
                .collection()
                .as_str(),
            ac
        );
    });
}

#[test]
fn acl_opening_matrix() {
    use ContributionPolicy as P;
    use Opening as O;
    use RepoRole as R;
    use SocialAction as A;

    let s = |role, blocked, contribution_policy| SocialStanding {
        role,
        blocked,
        contribution_policy,
    };
    let own = s(R::Owner, false, P::Collaborators);
    let blk = s(R::Owner, true, P::Anyone);
    let col = s(R::Collaborator, false, P::Collaborators);
    let adm = s(R::KnotAdmin, false, P::Members);
    let mem = s(R::Member, false, P::Members);
    let strg = s(R::Stranger, false, P::Anyone);

    for (o, who, act, auth, ok) in [
        (O::Ownership, &blk, A::Edit, true, false),
        (O::Reaction, &blk, A::Erase, true, false),
        (O::Ownership, &own, A::Edit, false, true),
        (O::Ownership, &col, A::Edit, false, false),
        (O::Collaboration, &own, A::Open, false, true),
        (O::Collaboration, &col, A::Erase, false, true),
        (O::Collaboration, &adm, A::Open, false, false),
        (O::Triage, &col, A::Open, false, true),
        (O::Triage, &own, A::Edit, true, false),
        (O::Triage, &adm, A::Erase, false, true),
        (O::Triage, &mem, A::Erase, true, true),
        (O::Triage, &mem, A::Erase, false, false),
        (O::Reaction, &strg, A::Open, false, true),
        (O::Reaction, &own, A::Edit, true, false),
        (O::Reaction, &strg, A::Erase, true, true),
        (O::Contribution, &strg, A::Open, false, true),
        (O::Contribution, &strg, A::Edit, true, true),
        (O::Contribution, &strg, A::Edit, false, false),
        (O::Contribution, &strg, A::Erase, true, false),
        (O::Contribution, &adm, A::Erase, false, true),
        (O::IndexerAllow, &col, A::Open, false, true),
        (O::IndexerAllow, &col, A::Edit, true, false),
        (O::IndexerAllow, &own, A::Edit, false, true),
        (O::IndexerAllow, &own, A::Erase, true, false),
    ] {
        assert_eq!(o.admits(who, act, auth), ok, "{o:?} {act:?} auth={auth}");
    }
}

#[test]
fn indexer_allow_and_blocks_validation_cbor_and_write_rules() {
    block_on(async {
        let mut penv = Env::new(Visibility::Private, ContributionPolicy::Collaborators);
        let pub_env = Env::new(Visibility::Public, ContributionPolicy::Anyone);
        let (owner, collab, stranger) = (owner_did(), collab_did(), stranger_did());
        let (ac, bc) = (INDEXER_ALLOW_COLLECTION, INDEXER_BLOCKS_COLLECTION);
        let now_s = UnixSeconds::new(penv.now);
        let mirror = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let other = ServiceDid::new("did:web:idx2.example.com").unwrap();
        let m_s = mirror.as_str();

        let binit = IndexerBlocksRecord::empty(now_s, owner.clone())
            .body()
            .unwrap();
        let bcid = binit.cid();
        let bval = cbor_val(binit.as_bytes());
        assert_eq!(bval["$type"], bc);
        assert_eq!(bval["indexers"], json!([]));
        assert_eq!(bval["x-tngl-editor"], owner.as_str());
        assert_eq!(bval["createdAt"], "2025-08-13T13:01:36Z");

        let brec = StoredRecord {
            collection: indexer_blocks_collection(),
            rkey: RecordRkey::self_key(),
            cid: bcid,
            body: Bytes::from(binit.into_bytes()),
        };
        penv.meta.put_record(&repo_did(), &brec, None);

        let seeded = IndexerAllowRecord::default_for_seeding(now_s, owner.clone())
            .body()
            .unwrap();
        let sval = cbor_val(seeded.as_bytes());
        assert_eq!(sval["$type"], ac);
        assert!(sval.get("ttl").is_none());
        assert_eq!(sval["lxm"].as_array().unwrap().len(), 9);
        assert_eq!(sval["x-tngl-editor"], owner.as_str());

        let gr = json!({ "lxm": ["com.atproto.sync.getRepo"] });
        assert_eq!(
            pub_env
                .c_err(&owner, ac, Some(m_s), gr.clone())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            penv.c_err(&owner, bc, Some(SELF_RKEY), json!({ "indexers": [] }))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        for (col, rk) in [(ac, m_s), (bc, SELF_RKEY)] {
            let err = penv.del(&owner, col, rk, None).await.unwrap_err();
            assert_eq!(
                (err.status(), err.code()),
                (StatusCode::BAD_REQUEST, "InvalidRequest")
            );
        }

        let bad_allows = [
            (m_s, json!({ "lxm": [] })),
            (m_s, json!({ "lxm": ["com.atproto.repo.createRecord"] })),
            (m_s, json!({ "lxm": ["org.tangled.git.receivePack"] })),
            (m_s, json!({ "lxm": ["org.tangled.space.refreshLease"] })),
            (
                m_s,
                json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 0 }),
            ),
            (
                m_s,
                json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 86_399 }),
            ),
            (
                m_s,
                json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 2_592_001 }),
            ),
            ("did:web:localhost%3A3000", gr.clone()),
        ];

        for (rk, rec) in bad_allows {
            assert_eq!(
                penv.c_err(&owner, ac, Some(rk), rec).await.status(),
                StatusCode::BAD_REQUEST
            );
        }

        let pl = json!({ "lxm": ["com.atproto.sync.getRepo", "com.atproto.sync.getRepo"], "ttl": 86_400 });
        assert_eq!(
            penv.c_err(&stranger, ac, Some(m_s), pl.clone())
                .await
                .status(),
            StatusCode::FORBIDDEN
        );

        let plan = penv.c_ok(&collab, ac, Some(m_s), pl).await;
        let allow_cid = plan.cid.unwrap();
        let sval = cbor_val(&penv.rec(&indexer_allow_collection(), m_s).await.body);
        assert_eq!(sval["lxm"], json!(["com.atproto.sync.getRepo"]));
        assert_eq!(sval["ttl"], json!(86_400));
        assert_eq!(sval["x-tngl-editor"], collab.as_str());

        assert_eq!(
            penv.c_err(&owner, ac, Some(m_s), gr.clone()).await.status(),
            StatusCode::CONFLICT
        );

        penv.now += 60;
        let edit = json!({ "lxm": ["org.tangled.space.listSpaces"] });

        for (who, swap, st) in [
            (&collab, allow_cid, StatusCode::FORBIDDEN),
            (&owner, bcid, StatusCode::CONFLICT),
        ] {
            assert_eq!(
                penv.p_err(who, ac, m_s, edit.clone(), swap).await.status(),
                st
            );
        }

        penv.p_ok(&owner, ac, m_s, edit, allow_cid).await;
        let ev = cbor_val(&penv.rec(&indexer_allow_collection(), m_s).await.body);
        assert!(ev.get("ttl").is_none());
        assert_eq!(ev["createdAt"], "2025-08-13T13:01:36Z");
        assert_eq!(ev["x-tngl-editor"], owner.as_str());

        let blk = json!({ "indexers": [other.as_str()] });
        for (who, rk, st) in [
            (&owner, "other", StatusCode::BAD_REQUEST),
            (&collab, SELF_RKEY, StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                penv.p_err(who, bc, rk, blk.clone(), bcid).await.status(),
                st
            );
        }

        penv.now += 60;
        let dup_blk = json!({ "indexers": [other.as_str(), other.as_str()] });
        penv.p_ok(&owner, bc, SELF_RKEY, dup_blk, bcid).await;
        let sb = penv.rec(&indexer_blocks_collection(), SELF_RKEY).await;

        assert_eq!(
            decode_indexer_blocks(&sb.body).unwrap(),
            vec![other.clone()]
        );
        assert_eq!(
            penv.c_err(&owner, ac, Some(other.as_str()), gr)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    });
}
