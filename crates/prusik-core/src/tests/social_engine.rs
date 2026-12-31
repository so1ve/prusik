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
    RecordCid, RecordRkey, RefName, RepoDid, RepoName, RepoRkey, RepoRole, ServiceDid, TidClock,
    UnixSeconds, Visibility, WireErrorDetail, dag_cbor_cid, decode_hex,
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
    is_html_mime, is_versioned_social_collection, keep_ref, label_def_collection,
    manifest_collection, patch_collection, patch_keep_refs, plan_create_record, plan_delete_record,
    plan_put_record, plan_submit_patch, reaction_collection, sniff_mime, ticket_collection,
    validate_upload_blob, verify_blob_admission,
};

// Shared test fixtures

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

fn expect_write(prepared: PreparedRecordWrite) -> Box<RecordWritePlan> {
    match prepared {
        PreparedRecordWrite::Write(plan) => plan,
        PreparedRecordWrite::NoOpExisting { .. } => panic!("expected Write plan, got NoOpExisting"),
    }
}

struct TestEnv {
    hosted: HostedRepo,
    meta: MemRepoMetaStore,
    objects: MemObjectStore,
    tids: TidClock,
}

impl TestEnv {
    fn new(visibility: Visibility, policy: ContributionPolicy) -> Self {
        let meta = MemRepoMetaStore::default();
        let objects = MemObjectStore::new();
        let did = repo_did();
        let owner = owner_did();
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
            created_at_secs: UnixSeconds::new(1_755_090_096),
        };
        meta.add_repo(hosted.clone());
        meta.set_standing(
            &did,
            collab_did(),
            SocialStanding {
                role: RepoRole::Collaborator,
                blocked: false,
                contribution_policy: policy,
            },
        );
        let manifest_body = ManifestRecord::new(
            owner.clone(),
            RepoName::new("Anemone").unwrap(),
            ManifestMeta {
                description: Some("tidepool".into()),
                contribution_policy: Some(policy),
                visibility: Some(visibility),
                ..ManifestMeta::default()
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
            &StoredRecord {
                collection: manifest_collection(),
                rkey: RecordRkey::self_key(),
                cid,
                body: Bytes::from(manifest_body.into_bytes()),
            },
            None,
        );
        Self {
            hosted,
            meta,
            objects,
            tids: TidClock::new(1),
        }
    }

    fn apply(&self, plan: &RecordWritePlan) {
        self.meta
            .apply_record_write(&repo_did(), plan.write.clone());
    }

    async fn create(
        &self,
        actor: &AccountDid,
        collection: &str,
        rkey: Option<&str>,
        record: Value,
        now_secs: i64,
    ) -> SocialResult<PreparedRecordWrite> {
        let input = write_input(collection, rkey, Some(record), None);
        let standing = self.meta.social_standing(&input.repo, actor).await?;
        plan_create_record(
            &self.hosted,
            input,
            SocialActor {
                did: actor,
                standing,
            },
            UnixSeconds::new(now_secs),
            || self.tids.next(1_000),
            &self.meta,
            &self.objects,
        )
        .await
    }

    async fn put(
        &self,
        actor: &AccountDid,
        collection: &str,
        rkey: &str,
        record: Value,
        swap: RecordCid,
        now_secs: i64,
    ) -> SocialResult<PreparedRecordWrite> {
        let input = write_input(collection, Some(rkey), Some(record), Some(swap));
        let standing = self.meta.social_standing(&input.repo, actor).await?;
        plan_put_record(
            &self.hosted,
            input,
            SocialActor {
                did: actor,
                standing,
            },
            UnixSeconds::new(now_secs),
            &self.meta,
            &self.objects,
        )
        .await
    }

    async fn delete(
        &self,
        actor: &AccountDid,
        collection: &str,
        rkey: &str,
        swap: Option<RecordCid>,
    ) -> SocialResult<PreparedRecordWrite> {
        let input = write_input(collection, Some(rkey), None, swap);
        let standing = self.meta.social_standing(&input.repo, actor).await?;
        plan_delete_record(
            &self.hosted,
            input,
            SocialActor {
                did: actor,
                standing,
            },
            &self.meta,
        )
        .await
    }

    async fn submit_patch(
        &self,
        actor: &AccountDid,
        input: SubmitPatchInput,
        now_secs: i64,
    ) -> SocialResult<PreparedRecordWrite> {
        let standing = self.meta.social_standing(&input.repo, actor).await?;
        plan_submit_patch(
            &self.hosted,
            input,
            SocialActor {
                did: actor,
                standing,
            },
            UnixSeconds::new(now_secs),
            &self.meta,
        )
        .await
    }
}

// Frozen DAG-CBOR byte parity with Tangled 1.0 knot2

#[test]
fn frozen_dag_cbor_vectors_match_knot2_byte_for_byte() {
    let editor = AccountDid::new("did:plc:3fwecdnvtcscjnrx2p4n7alz").unwrap();
    let squid = RepoDid::new("did:plc:squid").unwrap();
    let subject = StrongRef {
        address: RecordAddress::new(
            ticket_collection(),
            RecordRkey::new("3lubrptx57d22").unwrap(),
        )
        .unwrap(),
        cid: RecordCid::new(dag_cbor_cid(b"subject")).unwrap(),
    };

    // Ticket frozen vector from knot2/crates/knot-record/src/ticket.rs
    let ticket = TicketRecord {
        title: "kelp".into(),
        body: Some(MarkdownMarkup {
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
    let comment = CommentRecord {
        repo: squid.clone(),
        subject: subject.clone(),
        body: MarkdownMarkup {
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
        editor.clone(),
    );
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
        editor,
    );
    let sourced_val: Value =
        serde_ipld_dagcbor::from_slice(sourced_patch.body().unwrap().as_bytes()).unwrap();
    assert_eq!(
        sourced_val["source"]["$type"],
        "org.tangled.review.patch#source"
    );
    assert_eq!(sourced_val["source"]["branch"], "feat/kelp");
}

#[test]
fn claimed_blob_preserves_dag_cbor_tag42_and_json_link_encoding() {
    let png = b"\x89PNG\r\n\x1a\ntag42-check";
    let blob = validate_upload_blob(png, None).unwrap();

    // JSON wire shape: {"$type": "blob", "ref": {"$link": "..."}, ...}
    let json_val = serde_json::to_value(&blob).unwrap();
    assert_eq!(
        json_val,
        json!({
            "$type": "blob",
            "ref": { "$link": blob.cid.to_string() },
            "mimeType": "image/png",
            "size": png.len(),
        })
    );
    assert_eq!(
        serde_json::from_value::<ClaimedBlob>(json_val).unwrap(),
        blob
    );

    // DAG-CBOR wire shape: native CBOR tag 42 (0xd8 0x2a) link on `ref`.
    let cbor = serde_ipld_dagcbor::to_vec(&blob).unwrap();
    assert!(cbor.windows(2).any(|w| w == [0xd8, 0x2a]));
    let decoded: ClaimedBlob = serde_ipld_dagcbor::from_slice(&cbor).unwrap();
    assert_eq!(decoded, blob);

    // Nested inside a TicketRecord's MarkdownMarkup embed, tag-42 still
    // survives.
    let ticket = TicketRecord {
        title: "with image".into(),
        body: Some(MarkdownMarkup {
            text: "look".into(),
            blobs: Some(vec![MarkupEmbed::Image(blob)]),
            mentions: None,
        }),
        state: TicketState::Open,
        tangled_labels: None,
        assignees: None,
        target_branch: None,
        created_at: "2025-08-13T13:01:36Z".into(),
        editor: owner_did(),
    };
    let ticket_cbor = ticket.body().unwrap();
    assert!(ticket_cbor.as_bytes().windows(2).any(|w| w == [0xd8, 0x2a]));
}

#[test]
fn shared_cbor_decoders_and_versioned_collection_table() {
    let manifest_with_spindle = serde_ipld_dagcbor::to_vec(&json!({
        "spindle": "did:web:spindle.example.com#tangled_spindle"
    }))
    .unwrap();
    assert_eq!(
        decode_manifest_spindle(&manifest_with_spindle).as_deref(),
        Some("did:web:spindle.example.com#tangled_spindle")
    );
    let manifest_empty_spindle = serde_ipld_dagcbor::to_vec(&json!({ "spindle": "" })).unwrap();
    assert_eq!(decode_manifest_spindle(&manifest_empty_spindle), None);
    assert_eq!(decode_manifest_spindle(&[0xff]), None);

    let full_allow = IndexerAllowRecord::default_for_seeding(UnixSeconds::new(10), owner_did())
        .body()
        .unwrap();
    let decoded = decode_indexer_allow(full_allow.as_bytes()).unwrap();
    assert_eq!(decoded.ttl, None);
    assert_eq!(decoded.lxm.as_ref().map(Vec::len), Some(9));

    let partial_ttl = serde_ipld_dagcbor::to_vec(&json!({ "ttl": 86_400 })).unwrap();
    assert_eq!(
        decode_indexer_allow(&partial_ttl),
        Some(DecodedIndexerAllow {
            lxm: None,
            ttl: Some(86_400),
        })
    );
    assert_eq!(decode_indexer_allow(&[0xff]), None);

    for col in [
        TICKET_COLLECTION,
        COMMENT_COLLECTION,
        REACTION_COLLECTION,
        LABEL_DEF_COLLECTION,
        PATCH_COLLECTION,
        MANIFEST_COLLECTION,
        ARTIFACT_COLLECTION,
        INDEXER_ALLOW_COLLECTION,
        INDEXER_BLOCKS_COLLECTION,
    ] {
        assert!(is_versioned_social_collection(col), "{col}");
    }
    for col in [
        COLLABORATOR_COLLECTION,
        GIT_REFS_COLLECTION,
        "com.example.unknown",
    ] {
        assert!(!is_versioned_social_collection(col), "{col}");
    }
}

// Manifest rules

#[test]
fn manifest_enforces_owner_self_rkey_immutable_declaration_and_visibility() {
    block_on(async {
        let env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);
        let current = env
            .meta
            .record(&repo_did(), &manifest_collection(), &RecordRkey::self_key())
            .await
            .unwrap()
            .unwrap();

        let manifest_with = |overrides: Value| {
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

        let rejected = [
            (
                "collaborator denied",
                collab_did(),
                SELF_RKEY,
                manifest_with(json!({})),
                StatusCode::FORBIDDEN,
            ),
            (
                "wrong rkey",
                owner_did(),
                "other",
                manifest_with(json!({})),
                StatusCode::BAD_REQUEST,
            ),
            (
                "immutable declaration",
                owner_did(),
                SELF_RKEY,
                manifest_with(
                    json!({ "declaration": { "owner": owner_did().as_str(), "name": "Renamed" } }),
                ),
                StatusCode::BAD_REQUEST,
            ),
            (
                "public->private downgrade",
                owner_did(),
                SELF_RKEY,
                manifest_with(json!({ "visibility": "private" })),
                StatusCode::BAD_REQUEST,
            ),
            (
                "description > 140 graphemes",
                owner_did(),
                SELF_RKEY,
                manifest_with(json!({ "description": "e\u{301}".repeat(141) })),
                StatusCode::BAD_REQUEST,
            ),
            (
                "topics > 50",
                owner_did(),
                SELF_RKEY,
                manifest_with(json!({ "topics": vec!["git"; 51] })),
                StatusCode::BAD_REQUEST,
            ),
            (
                "topic > 50B",
                owner_did(),
                SELF_RKEY,
                manifest_with(json!({ "topics": ["é".repeat(26)] })),
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (case, actor, rkey, body, status) in rejected {
            let err = env
                .put(&actor, MANIFEST_COLLECTION, rkey, body, current.cid, 100)
                .await
                .unwrap_err();
            assert_eq!(err.status(), status, "{case}");
        }

        // Valid update by owner (exactly 140 combining graphemes) succeeds with
        // effects
        let plan = expect_write(
            env.put(
                &owner_did(),
                MANIFEST_COLLECTION,
                SELF_RKEY,
                manifest_with(json!({ "description": "e\u{301}".repeat(140) })),
                current.cid,
                200,
            )
            .await
            .unwrap(),
        );
        let effects = plan.manifest_effects.unwrap();
        assert_eq!(effects.policy, Some(ContributionPolicy::Members));
        assert!(!effects.publish);

        // Private repo: omitting visibility fails; setting public publishes
        let priv_env = TestEnv::new(Visibility::Private, ContributionPolicy::Collaborators);
        let priv_cur = priv_env
            .meta
            .record(&repo_did(), &manifest_collection(), &RecordRkey::self_key())
            .await
            .unwrap()
            .unwrap();
        let mut without_vis = manifest_with(json!({ "contributionPolicy": "collaborators" }));
        without_vis.as_object_mut().unwrap().remove("visibility");
        let err = priv_env
            .put(
                &owner_did(),
                MANIFEST_COLLECTION,
                SELF_RKEY,
                without_vis,
                priv_cur.cid,
                300,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let pub_plan = expect_write(
            priv_env
                .put(
                    &owner_did(),
                    MANIFEST_COLLECTION,
                    SELF_RKEY,
                    manifest_with(json!({
                        "contributionPolicy": "collaborators",
                        "visibility": "public"
                    })),
                    priv_cur.cid,
                    300,
                )
                .await
                .unwrap(),
        );
        assert!(pub_plan.manifest_effects.unwrap().publish);
    });
}

// org.tangled.git.refs encoding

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

    let record = RefsRecord::new(BranchName::new("main").unwrap(), encoded);
    let body = record.to_record_body().unwrap();
    let back: RefsRecord = serde_ipld_dagcbor::from_slice(body.as_bytes()).unwrap();
    assert_eq!(back, record);
    let wire: WireRefs = serde_ipld_dagcbor::from_slice(body.as_bytes()).unwrap();
    assert_eq!(wire.record_type, GIT_REFS_COLLECTION);
    assert_eq!(wire.default_branch, "main");
    assert_eq!(wire.refs, expected.as_bytes());

    // Direct user writes to org.tangled.git.refs are forbidden
    block_on(async {
        let env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);
        let err = env
            .create(
                &owner_did(),
                GIT_REFS_COLLECTION,
                Some(SELF_RKEY),
                json!({}),
                1,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    });
}

// Collaborator grants

#[test]
fn collaborator_owner_only_and_rejects_self() {
    block_on(async {
        let env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);
        let grant = json!({ "$type": COLLABORATOR_COLLECTION });

        for (actor, subject, status) in [
            (owner_did(), owner_did(), StatusCode::BAD_REQUEST),
            (collab_did(), stranger_did(), StatusCode::FORBIDDEN),
        ] {
            let err = env
                .create(
                    &actor,
                    COLLABORATOR_COLLECTION,
                    Some(subject.as_str()),
                    grant.clone(),
                    10,
                )
                .await
                .unwrap_err();
            assert_eq!(err.status(), status);
        }

        let plan = expect_write(
            env.create(
                &owner_did(),
                COLLABORATOR_COLLECTION,
                Some(stranger_did().as_str()),
                grant.clone(),
                10,
            )
            .await
            .unwrap(),
        );
        assert_eq!(plan.address.rkey().as_str(), stranger_did().as_str());

        let err = env
            .put(
                &owner_did(),
                COLLABORATOR_COLLECTION,
                stranger_did().as_str(),
                grant,
                plan.cid.unwrap(),
                20,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let del = expect_write(
            env.delete(
                &owner_did(),
                COLLABORATOR_COLLECTION,
                stranger_did().as_str(),
                None,
            )
            .await
            .unwrap(),
        );
        assert_eq!(del.write.kind, RecordWriteKind::Delete);
    });
}

// Label definitions & retired slugs

#[test]
fn label_def_normalizes_color_allows_collaborators_and_retires_erased_slug() {
    block_on(async {
        let env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);

        let err = env
            .create(
                &stranger_did(),
                LABEL_DEF_COLLECTION,
                Some("bug"),
                json!({ "name": "Bug", "color": "#ff00aa" }),
                10,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);

        // Collaborator creates label with lowercase hex color -> normalized
        // uppercase
        let plan = expect_write(
            env.create(
                &collab_did(),
                LABEL_DEF_COLLECTION,
                Some("bug"),
                json!({ "name": "Bug", "color": "#79ffe1" }),
                10,
            )
            .await
            .unwrap(),
        );
        let cid = plan.cid.unwrap();
        let RecordWriteKind::Put { ref body, .. } = plan.write.kind else {
            panic!("expected Put");
        };
        let decoded: Value = serde_ipld_dagcbor::from_slice(body).unwrap();
        assert_eq!(decoded["color"], "#79FFE1");
        env.apply(&plan);

        // Duplicate live slug -> 409 Conflict
        let err = env
            .create(
                &owner_did(),
                LABEL_DEF_COLLECTION,
                Some("bug"),
                json!({ "name": "Bug 2" }),
                20,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::CONFLICT);
        assert_eq!(err.code(), "Conflict");

        // Delete label def with swapRecord, then re-creating retired slug fails
        // with 409
        let del = expect_write(
            env.delete(&collab_did(), LABEL_DEF_COLLECTION, "bug", Some(cid))
                .await
                .unwrap(),
        );
        env.apply(&del);

        let err = env
            .create(
                &owner_did(),
                LABEL_DEF_COLLECTION,
                Some("bug"),
                json!({ "name": "Bug Resurrected" }),
                30,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::CONFLICT);
        assert_eq!(err.code(), "Conflict");
    });
}

// Tickets, Comments, Reactions, swapRecord, swapCommit

#[test]
fn ticket_lifecycle_labels_branches_assignees_and_swap_errors() {
    block_on(async {
        let env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);
        let main_oid = Oid::from_hex(&"a".repeat(40)).unwrap();
        env.meta.set_ref(
            &repo_did(),
            &RefName::new("refs/heads/main").unwrap(),
            main_oid,
        );

        // Seed a live label "good" and an erased label "old"
        let l1 = expect_write(
            env.create(
                &owner_did(),
                LABEL_DEF_COLLECTION,
                Some("good"),
                json!({ "name": "Good", "color": "#0f0" }),
                1,
            )
            .await
            .unwrap(),
        );
        env.apply(&l1);
        let old_rkey = RecordRkey::composed(LabelKey::new("old").unwrap());
        env.meta.put_record(
            &repo_did(),
            &StoredRecord {
                collection: label_def_collection(),
                rkey: old_rkey.clone(),
                cid: RecordCid::new(dag_cbor_cid(b"old")).unwrap(),
                body: Bytes::new(),
            },
            Some(&SocialIndexEntry {
                collection: label_def_collection(),
                rkey: old_rkey,
                author: owner_did(),
                parent: None,
                erased: true,
            }),
        );

        let bad_creates = [
            (
                "caller rkey",
                Some("99"),
                json!({ "title": "Fix bug" }),
                StatusCode::BAD_REQUEST,
            ),
            (
                "stranger assignees",
                None,
                json!({ "title": "Fix bug", "assignees": [owner_did().as_str()] }),
                StatusCode::FORBIDDEN,
            ),
            (
                "missing targetBranch",
                None,
                json!({ "title": "Fix bug", "targetBranch": "missing" }),
                StatusCode::BAD_REQUEST,
            ),
            (
                "erased label",
                None,
                json!({ "title": "Fix bug", "tangledLabels": [{ "key": "old" }] }),
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (case, rkey, record, status) in bad_creates {
            let err = env
                .create(&stranger_did(), TICKET_COLLECTION, rkey, record, 10)
                .await
                .unwrap_err();
            assert_eq!(err.status(), status, "{case}");
        }

        // Deterministic error ordering across concurrently checked
        // tangledLabels: first offending token wins regardless of label check
        // concurrency.
        let err_erased_first = env
            .create(
                &stranger_did(),
                TICKET_COLLECTION,
                None,
                json!({
                    "title": "Order check 1",
                    "tangledLabels": [{ "key": "good" }, { "key": "old" }, { "key": "nope" }]
                }),
                10,
            )
            .await
            .unwrap_err();
        assert_eq!(err_erased_first.status(), StatusCode::BAD_REQUEST);
        assert!(err_erased_first.message().contains("old"));
        assert!(err_erased_first.message().contains("deleted"));

        let err_missing_first = env
            .create(
                &stranger_did(),
                TICKET_COLLECTION,
                None,
                json!({
                    "title": "Order check 2",
                    "tangledLabels": [{ "key": "nope" }, { "key": "old" }]
                }),
                10,
            )
            .await
            .unwrap_err();
        assert_eq!(err_missing_first.status(), StatusCode::BAD_REQUEST);
        assert!(err_missing_first.message().contains("nope"));
        assert!(err_missing_first.message().contains("isn't a label def"));

        // Valid ticket creation mints rkey "1"
        let t1 = expect_write(
            env.create(
                &stranger_did(),
                TICKET_COLLECTION,
                None,
                json!({
                    "title": "Fix bug",
                    "body": "Details",
                    "targetBranch": "main",
                    "tangledLabels": [{ "key": "good" }]
                }),
                10,
            )
            .await
            .unwrap(),
        );
        assert_eq!(t1.address.rkey().as_str(), "1");
        let t1_cid = t1.cid.unwrap();
        env.apply(&t1);

        // Wrong swapRecord returns 409 InvalidSwap with uri & cid detail
        let wrong_cid = RecordCid::new(dag_cbor_cid(b"stale")).unwrap();
        let err = env
            .put(
                &stranger_did(),
                TICKET_COLLECTION,
                "1",
                json!({ "title": "Edited" }),
                wrong_cid,
                20,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::CONFLICT);
        assert_eq!(err.code(), "InvalidSwap");
        assert_eq!(
            err.detail(),
            Some(&WireErrorDetail::InvalidSwap {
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
        let standing = env
            .meta
            .social_standing(&repo_did(), &stranger_did())
            .await
            .unwrap();
        let stranger = stranger_did();
        let err = plan_put_record(
            &env.hosted,
            with_swap_commit,
            SocialActor {
                did: &stranger,
                standing,
            },
            UnixSeconds::new(20),
            &env.meta,
            &env.objects,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        // Author closes ticket; closing again identically -> 409 Conflict
        let closed_body = json!({
            "title": "Fix bug",
            "body": "Details",
            "state": "closed",
            "targetBranch": "main",
            "tangledLabels": [{ "key": "good" }]
        });
        let t1_closed = expect_write(
            env.put(
                &stranger_did(),
                TICKET_COLLECTION,
                "1",
                closed_body.clone(),
                t1_cid,
                20,
            )
            .await
            .unwrap(),
        );
        let t1_closed_cid = t1_closed.cid.unwrap();
        env.apply(&t1_closed);

        let err = env
            .put(
                &stranger_did(),
                TICKET_COLLECTION,
                "1",
                closed_body,
                t1_closed_cid,
                25,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::CONFLICT);

        // Non-moderator author cannot erase ticket, moderator can; erased
        // sequence never reused
        let err = env
            .delete(&stranger_did(), TICKET_COLLECTION, "1", Some(t1_closed_cid))
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);

        let del = expect_write(
            env.delete(&collab_did(), TICKET_COLLECTION, "1", Some(t1_closed_cid))
                .await
                .unwrap(),
        );
        env.apply(&del);

        let t2 = expect_write(
            env.create(
                &stranger_did(),
                TICKET_COLLECTION,
                None,
                json!({ "title": "Second ticket" }),
                30,
            )
            .await
            .unwrap(),
        );
        assert_eq!(t2.address.rkey().as_str(), "2");
    });
}

#[test]
fn comment_immutability_and_reaction_idempotency() {
    block_on(async {
        let env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);

        let t1 = expect_write(
            env.create(
                &owner_did(),
                TICKET_COLLECTION,
                None,
                json!({ "title": "One" }),
                1,
            )
            .await
            .unwrap(),
        );
        let t1_cid = t1.cid.unwrap();
        env.apply(&t1);

        let t2 = expect_write(
            env.create(
                &owner_did(),
                TICKET_COLLECTION,
                None,
                json!({ "title": "Two" }),
                2,
            )
            .await
            .unwrap(),
        );
        let t2_cid = t2.cid.unwrap();
        env.apply(&t2);

        let t1_uri = format!("at://{}/{TICKET_COLLECTION}/1", repo_did().as_str());
        let t2_uri = format!("at://{}/{TICKET_COLLECTION}/2", repo_did().as_str());

        // Create comment on ticket 1 with commit embed
        let oid = "b".repeat(40);
        let c1 = expect_write(
            env.create(
                &stranger_did(),
                COMMENT_COLLECTION,
                None,
                json!({
                    "subject": { "uri": t1_uri, "cid": { "$link": t1_cid.to_string() } },
                    "body": { "text": "hello world" },
                    "embed": {
                        "$type": "org.tangled.embed.commit",
                        "repo": repo_did().as_str(),
                        "commit": { "oid": oid }
                    }
                }),
                5,
            )
            .await
            .unwrap(),
        );
        assert_eq!(c1.address.collection(), &comment_collection());
        let c1_rkey = c1.address.rkey().as_str().to_owned();
        let c1_cid = c1.cid.unwrap();
        env.apply(&c1);

        // Changing subject on comment edit is rejected
        let err = env
            .put(
                &stranger_did(),
                COMMENT_COLLECTION,
                &c1_rkey,
                json!({
                    "subject": { "uri": t2_uri, "cid": t2_cid.to_string() },
                    "body": { "text": "retargeted" }
                }),
                c1_cid,
                6,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        // Reaction create, idempotent replay, multi-grapheme rejection, edit
        // rejection, erase
        let react_body = json!({
            "subject": { "uri": t1_uri, "cid": t1_cid.to_string() },
            "reaction": "🔥"
        });
        let r1 = expect_write(
            env.create(
                &stranger_did(),
                REACTION_COLLECTION,
                None,
                react_body.clone(),
                10,
            )
            .await
            .unwrap(),
        );
        assert_eq!(r1.address.collection(), &reaction_collection());
        let r1_cid = r1.cid.unwrap();
        env.apply(&r1);

        let replay = env
            .create(
                &stranger_did(),
                REACTION_COLLECTION,
                None,
                react_body.clone(),
                11,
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

        let err = env
            .create(
                &stranger_did(),
                REACTION_COLLECTION,
                None,
                json!({
                    "subject": { "uri": t1_uri, "cid": t1_cid.to_string() },
                    "reaction": "🔥🔥"
                }),
                12,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let err = env
            .put(
                &stranger_did(),
                REACTION_COLLECTION,
                r1.address.rkey().as_str(),
                react_body,
                r1_cid,
                13,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let del = env
            .delete(
                &stranger_did(),
                REACTION_COLLECTION,
                r1.address.rkey().as_str(),
                Some(r1_cid),
            )
            .await
            .unwrap();
        assert!(matches!(del, PreparedRecordWrite::Write(_)));

        // Reply comment referencing c1, and rejecting edit that drops replyTo
        let reply_c = expect_write(
            env.create(
                &owner_did(),
                COMMENT_COLLECTION,
                None,
                json!({
                    "subject": { "uri": t1_uri, "cid": t1_cid.to_string() },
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
                }),
                15,
            )
            .await
            .unwrap(),
        );
        let reply_rkey = reply_c.address.rkey().as_str().to_owned();
        let reply_cid = reply_c.cid.unwrap();
        env.apply(&reply_c);

        let err = env
            .put(
                &owner_did(),
                COMMENT_COLLECTION,
                &reply_rkey,
                json!({
                    "subject": { "uri": t1_uri, "cid": t1_cid.to_string() },
                    "body": { "text": "edited without replyTo" }
                }),
                reply_cid,
                16,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    });
}

// Patch keep_ref, submitPatch & batched commit-graph ancestry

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
        let env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);

        let base = Oid::from_hex(&"1".repeat(40)).unwrap();
        let mid = Oid::from_hex(&"2".repeat(40)).unwrap();
        let head = Oid::from_hex(&"3".repeat(40)).unwrap();
        let tip = Oid::from_hex(&"4".repeat(40)).unwrap();
        let unrelated = Oid::from_hex(&"5".repeat(40)).unwrap();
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
        env.meta.add_commit(&repo_did(), &mk_commit(base, vec![]));
        env.meta
            .add_commit(&repo_did(), &mk_commit(mid, vec![base]));
        env.meta
            .add_commit(&repo_did(), &mk_commit(head, vec![mid]));
        env.meta
            .add_commit(&repo_did(), &mk_commit(tip, vec![head]));
        env.meta
            .add_commit(&repo_did(), &mk_commit(unrelated, vec![]));
        env.meta
            .set_ref(&repo_did(), &RefName::new("refs/heads/feat").unwrap(), tip);

        let t1 = expect_write(
            env.create(
                &stranger_did(),
                TICKET_COLLECTION,
                None,
                json!({ "title": "PR" }),
                10,
            )
            .await
            .unwrap(),
        );
        env.apply(&t1);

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

        // Unrelated contributor denied (403); non-ancestor base rejected (400)
        for (actor, b, status) in [
            (other_did(), base, StatusCode::FORBIDDEN),
            (stranger_did(), unrelated, StatusCode::BAD_REQUEST),
        ] {
            let err = env
                .submit_patch(&actor, mk_submit(b, head, Some("feat")), 20)
                .await
                .unwrap_err();
            assert_eq!(err.status(), status);
        }

        // Valid submitPatch succeeds with rkey = record_cid and 2 keep_refs
        let patch_plan = expect_write(
            env.submit_patch(&stranger_did(), mk_submit(base, head, Some("feat")), 20)
                .await
                .unwrap(),
        );
        let patch_cid = patch_plan.cid.unwrap();
        assert_eq!(patch_plan.address.rkey().as_str(), patch_cid.to_string());
        assert_eq!(patch_plan.keep_refs.len(), 2);
        assert!(
            patch_plan.keep_refs[0]
                .0
                .as_str()
                .contains("refs/tngl/keep/did%3aplc%3asquid/org.tangled.review.patch/")
        );
        env.apply(&patch_plan);

        // Duplicate live submitPatch at same timestamp is idempotent
        let replay = env
            .submit_patch(&stranger_did(), mk_submit(base, head, Some("feat")), 20)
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
        let del = expect_write(
            env.delete(
                &owner_did(),
                PATCH_COLLECTION,
                patch_plan.address.rkey().as_str(),
                Some(patch_cid),
            )
            .await
            .unwrap(),
        );
        env.apply(&del);

        let err = env
            .submit_patch(&stranger_did(), mk_submit(base, head, Some("feat")), 20)
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::CONFLICT);
    });
}

// Blob MIME sniffing (incl. ISO BMFF), HTML rejection & admission

#[test]
fn sniff_bmff_detects_avif_heic_heif_and_64bit_boxes() {
    fn ftyp_box(major: &[u8; 4], compatible: &[[u8; 4]]) -> Vec<u8> {
        let size = (16 + compatible.len() * 4) as u32;
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(b"ftyp");
        out.extend_from_slice(major);
        out.extend_from_slice(&0u32.to_be_bytes());
        for brand in compatible {
            out.extend_from_slice(brand);
        }
        out
    }

    fn ftyp_box_64(major: &[u8; 4], compatible: &[[u8; 4]]) -> Vec<u8> {
        let size = (24 + compatible.len() * 4) as u64;
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(b"ftyp");
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(major);
        out.extend_from_slice(&0u32.to_be_bytes());
        for brand in compatible {
            out.extend_from_slice(brand);
        }
        out
    }

    let cases: Vec<(Vec<u8>, Option<&str>)> = vec![
        (ftyp_box(b"avif", &[]), Some("image/avif")),
        (ftyp_box(b"avis", &[]), Some("image/avif")),
        (ftyp_box(b"heic", &[]), Some("image/heic")),
        (ftyp_box(b"heix", &[]), Some("image/heic")),
        (ftyp_box(b"hevc", &[]), Some("image/heic-sequence")),
        (ftyp_box(b"hevx", &[]), Some("image/heic-sequence")),
        (ftyp_box(b"mif1", &[]), Some("image/heif")),
        (ftyp_box(b"msf1", &[]), Some("image/heif-sequence")),
        // Specific compatible brand overrides generic mif1 / mp4 major brand
        (ftyp_box(b"mif1", &[*b"avif"]), Some("image/avif")),
        (ftyp_box(b"mif1", &[*b"heic"]), Some("image/heic")),
        (ftyp_box(b"isom", &[*b"mif1"]), Some("image/heif")),
        (ftyp_box(b"iso5", &[]), Some("video/mp4")),
        (ftyp_box(b"mp42", &[]), Some("video/mp4")),
        (ftyp_box(b"M4V ", &[]), Some("video/mp4")),
        (ftyp_box(b"qt  ", &[]), None),
        // 64-bit extended box size (size == 1 + 8-byte largesize)
        (ftyp_box_64(b"avif", &[]), Some("image/avif")),
        (ftyp_box_64(b"mif1", &[*b"heic"]), Some("image/heic")),
        (ftyp_box_64(b"msf1", &[]), Some("image/heif-sequence")),
        // Truncated 64-bit box header / payload
        (b"\0\0\0\x01ftyp\0\0\0\0".to_vec(), None),
        (b"\0\0\0\x01ftyp\0\0\0\0\0\0\0\x18avif".to_vec(), None),
        // size == 0 extends box to EOF
        (b"\0\0\0\0ftypavif\0\0\0\0".to_vec(), Some("image/avif")),
    ];
    for (bytes, expected) in cases {
        assert_eq!(sniff_mime(&bytes), expected, "bytes={bytes:?}");
    }

    // Bytes past the declared ftyp box_size must not be read as compatible
    // brands
    let mut bounded = ftyp_box(b"qt  ", &[]);
    bounded.extend_from_slice(b"avif");
    assert_eq!(sniff_mime(&bounded), None);
}

#[test]
fn blob_sniffing_html_rejection_and_admission_verifier() {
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

    assert!(is_html_mime("text/html"));
    assert!(is_html_mime("TEXT/HTML; charset=utf-8"));
    assert!(is_html_mime("application/xhtml+xml"));
    assert!(!is_html_mime("image/png"));
    for html_hint in ["text/html; charset=utf-8", "application/xhtml+xml"] {
        assert_eq!(
            detect_mime(b"<html>hi</html>", Some(html_hint)),
            "application/octet-stream"
        );
    }

    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-body";
    let uploaded = validate_upload_blob(png_bytes, Some("text/html")).unwrap();
    assert_eq!(uploaded.mime_type, "image/png");
    assert_eq!(uploaded.size, png_bytes.len() as u64);

    // Embed limits: image <= 1 MB, video/mp4 <= 5 MB, no HTML
    for bad_embed in [
        json!({
            "$type": IMAGE_EMBED_TYPE,
            "image": { "ref": { "$link": uploaded.cid.to_string() }, "mimeType": "image/png", "size": 1_000_001 }
        }),
        json!({
            "$type": VIDEO_EMBED_TYPE,
            "video": { "ref": { "$link": uploaded.cid.to_string() }, "mimeType": "video/mp4", "size": 5_000_001 }
        }),
        json!({
            "$type": IMAGE_EMBED_TYPE,
            "image": { "ref": { "$link": uploaded.cid.to_string() }, "mimeType": "text/html", "size": 10 }
        }),
    ] {
        assert!(serde_json::from_value::<MarkupEmbed>(bad_embed).is_err());
    }

    block_on(async {
        let env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);

        // Missing blob rejected
        let err = verify_blob_admission(
            &repo_did(),
            std::slice::from_ref(&uploaded),
            &env.objects,
            &env.meta,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        // Upload & register matching blob -> succeeds
        env.objects
            .insert(blob_object_key(&repo_did(), uploaded.cid), &png_bytes[..]);
        env.meta.register_blob_sync(
            &repo_did(),
            &StoredBlobMeta {
                cid: uploaded.cid,
                mime_type: "image/png".into(),
                size: uploaded.size,
                rev: None,
                created_at_secs: UnixSeconds::new(100),
            },
        );
        verify_blob_admission(
            &repo_did(),
            std::slice::from_ref(&uploaded),
            &env.objects,
            &env.meta,
        )
        .await
        .unwrap();

        // Spoofed MIME and size mismatch rejected
        let mut spoofed = uploaded.clone();
        spoofed.mime_type = "image/jpeg".into();
        let mut wrong_size = uploaded.clone();
        wrong_size.size += 1;
        for bad_claim in [spoofed, wrong_size] {
            let err = verify_blob_admission(
                &repo_did(),
                std::slice::from_ref(&bad_claim),
                &env.objects,
                &env.meta,
            )
            .await
            .unwrap_err();
            assert_eq!(err.status(), StatusCode::BAD_REQUEST);
            assert_eq!(err.code(), "InvalidRequest");
        }

        // Artifact HTML rejection & valid creation by collaborator
        let oid = "c".repeat(40);
        let err = env
            .create(
                &collab_did(),
                ARTIFACT_COLLECTION,
                None,
                json!({
                    "subject": { "oid": oid },
                    "name": "evil.html",
                    "artifact": {
                        "ref": { "$link": uploaded.cid.to_string() },
                        "mimeType": "text/html",
                        "size": uploaded.size
                    }
                }),
                100,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let art = expect_write(
            env.create(
                &collab_did(),
                ARTIFACT_COLLECTION,
                None,
                json!({
                    "subject": { "oid": oid },
                    "name": "logo.png",
                    "artifact": {
                        "ref": { "$link": uploaded.cid.to_string() },
                        "mimeType": "image/png",
                        "size": uploaded.size
                    }
                }),
                100,
            )
            .await
            .unwrap(),
        );
        assert_eq!(art.address.collection().as_str(), ARTIFACT_COLLECTION);
    });
}

// ACL Opening Matrix

#[test]
fn acl_opening_matrix() {
    let standing = |role, blocked, contribution_policy| SocialStanding {
        role,
        blocked,
        contribution_policy,
    };

    let owner = standing(RepoRole::Owner, false, ContributionPolicy::Collaborators);
    let blocked_owner = standing(RepoRole::Owner, true, ContributionPolicy::Anyone);
    let collab = standing(
        RepoRole::Collaborator,
        false,
        ContributionPolicy::Collaborators,
    );
    let admin = standing(RepoRole::KnotAdmin, false, ContributionPolicy::Members);
    let member = standing(RepoRole::Member, false, ContributionPolicy::Members);
    let stranger = standing(RepoRole::Stranger, false, ContributionPolicy::Anyone);

    let cases = [
        // Blocked owner loses every right
        (
            "blocked owner edit ownership",
            Opening::Ownership,
            &blocked_owner,
            SocialAction::Edit,
            true,
            false,
        ),
        (
            "blocked owner erase own reaction",
            Opening::Reaction,
            &blocked_owner,
            SocialAction::Erase,
            true,
            false,
        ),
        // Ownership: owner alone
        (
            "owner edits ownership",
            Opening::Ownership,
            &owner,
            SocialAction::Edit,
            false,
            true,
        ),
        (
            "collab cannot edit ownership",
            Opening::Ownership,
            &collab,
            SocialAction::Edit,
            false,
            false,
        ),
        // Collaboration (LabelDef): owner & collaborator, NOT knot admin
        (
            "owner opens label def",
            Opening::Collaboration,
            &owner,
            SocialAction::Open,
            false,
            true,
        ),
        (
            "collab erases label def",
            Opening::Collaboration,
            &collab,
            SocialAction::Erase,
            false,
            true,
        ),
        (
            "knot admin cannot open label def",
            Opening::Collaboration,
            &admin,
            SocialAction::Open,
            false,
            false,
        ),
        // Triage (Artifact): owner/collab open, never edit, author/moderator
        // erase
        (
            "collab opens artifact",
            Opening::Triage,
            &collab,
            SocialAction::Open,
            false,
            true,
        ),
        (
            "artifact is never edited",
            Opening::Triage,
            &owner,
            SocialAction::Edit,
            true,
            false,
        ),
        (
            "moderator erases artifact",
            Opening::Triage,
            &admin,
            SocialAction::Erase,
            false,
            true,
        ),
        (
            "author erases artifact",
            Opening::Triage,
            &member,
            SocialAction::Erase,
            true,
            true,
        ),
        (
            "non-author member cannot erase artifact",
            Opening::Triage,
            &member,
            SocialAction::Erase,
            false,
            false,
        ),
        // Reaction: contributors open, NEVER edited, author or moderator erases
        (
            "stranger opens reaction",
            Opening::Reaction,
            &stranger,
            SocialAction::Open,
            false,
            true,
        ),
        (
            "reaction is never edited even by owner/author",
            Opening::Reaction,
            &owner,
            SocialAction::Edit,
            true,
            false,
        ),
        (
            "author erases reaction",
            Opening::Reaction,
            &stranger,
            SocialAction::Erase,
            true,
            true,
        ),
        // Contribution: open, author edit, moderator erase
        (
            "stranger opens contribution",
            Opening::Contribution,
            &stranger,
            SocialAction::Open,
            false,
            true,
        ),
        (
            "stranger edits own contribution",
            Opening::Contribution,
            &stranger,
            SocialAction::Edit,
            true,
            true,
        ),
        (
            "stranger cannot edit others contribution",
            Opening::Contribution,
            &stranger,
            SocialAction::Edit,
            false,
            false,
        ),
        (
            "stranger cannot erase own contribution",
            Opening::Contribution,
            &stranger,
            SocialAction::Erase,
            true,
            false,
        ),
        (
            "moderator erases contribution",
            Opening::Contribution,
            &admin,
            SocialAction::Erase,
            false,
            true,
        ),
        // IndexerAllow: moderators open, owner alone edits, never erased
        (
            "collab opens indexer allow",
            Opening::IndexerAllow,
            &collab,
            SocialAction::Open,
            false,
            true,
        ),
        (
            "collab cannot edit indexer allow",
            Opening::IndexerAllow,
            &collab,
            SocialAction::Edit,
            true,
            false,
        ),
        (
            "owner edits indexer allow",
            Opening::IndexerAllow,
            &owner,
            SocialAction::Edit,
            false,
            true,
        ),
        (
            "indexer allow is never erased",
            Opening::IndexerAllow,
            &owner,
            SocialAction::Erase,
            true,
            false,
        ),
    ];

    for (label, opening, actor, action, is_author, expected) in cases {
        assert_eq!(
            opening.admits(actor, action, is_author),
            expected,
            "{label}"
        );
    }
}

// Private-space indexer allow & blocks records

#[test]
fn indexer_allow_and_blocks_validation_cbor_and_write_rules() {
    block_on(async {
        let priv_env = TestEnv::new(Visibility::Private, ContributionPolicy::Collaborators);
        let pub_env = TestEnv::new(Visibility::Public, ContributionPolicy::Anyone);
        let now = 1_755_090_096i64;
        let now_secs = UnixSeconds::new(now);

        let mirror = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let other_idx = ServiceDid::new("did:web:idx2.example.com").unwrap();

        // Seed initial blocks/self on private repo
        let blocks_init = IndexerBlocksRecord::empty(now_secs, owner_did())
            .body()
            .unwrap();
        let blocks_init_cid = blocks_init.cid();
        let blocks_cbor_val: Value =
            serde_ipld_dagcbor::from_slice(blocks_init.as_bytes()).unwrap();
        assert_eq!(blocks_cbor_val["$type"], INDEXER_BLOCKS_COLLECTION);
        assert_eq!(blocks_cbor_val["indexers"], json!([]));
        assert_eq!(blocks_cbor_val["x-tngl-editor"], owner_did().as_str());
        assert_eq!(blocks_cbor_val["createdAt"], "2025-08-13T13:01:36Z");
        priv_env.meta.put_record(
            &repo_did(),
            &StoredRecord {
                collection: indexer_blocks_collection(),
                rkey: RecordRkey::self_key(),
                cid: blocks_init_cid,
                body: Bytes::from(blocks_init.into_bytes()),
            },
            None,
        );

        // Seeded default allow record omits `ttl` and contains the 9 official
        // read LXMs
        let seeded_allow = IndexerAllowRecord::default_for_seeding(now_secs, owner_did())
            .body()
            .unwrap();
        let seeded_val: Value = serde_ipld_dagcbor::from_slice(seeded_allow.as_bytes()).unwrap();
        assert_eq!(seeded_val["$type"], INDEXER_ALLOW_COLLECTION);
        assert!(seeded_val.get("ttl").is_none());
        assert_eq!(seeded_val["lxm"].as_array().unwrap().len(), 9);
        assert_eq!(seeded_val["x-tngl-editor"], owner_did().as_str());

        // Public repo rejects indexer allow creation; private repo rejects
        // create blocks and deletes
        let err = pub_env
            .create(
                &owner_did(),
                INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                json!({ "$type": INDEXER_ALLOW_COLLECTION, "lxm": ["com.atproto.sync.getRepo"] }),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let err = priv_env
            .create(
                &owner_did(),
                INDEXER_BLOCKS_COLLECTION,
                Some(SELF_RKEY),
                json!({ "indexers": [] }),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        for (col, rkey) in [
            (INDEXER_ALLOW_COLLECTION, mirror.as_str()),
            (INDEXER_BLOCKS_COLLECTION, SELF_RKEY),
        ] {
            let err = priv_env
                .delete(&owner_did(), col, rkey, None)
                .await
                .unwrap_err();
            assert_eq!(err.status(), StatusCode::BAD_REQUEST);
            assert_eq!(err.code(), "InvalidRequest");
        }

        // Invalid allow payloads and ported did:web rkey -> 400
        let bad_allows = [
            (mirror.as_str(), json!({ "lxm": [] })),
            (
                mirror.as_str(),
                json!({ "lxm": ["com.atproto.repo.createRecord"] }),
            ),
            (
                mirror.as_str(),
                json!({ "lxm": ["org.tangled.git.receivePack"] }),
            ),
            (
                mirror.as_str(),
                json!({ "lxm": ["org.tangled.space.refreshLease"] }),
            ),
            (
                mirror.as_str(),
                json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 0 }),
            ),
            (
                mirror.as_str(),
                json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 86_399 }),
            ),
            (
                mirror.as_str(),
                json!({ "lxm": ["com.atproto.sync.getRepo"], "ttl": 2_592_001 }),
            ),
            (
                "did:web:localhost%3A3000",
                json!({ "lxm": ["com.atproto.sync.getRepo"] }),
            ),
        ];
        for (rkey, record) in bad_allows {
            let err = priv_env
                .create(
                    &owner_did(),
                    INDEXER_ALLOW_COLLECTION,
                    Some(rkey),
                    record,
                    now,
                )
                .await
                .unwrap_err();
            assert_eq!(err.status(), StatusCode::BAD_REQUEST);
        }

        // Stranger denied (403); collaborator creates and deduplicates lxm
        let allow_payload = json!({
            "lxm": ["com.atproto.sync.getRepo", "com.atproto.sync.getRepo"],
            "ttl": 86_400,
        });
        let err = priv_env
            .create(
                &stranger_did(),
                INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                allow_payload.clone(),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);

        let allow_plan = expect_write(
            priv_env
                .create(
                    &collab_did(),
                    INDEXER_ALLOW_COLLECTION,
                    Some(mirror.as_str()),
                    allow_payload,
                    now,
                )
                .await
                .unwrap(),
        );
        let allow_cid = allow_plan.cid.unwrap();
        priv_env.apply(&allow_plan);

        let stored_allow = priv_env
            .meta
            .record(
                &repo_did(),
                &indexer_allow_collection(),
                &RecordRkey::new(mirror.as_str()).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let stored_allow_val: Value = serde_ipld_dagcbor::from_slice(&stored_allow.body).unwrap();
        assert_eq!(stored_allow_val["lxm"], json!(["com.atproto.sync.getRepo"]));
        assert_eq!(stored_allow_val["ttl"], json!(86_400));
        assert_eq!(stored_allow_val["x-tngl-editor"], collab_did().as_str());

        // Duplicate createRecord -> 409 Conflict
        let err = priv_env
            .create(
                &owner_did(),
                INDEXER_ALLOW_COLLECTION,
                Some(mirror.as_str()),
                json!({ "lxm": ["com.atproto.sync.getRepo"] }),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::CONFLICT);

        // putRecord on allow: collaborator -> 403; wrong swap -> 409; owner ->
        // succeeds
        let edit_allow_body = json!({ "lxm": ["org.tangled.space.listSpaces"] });
        for (actor, swap, status) in [
            (collab_did(), allow_cid, StatusCode::FORBIDDEN),
            (owner_did(), blocks_init_cid, StatusCode::CONFLICT),
        ] {
            let err = priv_env
                .put(
                    &actor,
                    INDEXER_ALLOW_COLLECTION,
                    mirror.as_str(),
                    edit_allow_body.clone(),
                    swap,
                    now + 60,
                )
                .await
                .unwrap_err();
            assert_eq!(err.status(), status);
        }

        let allow_edit = expect_write(
            priv_env
                .put(
                    &owner_did(),
                    INDEXER_ALLOW_COLLECTION,
                    mirror.as_str(),
                    edit_allow_body,
                    allow_cid,
                    now + 60,
                )
                .await
                .unwrap(),
        );
        priv_env.apply(&allow_edit);
        let edited_allow = priv_env
            .meta
            .record(
                &repo_did(),
                &indexer_allow_collection(),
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
        // owner deduplicates
        for (actor, rkey, status) in [
            (owner_did(), "other", StatusCode::BAD_REQUEST),
            (collab_did(), SELF_RKEY, StatusCode::FORBIDDEN),
        ] {
            let err = priv_env
                .put(
                    &actor,
                    INDEXER_BLOCKS_COLLECTION,
                    rkey,
                    json!({ "indexers": [other_idx.as_str()] }),
                    blocks_init_cid,
                    now,
                )
                .await
                .unwrap_err();
            assert_eq!(err.status(), status);
        }

        let blocks_edit = expect_write(
            priv_env
                .put(
                    &owner_did(),
                    INDEXER_BLOCKS_COLLECTION,
                    SELF_RKEY,
                    json!({ "indexers": [other_idx.as_str(), other_idx.as_str()] }),
                    blocks_init_cid,
                    now + 120,
                )
                .await
                .unwrap(),
        );
        priv_env.apply(&blocks_edit);
        let stored_blocks = priv_env
            .meta
            .record(
                &repo_did(),
                &indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_indexer_blocks(&stored_blocks.body).unwrap(),
            vec![other_idx.clone()]
        );

        // Creating an allow entry for a blocked indexer -> 403 Forbidden
        let err = priv_env
            .create(
                &owner_did(),
                INDEXER_ALLOW_COLLECTION,
                Some(other_idx.as_str()),
                json!({ "lxm": ["com.atproto.sync.getRepo"] }),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    });
}
