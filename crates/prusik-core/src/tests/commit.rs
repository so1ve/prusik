use std::collections::BTreeMap;

use bytes::Bytes;
use futures::executor::block_on;
use prusik_ports::{
    HostedRepo, RefSnapshot, RefUpdate, RegistryStore, RepoMetaStore, RepoPatch, SwapCondition,
};
use prusik_testutil::ok_json_response;
use prusik_types::{
    BranchName, ContributionPolicy, ObjectFormat, Oid, RecordRkey, RefName, RefTransition, RepoDid,
    RepoName, RepoRkey, UnixSeconds, Visibility,
};
use serde_json::{Value, json};

use super::harness::Harness;
use crate::social::{ManifestMeta, ManifestRecord, manifest_collection};
use crate::store::commit::{
    CommitOptions, RefsPushCommit, commit_records, commit_refs_push, emit_push_event_best_effort,
    put_record_write,
};

async fn seed_and_onboard(
    h: &Harness,
    did: &str,
    name: &str,
    visibility: Visibility,
    patch: Option<RepoPatch>,
) -> HostedRepo {
    let repo_name = RepoName::new(name).unwrap();
    let hosted = HostedRepo {
        did: RepoDid::new(did).unwrap(),
        owner: h.alice.clone(),
        rkey: RepoRkey::from_repo_name(&repo_name).unwrap(),
        name: repo_name.clone(),
        object_format: ObjectFormat::Sha1,
        visibility,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: UnixSeconds::new(1_780_500_000),
    };

    h.registry.register_repo(hosted.clone()).await.unwrap();
    h.meta.create_repo(hosted.clone()).await.unwrap();

    let now = h.service.now_unix_seconds();
    let m = ManifestRecord::new(
        h.alice.clone(),
        repo_name,
        ManifestMeta::default(),
        now,
        h.alice.clone(),
    )
    .unwrap()
    .body()
    .unwrap();

    let write = put_record_write(
        manifest_collection(),
        RecordRkey::self_key(),
        SwapCondition::MustNotExist,
        m.cid(),
        Bytes::from(m.into_bytes()),
    );
    let opts = CommitOptions {
        version_stamp: Some((&h.alice, now)),
        repo_patch: patch,
        onboarding: true,
    };
    let committed = commit_records(&h.service, &hosted.did, visibility, vec![write], opts)
        .await
        .unwrap();
    assert_eq!(committed.visibility, visibility);

    hosted
}

#[test]
fn public_and_private_commit_pipelines_firehose_and_crawler_xrpc() {
    block_on(async {
        let h =
            Harness::with_config(|cfg| cfg.crawlers = vec!["https://relay.example.com".to_owned()]);

        h.http
            .set_handler(|_| Some(Ok(ok_json_response(&json!({})))));

        // 1. Public onboarding emits 4 ordered frames, applies RepoPatch, and
        //    pings crawler XRPC.
        let patch = RepoPatch {
            description: Some(Some("updated desc".into())),
            ..Default::default()
        };
        let pub_repo = seed_and_onboard(
            &h,
            "did:plc:pubrepo1234567890abcdef",
            "demo-pub",
            Visibility::Public,
            Some(patch),
        )
        .await;
        assert_eq!(
            h.firehose.event_types(),
            vec!["#identity", "#account", "#commit", "#sync"]
        );
        assert_eq!(
            h.registry
                .get_repo(&pub_repo.did)
                .await
                .unwrap()
                .unwrap()
                .description
                .as_deref(),
            Some("updated desc")
        );

        let check_crawl = || {
            let reqs = h.http.recorded_requests();
            assert_eq!(reqs.len(), 1);
            assert_eq!(
                reqs[0].url.as_str(),
                "https://relay.example.com/xrpc/com.atproto.sync.requestCrawl"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(reqs[0].body.as_deref().unwrap()).unwrap(),
                json!({ "hostname": "knot.example.com" })
            );
        };

        check_crawl();
        h.http.clear_recorded();
        h.service.notify_crawlers().await;
        check_crawl();

        // Public refs push + pushEvent emit to firehose.
        let tip = Oid::from_hex("1111111111111111111111111111111111111111").unwrap();
        let ref_name = RefName::new("refs/heads/main").unwrap();
        let update = RefUpdate {
            name: ref_name.clone(),
            transition: RefTransition::Create { new: tip },
        };

        let push = RefsPushCommit {
            next_refs: RefSnapshot {
                default_branch: BranchName::new("main").unwrap(),
                refs: BTreeMap::from([(ref_name, tip)]),
            },
            ref_updates: vec![update.clone()],
            new_default_branch: None,
            pack: None,
            reflog: None,
        };

        let pushed = commit_refs_push(&h.service, &pub_repo.did, Visibility::Public, push)
            .await
            .unwrap();
        assert_eq!(pushed.1.outbox.visibility, Visibility::Public);

        emit_push_event_best_effort(
            &h.service,
            &pub_repo.did,
            Visibility::Public,
            &h.alice,
            &[update],
            &["ci.skip".into()],
        )
        .await;
        assert_eq!(
            h.firehose.event_types(),
            vec![
                "#identity",
                "#account",
                "#commit",
                "#sync",
                "#commit",
                "org.tangled.git.pushEvent"
            ]
        );

        // 2. Private onboarding, refs push, and pushEvent NEVER emit to public
        //    firehose.
        let before = h.firehose.count();
        let priv_repo = seed_and_onboard(
            &h,
            "did:plc:privrepo1234567890abcde",
            "demo-priv",
            Visibility::Private,
            None,
        )
        .await;

        let priv_push = RefsPushCommit {
            next_refs: RefSnapshot {
                default_branch: BranchName::new("main").unwrap(),
                refs: BTreeMap::new(),
            },
            ref_updates: Vec::new(),
            new_default_branch: None,
            pack: None,
            reflog: None,
        };

        let committed =
            commit_refs_push(&h.service, &priv_repo.did, Visibility::Private, priv_push)
                .await
                .unwrap();
        assert_eq!(committed.1.outbox.visibility, Visibility::Private);

        emit_push_event_best_effort(
            &h.service,
            &priv_repo.did,
            Visibility::Private,
            &h.alice,
            &[],
            &[],
        )
        .await;

        assert_eq!(h.firehose.count(), before);
    });
}
