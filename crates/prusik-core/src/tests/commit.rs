use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::executor::block_on;
use prusik_ports::{
    HostedRepo, RefSnapshot, RefUpdate, RegistryStore, RepoMetaStore, RepoPatch, SwapCondition,
};
use prusik_testutil::{MemRegistry, MemRepoMetaStore, ok_json_response};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RecordRkey, RefName,
    RefTransition, RepoDid, RepoName, RepoRkey, UnixSeconds, Visibility,
};
use serde_json::json;

use super::harness::Harness;
use crate::social::{ManifestMeta, ManifestRecord, manifest_collection};
use crate::store::commit::{
    CommitOptions, RefsPushCommit, commit_records, commit_refs_push, emit_push_event_best_effort,
    put_record_write,
};

async fn seed_repo(
    meta: &MemRepoMetaStore,
    registry: &MemRegistry,
    did: &str,
    owner: &AccountDid,
    visibility: Visibility,
) -> HostedRepo {
    let repo_name = RepoName::new("demo").unwrap();
    let hosted = HostedRepo {
        did: RepoDid::new(did).unwrap(),
        owner: owner.clone(),
        rkey: RepoRkey::from_repo_name(&repo_name).unwrap(),
        name: repo_name,
        object_format: ObjectFormat::Sha1,
        visibility,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: UnixSeconds::new(1_780_500_000),
    };
    registry.register_repo(hosted.clone()).await.unwrap();
    meta.create_repo(hosted.clone()).await.unwrap();

    hosted
}

#[test]
fn public_onboarding_emits_ordered_frames_and_pings_crawlers_via_xrpc() {
    let h = Harness::with_config(|cfg| {
        cfg.crawlers = vec!["https://relay.example.com".to_owned()];
    });
    let crawled = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
    let crawled_clone = Arc::clone(&crawled);
    h.http.set_handler(move |req| {
        let body: serde_json::Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
        crawled_clone
            .lock()
            .unwrap()
            .push((req.url.to_string(), body));
        Some(Ok(ok_json_response(&json!({}))))
    });

    block_on(async {
        let owner = h.alice.clone();
        let repo = seed_repo(
            &h.meta,
            &h.registry,
            "did:plc:pubrepo1234567890abcdef",
            &owner,
            Visibility::Public,
        )
        .await;
        let now = h.service.now_unix_seconds();
        let manifest = ManifestRecord::new(
            owner.clone(),
            repo.name.clone(),
            ManifestMeta::default(),
            now,
            owner.clone(),
        )
        .unwrap()
        .body()
        .unwrap();
        let writes = vec![put_record_write(
            manifest_collection(),
            RecordRkey::self_key(),
            SwapCondition::MustNotExist,
            manifest.cid(),
            Bytes::from(manifest.into_bytes()),
        )];
        let patch = RepoPatch {
            description: Some(Some("updated desc".to_owned())),
            ..RepoPatch::default()
        };

        let committed = commit_records(
            &h.service,
            &repo.did,
            Visibility::Public,
            writes,
            CommitOptions {
                version_stamp: Some((&owner, now)),
                repo_patch: Some(patch),
                onboarding: true,
            },
        )
        .await
        .unwrap();

        assert_eq!(committed.visibility, Visibility::Public);
        assert_eq!(
            h.firehose.event_types(),
            vec!["#identity", "#account", "#commit", "#sync"]
        );
        assert_eq!(
            h.registry
                .get_repo(&repo.did)
                .await
                .unwrap()
                .unwrap()
                .description
                .as_deref(),
            Some("updated desc")
        );
        assert_eq!(
            crawled.lock().unwrap().as_slice(),
            &[(
                "https://relay.example.com/xrpc/com.atproto.sync.requestCrawl".to_owned(),
                json!({ "hostname": "knot.example.com" })
            )]
        );

        // Explicit startup/manual crawler notification delegates identically.
        crawled.lock().unwrap().clear();
        h.service.notify_crawlers().await;
        assert_eq!(
            crawled.lock().unwrap().as_slice(),
            &[(
                "https://relay.example.com/xrpc/com.atproto.sync.requestCrawl".to_owned(),
                json!({ "hostname": "knot.example.com" })
            )]
        );

        // Public refs push + pushEvent also emit to firehose
        let mut next_refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let tip = Oid::from_hex("1111111111111111111111111111111111111111").unwrap();
        let ref_name = RefName::new("refs/heads/main").unwrap();
        next_refs.refs.insert(ref_name.clone(), tip);
        let update = RefUpdate {
            name: ref_name,
            transition: RefTransition::Create { new: tip },
        };
        let pushed = commit_refs_push(
            &h.service,
            &repo.did,
            Visibility::Public,
            RefsPushCommit {
                next_refs,
                ref_updates: vec![update.clone()],
                new_default_branch: None,
                pack: None,
                reflog: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(pushed.visibility, Visibility::Public);
        emit_push_event_best_effort(
            &h.service,
            &repo.did,
            Visibility::Public,
            &owner,
            &[update],
            &["ci.skip".to_owned()],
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
    });
}

#[test]
fn private_commits_and_pushes_never_touch_public_firehose() {
    let h = Harness::new();
    block_on(async {
        let owner = h.alice.clone();
        let repo = seed_repo(
            &h.meta,
            &h.registry,
            "did:plc:privrepo1234567890abcde",
            &owner,
            Visibility::Private,
        )
        .await;
        let now = h.service.now_unix_seconds();
        let manifest = ManifestRecord::new(
            owner.clone(),
            repo.name.clone(),
            ManifestMeta::default(),
            now,
            owner.clone(),
        )
        .unwrap()
        .body()
        .unwrap();
        let writes = vec![put_record_write(
            manifest_collection(),
            RecordRkey::self_key(),
            SwapCondition::MustNotExist,
            manifest.cid(),
            Bytes::from(manifest.into_bytes()),
        )];

        let committed = commit_records(
            &h.service,
            &repo.did,
            Visibility::Private,
            writes,
            CommitOptions {
                version_stamp: Some((&owner, now)),
                repo_patch: None,
                onboarding: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(committed.visibility, Visibility::Private);
        assert!(!committed.notify.ops.is_empty());
        assert!(h.firehose.event_types().is_empty());

        let next_refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let pushed = commit_refs_push(
            &h.service,
            &repo.did,
            Visibility::Private,
            RefsPushCommit {
                next_refs,
                ref_updates: Vec::new(),
                new_default_branch: None,
                pack: None,
                reflog: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(pushed.visibility, Visibility::Private);
        emit_push_event_best_effort(&h.service, &repo.did, Visibility::Private, &owner, &[], &[])
            .await;
        assert!(h.firehose.event_types().is_empty());
    });
}
