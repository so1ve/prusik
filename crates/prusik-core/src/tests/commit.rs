use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::executor::block_on;
use prusik_atproto::K256Signer;
use prusik_atrepo::decode_frame;
use prusik_ports::{
    Clock, FirehoseHub, HostedRepo, HttpClient, ObjectStore, PortError, RefSnapshot, RefUpdate,
    RegistryStore, RepoMetaStore, RepoPatch, Signer, SwapCondition, portable_async_trait,
};
use prusik_social::{ManifestMeta, ManifestRecord, manifest_collection};
use prusik_testutil::{
    ManualClock, MemObjectStore, MemRegistry, MemRepoMetaStore, MockHttpClient, SeededEntropy,
    ok_json_response,
};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RecordRkey, RefName,
    RefTransition, RepoDid, RepoName, RepoRkey, Tid, Visibility,
};
use serde_json::json;
use url::Url;

use crate::store::commit::{
    RefsPushCommit, commit_records, commit_refs_push, emit_push_event_best_effort, put_record_write,
};
use crate::{KnotConfig, KnotPorts, KnotService};

#[derive(Default)]
struct RecordingFirehose {
    seq: AtomicI64,
    frames: Mutex<Vec<Bytes>>,
}

impl RecordingFirehose {
    fn event_types(&self) -> Vec<String> {
        self.frames
            .lock()
            .unwrap()
            .iter()
            .filter_map(|f| decode_frame(f).ok().and_then(|d| d.event_type))
            .collect()
    }
}

#[portable_async_trait]
impl FirehoseHub for RecordingFirehose {
    async fn deliver_public_frame(
        &self,
        _repo: &RepoDid,
        _rev: &Tid,
        frame: Bytes,
    ) -> Result<i64, PortError> {
        let next = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.frames.lock().unwrap().push(frame);
        Ok(next)
    }
}

fn build_service(
    crawlers: Vec<String>,
) -> (
    KnotService,
    Arc<MemRepoMetaStore>,
    Arc<MemRegistry>,
    Arc<RecordingFirehose>,
    Arc<MockHttpClient>,
) {
    let clock = Arc::new(ManualClock::new(1_780_500_000_000_000));
    let entropy = Arc::new(SeededEntropy::new(19));
    let meta = Arc::new(MemRepoMetaStore::with_clock(
        Arc::clone(&clock) as Arc<dyn Clock>
    ));
    let registry = Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
    let objects = Arc::new(MemObjectStore::new());
    let firehose = Arc::new(RecordingFirehose::default());
    let http = Arc::new(MockHttpClient::new());
    let signer = Arc::new(K256Signer::from_slice(&[7u8; 32]).unwrap());

    let mut cfg = KnotConfig::new(
        "knot.example.com",
        Url::parse("https://knot.example.com").unwrap(),
    );
    cfg.plc_url = "local".to_owned();
    cfg.crawlers = crawlers;

    let svc = KnotService::new(
        cfg,
        KnotPorts {
            objects: objects as Arc<dyn ObjectStore>,
            meta: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
            registry: Arc::clone(&registry) as Arc<dyn RegistryStore>,
            firehose: Arc::clone(&firehose) as Arc<dyn FirehoseHub>,
            http: Arc::clone(&http) as Arc<dyn HttpClient>,
            clock: clock as Arc<dyn Clock>,
            entropy,
            signer: signer as Arc<dyn Signer>,
        },
    )
    .unwrap();

    (svc, meta, registry, firehose, http)
}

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
        created_at_secs: 1_780_500_000,
    };
    registry.register_repo(hosted.clone()).await.unwrap();
    meta.create_repo(hosted.clone()).await.unwrap();

    hosted
}

#[test]
fn public_onboarding_emits_ordered_frames_and_pings_crawlers_via_xrpc() {
    let (svc, meta, registry, firehose, http) =
        build_service(vec!["https://relay.example.com".to_owned()]);
    let crawled = Arc::new(Mutex::new(Vec::<(String, serde_json::Value)>::new()));
    let crawled_clone = Arc::clone(&crawled);
    http.set_handler(move |req| {
        let body: serde_json::Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
        crawled_clone
            .lock()
            .unwrap()
            .push((req.url.to_string(), body));
        Some(Ok(ok_json_response(&json!({}))))
    });

    block_on(async {
        let owner = AccountDid::new("did:plc:alice1234567890abcdefgh").unwrap();
        let repo = seed_repo(
            &meta,
            &registry,
            "did:plc:pubrepo1234567890abcdef",
            &owner,
            Visibility::Public,
        )
        .await;
        let now = svc.now_unix_seconds();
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
            &svc,
            &repo.did,
            Visibility::Public,
            writes,
            Some((&owner, now)),
            Some(patch),
            true,
        )
        .await
        .unwrap();

        assert_eq!(committed.visibility, Visibility::Public);
        assert_eq!(
            firehose.event_types(),
            vec!["#identity", "#account", "#commit", "#sync"]
        );
        assert_eq!(
            registry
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
        svc.notify_crawlers().await;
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
            &svc,
            &repo.did,
            Visibility::Public,
            RefsPushCommit {
                next_refs,
                ref_updates: vec![update.clone()],
                new_default_branch: None,
                pack: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(pushed.visibility, Visibility::Public);
        emit_push_event_best_effort(
            &svc,
            &repo.did,
            Visibility::Public,
            &owner,
            &[update],
            &["ci.skip".to_owned()],
        )
        .await;
        assert_eq!(
            firehose.event_types(),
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
    let (svc, meta, registry, firehose, _http) = build_service(Vec::new());
    block_on(async {
        let owner = AccountDid::new("did:plc:alice1234567890abcdefgh").unwrap();
        let repo = seed_repo(
            &meta,
            &registry,
            "did:plc:privrepo1234567890abcde",
            &owner,
            Visibility::Private,
        )
        .await;
        let now = svc.now_unix_seconds();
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
            &svc,
            &repo.did,
            Visibility::Private,
            writes,
            Some((&owner, now)),
            None,
            true,
        )
        .await
        .unwrap();
        assert_eq!(committed.visibility, Visibility::Private);
        assert!(!committed.notify.ops.is_empty());
        assert!(firehose.event_types().is_empty());

        let next_refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let pushed = commit_refs_push(
            &svc,
            &repo.did,
            Visibility::Private,
            RefsPushCommit {
                next_refs,
                ref_updates: Vec::new(),
                new_default_branch: None,
                pack: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(pushed.visibility, Visibility::Private);
        emit_push_event_best_effort(&svc, &repo.did, Visibility::Private, &owner, &[], &[]).await;
        assert!(firehose.event_types().is_empty());
    });
}
