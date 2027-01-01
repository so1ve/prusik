#![forbid(unsafe_code)]
//! End-to-end native integration tests for disk-backed compaction, private
//! spaces & outbound webhooks, signed `mintLink`, loopback HTTP remote Git
//! import, two-node handover, and stateless `prusik compute` remote-sync.

mod common;
#[path = "common/http_push.rs"]
mod http_push;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use common::{HybridHttpClient, LiveKnot, now_secs};
use http::{StatusCode, header};
use http_push::{make_single_file_commit, push_pack_http};
use prusik::{ComputeServerState, HttpLimits, NativeKnot, ObjectStoreAdapter, compute_router};
use prusik_atproto::K256Signer;
use prusik_core::KnotConfig;
use prusik_git::{CompactionPolicy, PackObjectReader, ingest_pack, pack_object_key};
use prusik_ports::{
    GitMetaReader, HttpClient, ObjectStore, PackIndex, PackMeta, PackState, PushCommitTx, PushPack,
    PutOptions, RefUpdate, RemoteSyncAuth, RemoteSyncRequest, RemoteSyncSummary,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, BranchName, ObjectFormat, Oid, PackLimits, RefName, RefTransition,
    RepoDid, ServiceDid,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

fn register_did(
    http: &HybridHttpClient,
    did: &str,
    signer: &K256Signer,
    pds_endpoint: Option<&str>,
) {
    http.mock
        .register_did_actor(did, did, &signer.multikey(), pds_endpoint, None);
}

async fn spawn_test_knot(
    hostname: &str,
    signer: K256Signer,
    http: Arc<HybridHttpClient>,
    configure: impl FnOnce(&mut KnotConfig),
) -> LiveKnot {
    LiveKnot::start(
        hostname,
        signer,
        http as Arc<dyn HttpClient>,
        move |config| {
            config.default_object_format = ObjectFormat::Sha1;
            configure(config);
        },
        Some(64 * 1024 * 1024),
    )
    .await
}

// 1. Disk-backed SQLite compaction + LocalFS retired-pack unlink

#[tokio::test]
async fn e2e_sqlite_compaction_gcs_retired_packs_from_local_fs() {
    let dir = tempfile::tempdir().unwrap();
    let admin = AccountDid::new("did:plc:alice").unwrap();
    let mut config = KnotConfig::new(
        "compact.example.test",
        Url::parse("http://compact.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    config.admins = vec![admin.clone()];
    config.default_object_format = ObjectFormat::Sha1;
    config.compaction_policy = CompactionPolicy {
        min_l0_packs: 2,
        max_l0_bytes: 1024 * 1024,
        retire_grace_secs: 0,
    };

    let signer = K256Signer::from_slice(&[11u8; 32]).unwrap();
    let objects = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
    let knot = Arc::new(
        NativeKnot::open(config, dir.path(), objects, HttpLimits::default(), signer).unwrap(),
    );
    let repo = prusik_ports::HostedRepo {
        did: RepoDid::new("did:plc:compactrepo1").unwrap(),
        owner: admin,
        rkey: prusik_types::RepoRkey::new("compact-demo").unwrap(),
        name: prusik_types::RepoName::new("compact-demo").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: prusik_types::Visibility::Public,
        contribution_policy: prusik_types::ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: prusik_types::UnixSeconds::new(now_secs()),
    };

    knot.service.meta.create_repo(repo.clone()).await.unwrap();
    knot.service
        .registry
        .register_repo(repo.clone())
        .await
        .unwrap();

    let fmt = ObjectFormat::Sha1;
    let (_, c1_oid, p1) =
        make_single_file_commit(fmt, "a.txt", b"file-one\n", &[], 1_700_000_000, "c1\n");
    let (keep_b_oid, keep_c_oid, p2) = make_single_file_commit(
        fmt,
        "patch.txt",
        b"patch-kept-blob\n",
        &[c1_oid],
        1_700_000_050,
        "keep patch\n",
    );

    for (pack_id, ref_name, tip, bytes) in [
        ("l0-1", "refs/heads/main", c1_oid, p1),
        ("l0-2", "refs/tngl/keep/pr-1", keep_c_oid, p2),
    ] {
        let ing = ingest_pack(
            bytes.into(),
            pack_id,
            fmt,
            PackLimits::native_default(),
            None,
            &[],
        )
        .await
        .unwrap();

        knot.service
            .objects
            .put(
                &pack_object_key(&repo.did, pack_id),
                ing.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await
            .unwrap();

        knot.service
            .meta
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: RefName::new(ref_name).unwrap(),
                        transition: RefTransition::Create { new: tip },
                    }],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: pack_id.into(),
                            level: 0,
                            byte_size: ing.pack_bytes.len() as u64,
                            object_count: ing.object_count,
                            inline_bytes: None,
                            state: PackState::Active,
                            created_at_secs: prusik_types::UnixSeconds::new(now_secs()),
                            clean: false,
                        },
                        index: PackIndex::Inline {
                            objects: ing.objects,
                            commits: ing.commits,
                        },
                    }),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                    reflog: None,
                },
            )
            .await
            .unwrap();
    }

    knot.service
        .meta
        .schedule_compaction(&repo.did, 0)
        .await
        .unwrap();

    let summary = knot.sweep_maintenance().await;
    assert_eq!(summary.repos_compacted, 1);
    assert_eq!(summary.retired_packs_deleted, 2);

    for retired in ["l0-1", "l0-2"] {
        assert!(
            knot.service
                .objects
                .head(&pack_object_key(&repo.did, retired))
                .await
                .unwrap()
                .is_none()
        );
    }

    let packs_after = knot.service.meta.list_packs(&repo.did).await.unwrap();
    assert_eq!(packs_after.len(), 1);
    assert_eq!(packs_after[0].level, 1);

    let reader = PackObjectReader::new(
        repo.did,
        fmt,
        Arc::clone(&knot.service.meta) as Arc<dyn GitMetaReader>,
        Arc::clone(&knot.service.objects),
        PackLimits::native_default(),
    );

    assert_eq!(
        reader
            .read(&keep_b_oid, 4096)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        b"patch-kept-blob\n"
    );
}

// 2. Private spaces, leases, registerNotify confirm handshake + outbound
//    webhook

#[tokio::test]
async fn e2e_private_space_leases_notify_handshake_and_outbound_webhook() {
    let http = Arc::new(HybridHttpClient::new());
    let alice = AccountDid::new("did:plc:spacealice").unwrap();
    let alice_signer = K256Signer::from_slice(&[21u8; 32]).unwrap();
    let indexer_did = "did:web:indexer.example.test";
    let indexer_signer = K256Signer::from_slice(&[22u8; 32]).unwrap();
    register_did(
        &http,
        alice.as_str(),
        &alice_signer,
        Some("https://pds.example.test"),
    );
    register_did(
        &http,
        indexer_did,
        &indexer_signer,
        Some("https://pds.example.test"),
    );

    let received_webhooks: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let hook_route = |kind: &'static str, store: Arc<Mutex<Vec<(String, Value)>>>| {
        post(move |req: Request| {
            let store = Arc::clone(&store);

            async move {
                let bytes = axum::body::to_bytes(req.into_body(), 128 * 1024)
                    .await
                    .unwrap();
                store
                    .lock()
                    .unwrap()
                    .push((kind.to_owned(), serde_json::from_slice(&bytes).unwrap()));

                StatusCode::OK
            }
        })
    };

    let indexer_app = Router::new()
        .route(
            "/xrpc/org.tangled.space.confirmNotify",
            post(|req: Request| async move {
                let bytes = axum::body::to_bytes(req.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                let body: Value = serde_json::from_slice(&bytes).unwrap();

                axum::Json(json!({ "challenge": body["challenge"] })).into_response()
            }),
        )
        .route(
            "/xrpc/org.tangled.space.notifyWrite",
            hook_route("notifyWrite", Arc::clone(&received_webhooks)),
        )
        .route(
            "/xrpc/org.tangled.knot.notifyLeaseChanged",
            hook_route("notifyLeaseChanged", Arc::clone(&received_webhooks)),
        );

    let idx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idx_addr = idx_listener.local_addr().unwrap();
    let idx_task = tokio::spawn(async move {
        let _ = axum::serve(idx_listener, indexer_app).await;
    });

    let alice_cfg = alice.clone();
    let knot = spawn_test_knot(
        "space.example.test",
        K256Signer::from_slice(&[24u8; 32]).unwrap(),
        Arc::clone(&http),
        move |cfg| {
            cfg.admins = vec![alice_cfg];
            cfg.trusted_indexers = vec![ServiceDid::new(indexer_did).unwrap()];
        },
    )
    .await;

    // 1. Live `registerNotify` -> `confirmNotify` challenge handshake.
    let reg_resp = knot
        .post_xrpc(
            &indexer_signer,
            indexer_did,
            &knot.knot_did,
            "org.tangled.space.registerNotify",
            &json!({
                "endpoint": format!("http://{idx_addr}"),
                "token": URL_SAFE_NO_PAD.encode(b"0123456789abcdef01234567"),
            }),
        )
        .await;
    assert_eq!(reg_resp.status(), StatusCode::OK);
    assert_eq!(reg_resp.json::<Value>().await.unwrap()["created"], true);

    // 2. Private repo + `refreshLease` + private ticket write -> outbound
    //    `notifyWrite`, zero public Firehose leakage, `listRepoOps` 200.
    let repo_did = knot
        .create_repo(&alice, &alice_signer, "secret-project", true)
        .await;

    let lease_resp = knot
        .post_xrpc(
            &alice_signer,
            alice.as_str(),
            &repo_did,
            "org.tangled.space.refreshLease",
            &json!({ "repo": repo_did, "indexer": indexer_did }),
        )
        .await;
    assert_eq!(lease_resp.status(), StatusCode::OK);
    assert_eq!(
        lease_resp.json::<Value>().await.unwrap()["leases"][0]["indexer"],
        indexer_did
    );

    let ticket_resp = knot
        .post_xrpc(
            &alice_signer,
            alice.as_str(),
            &repo_did,
            "com.atproto.repo.createRecord",
            &json!({
                "repo": repo_did,
                "collection": "org.tangled.track.ticket",
                "record": {
                    "$type": "org.tangled.track.ticket",
                    "title": "Private bug",
                    "body": "Keep confidential",
                    "createdAt": "2026-12-28T00:00:00Z"
                }
            }),
        )
        .await;
    assert_eq!(ticket_resp.status(), StatusCode::OK);
    assert_eq!(knot.knot.firehose_replay().latest_seq().await.unwrap(), 0);
    assert!(
        received_webhooks
            .lock()
            .unwrap()
            .iter()
            .any(|(kind, body)| kind == "notifyWrite" && body["space"] == repo_did)
    );

    let ops_jwt = knot.jwt(
        &indexer_signer,
        indexer_did,
        &repo_did,
        "org.tangled.space.listRepoOps",
    );
    let ops_resp = knot
        .http
        .get(format!(
            "{}xrpc/org.tangled.space.listRepoOps?space={repo_did}",
            knot.base_url
        ))
        .bearer_auth(ops_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(ops_resp.status(), StatusCode::OK);
    assert!(
        !ops_resp.json::<Value>().await.unwrap()["ops"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    idx_task.abort();
}

// 3. Signed `mintLink` live HTTP read on private repo

#[tokio::test]
async fn e2e_mint_link_signed_read_url_returns_no_store_on_private_repo() {
    let http = Arc::new(HybridHttpClient::new());
    let alice = AccountDid::new("did:plc:linkalice").unwrap();
    let alice_signer = K256Signer::from_slice(&[31u8; 32]).unwrap();
    register_did(
        &http,
        alice.as_str(),
        &alice_signer,
        Some("https://pds.example.test"),
    );

    let alice_cfg = alice.clone();
    let knot = spawn_test_knot(
        "link.example.test",
        K256Signer::from_slice(&[34u8; 32]).unwrap(),
        http,
        move |cfg| {
            cfg.admins = vec![alice_cfg];
        },
    )
    .await;

    let repo_did = knot
        .create_repo(&alice, &alice_signer, "priv-link", true)
        .await;

    let ml_resp = knot
        .post_xrpc(
            &alice_signer,
            alice.as_str(),
            &repo_did,
            "org.tangled.repo.mintLink",
            &json!({
                "repo": repo_did,
                "method": "com.atproto.repo.describeRepo",
                "params": { "repo": repo_did },
            }),
        )
        .await;
    assert_eq!(ml_resp.status(), StatusCode::OK);

    let link_url = ml_resp.json::<Value>().await.unwrap()["url"]
        .as_str()
        .unwrap()
        .to_owned();

    let link_get = knot.http.get(&link_url).send().await.unwrap();
    assert_eq!(link_get.status(), StatusCode::OK);
    assert_eq!(
        link_get
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

// 4. Real loopback HTTP Remote Git Import (`sourceExternal`) + getImportStatus

#[tokio::test]
async fn e2e_real_http_remote_git_import() {
    let http = Arc::new(HybridHttpClient::new());
    let alice = AccountDid::new("did:plc:forkalice").unwrap();
    let alice_signer = K256Signer::from_slice(&[41u8; 32]).unwrap();
    register_did(
        &http,
        alice.as_str(),
        &alice_signer,
        Some("https://pds.example.test"),
    );

    let alice_cfg = alice.clone();
    let knot = spawn_test_knot(
        "fork.example.test",
        K256Signer::from_slice(&[42u8; 32]).unwrap(),
        http,
        move |cfg| {
            cfg.admins = vec![alice_cfg];
        },
    )
    .await;

    let src_did = knot
        .create_repo(&alice, &alice_signer, "upstream", false)
        .await;

    let readme = b"Hello from upstream repo!\n";
    let (_, commit_oid, pack) = make_single_file_commit(
        ObjectFormat::Sha1,
        "README.md",
        readme,
        &[],
        1_700_000_000,
        "initial upstream\n",
    );
    push_pack_http(
        &knot,
        &src_did,
        (alice.as_str(), &alice_signer),
        (Oid::null(ObjectFormat::Sha1), commit_oid, "refs/heads/main"),
        &pack,
    )
    .await;

    let import_resp = knot
        .post_xrpc(
            &alice_signer,
            alice.as_str(),
            &knot.knot_did,
            "org.tangled.repo.createRepo",
            &json!({
                "name": "http-import",
                "source": {
                    "$type": "org.tangled.repo.defs#sourceExternal",
                    "uri": format!("{}{src_did}", knot.base_url),
                }
            }),
        )
        .await;
    assert_eq!(import_resp.status(), StatusCode::OK);

    let import_did = import_resp.json::<Value>().await.unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned();

    let status_resp = knot
        .http
        .get(format!(
            "{}xrpc/org.tangled.repo.getImportStatus?repo={import_did}",
            knot.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    assert_eq!(
        status_resp.json::<Value>().await.unwrap()["status"],
        "present"
    );

    let imported_blob = knot
        .http
        .get(format!(
            "{}xrpc/org.tangled.git.getBlob?repo={import_did}&ref=main&path=README.md&raw=true",
            knot.base_url
        ))
        .send()
        .await
        .unwrap();

    assert_eq!(imported_blob.status(), StatusCode::OK);
    assert_eq!(imported_blob.bytes().await.unwrap().as_ref(), readme);
}

// 5. Two-node Handover (`handoverRepo` -> signed `ackHandover`)

#[tokio::test]
async fn e2e_two_node_handover_over_live_http() {
    let shared_http = Arc::new(HybridHttpClient::new());
    let admin = AccountDid::new("did:plc:hoadmin").unwrap();
    let admin_signer = K256Signer::from_slice(&[51u8; 32]).unwrap();
    register_did(
        &shared_http,
        admin.as_str(),
        &admin_signer,
        Some("https://pds.example.test"),
    );

    let origin_signer = K256Signer::from_slice(&[52u8; 32]).unwrap();
    let admin_a = admin.clone();
    let origin = spawn_test_knot(
        "origin.example.test",
        origin_signer.clone(),
        Arc::clone(&shared_http),
        move |cfg| {
            cfg.admins = vec![admin_a];
        },
    )
    .await;

    let admin_b = admin.clone();
    let foster = spawn_test_knot(
        "foster.example.test",
        K256Signer::from_slice(&[53u8; 32]).unwrap(),
        Arc::clone(&shared_http),
        move |cfg| {
            cfg.admins = vec![admin_b];
            cfg.admin_secret = Some("foster-admin-secret".to_owned());
        },
    )
    .await;

    let repo_did = origin
        .create_repo(&admin, &admin_signer, "migrating-repo", false)
        .await;

    register_did(
        &shared_http,
        &repo_did,
        &origin_signer,
        Some(origin.base_url.as_str().trim_end_matches('/')),
    );

    let seed_resp = foster
        .http
        .post(format!(
            "{}xrpc/org.tangled.temp.server.seedRepo",
            foster.base_url
        ))
        .header(
            header::AUTHORIZATION,
            format!("Basic {}", B64_STD.encode("admin:foster-admin-secret")),
        )
        .json(&json!({
            "repoDid": repo_did,
            "manifest": { "owner": admin.as_str(), "name": "migrating-repo" },
            "records": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(seed_resp.status(), StatusCode::OK);

    let ho_resp = origin
        .post_xrpc(
            &admin_signer,
            admin.as_str(),
            &origin.knot_did,
            "org.tangled.temp.server.handoverRepo",
            &json!({
                "repoDid": repo_did,
                "fosterUrl": foster.base_url.as_str().trim_end_matches('/'),
            }),
        )
        .await;
    assert_eq!(ho_resp.status(), StatusCode::OK);
    assert_eq!(ho_resp.json::<Value>().await.unwrap()["state"], "done");

    let repo_id = RepoDid::new(&repo_did).unwrap();
    assert_eq!(
        origin
            .knot
            .service
            .meta
            .get_handover(&repo_id)
            .await
            .unwrap()
            .unwrap()
            .phase,
        prusik_types::HandoverPhase::Completed
    );
    assert_eq!(
        foster
            .knot
            .service
            .meta
            .get_handover(&repo_id)
            .await
            .unwrap()
            .unwrap()
            .phase,
        prusik_types::HandoverPhase::Acked
    );
}

// 6. Stateless compute remote-sync against a live native Knot

#[tokio::test]
async fn stateless_compute_remote_sync_fetches_from_live_knot_and_persists_pack() {
    let secret = "stateless-compute-secret-xyz";
    let shared_objects = Arc::new(ObjectStoreAdapter::in_memory());
    let compute_state = Arc::new(
        ComputeServerState::stateless(
            Arc::clone(&shared_objects) as Arc<dyn ObjectStore>,
            HttpLimits {
                block_private_addresses: false,
                ..HttpLimits::default()
            },
            secret,
            16 * 1024 * 1024,
        )
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let compute_addr = listener.local_addr().unwrap();
    let compute_task = tokio::spawn(async move {
        let _ = axum::serve(listener, compute_router(compute_state)).await;
    });

    let origin_owner = AccountDid::new("did:plc:syncoriginowner").unwrap();
    let origin_signer = K256Signer::from_slice(&[61u8; 32]).unwrap();
    let origin_http = Arc::new(HybridHttpClient::new());
    register_did(
        &origin_http,
        origin_owner.as_str(),
        &origin_signer,
        Some("https://pds.origin.test"),
    );

    let origin_srv = spawn_test_knot(
        "origin.remote-sync.test",
        K256Signer::from_slice(&[62u8; 32]).unwrap(),
        origin_http,
        |cfg| {
            cfg.admission = AdmissionPolicy::Open;
        },
    )
    .await;

    let origin_repo_did = origin_srv
        .create_repo(&origin_owner, &origin_signer, "upstream-repo", false)
        .await;

    let fmt = ObjectFormat::Sha1;
    let (blob_oid, commit_oid, pack) = make_single_file_commit(
        fmt,
        "UPSTREAM.md",
        b"upstream content synced via /_internal/compute/remote-sync\n",
        &[],
        1_700_000_500,
        "upstream commit\n",
    );
    push_pack_http(
        &origin_srv,
        &origin_repo_did,
        (origin_owner.as_str(), &origin_signer),
        (Oid::null(fmt), commit_oid, "refs/heads/main"),
        &pack,
    )
    .await;

    let target_repo = RepoDid::new("did:plc:synctargetrepo").unwrap();
    let resp = origin_srv
        .http
        .post(format!(
            "http://{compute_addr}/_internal/compute/remote-sync"
        ))
        .bearer_auth(secret)
        .json(&RemoteSyncRequest {
            repo_did: target_repo.clone(),
            source_url: format!("{}{origin_repo_did}", origin_srv.base_url),
            object_format: Some(fmt),
            auth: RemoteSyncAuth::None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let summary: RemoteSyncSummary = resp.json().await.unwrap();
    assert_eq!(summary.object_format, fmt);
    assert_eq!(
        summary.default_branch,
        Some(BranchName::new("main").unwrap())
    );
    assert_eq!(
        summary.refs.get(&RefName::new("refs/heads/main").unwrap()),
        Some(&commit_oid)
    );

    let prepared = summary.pack.expect("remote-sync produced pack summary");
    assert_eq!(prepared.object_count, 3);

    match prepared.index {
        PackIndex::Inline { commits, .. } => {
            assert_eq!(commits.len(), 1);
            assert_eq!(commits[0].oid, commit_oid);
            assert_eq!(commits[0].summary, "upstream commit");
        }
        PackIndex::Staged { .. } => panic!("expected inline index for 3-object pack"),
    }

    let stored = shared_objects
        .get(&pack_object_key(&target_repo, &prepared.pack_id))
        .await
        .unwrap()
        .expect("pack stored in shared ObjectStore");

    let ingested = ingest_pack(
        stored,
        &prepared.pack_id,
        fmt,
        PackLimits::native_default(),
        None,
        &[commit_oid],
    )
    .await
    .unwrap();
    assert_eq!(ingested.object_count, 3);
    assert!(ingested.objects.iter().any(|o| o.oid == blob_oid));

    compute_task.abort();
}
