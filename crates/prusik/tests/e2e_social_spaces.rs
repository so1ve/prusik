#![forbid(unsafe_code)]
//! End-to-end native integration tests for compaction, private spaces,
//! governance, import/fork, handover, and stateless compute:
//! 1. Disk-backed SQLite compaction, `refs/tngl/keep/*` retention, and expired
//!    retired-pack GC from LocalFS object storage.
//! 2. Private spaces (`listSpaces`, `listRepoOps`, `refreshLease`,
//!    `registerNotify` live HTTP `confirmNotify` handshake + outbound
//!    `notifyWrite` webhook + zero public Firehose leakage).
//! 3. Governance & credentials (`reserveKey` + `createRepo(did)`, `mintToken`
//!    with `#fragment`, `mintLink` signed read URL, `createInviteCode` /
//!    `redeemInviteCode` + `InviteNotFound`,
//!    members/blocklist/admin-unbannable, and `StorageQuota` enforcement).
//! 4. Local Fork (`sourceTangled`) + real loopback HTTP Remote Git Import
//!    (`sourceExternal`) + `getImportStatus`.
//! 5. Two-node Handover (`handoverRepo` -> signed `ackHandover` verification +
//!    tampered signature rejection).
//! 6. Stateless `prusik compute` `POST /_internal/compute/remote-sync` fetching
//!    from a live native Knot over Git Smart HTTP.

mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use common::{LiveKnot, now_secs, sign_jwt};
use http::{StatusCode, header};
use prusik::{
    ComputeServerState, HttpLimits, NativeKnot, ObjectStoreAdapter, ReqwestHttpClient,
    compute_router,
};
use prusik_atproto::K256Signer;
use prusik_core::KnotConfig;
use prusik_git::{CompactionPolicy, PackObjectReader, ingest_pack, pack_object_key};
use prusik_ports::{
    GitMetaReader, HttpClient, HttpRequest, HttpResponse, ObjectStore, PackIndex, PackMeta,
    PackState, PortError, PushCommitTx, PushPack, PutOptions, RefUpdate, RemoteSyncAuth,
    RemoteSyncRequest, RemoteSyncSummary, RepoMetaStore, portable_async_trait,
};
use prusik_testutil::git_fixtures::{
    build_receive_pack_body as build_rp_body, compute_object_oid, make_commit, make_tree,
};
use prusik_testutil::{MemRepoMetaStore, MockHttpClient, write_pack_from_objects};
use prusik_types::{
    AccountDid, AdmissionPolicy, BranchName, ObjectFormat, ObjectKind, Oid, PackLimits, RefName,
    RefTransition, RepoDid, ServiceDid, StorageQuota,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

/// Hybrid HTTP client: serves registered DID docs via [`MockHttpClient`] while
/// forwarding real loopback HTTP requests through [`ReqwestHttpClient`].
struct HybridHttpClient {
    did_mock: MockHttpClient,
    reqwest: ReqwestHttpClient,
}

impl HybridHttpClient {
    fn new() -> Self {
        let reqwest = ReqwestHttpClient::new(HttpLimits {
            block_private_addresses: false,
            ..HttpLimits::default()
        })
        .unwrap();
        Self {
            did_mock: MockHttpClient::new(),
            reqwest,
        }
    }

    fn register_did(&self, did: &str, signer: &K256Signer, pds_endpoint: Option<&str>) {
        self.did_mock
            .register_did_actor(did, did, &signer.multikey(), pds_endpoint, None);
    }
}

#[portable_async_trait]
impl HttpClient for HybridHttpClient {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
        if let Some(resp) = self.did_mock.resolve_did_doc(&req) {
            return Ok(resp);
        }
        self.reqwest.execute(req).await
    }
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

fn build_receive_pack_body(
    old_oid: Oid,
    new_oid: Oid,
    ref_name: &str,
    pack_bytes: &[u8],
) -> Vec<u8> {
    build_rp_body(
        old_oid,
        new_oid,
        ref_name,
        "report-status ofs-delta",
        pack_bytes,
    )
}

struct PushRefSpec<'a> {
    repo_did: &'a str,
    owner_did: &'a str,
    owner_signer: &'a K256Signer,
    old_oid: Oid,
    new_oid: Oid,
    ref_name: &'a str,
    pack_bytes: &'a [u8],
    jti: &'a str,
}

async fn push_commit_http(client: &reqwest::Client, base_url: &Url, spec: &PushRefSpec<'_>) {
    let jwt = sign_jwt(
        spec.owner_signer,
        spec.owner_did,
        spec.repo_did,
        "org.tangled.git.receivePack",
        spec.jti,
    );
    let body = build_receive_pack_body(spec.old_oid, spec.new_oid, spec.ref_name, spec.pack_bytes);
    let resp = client
        .post(format!("{base_url}{}/git-receive-pack", spec.repo_did))
        .bearer_auth(&jwt)
        .header(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-request",
        )
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8_lossy(&resp.bytes().await.unwrap()).into_owned();
    assert!(
        text.contains("unpack ok") && text.contains(&format!("ok {}", spec.ref_name)),
        "push failed: {text}"
    );
}

// 1. Disk-backed SQLite compaction + LocalFS retired-pack GC

#[tokio::test]
async fn e2e_sqlite_compaction_preserves_keep_refs_and_gcs_retired_packs_from_disk() {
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
        default_branch: prusik_types::BranchName::new("main").unwrap(),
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
    // Pack 1 (L0): initial commit + unreachable orphaned commit/blob.
    let b1 = b"file-one\n";
    let b1_oid = compute_object_oid(fmt, ObjectKind::Blob, b1);
    let t1 = make_tree(&[("100644", "a.txt", b1_oid)]);
    let t1_oid = compute_object_oid(fmt, ObjectKind::Tree, &t1);
    let c1 = make_commit(t1_oid, &[], 1_700_000_000, "c1\n");
    let c1_oid = compute_object_oid(fmt, ObjectKind::Commit, &c1);

    let orphan_b = b"orphaned-blob-to-prune\n";
    let orphan_b_oid = compute_object_oid(fmt, ObjectKind::Blob, orphan_b);
    let (p1_bytes, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, b1.as_slice()),
            (ObjectKind::Tree, &t1),
            (ObjectKind::Commit, &c1),
            (ObjectKind::Blob, orphan_b.as_slice()),
        ],
    );
    let ing1 = ingest_pack(
        p1_bytes,
        "l0-1",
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
            &pack_object_key(&repo.did, "l0-1"),
            ing1.pack_bytes.clone(),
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
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: c1_oid },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "l0-1".into(),
                        level: 0,
                        byte_size: ing1.pack_bytes.len() as u64,
                        object_count: ing1.object_count,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: prusik_types::UnixSeconds::new(now_secs()),
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: ing1.objects,
                        commits: ing1.commits,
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

    // Pack 2 (L0): patch commit pinned ONLY by `refs/tngl/keep/pr-1`.
    let keep_b = b"patch-kept-blob\n";
    let keep_b_oid = compute_object_oid(fmt, ObjectKind::Blob, keep_b);
    let keep_t = make_tree(&[("100644", "patch.txt", keep_b_oid)]);
    let keep_t_oid = compute_object_oid(fmt, ObjectKind::Tree, &keep_t);
    let keep_c = make_commit(keep_t_oid, &[c1_oid], 1_700_000_050, "keep patch\n");
    let keep_c_oid = compute_object_oid(fmt, ObjectKind::Commit, &keep_c);
    let (p2_bytes, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, keep_b.as_slice()),
            (ObjectKind::Tree, &keep_t),
            (ObjectKind::Commit, &keep_c),
        ],
    );
    let ing2 = ingest_pack(
        p2_bytes,
        "l0-2",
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
            &pack_object_key(&repo.did, "l0-2"),
            ing2.pack_bytes.clone(),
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
                    name: RefName::new("refs/tngl/keep/pr-1").unwrap(),
                    transition: RefTransition::Create { new: keep_c_oid },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "l0-2".into(),
                        level: 0,
                        byte_size: ing2.pack_bytes.len() as u64,
                        object_count: ing2.object_count,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: prusik_types::UnixSeconds::new(now_secs()),
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: ing2.objects,
                        commits: ing2.commits,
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

    // Background maintenance merges both L0 packs into 1 L1 pack and GCs the
    // expired L0 `.pack` files from LocalFS & SQLite.
    knot.service
        .meta
        .schedule_compaction(&repo.did, 0)
        .await
        .unwrap();
    let summary = knot.sweep_maintenance().await;
    assert_eq!(summary.repos_compacted, 1);
    assert_eq!(summary.retired_packs_deleted, 2);
    assert!(
        knot.service
            .objects
            .head(&pack_object_key(&repo.did, "l0-1"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        knot.service
            .objects
            .head(&pack_object_key(&repo.did, "l0-2"))
            .await
            .unwrap()
            .is_none()
    );
    let packs_after = knot.service.meta.list_packs(&repo.did).await.unwrap();
    assert_eq!(packs_after.len(), 1);
    assert_eq!(packs_after[0].state, PackState::Active);
    assert_eq!(packs_after[0].level, 1);

    // Surviving branch + `refs/tngl/keep/pr-1` objects read back cleanly;
    // unreachable orphan is gone.
    let reader = PackObjectReader::new(
        repo.did.clone(),
        fmt,
        Arc::clone(&knot.service.meta) as Arc<dyn GitMetaReader>,
        Arc::clone(&knot.service.objects),
        PackLimits::native_default(),
    );
    assert_eq!(
        reader
            .read(&b1_oid, 4096)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        b1
    );
    assert_eq!(
        reader
            .read(&keep_b_oid, 4096)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        keep_b
    );
    assert!(reader.read(&orphan_b_oid, 4096).await.unwrap().is_none());
}

// 2. Private spaces, leases, registerNotify confirm handshake + outbound
//    webhook

#[tokio::test]
async fn e2e_private_space_leases_notify_handshake_and_outbound_webhook() {
    let http = Arc::new(HybridHttpClient::new());
    let alice_did = "did:plc:spacealice";
    let alice_signer = K256Signer::from_slice(&[21u8; 32]).unwrap();
    let indexer_did = "did:web:indexer.example.test";
    let indexer_signer = K256Signer::from_slice(&[22u8; 32]).unwrap();
    let stranger_did = "did:plc:stranger";
    let stranger_signer = K256Signer::from_slice(&[23u8; 32]).unwrap();

    http.register_did(alice_did, &alice_signer, Some("https://pds.example.test"));
    http.register_did(
        indexer_did,
        &indexer_signer,
        Some("https://pds.example.test"),
    );
    http.register_did(
        stranger_did,
        &stranger_signer,
        Some("https://pds.example.test"),
    );

    // Spin up a real mock indexer webhook server on loopback.
    let received_webhooks: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let hook_store = Arc::clone(&received_webhooks);
    let indexer_app = Router::new()
        .route(
            "/xrpc/org.tangled.space.confirmNotify",
            post(|req: Request| async move {
                let bytes = axum::body::to_bytes(req.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                let body: Value = serde_json::from_slice(&bytes).unwrap();
                let challenge = body["challenge"].as_str().unwrap().to_owned();
                axum::Json(json!({ "challenge": challenge })).into_response()
            }),
        )
        .route(
            "/xrpc/org.tangled.space.notifyWrite",
            post(move |req: Request| {
                let store = Arc::clone(&hook_store);
                async move {
                    let bytes = axum::body::to_bytes(req.into_body(), 128 * 1024)
                        .await
                        .unwrap();
                    let body: Value = serde_json::from_slice(&bytes).unwrap();
                    store.lock().unwrap().push(("notifyWrite".to_owned(), body));
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/xrpc/org.tangled.knot.notifyLeaseChanged",
            post({
                let store = Arc::clone(&received_webhooks);
                move |req: Request| {
                    let store = Arc::clone(&store);
                    async move {
                        let bytes = axum::body::to_bytes(req.into_body(), 128 * 1024)
                            .await
                            .unwrap();
                        let body: Value = serde_json::from_slice(&bytes).unwrap();
                        store
                            .lock()
                            .unwrap()
                            .push(("notifyLeaseChanged".to_owned(), body));
                        StatusCode::OK
                    }
                }
            }),
        );
    let idx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idx_addr = idx_listener.local_addr().unwrap();
    let idx_task = tokio::spawn(async move {
        let _ = axum::serve(idx_listener, indexer_app).await;
    });

    let knot_signer = K256Signer::from_slice(&[24u8; 32]).unwrap();
    let knot = spawn_test_knot(
        "space.example.test",
        knot_signer,
        Arc::clone(&http),
        |cfg| {
            cfg.admins = vec![AccountDid::new(alice_did).unwrap()];
            cfg.trusted_indexers = vec![ServiceDid::new(indexer_did).unwrap()];
        },
    )
    .await;

    let client = reqwest::Client::new();

    // 1. Indexer calls `registerNotify` -> knot performs live `confirmNotify`
    //    challenge handshake!
    let reg_jwt = sign_jwt(
        &indexer_signer,
        indexer_did,
        &knot.knot_did,
        "org.tangled.space.registerNotify",
        "reg-notify-1",
    );
    let token_b64 = URL_SAFE_NO_PAD.encode(b"0123456789abcdef01234567");
    let reg_resp = client
        .post(format!(
            "{}xrpc/org.tangled.space.registerNotify",
            knot.base_url
        ))
        .bearer_auth(&reg_jwt)
        .json(&json!({
            "endpoint": format!("http://{idx_addr}"),
            "token": token_b64,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::OK);
    let reg_json: Value = reg_resp.json().await.unwrap();
    assert_eq!(reg_json["created"], true);

    // 2. Owner creates a private repo.
    let create_jwt = sign_jwt(
        &alice_signer,
        alice_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-priv-1",
    );
    let create_resp = client
        .post(format!("{}xrpc/org.tangled.repo.createRepo", knot.base_url))
        .bearer_auth(&create_jwt)
        .json(&json!({ "name": "secret-project", "private": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::OK);
    let repo_did = create_resp.json::<Value>().await.unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Owner calls `refreshLease` -> grants lease to trusted indexer.
    let lease_jwt = sign_jwt(
        &alice_signer,
        alice_did,
        &repo_did,
        "org.tangled.space.refreshLease",
        "lease-1",
    );
    let lease_resp = client
        .post(format!(
            "{}xrpc/org.tangled.space.refreshLease",
            knot.base_url
        ))
        .bearer_auth(&lease_jwt)
        .json(&json!({ "repo": repo_did, "indexer": indexer_did }))
        .send()
        .await
        .unwrap();
    assert_eq!(lease_resp.status(), StatusCode::OK);
    let lease_json: Value = lease_resp.json().await.unwrap();
    assert_eq!(lease_json["leases"][0]["indexer"], indexer_did);

    // 4. Indexer calls `listSpaces` and sees the leased private repo + version.
    let ls_jwt = sign_jwt(
        &indexer_signer,
        indexer_did,
        &knot.knot_did,
        "org.tangled.space.listSpaces",
        "list-spaces-1",
    );
    let ls_resp = client
        .get(format!(
            "{}xrpc/org.tangled.space.listSpaces",
            knot.base_url
        ))
        .bearer_auth(&ls_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(ls_resp.status(), StatusCode::OK);
    let ls_json: Value = ls_resp.json().await.unwrap();
    assert!(ls_json["version"].as_u64().unwrap() >= 1);
    assert_eq!(ls_json["spaces"][0]["uri"], repo_did);

    // 5. Owner writes a private ticket -> fires `notifyWrite` webhook to
    //    indexer, zero public Firehose leakage!
    let ticket_jwt = sign_jwt(
        &alice_signer,
        alice_did,
        &repo_did,
        "com.atproto.repo.createRecord",
        "priv-ticket-1",
    );
    let ticket_resp = client
        .post(format!(
            "{}xrpc/com.atproto.repo.createRecord",
            knot.base_url
        ))
        .bearer_auth(&ticket_jwt)
        .json(&json!({
            "repo": repo_did,
            "collection": "org.tangled.track.ticket",
            "record": {
                "$type": "org.tangled.track.ticket",
                "title": "Private bug",
                "body": "Keep confidential",
                "createdAt": "2026-12-28T00:00:00Z"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), StatusCode::OK);

    // Verify zero frames leaked onto public FirehoseHub.
    assert_eq!(knot.knot.firehose_replay().latest_seq().await.unwrap(), 0);

    // Verify outbound `notifyWrite` webhook arrived at the live indexer server.
    let hooks = received_webhooks.lock().unwrap().clone();
    assert!(
        hooks
            .iter()
            .any(|(kind, body)| kind == "notifyWrite" && body["space"] == repo_did),
        "expected notifyWrite webhook for {repo_did}, got {hooks:?}"
    );

    // 6. Indexer polls `listRepoOps` successfully; unauthorized stranger gets
    //    `400 SpaceNotFound`.
    let ops_jwt = sign_jwt(
        &indexer_signer,
        indexer_did,
        &repo_did,
        "org.tangled.space.listRepoOps",
        "list-ops-1",
    );
    let ops_resp = client
        .get(format!(
            "{}xrpc/org.tangled.space.listRepoOps?space={repo_did}",
            knot.base_url
        ))
        .bearer_auth(&ops_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(ops_resp.status(), StatusCode::OK);
    let ops_json: Value = ops_resp.json().await.unwrap();
    assert!(!ops_json["ops"].as_array().unwrap().is_empty());

    let stranger_jwt = sign_jwt(
        &stranger_signer,
        stranger_did,
        &repo_did,
        "org.tangled.space.listRepoOps",
        "stranger-ops-1",
    );
    let denied = client
        .get(format!(
            "{}xrpc/org.tangled.space.listRepoOps?space={repo_did}",
            knot.base_url
        ))
        .bearer_auth(&stranger_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
    let denied_json: Value = denied.json().await.unwrap();
    assert_eq!(denied_json["error"], "SpaceNotFound");

    idx_task.abort();
}

// 3. Governance, credentials, invite codes, blocklist & storage quota

#[tokio::test]
async fn e2e_governance_credentials_invites_blocklist_and_quota() {
    let http = Arc::new(HybridHttpClient::new());
    let admin_did = "did:plc:govadmin";
    let admin_signer = K256Signer::from_slice(&[31u8; 32]).unwrap();
    let bob_did = "did:plc:govbob";
    let bob_signer = K256Signer::from_slice(&[32u8; 32]).unwrap();
    let carol_did = "did:plc:govcarol";
    let carol_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();

    http.register_did(admin_did, &admin_signer, Some("https://pds.example.test"));
    http.register_did(bob_did, &bob_signer, Some("https://pds.example.test"));
    http.register_did(carol_did, &carol_signer, Some("https://pds.example.test"));

    let knot_signer = K256Signer::from_slice(&[34u8; 32]).unwrap();
    let knot = spawn_test_knot(
        "gov.example.test",
        knot_signer.clone(),
        Arc::clone(&http),
        |cfg| {
            cfg.admins = vec![AccountDid::new(admin_did).unwrap()];
            cfg.admission = AdmissionPolicy::Closed;
            cfg.admin_secret = Some("admin-pw-123".to_owned());
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(2_048),
                max_owner_bytes: None,
            };
        },
    )
    .await;

    let client = reqwest::Client::new();
    let basic_admin = format!("Basic {}", B64_STD.encode("admin:admin-pw-123"));

    // 1. Create invite code via HTTP Basic auth, redeem by Bob, reject reuse
    //    with `400 InviteNotFound`.
    let inv_resp = client
        .post(format!(
            "{}xrpc/org.tangled.temp.server.createInviteCode",
            knot.base_url
        ))
        .header(header::AUTHORIZATION, &basic_admin)
        .json(&json!({ "maxUses": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), StatusCode::OK);
    let invite_code = inv_resp.json::<Value>().await.unwrap()["code"]
        .as_str()
        .unwrap()
        .to_owned();

    let redeem_bob = sign_jwt(
        &bob_signer,
        bob_did,
        &knot.knot_did,
        "org.tangled.temp.server.redeemInviteCode",
        "redeem-1",
    );
    let r1 = client
        .post(format!(
            "{}xrpc/org.tangled.temp.server.redeemInviteCode",
            knot.base_url
        ))
        .bearer_auth(&redeem_bob)
        .json(&json!({ "code": invite_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    let redeem_carol = sign_jwt(
        &carol_signer,
        carol_did,
        &knot.knot_did,
        "org.tangled.temp.server.redeemInviteCode",
        "redeem-2",
    );
    let r2 = client
        .post(format!(
            "{}xrpc/org.tangled.temp.server.redeemInviteCode",
            knot.base_url
        ))
        .bearer_auth(&redeem_carol)
        .json(&json!({ "code": invite_code }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r2.json::<Value>().await.unwrap()["error"], "InviteNotFound");

    // 2. Bob reserves a repo DID (`reserveKey`), publishes DID doc pointing at
    //    knot's `#atproto` key & `#atproto_pds`, and creates repo with `did`.
    let reserved_did = "did:plc:preallocatedrepo1";
    let res_jwt = sign_jwt(
        &bob_signer,
        bob_did,
        &knot.knot_did,
        "org.tangled.repo.reserveKey",
        "reserve-1",
    );
    let res_resp = client
        .post(format!("{}xrpc/org.tangled.repo.reserveKey", knot.base_url))
        .bearer_auth(&res_jwt)
        .json(&json!({ "repo": reserved_did }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_resp.status(), StatusCode::OK);
    let res_json: Value = res_resp.json().await.unwrap();
    assert_eq!(res_json["key"], knot_signer.multikey());

    http.register_did(
        reserved_did,
        &knot_signer,
        Some(knot.base_url.as_str().trim_end_matches('/')),
    );

    let create_jwt = sign_jwt(
        &bob_signer,
        bob_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-res-1",
    );
    let create_resp = client
        .post(format!("{}xrpc/org.tangled.repo.createRepo", knot.base_url))
        .bearer_auth(&create_jwt)
        .json(&json!({
            "name": "bob-app",
            "did": reserved_did,
            "private": true,
            "spindle": "did:web:spindle.example.test",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::OK);
    assert_eq!(
        create_resp.json::<Value>().await.unwrap()["did"],
        reserved_did
    );

    // 3. `mintToken` with `#fragment` audience
    //    (`did:web:spindle.example.test#ci`).
    let mt_jwt = sign_jwt(
        &bob_signer,
        bob_did,
        reserved_did,
        "org.tangled.repo.mintToken",
        "mint-tok-1",
    );
    let mt_resp = client
        .post(format!("{}xrpc/org.tangled.repo.mintToken", knot.base_url))
        .bearer_auth(&mt_jwt)
        .json(&json!({
            "repo": reserved_did,
            "aud": "did:web:spindle.example.test#ci",
            "lxm": "org.tangled.ci.getPipeline",
            "exp": now_secs() + 60,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mt_resp.status(), StatusCode::OK);
    assert!(
        mt_resp.json::<Value>().await.unwrap()["token"]
            .as_str()
            .unwrap()
            .split('.')
            .count()
            == 3
    );

    // 4. `mintLink` for private repo `describeRepo` -> unauthenticated GET
    //    succeeds with `Cache-Control: no-store`.
    let ml_jwt = sign_jwt(
        &bob_signer,
        bob_did,
        reserved_did,
        "org.tangled.repo.mintLink",
        "mint-link-1",
    );
    let ml_resp = client
        .post(format!("{}xrpc/org.tangled.repo.mintLink", knot.base_url))
        .bearer_auth(&ml_jwt)
        .json(&json!({
            "repo": reserved_did,
            "method": "com.atproto.repo.describeRepo",
            "params": { "repo": reserved_did },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ml_resp.status(), StatusCode::OK);
    let link_url = ml_resp.json::<Value>().await.unwrap()["url"]
        .as_str()
        .unwrap()
        .to_owned();
    let link_get = client.get(&link_url).send().await.unwrap();
    assert_eq!(link_get.status(), StatusCode::OK);
    assert_eq!(
        link_get
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 5. Storage quota enforcement: uploading a 4 KiB blob into a repo capped
    //    at 2 KiB returns `507 QuotaExceeded`.
    let blob_jwt = sign_jwt(
        &bob_signer,
        bob_did,
        reserved_did,
        "com.atproto.repo.uploadBlob",
        "blob-quota-1",
    );
    let over_quota = client
        .post(format!(
            "{}xrpc/com.atproto.repo.uploadBlob?repo={reserved_did}",
            knot.base_url
        ))
        .bearer_auth(&blob_jwt)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(vec![0x42u8; 4_096])
        .send()
        .await
        .unwrap();
    assert_eq!(over_quota.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(
        over_quota.json::<Value>().await.unwrap()["error"],
        "QuotaExceeded"
    );

    // 6. Blocklist: banning an admin is forbidden (403); banning Bob succeeds
    //    and denies subsequent repo creation.
    let ban_admin_jwt = sign_jwt(
        &admin_signer,
        admin_did,
        &knot.knot_did,
        "com.atproto.repo.createRecord",
        "ban-admin",
    );
    let ban_admin = client
        .post(format!(
            "{}xrpc/com.atproto.repo.createRecord",
            knot.base_url
        ))
        .bearer_auth(&ban_admin_jwt)
        .json(&json!({
            "repo": knot.knot_did,
            "collection": "org.tangled.knot.block",
            "rkey": admin_did,
            "record": { "$type": "org.tangled.knot.block", "subject": admin_did, "createdAt": "2026-12-28T00:00:00Z" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ban_admin.status(), StatusCode::FORBIDDEN);

    let ban_bob_jwt = sign_jwt(
        &admin_signer,
        admin_did,
        &knot.knot_did,
        "com.atproto.repo.createRecord",
        "ban-bob",
    );
    let ban_bob = client
        .post(format!(
            "{}xrpc/com.atproto.repo.createRecord",
            knot.base_url
        ))
        .bearer_auth(&ban_bob_jwt)
        .json(&json!({
            "repo": knot.knot_did,
            "collection": "org.tangled.knot.block",
            "rkey": bob_did,
            "record": { "$type": "org.tangled.knot.block", "subject": bob_did, "createdAt": "2026-12-28T00:00:00Z" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ban_bob.status(), StatusCode::OK);

    let blocked_create = sign_jwt(
        &bob_signer,
        bob_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "bob-blocked-create",
    );
    let denied = client
        .post(format!("{}xrpc/org.tangled.repo.createRepo", knot.base_url))
        .bearer_auth(&blocked_create)
        .json(&json!({ "name": "blocked-repo" }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

// 4. Local Fork + Real Loopback HTTP Remote Git Import + getImportStatus

#[tokio::test]
async fn e2e_local_fork_and_real_http_remote_git_import() {
    let http = Arc::new(HybridHttpClient::new());
    let alice_did = "did:plc:forkalice";
    let alice_signer = K256Signer::from_slice(&[41u8; 32]).unwrap();
    http.register_did(alice_did, &alice_signer, Some("https://pds.example.test"));

    let knot_signer = K256Signer::from_slice(&[42u8; 32]).unwrap();
    let knot = spawn_test_knot("fork.example.test", knot_signer, Arc::clone(&http), |cfg| {
        cfg.admins = vec![AccountDid::new(alice_did).unwrap()];
    })
    .await;

    let client = reqwest::Client::new();

    // Create upstream repo and push a real commit with README.md.
    let create_src = sign_jwt(
        &alice_signer,
        alice_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-src",
    );
    let src_did = client
        .post(format!("{}xrpc/org.tangled.repo.createRepo", knot.base_url))
        .bearer_auth(&create_src)
        .json(&json!({ "name": "upstream" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned();

    let fmt = ObjectFormat::Sha1;
    let readme = b"Hello from upstream repo!\n";
    let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, readme);
    let tree = make_tree(&[("100644", "README.md", blob_oid)]);
    let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
    let commit = make_commit(tree_oid, &[], 1_700_000_000, "initial upstream\n");
    let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
    let (pack, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, readme.as_slice()),
            (ObjectKind::Tree, &tree),
            (ObjectKind::Commit, &commit),
        ],
    );

    push_commit_http(
        &client,
        &knot.base_url,
        &PushRefSpec {
            repo_did: &src_did,
            owner_did: alice_did,
            owner_signer: &alice_signer,
            old_oid: Oid::null(ObjectFormat::Sha1),
            new_oid: commit_oid,
            ref_name: "refs/heads/main",
            pack_bytes: &pack,
            jti: "push-upstream",
        },
    )
    .await;

    // 1. Local Fork (`sourceTangled`).
    let fork_jwt = sign_jwt(
        &alice_signer,
        alice_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-fork",
    );
    let fork_resp = client
        .post(format!("{}xrpc/org.tangled.repo.createRepo", knot.base_url))
        .bearer_auth(&fork_jwt)
        .json(&json!({
            "name": "local-fork",
            "source": {
                "$type": "org.tangled.repo.defs#sourceTangled",
                "did": src_did,
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fork_resp.status(), StatusCode::OK);
    let fork_did = fork_resp.json::<Value>().await.unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned();

    let fork_blob = client
        .get(format!(
            "{}xrpc/org.tangled.git.getBlob?repo={fork_did}&ref=main&path=README.md&raw=true",
            knot.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(fork_blob.status(), StatusCode::OK);
    assert_eq!(fork_blob.bytes().await.unwrap().as_ref(), readme);

    // 2. Real loopback HTTP Remote Git Import (`sourceExternal`) fetching from
    //    the live Axum server's Git Smart HTTP endpoint!
    let import_jwt = sign_jwt(
        &alice_signer,
        alice_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-import",
    );
    let import_url = format!("{}{src_did}", knot.base_url);
    let import_resp = client
        .post(format!("{}xrpc/org.tangled.repo.createRepo", knot.base_url))
        .bearer_auth(&import_jwt)
        .json(&json!({
            "name": "http-import",
            "source": {
                "$type": "org.tangled.repo.defs#sourceExternal",
                "uri": import_url,
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::OK);
    let import_did = import_resp.json::<Value>().await.unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned();

    let status_resp = client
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

    let imported_blob = client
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
async fn e2e_two_node_handover_and_signature_verification() {
    let shared_http = Arc::new(HybridHttpClient::new());
    let admin_did = "did:plc:hoadmin";
    let admin_signer = K256Signer::from_slice(&[51u8; 32]).unwrap();
    shared_http.register_did(admin_did, &admin_signer, Some("https://pds.example.test"));

    let origin_signer = K256Signer::from_slice(&[52u8; 32]).unwrap();
    let foster_signer = K256Signer::from_slice(&[53u8; 32]).unwrap();

    let origin = spawn_test_knot(
        "origin.example.test",
        origin_signer.clone(),
        Arc::clone(&shared_http),
        |cfg| {
            cfg.admins = vec![AccountDid::new(admin_did).unwrap()];
        },
    )
    .await;

    let foster = spawn_test_knot(
        "foster.example.test",
        foster_signer,
        Arc::clone(&shared_http),
        |cfg| {
            cfg.admins = vec![AccountDid::new(admin_did).unwrap()];
            cfg.admin_secret = Some("foster-admin-secret".to_owned());
        },
    )
    .await;

    let client = reqwest::Client::new();

    // 1. Create public repo on Origin.
    let create_jwt = sign_jwt(
        &admin_signer,
        admin_did,
        &origin.knot_did,
        "org.tangled.repo.createRepo",
        "ho-create",
    );
    let repo_did = client
        .post(format!(
            "{}xrpc/org.tangled.repo.createRepo",
            origin.base_url
        ))
        .bearer_auth(&create_jwt)
        .json(&json!({ "name": "migrating-repo" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned();

    // Register repo DID doc pointing to Origin's `#atproto` signing key so
    // Foster verifies Origin's secp256k1 DAG-CBOR signature.
    shared_http.register_did(
        &repo_did,
        &origin_signer,
        Some(origin.base_url.as_str().trim_end_matches('/')),
    );

    // 2. Seed shadow repo on Foster via HTTP Basic admin `seedRepo`.
    let foster_basic = format!("Basic {}", B64_STD.encode("admin:foster-admin-secret"));
    let seed_resp = client
        .post(format!(
            "{}xrpc/org.tangled.temp.server.seedRepo",
            foster.base_url
        ))
        .header(header::AUTHORIZATION, &foster_basic)
        .json(&json!({
            "repoDid": repo_did,
            "manifest": {
                "owner": admin_did,
                "name": "migrating-repo"
            },
            "records": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(seed_resp.status(), StatusCode::OK);

    // 3. Tampered `ackHandover` directly against Foster is rejected with 403.
    let bad_sig = URL_SAFE_NO_PAD.encode([0x55u8; 64]);
    let tampered = client
        .post(format!(
            "{}xrpc/org.tangled.temp.server.ackHandover",
            foster.base_url
        ))
        .json(&json!({
            "context": "org.tangled.temp.handover.ack.v1",
            "repoDid": repo_did,
            "records": 0,
            "ackedAt": now_secs(),
            "signature": bad_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tampered.status(), StatusCode::FORBIDDEN);

    // 4. Admin triggers `handoverRepo` on Origin targeting Foster's live URL.
    let ho_jwt = sign_jwt(
        &admin_signer,
        admin_did,
        &origin.knot_did,
        "org.tangled.temp.server.handoverRepo",
        "ho-start",
    );
    let ho_resp = client
        .post(format!(
            "{}xrpc/org.tangled.temp.server.handoverRepo",
            origin.base_url
        ))
        .bearer_auth(&ho_jwt)
        .json(&json!({
            "repoDid": repo_did,
            "fosterUrl": foster.base_url.as_str().trim_end_matches('/'),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ho_resp.status(), StatusCode::OK);
    let ho_json: Value = ho_resp.json().await.unwrap();
    assert_eq!(ho_json["state"], "done");

    // Verify both nodes persisted terminal handover phases.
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

    // Spin up a real live NativeKnot serving a public Git Smart HTTP repo.
    let origin_owner = AccountDid::new("did:plc:syncoriginowner").unwrap();
    let origin_owner_signer = K256Signer::from_slice(&[61u8; 32]).unwrap();
    let origin_http = Arc::new(HybridHttpClient::new());
    origin_http.register_did(
        origin_owner.as_str(),
        &origin_owner_signer,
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

    let http = reqwest::Client::new();
    let origin_repo_did = origin_srv
        .create_repo(
            &origin_owner,
            &origin_owner_signer,
            "upstream-repo",
            false,
            "rs-create",
        )
        .await;

    let fmt = ObjectFormat::Sha1;
    let blob = b"upstream content synced via /_internal/compute/remote-sync\n";
    let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, blob);
    let tree = make_tree(&[("100644", "UPSTREAM.md", blob_oid)]);
    let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
    let commit = make_commit(tree_oid, &[], 1_700_000_500, "upstream commit\n");
    let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
    let (pack, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, blob.as_slice()),
            (ObjectKind::Tree, &tree),
            (ObjectKind::Commit, &commit),
        ],
    );
    push_commit_http(
        &http,
        &origin_srv.base_url,
        &PushRefSpec {
            repo_did: &origin_repo_did,
            owner_did: origin_owner.as_str(),
            owner_signer: &origin_owner_signer,
            old_oid: Oid::null(ObjectFormat::Sha1),
            new_oid: commit_oid,
            ref_name: "refs/heads/main",
            pack_bytes: &pack,
            jti: "rs-push-1",
        },
    )
    .await;

    // POST /_internal/compute/remote-sync against the stateless compute server
    // targeting the live origin Knot's Git Smart HTTP endpoint.
    let target_repo = RepoDid::new("did:plc:synctargetrepo").unwrap();
    let resp = http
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

    let pack_key = pack_object_key(&target_repo, &prepared.pack_id);
    let stored = shared_objects
        .get(&pack_key)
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
    let verify_meta = Arc::new(MemRepoMetaStore::default());
    verify_meta.add_repo(prusik_ports::HostedRepo {
        did: target_repo.clone(),
        owner: origin_owner,
        rkey: prusik_types::RepoRkey::new("target").unwrap(),
        name: prusik_types::RepoName::new("target").unwrap(),
        object_format: fmt,
        visibility: prusik_types::Visibility::Public,
        contribution_policy: prusik_types::ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: prusik_types::UnixSeconds::new(1_700_000_500),
    });
    verify_meta
        .commit_push(
            &target_repo,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: commit_oid },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: prepared.pack_id,
                        level: 0,
                        byte_size: ingested.pack_bytes.len() as u64,
                        object_count: ingested.object_count,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: prusik_types::UnixSeconds::new(1_700_000_500),
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: ingested.objects,
                        commits: ingested.commits,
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
    let reader = PackObjectReader::new(
        target_repo,
        fmt,
        verify_meta as Arc<dyn GitMetaReader>,
        shared_objects as Arc<dyn ObjectStore>,
        PackLimits::native_default(),
    );
    let (fetched_kind, fetched_data) = reader.read(&blob_oid, 4096).await.unwrap().unwrap();
    assert_eq!(fetched_kind, ObjectKind::Blob);
    assert_eq!(fetched_data.as_ref(), blob);

    compute_task.abort();
}
