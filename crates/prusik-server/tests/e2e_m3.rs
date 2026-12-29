#![forbid(unsafe_code)]
//! Milestone 3 end-to-end native integration tests:
//! 1. Disk-backed SQLite M3 tables, atomic `apply_compaction`,
//!    `refs/tngl/keep/*` retention, and expired retired-pack GC from LocalFS
//!    object storage.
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
//! 6. Real HTTP `HttpComputeOffload` client <-> `http::server`
//!    `/_internal/compute/*` round-trip (heavy pack ingest, heavy reads, and
//!    LSM compaction preserving `refs/tngl/keep/*`).

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::Request;
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{StatusCode, header};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_core::compute::execute_compact;
use prusik_core::{CoreRequest, KnotConfig, KnotPorts, KnotService};
use prusik_git::{
    CompactionPolicy, PACK_MAGIC, PackObjectReader, encode_copy_insert_delta, ingest_pack,
    pack_object_key, try_compute_object_oid, unpack_pack, write_flush, write_pack_from_objects,
    write_str,
};
use prusik_ports::{
    BoxFuture, Clock, CompactionRequest, ComputeOffload, Entropy, FirehoseHub, GitMetaReader,
    HeavyIngestRequest, HeavyReadKind, HeavyReadRequest, HttpClient, HttpRequest, HttpResponse,
    ObjectStore, OffloadedReceivePackResult, PackMeta, PackState, PortError, PushCommitTx,
    PutOptions, RefUpdate, RegistryStore, RemoteSyncAuth, RemoteSyncKind, RemoteSyncRequest,
    RepoMetaStore, Signer,
};
use prusik_server::compute::server::{
    HEADER_LIMITS, HEADER_OBJECT_FORMAT, HEADER_REPO_DID, HEADER_SNAPSHOT_KEY,
};
use prusik_server::{
    ComputeServerState, HttpComputeOffload, HttpLimits, NativeKnot, ObjectStoreAdapter, OsEntropy,
    ReqwestHttpClient, SqliteFirehoseHub, SqliteRegistryStore, SqliteRepoMetaStore, SystemClock,
    compute_router, router as native_router,
};
use prusik_testutil::MockHttpClient;
use prusik_testutil::git_fixtures::{
    build_receive_pack_body as build_rp_body, build_thin_ref_delta_pack, make_commit, make_tree,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, BranchName, ObjectFormat, ObjectKind, Oid, PackLimits, RefName,
    RefTransition, RepoDid, RepoPath, ServiceDid, StorageQuota,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use url::Url;

// ---------------------------------------------------------------------------
// Hybrid HTTP client: serves registered DID docs via shared MockHttpClient
// while forwarding real loopback HTTP requests through ReqwestHttpClient.
// ---------------------------------------------------------------------------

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

impl HttpClient for HybridHttpClient {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        if let Some(resp) = self.did_mock.resolve_did_doc(&req) {
            return Box::pin(async move { Ok(resp) });
        }
        self.reqwest.execute(req)
    }
}

struct TestServer {
    addr: SocketAddr,
    base_url: Url,
    knot_did: String,
    meta: Arc<SqliteRepoMetaStore>,
    firehose: Arc<SqliteFirehoseHub>,
    signer: Arc<K256Signer>,
    _dir: TempDir,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_test_knot(
    hostname: &str,
    signer: K256Signer,
    http: Arc<HybridHttpClient>,
    configure: impl FnOnce(&mut KnotConfig),
    compute_secret: Option<String>,
) -> TestServer {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = Url::parse(&format!("http://{addr}")).unwrap();

    let mut config = KnotConfig::new(hostname, base_url.clone());
    config.plc_url = "local".to_owned();
    config.default_object_format = ObjectFormat::Sha1;
    configure(&mut config);

    let objects = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
    let knot = Arc::new(
        NativeKnot::open_with_http(
            config,
            dir.path(),
            objects,
            http as Arc<dyn HttpClient>,
            signer,
        )
        .unwrap()
        .with_compute_secret(compute_secret)
        .with_max_body_bytes(64 * 1024 * 1024),
    );
    let knot_did = knot.service.knot_id().as_str().to_owned();
    let meta = Arc::clone(&knot.meta);
    let firehose = Arc::clone(&knot.firehose);
    let signer = Arc::clone(&knot.signer);

    let app = native_router(knot);

    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    TestServer {
        addr,
        base_url,
        knot_did,
        meta,
        firehose,
        signer,
        _dir: dir,
        task,
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn sign_jwt(issuer: &str, audience: &str, lxm: &str, jti: &str, signer: &K256Signer) -> String {
    let now = now_secs();
    mint_service_jwt(signer, issuer, audience, lxm, jti, now, now + 60)
        .unwrap()
        .to_string()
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
        spec.owner_did,
        spec.repo_did,
        "org.tangled.git.receivePack",
        spec.jti,
        spec.owner_signer,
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

// ---------------------------------------------------------------------------
// 1. Disk-backed SQLite M3 compaction + LocalFS retired-pack GC
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_m3_sqlite_compaction_preserves_keep_refs_and_gcs_retired_packs_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let admin = AccountDid::new("did:plc:alice").unwrap();
    let mut config = KnotConfig::new(
        "compact.example.test",
        Url::parse("http://compact.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    config.admins = vec![admin.clone()];
    config.default_object_format = ObjectFormat::Sha1;
    // Force packs to LocalFS (not inline) and expire immediately for GC test.
    config.inline_pack_threshold_bytes = 0;
    config.compaction_policy = CompactionPolicy {
        min_l0_packs: 2,
        max_l0_bytes: 1024 * 1024,
        retire_grace_secs: 0,
    };

    let signer = K256Signer::from_slice(&[11u8; 32]).unwrap();
    let knot = Arc::new(NativeKnot::open_local(config, dir.path(), signer).unwrap());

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
        created_at_secs: now_secs(),
    };
    knot.meta.create_repo(repo.clone()).await.unwrap();
    knot.registry.register_repo(repo.clone()).await.unwrap();

    let fmt = ObjectFormat::Sha1;
    // Pack 1 (L0): initial commit + unreachable orphaned commit/blob.
    let b1 = b"file-one\n";
    let b1_oid = try_compute_object_oid(fmt, ObjectKind::Blob, b1).unwrap();
    let t1 = make_tree(&[("100644", "a.txt", b1_oid)]);
    let t1_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &t1).unwrap();
    let c1 = make_commit(t1_oid, &[], 1_700_000_000, "c1\n");
    let c1_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &c1).unwrap();

    let orphan_b = b"orphaned-blob-to-prune\n";
    let orphan_b_oid = try_compute_object_oid(fmt, ObjectKind::Blob, orphan_b).unwrap();
    let (p1_bytes, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, b1.as_slice()),
            (ObjectKind::Tree, &t1),
            (ObjectKind::Commit, &c1),
            (ObjectKind::Blob, orphan_b.as_slice()),
        ],
    )
    .unwrap();
    let ing1 = ingest_pack(
        &p1_bytes,
        "l0-1",
        fmt,
        PackLimits::native_default(),
        None,
        &[],
    )
    .await
    .unwrap();
    knot.objects
        .put(
            &pack_object_key(&repo.did, "l0-1"),
            ing1.pack_bytes.clone(),
            PutOptions::default(),
        )
        .await
        .unwrap();
    knot.meta
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: c1_oid },
                }],
                new_default_branch: None,
                pack: Some(PackMeta {
                    pack_id: "l0-1".into(),
                    level: 0,
                    byte_size: ing1.pack_bytes.len() as u64,
                    object_count: ing1.object_count,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: now_secs(),
                }),
                objects: ing1.objects,
                commits: ing1.commits,
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    // Pack 2 (L0): patch commit pinned ONLY by `refs/tngl/keep/pr-1`.
    let keep_b = b"patch-kept-blob\n";
    let keep_b_oid = try_compute_object_oid(fmt, ObjectKind::Blob, keep_b).unwrap();
    let keep_t = make_tree(&[("100644", "patch.txt", keep_b_oid)]);
    let keep_t_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &keep_t).unwrap();
    let keep_c = make_commit(keep_t_oid, &[c1_oid], 1_700_000_050, "keep patch\n");
    let keep_c_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &keep_c).unwrap();
    let (p2_bytes, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, keep_b.as_slice()),
            (ObjectKind::Tree, &keep_t),
            (ObjectKind::Commit, &keep_c),
        ],
    )
    .unwrap();
    let ing2 = ingest_pack(
        &p2_bytes,
        "l0-2",
        fmt,
        PackLimits::native_default(),
        None,
        &[],
    )
    .await
    .unwrap();
    knot.objects
        .put(
            &pack_object_key(&repo.did, "l0-2"),
            ing2.pack_bytes.clone(),
            PutOptions::default(),
        )
        .await
        .unwrap();
    knot.meta
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/tngl/keep/pr-1").unwrap(),
                    transition: RefTransition::Create { new: keep_c_oid },
                }],
                new_default_branch: None,
                pack: Some(PackMeta {
                    pack_id: "l0-2".into(),
                    level: 0,
                    byte_size: ing2.pack_bytes.len() as u64,
                    object_count: ing2.object_count,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: now_secs(),
                }),
                objects: ing2.objects,
                commits: ing2.commits,
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    // Background compaction merges both L0 packs into 1 L1 pack and marks L0s
    // retiring.
    assert_eq!(knot.sweep_compactions().await, 1);
    let packs_after = knot.meta.list_packs(&repo.did).await.unwrap();
    assert_eq!(packs_after.len(), 3);
    assert_eq!(
        packs_after
            .iter()
            .filter(|p| p.state == PackState::Active && p.level == 1)
            .count(),
        1
    );

    // Retired-pack GC deletes expired L0 `.pack` files from LocalFS & SQLite.
    assert_eq!(knot.sweep_retired_packs().await, 2);
    assert!(
        knot.objects
            .head(&pack_object_key(&repo.did, "l0-1"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        knot.objects
            .head(&pack_object_key(&repo.did, "l0-2"))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(knot.meta.list_packs(&repo.did).await.unwrap().len(), 1);

    // Surviving branch + `refs/tngl/keep/pr-1` objects read back cleanly;
    // unreachable orphan is gone.
    let reader = PackObjectReader::new(
        repo.did.clone(),
        fmt,
        Arc::clone(&knot.meta) as Arc<dyn GitMetaReader>,
        Arc::clone(&knot.objects) as Arc<dyn ObjectStore>,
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

// ---------------------------------------------------------------------------
// 2. Private spaces, leases, registerNotify confirm handshake + outbound
//    webhook
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_m3_private_space_leases_notify_handshake_and_outbound_webhook() {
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
        None,
    )
    .await;

    let client = reqwest::Client::new();

    // 1. Indexer calls `registerNotify` -> knot performs live `confirmNotify`
    //    challenge handshake!
    let reg_jwt = sign_jwt(
        indexer_did,
        &knot.knot_did,
        "org.tangled.space.registerNotify",
        "reg-notify-1",
        &indexer_signer,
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
        alice_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-priv-1",
        &alice_signer,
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
        alice_did,
        &repo_did,
        "org.tangled.space.refreshLease",
        "lease-1",
        &alice_signer,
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
        indexer_did,
        &knot.knot_did,
        "org.tangled.space.listSpaces",
        "list-spaces-1",
        &indexer_signer,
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
        alice_did,
        &repo_did,
        "com.atproto.repo.createRecord",
        "priv-ticket-1",
        &alice_signer,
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
    assert_eq!(knot.firehose.latest_seq().await.unwrap(), 0);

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
        indexer_did,
        &repo_did,
        "org.tangled.space.listRepoOps",
        "list-ops-1",
        &indexer_signer,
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
        stranger_did,
        &repo_did,
        "org.tangled.space.listRepoOps",
        "stranger-ops-1",
        &stranger_signer,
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

// ---------------------------------------------------------------------------
// 3. Governance, credentials, invite codes, blocklist & storage quota
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_m3_governance_credentials_invites_blocklist_and_quota() {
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
        knot_signer,
        Arc::clone(&http),
        |cfg| {
            cfg.admins = vec![AccountDid::new(admin_did).unwrap()];
            cfg.admission = AdmissionPolicy::Closed;
            cfg.legacy_admin_secret = Some("legacy-pw-123".to_owned());
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(2_048),
                max_owner_bytes: None,
            };
        },
        None,
    )
    .await;

    let client = reqwest::Client::new();
    let basic_admin = format!("Basic {}", B64_STD.encode("admin:legacy-pw-123"));

    // 1. Create invite code via legacy Basic auth, redeem by Bob, reject reuse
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
        bob_did,
        &knot.knot_did,
        "org.tangled.temp.server.redeemInviteCode",
        "redeem-1",
        &bob_signer,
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
        carol_did,
        &knot.knot_did,
        "org.tangled.temp.server.redeemInviteCode",
        "redeem-2",
        &carol_signer,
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
        bob_did,
        &knot.knot_did,
        "org.tangled.repo.reserveKey",
        "reserve-1",
        &bob_signer,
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
    assert_eq!(res_json["key"], knot.signer.multikey());

    http.register_did(
        reserved_did,
        &knot.signer,
        Some(knot.base_url.as_str().trim_end_matches('/')),
    );

    let create_jwt = sign_jwt(
        bob_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-res-1",
        &bob_signer,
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
        bob_did,
        reserved_did,
        "org.tangled.repo.mintToken",
        "mint-tok-1",
        &bob_signer,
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
        bob_did,
        reserved_did,
        "org.tangled.repo.mintLink",
        "mint-link-1",
        &bob_signer,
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
        bob_did,
        reserved_did,
        "com.atproto.repo.uploadBlob",
        "blob-quota-1",
        &bob_signer,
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
        admin_did,
        &knot.knot_did,
        "com.atproto.repo.createRecord",
        "ban-admin",
        &admin_signer,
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
        admin_did,
        &knot.knot_did,
        "com.atproto.repo.createRecord",
        "ban-bob",
        &admin_signer,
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
        bob_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "bob-blocked-create",
        &bob_signer,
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

// ---------------------------------------------------------------------------
// 4. Local Fork + Real Loopback HTTP Remote Git Import + getImportStatus
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_m3_local_fork_and_real_http_remote_git_import() {
    let http = Arc::new(HybridHttpClient::new());
    let alice_did = "did:plc:forkalice";
    let alice_signer = K256Signer::from_slice(&[41u8; 32]).unwrap();
    http.register_did(alice_did, &alice_signer, Some("https://pds.example.test"));

    let knot_signer = K256Signer::from_slice(&[42u8; 32]).unwrap();
    let knot = spawn_test_knot(
        "fork.example.test",
        knot_signer,
        Arc::clone(&http),
        |cfg| {
            cfg.admins = vec![AccountDid::new(alice_did).unwrap()];
        },
        None,
    )
    .await;

    let client = reqwest::Client::new();

    // Create upstream repo and push a real commit with README.md.
    let create_src = sign_jwt(
        alice_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-src",
        &alice_signer,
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
    let blob_oid = try_compute_object_oid(fmt, ObjectKind::Blob, readme).unwrap();
    let tree = make_tree(&[("100644", "README.md", blob_oid)]);
    let tree_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &tree).unwrap();
    let commit = make_commit(tree_oid, &[], 1_700_000_000, "initial upstream\n");
    let commit_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &commit).unwrap();
    let (pack, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, readme.as_slice()),
            (ObjectKind::Tree, &tree),
            (ObjectKind::Commit, &commit),
        ],
    )
    .unwrap();

    push_commit_http(
        &client,
        &knot.base_url,
        &PushRefSpec {
            repo_did: &src_did,
            owner_did: alice_did,
            owner_signer: &alice_signer,
            old_oid: Oid::null_sha1(),
            new_oid: commit_oid,
            ref_name: "refs/heads/main",
            pack_bytes: &pack,
            jti: "push-upstream",
        },
    )
    .await;

    // 1. Local Fork (`sourceTangled`).
    let fork_jwt = sign_jwt(
        alice_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-fork",
        &alice_signer,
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
        alice_did,
        &knot.knot_did,
        "org.tangled.repo.createRepo",
        "create-import",
        &alice_signer,
    );
    let import_url = format!("http://{}/{src_did}", knot.addr);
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

// ---------------------------------------------------------------------------
// 5. Two-node Handover (`handoverRepo` -> signed `ackHandover`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_m3_two_node_handover_and_signature_verification() {
    let shared_http = Arc::new(HybridHttpClient::new());
    let admin_did = "did:plc:hoadmin";
    let admin_signer = K256Signer::from_slice(&[51u8; 32]).unwrap();
    shared_http.register_did(admin_did, &admin_signer, Some("https://pds.example.test"));

    let origin_signer = K256Signer::from_slice(&[52u8; 32]).unwrap();
    let foster_signer = K256Signer::from_slice(&[53u8; 32]).unwrap();

    let origin = spawn_test_knot(
        "origin.example.test",
        origin_signer,
        Arc::clone(&shared_http),
        |cfg| {
            cfg.admins = vec![AccountDid::new(admin_did).unwrap()];
        },
        None,
    )
    .await;

    let foster = spawn_test_knot(
        "foster.example.test",
        foster_signer,
        Arc::clone(&shared_http),
        |cfg| {
            cfg.admins = vec![AccountDid::new(admin_did).unwrap()];
            cfg.legacy_admin_secret = Some("foster-admin-secret".to_owned());
        },
        None,
    )
    .await;

    let client = reqwest::Client::new();

    // 1. Create public repo on Origin.
    let create_jwt = sign_jwt(
        admin_did,
        &origin.knot_did,
        "org.tangled.repo.createRepo",
        "ho-create",
        &admin_signer,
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
        &origin.signer,
        Some(origin.base_url.as_str().trim_end_matches('/')),
    );

    // 2. Seed shadow repo on Foster via legacy admin `seedRepo`.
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
        admin_did,
        &origin.knot_did,
        "org.tangled.temp.server.handoverRepo",
        "ho-start",
        &admin_signer,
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
            .meta
            .get_handover(&repo_id)
            .await
            .unwrap()
            .unwrap()
            .phase,
        prusik_types::HandoverPhase::Acked
    );
}

// ---------------------------------------------------------------------------
// 6. Real HTTP `HttpComputeOffload` <-> Axum `/_internal/compute/*` round-trip
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_m3_http_compute_offload_roundtrip_ingest_read_and_compaction_keep_refs() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = KnotConfig::new(
        "compute.example.test",
        Url::parse("http://compute.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    config.default_object_format = ObjectFormat::Sha1;
    config.inline_pack_threshold_bytes = 0;

    let signer = K256Signer::from_slice(&[61u8; 32]).unwrap();
    let secret = "compute-shared-secret-999";
    let knot = Arc::new(
        NativeKnot::open_local(config, dir.path(), signer)
            .unwrap()
            .with_compute_secret(Some(secret.to_owned()))
            .with_compaction_interval(Duration::from_secs(3600)),
    );

    let repo = prusik_ports::HostedRepo {
        did: RepoDid::new("did:plc:offloadrepo1").unwrap(),
        owner: AccountDid::new("did:plc:alice").unwrap(),
        rkey: prusik_types::RepoRkey::new("offload").unwrap(),
        name: prusik_types::RepoName::new("offload").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: prusik_types::Visibility::Public,
        contribution_policy: prusik_types::ContributionPolicy::Anyone,
        default_branch: prusik_types::BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: now_secs(),
    };
    knot.meta.create_repo(repo.clone()).await.unwrap();
    knot.registry.register_repo(repo.clone()).await.unwrap();

    // Serve real Axum `native_router` exposing `/_internal/compute/*`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = native_router(Arc::clone(&knot));
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let compute_url = Url::parse(&format!("http://{addr}")).unwrap();
    let offload = HttpComputeOffload::new(compute_url, secret).unwrap();

    let fmt = ObjectFormat::Sha1;

    // 1. Offload Pack 1 (branch commit + unreachable orphan blob) via
    //    `HttpComputeOffload::ingest_heavy_pack`.
    let main_blob = b"main branch content\n";
    let main_blob_oid = try_compute_object_oid(fmt, ObjectKind::Blob, main_blob).unwrap();
    let main_tree = make_tree(&[("100644", "README.md", main_blob_oid)]);
    let main_tree_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &main_tree).unwrap();
    let main_commit = make_commit(main_tree_oid, &[], 1_700_000_000, "main commit\n");
    let main_commit_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &main_commit).unwrap();

    let orphan_blob = b"orphan blob pruned by remote compute compaction\n";
    let orphan_blob_oid = try_compute_object_oid(fmt, ObjectKind::Blob, orphan_blob).unwrap();

    let (p1_bytes, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, main_blob.as_slice()),
            (ObjectKind::Tree, &main_tree),
            (ObjectKind::Commit, &main_commit),
            (ObjectKind::Blob, orphan_blob.as_slice()),
        ],
    )
    .unwrap();

    let prepared1 = offload
        .ingest_heavy_pack(HeavyIngestRequest {
            repo_did: repo.did.clone(),
            object_format: fmt,
            staging_key: None,
            pack_bytes: Some(p1_bytes),
            ref_commands: vec![RefUpdate {
                name: RefName::new("refs/heads/main").unwrap(),
                transition: RefTransition::Create {
                    new: main_commit_oid,
                },
            }],
            limits: PackLimits::native_default(),
            git_snapshot: None,
            snapshot_key: None,
        })
        .await
        .unwrap();
    assert_eq!(prepared1.object_count, 4);

    knot.meta
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create {
                        new: main_commit_oid,
                    },
                }],
                new_default_branch: None,
                pack: Some(PackMeta {
                    pack_id: prepared1.pack_id,
                    level: 0,
                    byte_size: prepared1.byte_size,
                    object_count: prepared1.object_count,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: now_secs(),
                }),
                objects: prepared1.objects,
                commits: prepared1.commits,
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    // 2. Offload Pack 2 (`refs/tngl/keep/patch-99` commit) via HTTP compute.
    let patch_blob = b"patch blob kept by refs/tngl/keep/patch-99\n";
    let patch_blob_oid = try_compute_object_oid(fmt, ObjectKind::Blob, patch_blob).unwrap();
    let patch_tree = make_tree(&[("100644", "PATCH.md", patch_blob_oid)]);
    let patch_tree_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &patch_tree).unwrap();
    let patch_commit = make_commit(
        patch_tree_oid,
        &[main_commit_oid],
        1_700_000_100,
        "PR patch commit\n",
    );
    let patch_commit_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &patch_commit).unwrap();
    let (p2_bytes, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, patch_blob.as_slice()),
            (ObjectKind::Tree, &patch_tree),
            (ObjectKind::Commit, &patch_commit),
        ],
    )
    .unwrap();

    let prepared2 = offload
        .ingest_heavy_pack(HeavyIngestRequest {
            repo_did: repo.did.clone(),
            object_format: fmt,
            staging_key: None,
            pack_bytes: Some(p2_bytes),
            ref_commands: vec![RefUpdate {
                name: RefName::new("refs/tngl/keep/patch-99").unwrap(),
                transition: RefTransition::Create {
                    new: patch_commit_oid,
                },
            }],
            limits: PackLimits::native_default(),
            git_snapshot: None,
            snapshot_key: None,
        })
        .await
        .unwrap();
    assert_eq!(prepared2.object_count, 3);

    knot.meta
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/tngl/keep/patch-99").unwrap(),
                    transition: RefTransition::Create {
                        new: patch_commit_oid,
                    },
                }],
                new_default_branch: None,
                pack: Some(PackMeta {
                    pack_id: prepared2.pack_id,
                    level: 0,
                    byte_size: prepared2.byte_size,
                    object_count: prepared2.object_count,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: now_secs(),
                }),
                objects: prepared2.objects,
                commits: prepared2.commits,
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    // 3. Offload heavy read (`Blame` + `Archive`) via HTTP compute.
    let blame_stream = offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: repo.did.clone(),
            object_format: fmt,
            kind: HeavyReadKind::Blame {
                commit: main_commit_oid,
                path: RepoPath::new("README.md").unwrap(),
            },
            max_response_bytes: Some(1024 * 1024),
            git_snapshot: None,
            snapshot_key: None,
        })
        .await
        .unwrap();
    let blame_bytes = prusik_ports::object_store::collect_bounded(blame_stream, 1024 * 1024)
        .await
        .unwrap();
    let blame_json: Value = serde_json::from_slice(&blame_bytes).unwrap();
    assert!(!blame_json["runs"].as_array().unwrap().is_empty());

    // 4. Offload LSM compaction via `HttpComputeOffload::run_compaction`!
    let summary = offload
        .run_compaction(CompactionRequest {
            repo_did: repo.did.clone(),
            object_format: None,
            extra_roots: Vec::new(),
            inline_threshold_bytes: None,
            retire_grace_secs: None,
            git_snapshot: None,
            snapshot_key: None,
        })
        .await
        .unwrap();
    assert!(summary.new_pack_id.is_some());
    assert!(summary.swap_tx.is_none());
    assert_eq!(summary.packs_merged, 2);
    assert_eq!(summary.packs_retired, 2);
    assert_eq!(summary.objects_kept, 6);
    assert_eq!(summary.objects_pruned, 1);

    // Verify `refs/tngl/keep/patch-99` blob survived compaction while orphan
    // was pruned!
    let reader = PackObjectReader::new(
        repo.did.clone(),
        fmt,
        Arc::clone(&knot.meta) as Arc<dyn GitMetaReader>,
        Arc::clone(&knot.objects) as Arc<dyn ObjectStore>,
        PackLimits::native_default(),
    );
    assert_eq!(
        reader
            .read(&patch_blob_oid, 4096)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        patch_blob
    );
    assert!(reader.read(&orphan_blob_oid, 4096).await.unwrap().is_none());

    // Also verify direct `execute_compact` helper is idempotent with 1 active
    // L1 pack.
    let res = execute_compact(
        &knot.compute_state().context(),
        CompactionRequest {
            repo_did: repo.did.clone(),
            object_format: None,
            extra_roots: Vec::new(),
            inline_threshold_bytes: None,
            retire_grace_secs: Some(0),
            git_snapshot: None,
            snapshot_key: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(res.objects_kept, 6);

    server_task.abort();
}

// ---------------------------------------------------------------------------
// 7. Stateless compute metadata closure (decomposed into focused tests)
// ---------------------------------------------------------------------------

struct StatelessComputeFixture {
    secret: String,
    shared_objects: Arc<ObjectStoreAdapter>,
    compute_meta: Arc<SqliteRepoMetaStore>,
    compute_addr: SocketAddr,
    compute_task: tokio::task::JoinHandle<()>,
    offload: Arc<HttpComputeOffload>,
    primary_meta: Arc<SqliteRepoMetaStore>,
    primary_firehose: Arc<SqliteFirehoseHub>,
    primary_offload: KnotService,
    repo_did_str: String,
    repo_did: RepoDid,
    push_jwt: String,
    inline_base_blob: Vec<u8>,
    inline_base_oid: Oid,
    r2_base_blob: Vec<u8>,
    r2_base_oid: Oid,
    orphan_oid: Oid,
    c1_oid: Oid,
    c2_oid: Oid,
}

impl Drop for StatelessComputeFixture {
    fn drop(&mut self) {
        self.compute_task.abort();
    }
}

impl StatelessComputeFixture {
    async fn start() -> Self {
        let secret = "stateless-compute-secret-xyz".to_owned();
        let shared_objects = Arc::new(ObjectStoreAdapter::in_memory());
        let compute_meta = Arc::new(SqliteRepoMetaStore::in_memory());
        let compute_registry = Arc::new(SqliteRegistryStore::in_memory().unwrap());
        let compute_state = Arc::new(ComputeServerState {
            objects: Arc::clone(&shared_objects) as Arc<dyn ObjectStore>,
            meta: Arc::clone(&compute_meta) as Arc<dyn RepoMetaStore>,
            registry: Arc::clone(&compute_registry) as Arc<dyn RegistryStore>,
            http: Arc::new(
                ReqwestHttpClient::new(HttpLimits {
                    block_private_addresses: false,
                    ..HttpLimits::default()
                })
                .unwrap(),
            ),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: Some(secret.clone()),
            compaction_policy: CompactionPolicy::default(),
            inline_pack_threshold_bytes: 1,
            max_body_bytes: 16 * 1024 * 1024,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let compute_addr = listener.local_addr().unwrap();
        let compute_app = compute_router(compute_state);
        let compute_task = tokio::spawn(async move {
            let _ = axum::serve(listener, compute_app).await;
        });

        let compute_url = Url::parse(&format!("http://{compute_addr}")).unwrap();
        let offload = Arc::new(HttpComputeOffload::new(compute_url, &secret).unwrap());

        let alice = AccountDid::new("did:plc:statelessalice").unwrap();
        let alice_signer = K256Signer::from_slice(&[51u8; 32]).unwrap();
        let knot_signer = Arc::new(K256Signer::from_slice(&[52u8; 32]).unwrap());
        let http_client = Arc::new(HybridHttpClient::new());
        http_client.register_did(
            alice.as_str(),
            &alice_signer,
            Some("https://pds.example.com"),
        );

        let mut cfg = KnotConfig::new(
            "primary.example.com",
            Url::parse("https://primary.example.com").unwrap(),
        );
        cfg.plc_url = "local".to_owned();
        cfg.admission = AdmissionPolicy::Open;
        cfg.default_object_format = ObjectFormat::Sha1;
        cfg.inline_pack_threshold_bytes = 64 * 1024;
        cfg.compute_offload = Some(Arc::clone(&offload) as Arc<dyn ComputeOffload>);
        cfg.compute_offload_threshold_bytes = 1024 * 1024;

        let primary_meta = Arc::new(SqliteRepoMetaStore::in_memory());
        let primary_registry = Arc::new(SqliteRegistryStore::in_memory().unwrap());
        let primary_firehose = Arc::new(SqliteFirehoseHub::in_memory().unwrap());

        let make_primary_service = |cfg: KnotConfig| {
            KnotService::new(
                cfg,
                KnotPorts {
                    objects: Arc::clone(&shared_objects) as Arc<dyn ObjectStore>,
                    meta: Arc::clone(&primary_meta) as Arc<dyn RepoMetaStore>,
                    registry: Arc::clone(&primary_registry) as Arc<dyn RegistryStore>,
                    firehose: Arc::clone(&primary_firehose) as Arc<dyn FirehoseHub>,
                    http: Arc::clone(&http_client) as Arc<dyn HttpClient>,
                    clock: Arc::new(SystemClock) as Arc<dyn Clock>,
                    entropy: Arc::new(OsEntropy) as Arc<dyn Entropy>,
                    signer: Arc::clone(&knot_signer) as Arc<dyn Signer>,
                },
            )
            .unwrap()
        };

        let primary_inline = make_primary_service(cfg.clone());
        let create_jwt = mint_service_jwt(
            &alice_signer,
            alice.as_str(),
            primary_inline.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "stateless-create-1",
            now_secs(),
            now_secs() + 60,
        )
        .unwrap();
        let create_resp = primary_inline
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "stateless-demo" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_jwt}")),
            )
            .await;
        assert_eq!(create_resp.status, StatusCode::OK);
        let repo_did_str = serde_json::from_slice::<Value>(create_resp.body.as_bytes().unwrap())
            .unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        assert!(compute_meta.get_repo(&repo_did).await.unwrap().is_none());

        let fmt = ObjectFormat::Sha1;
        let push_jwt = mint_service_jwt(
            &alice_signer,
            alice.as_str(),
            &repo_did_str,
            "org.tangled.git.receivePack",
            "stateless-push-1",
            now_secs(),
            now_secs() + 300,
        )
        .unwrap()
        .to_string();

        // Push 1: inline hot pack in Primary SQLite (NOT in shared
        // ObjectStore).
        let inline_base_blob = b"inline pack base content line 1\ninline line 2\n".to_vec();
        let inline_base_oid =
            try_compute_object_oid(fmt, ObjectKind::Blob, &inline_base_blob).unwrap();
        let t1 = make_tree(&[("100644", "README.md", inline_base_oid)]);
        let t1_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &t1).unwrap();
        let c1 = make_commit(t1_oid, &[], 1_700_000_000, "initial inline commit\n");
        let c1_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &c1).unwrap();
        let (pack1, _) = write_pack_from_objects(
            fmt,
            &[
                (ObjectKind::Blob, inline_base_blob.as_slice()),
                (ObjectKind::Tree, &t1),
                (ObjectKind::Commit, &c1),
            ],
        )
        .unwrap();
        let push1 = primary_inline
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_did_str}/git-receive-pack"),
                    build_receive_pack_body(Oid::null_sha1(), c1_oid, "refs/heads/main", &pack1),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {push_jwt}")),
            )
            .await;
        assert_eq!(push1.status, StatusCode::OK);
        assert!(
            primary_meta.list_packs(&repo_did).await.unwrap()[0]
                .inline_bytes
                .is_some()
        );

        // Push 2: remote pack stored in shared ObjectStore, incl. orphan blob.
        let r2_base_blob = b"remote R2 base blob content line A\nline B\n".to_vec();
        let r2_base_oid = try_compute_object_oid(fmt, ObjectKind::Blob, &r2_base_blob).unwrap();
        let orphan_blob = b"unreachable orphan blob that stateless compaction must prune\n";
        let orphan_oid = try_compute_object_oid(fmt, ObjectKind::Blob, orphan_blob).unwrap();
        let t2 = make_tree(&[
            ("100644", "README.md", inline_base_oid),
            ("100644", "DATA.txt", r2_base_oid),
        ]);
        let t2_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &t2).unwrap();
        let c2 = make_commit(t2_oid, &[c1_oid], 1_700_000_100, "second remote commit\n");
        let c2_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &c2).unwrap();
        let (pack2, _) = write_pack_from_objects(
            fmt,
            &[
                (ObjectKind::Blob, r2_base_blob.as_slice()),
                (ObjectKind::Blob, orphan_blob.as_slice()),
                (ObjectKind::Tree, &t2),
                (ObjectKind::Commit, &c2),
            ],
        )
        .unwrap();

        let mut cfg_offload = cfg;
        cfg_offload.inline_pack_threshold_bytes = 1;
        cfg_offload.compute_offload_threshold_bytes = 1;
        let primary_offload = make_primary_service(cfg_offload);
        let push2 = primary_offload
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_did_str}/git-receive-pack"),
                    build_receive_pack_body(c1_oid, c2_oid, "refs/heads/main", &pack2),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {push_jwt}")),
            )
            .await;
        assert_eq!(push2.status, StatusCode::OK);

        Self {
            secret,
            shared_objects,
            compute_meta,
            compute_addr,
            compute_task,
            offload,
            primary_meta,
            primary_firehose,
            primary_offload,
            repo_did_str,
            repo_did,
            push_jwt,
            inline_base_blob,
            inline_base_oid,
            r2_base_blob,
            r2_base_oid,
            orphan_oid,
            c1_oid,
            c2_oid,
        }
    }

    fn primary_reader(&self) -> PackObjectReader {
        PackObjectReader::new(
            self.repo_did.clone(),
            ObjectFormat::Sha1,
            Arc::clone(&self.primary_meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&self.shared_objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        )
    }

    /// Pushes a thin-pack with REF_DELTAs against both Pack 1 (inline) and
    /// Pack 2 (R2), returning `(c3_oid, derived_inline_oid,
    /// derived_inline_blob, derived_r2_oid, derived_r2_blob)`.
    async fn push_thin_delta_commit(&self) -> (Oid, Oid, Vec<u8>, Oid, Vec<u8>) {
        let fmt = ObjectFormat::Sha1;
        let inline_suffix = b"appended via REF_DELTA from inline pack!\n";
        let mut derived_inline_blob = self.inline_base_blob.clone();
        derived_inline_blob.extend_from_slice(inline_suffix);
        let derived_inline_oid =
            try_compute_object_oid(fmt, ObjectKind::Blob, &derived_inline_blob).unwrap();
        let inline_delta = encode_copy_insert_delta(
            self.inline_base_blob.len(),
            0,
            self.inline_base_blob.len(),
            inline_suffix,
        );

        let r2_suffix = b"appended via REF_DELTA from R2 pack!\n";
        let mut derived_r2_blob = self.r2_base_blob.clone();
        derived_r2_blob.extend_from_slice(r2_suffix);
        let derived_r2_oid =
            try_compute_object_oid(fmt, ObjectKind::Blob, &derived_r2_blob).unwrap();
        let r2_delta = encode_copy_insert_delta(
            self.r2_base_blob.len(),
            0,
            self.r2_base_blob.len(),
            r2_suffix,
        );

        let t3 = make_tree(&[
            ("100644", "README.md", derived_inline_oid),
            ("100644", "DATA.txt", derived_r2_oid),
        ]);
        let t3_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &t3).unwrap();
        let c3 = make_commit(
            t3_oid,
            &[self.c2_oid],
            1_700_000_200,
            "thin-pack delta commit over inline + R2 bases\n",
        );
        let c3_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &c3).unwrap();

        let thin_pack3 = build_thin_ref_delta_pack(
            fmt,
            &[
                (self.inline_base_oid, inline_delta.as_slice()),
                (self.r2_base_oid, r2_delta.as_slice()),
            ],
            &[(ObjectKind::Tree, &t3), (ObjectKind::Commit, &c3)],
        );

        let push3 = self
            .primary_offload
            .handle_http(
                CoreRequest::post(
                    format!("/{}/git-receive-pack", self.repo_did_str),
                    build_receive_pack_body(self.c2_oid, c3_oid, "refs/heads/main", &thin_pack3),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {}", self.push_jwt)),
            )
            .await;
        assert_eq!(push3.status, StatusCode::OK);
        assert!(
            String::from_utf8_lossy(push3.body.as_bytes().unwrap()).contains("ok refs/heads/main"),
            "stateless thin-pack ingest failed: {}",
            String::from_utf8_lossy(push3.body.as_bytes().unwrap())
        );

        (
            c3_oid,
            derived_inline_oid,
            derived_inline_blob,
            derived_r2_oid,
            derived_r2_blob,
        )
    }
}

#[tokio::test]
async fn stateless_compute_thin_pack_ingest_resolves_inline_and_r2_bases() {
    let f = StatelessComputeFixture::start().await;
    let (_c3_oid, derived_inline_oid, derived_inline_blob, derived_r2_oid, derived_r2_blob) =
        f.push_thin_delta_commit().await;

    assert!(
        f.shared_objects
            .list("staging/packs/", None, 100)
            .await
            .unwrap()
            .objects
            .is_empty()
    );
    assert!(
        f.compute_meta
            .get_repo(&f.repo_did)
            .await
            .unwrap()
            .is_none()
    );

    let reader = f.primary_reader();
    assert_eq!(
        reader
            .read(&derived_inline_oid, 64 * 1024)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        derived_inline_blob.as_slice()
    );
    assert_eq!(
        reader
            .read(&derived_r2_oid, 64 * 1024)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        derived_r2_blob.as_slice()
    );
}

#[tokio::test]
async fn stateless_compute_compaction_preserves_keep_refs_and_prunes_orphans() {
    let f = StatelessComputeFixture::start().await;
    let (c3_oid, ..) = f.push_thin_delta_commit().await;

    let fmt = ObjectFormat::Sha1;
    let keep_blob = b"PR patch blob pinned solely by refs/tngl/keep/pr-77\n";
    let keep_blob_oid = try_compute_object_oid(fmt, ObjectKind::Blob, keep_blob).unwrap();
    let keep_tree = make_tree(&[("100644", "PATCH.txt", keep_blob_oid)]);
    let keep_tree_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &keep_tree).unwrap();
    let keep_commit = make_commit(keep_tree_oid, &[c3_oid], 1_700_000_250, "keep ref commit\n");
    let keep_commit_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &keep_commit).unwrap();
    let (keep_pack, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, keep_blob.as_slice()),
            (ObjectKind::Tree, &keep_tree),
            (ObjectKind::Commit, &keep_commit),
        ],
    )
    .unwrap();
    let keep_ing = ingest_pack(
        &keep_pack,
        "l0-keep",
        fmt,
        PackLimits::native_default(),
        Some(&f.primary_reader()),
        &[keep_commit_oid],
    )
    .await
    .unwrap();
    f.primary_meta
        .commit_push(
            &f.repo_did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/tngl/keep/pr-77").unwrap(),
                    transition: RefTransition::Create {
                        new: keep_commit_oid,
                    },
                }],
                new_default_branch: None,
                pack: Some(PackMeta {
                    pack_id: "l0-keep".to_owned(),
                    level: 0,
                    byte_size: keep_ing.pack_bytes.len() as u64,
                    object_count: keep_ing.object_count,
                    inline_bytes: Some(keep_ing.pack_bytes),
                    state: PackState::Active,
                    created_at_secs: now_secs(),
                }),
                objects: keep_ing.objects,
                commits: keep_ing.commits,
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    let comp_summary = f.primary_offload.run_compaction(&f.repo_did).await.unwrap();
    let l1_id = comp_summary
        .new_pack_id
        .clone()
        .expect("compaction produced L1 pack");
    assert_eq!(comp_summary.packs_merged, 4);
    assert_eq!(comp_summary.packs_retired, 4);
    assert!(comp_summary.objects_pruned >= 1);
    assert!(comp_summary.swap_tx.is_none());
    assert!(
        f.compute_meta
            .get_repo(&f.repo_did)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.shared_objects
            .head(&pack_object_key(&f.repo_did, &l1_id))
            .await
            .unwrap()
            .is_some()
    );

    let post_packs = f.primary_meta.list_packs(&f.repo_did).await.unwrap();
    assert_eq!(
        post_packs
            .iter()
            .filter(|p| p.state == PackState::Active)
            .count(),
        1
    );
    assert_eq!(
        post_packs
            .iter()
            .filter(|p| matches!(p.state, PackState::Retiring { .. }))
            .count(),
        4
    );

    let post_reader = f.primary_reader();
    assert_eq!(
        post_reader
            .read(&keep_blob_oid, 64 * 1024)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        keep_blob
    );
    assert!(
        post_reader
            .read(&f.orphan_oid, 64 * 1024)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn stateless_compute_heavy_reads_serve_archive_blame_diff_and_upload_pack() {
    let f = StatelessComputeFixture::start().await;
    let (c3_oid, ..) = f.push_thin_delta_commit().await;
    f.primary_offload.run_compaction(&f.repo_did).await.unwrap();

    let fmt = ObjectFormat::Sha1;
    let post_snap = f
        .primary_meta
        .export_git_snapshot(&f.repo_did)
        .await
        .unwrap();

    // Archive (inline git_snapshot)
    let archive_stream = f
        .offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: f.repo_did.clone(),
            object_format: fmt,
            kind: HeavyReadKind::Archive {
                commit: c3_oid,
                format: "tar.gz".to_owned(),
                prefix: Some("demo/".to_owned()),
            },
            max_response_bytes: Some(4 * 1024 * 1024),
            git_snapshot: Some(post_snap.clone()),
            snapshot_key: None,
        })
        .await
        .unwrap();
    let archive_bytes =
        prusik_ports::object_store::collect_bounded(archive_stream, 4 * 1024 * 1024)
            .await
            .unwrap();
    assert!(archive_bytes.starts_with(&[0x1f, 0x8b]));

    // Blame (inline git_snapshot)
    let blame_stream = f
        .offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: f.repo_did.clone(),
            object_format: fmt,
            kind: HeavyReadKind::Blame {
                commit: c3_oid,
                path: RepoPath::new("README.md").unwrap(),
            },
            max_response_bytes: Some(1024 * 1024),
            git_snapshot: Some(post_snap.clone()),
            snapshot_key: None,
        })
        .await
        .unwrap();
    let blame_bytes = prusik_ports::object_store::collect_bounded(blame_stream, 1024 * 1024)
        .await
        .unwrap();
    let blame_json: Value = serde_json::from_slice(&blame_bytes).unwrap();
    assert!(!blame_json["runs"].as_array().unwrap().is_empty());

    // Diff (via `snapshot_key` in shared ObjectStore)
    let read_snap_key = format!("staging/snapshots/{}/read-test.json", f.repo_did);
    f.shared_objects
        .put(
            &read_snap_key,
            Bytes::from(serde_json::to_vec(&post_snap).unwrap()),
            PutOptions::default(),
        )
        .await
        .unwrap();
    let diff_stream = f
        .offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: f.repo_did.clone(),
            object_format: fmt,
            kind: HeavyReadKind::Diff {
                base: Some(f.c1_oid),
                head: c3_oid,
                path: None,
            },
            max_response_bytes: Some(1024 * 1024),
            git_snapshot: None,
            snapshot_key: Some(read_snap_key.clone()),
        })
        .await
        .unwrap();
    let diff_bytes = prusik_ports::object_store::collect_bounded(diff_stream, 1024 * 1024)
        .await
        .unwrap();
    let diff_json: Value = serde_json::from_slice(&diff_bytes).unwrap();
    assert!(!diff_json["diffs"].as_array().unwrap().is_empty());
    f.shared_objects
        .delete_batch(&[read_snap_key])
        .await
        .unwrap();

    // UploadPack (inline git_snapshot)
    let upload_stream = f
        .offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: f.repo_did.clone(),
            object_format: fmt,
            kind: HeavyReadKind::UploadPack {
                wants: vec![c3_oid],
                haves: vec![f.c1_oid],
                filter: None,
                deepen: None,
            },
            max_response_bytes: Some(4 * 1024 * 1024),
            git_snapshot: Some(post_snap),
            snapshot_key: None,
        })
        .await
        .unwrap();
    let upload_pack_bytes =
        prusik_ports::object_store::collect_bounded(upload_stream, 4 * 1024 * 1024)
            .await
            .unwrap();
    assert!(upload_pack_bytes.starts_with(PACK_MAGIC));
    let unpacked_upload =
        unpack_pack(&upload_pack_bytes, fmt, PackLimits::native_default()).unwrap();
    assert!(unpacked_upload.iter().any(|o| o.oid == c3_oid));
    assert!(
        f.compute_meta
            .get_repo(&f.repo_did)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn stateless_compute_streaming_receive_pack_handles_gzip_errors_and_cas_replay() {
    let f = StatelessComputeFixture::start().await;
    let (c3_oid, derived_inline_oid, _derived_inline_blob, derived_r2_oid, derived_r2_blob) =
        f.push_thin_delta_commit().await;
    f.primary_offload.run_compaction(&f.repo_did).await.unwrap();

    let fmt = ObjectFormat::Sha1;

    // 1. Unauthorized prepare rejects without staging snapshot.
    let unauth_prep = f
        .primary_offload
        .prepare_streaming_receive_pack(CoreRequest::post(
            format!("/{}/git-receive-pack", f.repo_did_str),
            Vec::new(),
        ))
        .await
        .unwrap_err();
    assert_eq!(unauth_prep.status, StatusCode::UNAUTHORIZED);
    assert!(
        f.shared_objects
            .list("staging/snapshots/", None, 100)
            .await
            .unwrap()
            .objects
            .is_empty()
    );

    // 2. Authorized prepare stages snapshot in shared ObjectStore.
    let auth_stream_req = || {
        CoreRequest::post(format!("/{}/git-receive-pack", f.repo_did_str), Vec::new())
            .with_header(header::AUTHORIZATION, &format!("Bearer {}", f.push_jwt))
    };
    let plan = f
        .primary_offload
        .prepare_streaming_receive_pack(auth_stream_req())
        .await
        .unwrap();
    assert_eq!(plan.repo_did, f.repo_did);
    assert_eq!(plan.object_format, fmt);
    assert!(
        f.shared_objects
            .head(&plan.snapshot_key)
            .await
            .unwrap()
            .is_some()
    );

    // 3. Build gzip-compressed streaming receive-pack body with push-options
    //    and a REF_DELTA thin-pack against `derived_r2_blob` in compacted L1.
    let stream_suffix = b"streamed over gzip /_internal/compute/receive-pack!\n";
    let mut c4_blob = derived_r2_blob.clone();
    c4_blob.extend_from_slice(stream_suffix);
    let c4_blob_oid = try_compute_object_oid(fmt, ObjectKind::Blob, &c4_blob).unwrap();
    let c4_delta = encode_copy_insert_delta(
        derived_r2_blob.len(),
        0,
        derived_r2_blob.len(),
        stream_suffix,
    );
    let t4 = make_tree(&[
        ("100644", "README.md", derived_inline_oid),
        ("100644", "DATA.txt", c4_blob_oid),
    ]);
    let t4_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &t4).unwrap();
    let c4 = make_commit(t4_oid, &[c3_oid], 1_700_000_300, "streamed gzip commit\n");
    let c4_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &c4).unwrap();
    let thin_pack4 = build_thin_ref_delta_pack(
        fmt,
        &[(derived_r2_oid, c4_delta.as_slice())],
        &[(ObjectKind::Tree, &t4), (ObjectKind::Commit, &c4)],
    );

    let mut rp_body = Vec::new();
    write_str(
        &mut rp_body,
        &format!("{c3_oid} {c4_oid} refs/heads/main\0report-status push-options\n"),
    )
    .unwrap();
    write_flush(&mut rp_body);
    write_str(&mut rp_body, "ci.skip\n").unwrap();
    write_flush(&mut rp_body);
    rp_body.extend_from_slice(&thin_pack4);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&rp_body).unwrap();
    let gz_body = gz.finish().unwrap();

    // 4. Corrupt pack returns HTTP 200 JSON with `unpack_error: Some(...)`.
    let raw_http = reqwest::Client::new();
    let mut bad_body = Vec::new();
    write_str(
        &mut bad_body,
        &format!("{c3_oid} {c4_oid} refs/heads/main\0report-status\n"),
    )
    .unwrap();
    write_flush(&mut bad_body);
    bad_body.extend_from_slice(b"NOT-A-VALID-PACK");
    let bad_resp = raw_http
        .post(format!(
            "http://{}/_internal/compute/receive-pack",
            f.compute_addr
        ))
        .bearer_auth(&f.secret)
        .header(HEADER_REPO_DID, plan.repo_did.as_str())
        .header(HEADER_OBJECT_FORMAT, plan.object_format.as_str())
        .header(HEADER_SNAPSHOT_KEY, &plan.snapshot_key)
        .body(bad_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::OK);
    let bad_result: OffloadedReceivePackResult = bad_resp.json().await.unwrap();
    assert!(bad_result.unpack_error.is_some());
    assert!(bad_result.pack.is_none());

    // 5. Gzip bomb exceeding `limits.max_pack_bytes + 64 KiB` returns 413.
    let tight_limits = PackLimits {
        max_pack_bytes: 1024,
        ..PackLimits::native_default()
    };
    let mut gz_over = GzEncoder::new(Vec::new(), Compression::fast());
    gz_over.write_all(&vec![0u8; 128 * 1024]).unwrap();
    let gz_over_bytes = gz_over.finish().unwrap();
    let over_resp = raw_http
        .post(format!(
            "http://{}/_internal/compute/receive-pack",
            f.compute_addr
        ))
        .bearer_auth(&f.secret)
        .header(HEADER_REPO_DID, plan.repo_did.as_str())
        .header(HEADER_OBJECT_FORMAT, plan.object_format.as_str())
        .header(HEADER_SNAPSHOT_KEY, &plan.snapshot_key)
        .header(HEADER_LIMITS, serde_json::to_string(&tight_limits).unwrap())
        .header(header::CONTENT_ENCODING, "gzip")
        .body(gz_over_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(over_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 6. Valid gzip thin-pack request commits atomically and emits firehose.
    let seq_before = f.primary_firehose.latest_seq().await.unwrap();
    let ok_resp = raw_http
        .post(format!(
            "http://{}/_internal/compute/receive-pack",
            f.compute_addr
        ))
        .bearer_auth(&f.secret)
        .header(HEADER_REPO_DID, plan.repo_did.as_str())
        .header(HEADER_OBJECT_FORMAT, plan.object_format.as_str())
        .header(HEADER_SNAPSHOT_KEY, &plan.snapshot_key)
        .header(HEADER_LIMITS, serde_json::to_string(&plan.limits).unwrap())
        .header(header::CONTENT_ENCODING, "gzip")
        .body(gz_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let offloaded: OffloadedReceivePackResult = ok_resp.json().await.unwrap();
    assert!(offloaded.unpack_error.is_none());
    assert!(offloaded.pack.is_some());
    assert_eq!(offloaded.push_options, vec!["ci.skip"]);

    f.shared_objects
        .delete_batch(&[plan.snapshot_key])
        .await
        .unwrap();

    let commit_resp = f
        .primary_offload
        .commit_streaming_receive_pack(auth_stream_req(), offloaded.clone())
        .await;
    assert_eq!(commit_resp.status, StatusCode::OK);
    let commit_body = String::from_utf8_lossy(commit_resp.body.as_bytes().unwrap());
    assert!(commit_body.contains("unpack ok"));
    assert!(commit_body.contains("ok refs/heads/main"));

    assert_eq!(
        f.primary_meta
            .list_refs(&f.repo_did)
            .await
            .unwrap()
            .refs
            .get(&RefName::new("refs/heads/main").unwrap()),
        Some(&c4_oid)
    );
    let final_reader = f.primary_reader();
    assert_eq!(
        final_reader
            .read(&c4_blob_oid, 64 * 1024)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        c4_blob.as_slice()
    );
    assert!(f.primary_firehose.latest_seq().await.unwrap() >= seq_before + 2);

    // 7. Replaying stale c3 -> c4 offloaded result fails safely with CAS ng
    //    without deleting the already-committed live pack.
    let cas_resp = f
        .primary_offload
        .commit_streaming_receive_pack(auth_stream_req(), offloaded)
        .await;
    assert_eq!(cas_resp.status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(cas_resp.body.as_bytes().unwrap()).contains("ng refs/heads/main")
    );
    assert_eq!(
        final_reader
            .read(&c4_blob_oid, 64 * 1024)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        c4_blob.as_slice()
    );
    assert!(
        f.compute_meta
            .get_repo(&f.repo_did)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn stateless_compute_remote_sync_fetches_from_live_knot_and_persists_pack() {
    let f = StatelessComputeFixture::start().await;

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
        None,
    )
    .await;

    let http = reqwest::Client::new();
    let create_jwt = sign_jwt(
        origin_owner.as_str(),
        &origin_srv.knot_did,
        "org.tangled.repo.createRepo",
        "rs-create",
        &origin_owner_signer,
    );
    let create_resp = http
        .post(format!(
            "{}xrpc/org.tangled.repo.createRepo",
            origin_srv.base_url
        ))
        .bearer_auth(&create_jwt)
        .json(&json!({ "name": "upstream-repo", "private": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::OK);
    let origin_repo_did = create_resp.json::<Value>().await.unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned();

    let fmt = ObjectFormat::Sha1;
    let blob = b"upstream content synced via /_internal/compute/remote-sync\n";
    let blob_oid = try_compute_object_oid(fmt, ObjectKind::Blob, blob).unwrap();
    let tree = make_tree(&[("100644", "UPSTREAM.md", blob_oid)]);
    let tree_oid = try_compute_object_oid(fmt, ObjectKind::Tree, &tree).unwrap();
    let commit = make_commit(tree_oid, &[], 1_700_000_500, "upstream commit\n");
    let commit_oid = try_compute_object_oid(fmt, ObjectKind::Commit, &commit).unwrap();
    let (pack, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, blob.as_slice()),
            (ObjectKind::Tree, &tree),
            (ObjectKind::Commit, &commit),
        ],
    )
    .unwrap();
    push_commit_http(
        &http,
        &origin_srv.base_url,
        &PushRefSpec {
            repo_did: &origin_repo_did,
            owner_did: origin_owner.as_str(),
            owner_signer: &origin_owner_signer,
            old_oid: Oid::null_sha1(),
            new_oid: commit_oid,
            ref_name: "refs/heads/main",
            pack_bytes: &pack,
            jti: "rs-push-1",
        },
    )
    .await;

    // Invoke `HttpComputeOffload::run_remote_sync` against the empty stateless
    // compute server targeting the live origin Knot's Git Smart HTTP endpoint.
    let target_repo = RepoDid::new("did:plc:synctargetrepo").unwrap();
    let summary = f
        .offload
        .run_remote_sync(RemoteSyncRequest {
            repo_did: target_repo.clone(),
            source_url: format!("{}{origin_repo_did}", origin_srv.base_url),
            kind: RemoteSyncKind::Fork,
            object_format: Some(fmt),
            auth: RemoteSyncAuth::None,
            ref_prefixes: vec!["HEAD".to_owned(), "refs/heads/".to_owned()],
            limits: PackLimits::native_default(),
        })
        .await
        .unwrap();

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
    assert_eq!(prepared.commits.len(), 1);
    assert_eq!(prepared.commits[0].oid, commit_oid);
    assert_eq!(prepared.commits[0].summary, "upstream commit");

    let pack_key = prepared.pack_key.as_deref().expect("persisted pack key");
    let stored = f
        .shared_objects
        .get(pack_key)
        .await
        .unwrap()
        .expect("pack stored in shared ObjectStore");
    let unpacked = unpack_pack(&stored, fmt, PackLimits::native_default()).unwrap();
    assert_eq!(unpacked.len(), 3);
    assert!(
        unpacked
            .iter()
            .any(|o| o.oid == blob_oid && o.data.as_ref() == blob)
    );

    // Stateless compute server's own SQLite remained completely untouched.
    assert!(
        f.compute_meta
            .get_repo(&target_repo)
            .await
            .unwrap()
            .is_none()
    );
}
