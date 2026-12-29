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
//! 6. Real HTTP `HttpComputeOffload` client <-> `axum_server`
//!    `/_internal/compute/*` round-trip (heavy pack ingest, heavy reads, and
//!    LSM compaction preserving `refs/tngl/keep/*`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use http::{HeaderMap, StatusCode, header};
use prusik_adapter_native::compute_server::{
    HEADER_LIMITS, HEADER_OBJECT_FORMAT, HEADER_REPO_DID, HEADER_SNAPSHOT_KEY,
};
use prusik_adapter_native::{
    ComputeServerState, HttpComputeOffload, HttpLimits, NativeKnot, ObjectStoreAdapter, OsEntropy,
    ReqwestHttpClient, SqliteFirehoseHub, SqliteRegistryStore, SqliteRepoMetaStore, SystemClock,
    compute_router, router as native_router,
};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_core::compute::execute_compact;
use prusik_core::{CoreRequest, CoreResponse, KnotConfig, KnotService};
use prusik_git::{
    CompactionPolicy, PACK_MAGIC, PACK_VERSION, PackHasher, PackObjectReader, compress_entry,
    compute_object_oid, encode_copy_insert_delta, encode_entry_header, ingest_pack,
    pack_object_key, unpack_pack, write_flush, write_pack_from_objects, write_str,
};
use prusik_ports::{
    BoxFuture, CompactionRequest, ComputeOffload, FirehoseHub, GitMetaReader, HeavyIngestRequest,
    HeavyReadKind, HeavyReadRequest, HttpClient, HttpRequest, HttpResponse, ObjectStore,
    OffloadedReceivePackResult, PackMeta, PackState, PortError, PushCommitTx, PutOptions,
    RefUpdate, RegistryStore, RepoMetaStore,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, ObjectFormat, ObjectKind, Oid, PackLimits, RefName, RefTransition,
    RepoDid, RepoPath, ServiceDid, StorageQuota, WireError,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use url::Url;

// ---------------------------------------------------------------------------
// Hybrid HTTP client: serves registered DID docs in-memory while forwarding
// real loopback HTTP requests through ReqwestHttpClient (real TCP/Axum).
// ---------------------------------------------------------------------------

struct HybridHttpClient {
    did_docs: Mutex<HashMap<String, Vec<u8>>>,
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
            did_docs: Mutex::new(HashMap::new()),
            reqwest,
        }
    }

    fn register_did(&self, did: &str, signer: &K256Signer, pds_endpoint: Option<&str>) {
        let mut services = Vec::new();
        if let Some(ep) = pds_endpoint {
            services.push(json!({
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": ep,
            }));
        }
        let doc = serde_json::to_vec(&json!({
            "id": did,
            "alsoKnownAs": [format!("at://{did}")],
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signer.multikey()
            }],
            "service": services,
        }))
        .unwrap();
        self.did_docs.lock().unwrap().insert(did.to_owned(), doc);
    }
}

impl HttpClient for HybridHttpClient {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        let path = req.url.path().to_owned();
        let did_key = path.trim_start_matches('/').to_owned();
        if let Some(doc) = self.did_docs.lock().unwrap().get(&did_key).cloned() {
            return Box::pin(async move {
                Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(doc),
                })
            });
        }
        // `did:web:<host>/.well-known/did.json`
        if path == "/.well-known/did.json"
            && let Some(host) = req.url.host_str()
        {
            let web_did = format!("did:web:{host}");
            if let Some(doc) = self.did_docs.lock().unwrap().get(&web_did).cloned() {
                return Box::pin(async move {
                    Ok(HttpResponse {
                        status: StatusCode::OK,
                        headers: HeaderMap::new(),
                        body: Bytes::from(doc),
                    })
                });
            }
        }
        self.reqwest.execute(req)
    }
}

type TestKnotService = KnotService<
    ObjectStoreAdapter,
    SqliteRepoMetaStore,
    SqliteRegistryStore,
    SqliteFirehoseHub,
    HybridHttpClient,
    SystemClock,
    OsEntropy,
    K256Signer,
>;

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

fn to_axum_resp(resp: CoreResponse) -> Response {
    let mut builder = Response::builder().status(resp.status);
    if let Some(headers) = builder.headers_mut() {
        *headers = resp.headers;
    }
    builder
        .body(Body::from(resp.body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_test_http(State(svc): State<Arc<TestKnotService>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body_bytes = match axum::body::to_bytes(body, 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(err) => {
            return to_axum_resp(CoreResponse::wire_error(&WireError::request_too_large(
                err.to_string(),
            )));
        }
    };
    let core_req = CoreRequest {
        method: parts.method,
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().map(str::to_owned),
        headers: parts.headers,
        body: body_bytes,
    };
    to_axum_resp(svc.handle_http(core_req).await)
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

    let objects = Arc::new(ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap());
    let meta = Arc::new(SqliteRepoMetaStore::open(dir.path()).unwrap());
    let registry = Arc::new(SqliteRegistryStore::open(dir.path()).unwrap());
    let firehose = Arc::new(SqliteFirehoseHub::open(dir.path()).unwrap());
    let signer = Arc::new(signer);
    let compaction_policy = config.compaction_policy;
    let inline_threshold = config.inline_pack_threshold_bytes;

    let service = Arc::new(
        KnotService::new(
            config,
            Arc::clone(&objects),
            Arc::clone(&meta),
            Arc::clone(&registry),
            Arc::clone(&firehose),
            Arc::clone(&http),
            Arc::new(SystemClock),
            Arc::new(OsEntropy),
            Arc::clone(&signer),
        )
        .unwrap(),
    );
    let knot_did = service.knot_id().as_str().to_owned();

    let compute_state = Arc::new(ComputeServerState {
        objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
        meta: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
        registry: Arc::clone(&registry) as Arc<dyn RegistryStore>,
        http: Arc::clone(&http) as Arc<dyn HttpClient>,
        clock: Arc::new(SystemClock),
        entropy: Arc::new(OsEntropy),
        shared_secret: compute_secret,
        compaction_policy,
        inline_pack_threshold_bytes: inline_threshold,
        max_body_bytes: 64 * 1024 * 1024,
    });

    let app = Router::new()
        .fallback(handle_test_http)
        .with_state(Arc::clone(&service))
        .merge(compute_router(compute_state));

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

fn make_tree(entries: &[(&str, &str, Oid)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(mode, name, oid) in entries {
        out.extend_from_slice(mode.as_bytes());
        out.push(b' ');
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(oid.as_bytes());
    }
    out
}

fn make_commit(tree: Oid, parents: &[Oid], timestamp: i64, message: &str) -> Vec<u8> {
    let mut out = format!("tree {tree}\n");
    for parent in parents {
        let _ = writeln!(out, "parent {parent}");
    }
    let _ = writeln!(out, "author Alice <alice@example.com> {timestamp} +0000");
    let _ = writeln!(out, "committer Alice <alice@example.com> {timestamp} +0000");
    out.push('\n');
    out.push_str(message);
    out.into_bytes()
}

fn build_receive_pack_body(
    old_oid: Oid,
    new_oid: Oid,
    ref_name: &str,
    pack_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    write_str(
        &mut body,
        &format!("{old_oid} {new_oid} {ref_name}\0report-status ofs-delta\n"),
    )
    .unwrap();
    write_flush(&mut body);
    body.extend_from_slice(pack_bytes);
    body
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
    let main_blob_oid = compute_object_oid(fmt, ObjectKind::Blob, main_blob);
    let main_tree = make_tree(&[("100644", "README.md", main_blob_oid)]);
    let main_tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &main_tree);
    let main_commit = make_commit(main_tree_oid, &[], 1_700_000_000, "main commit\n");
    let main_commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &main_commit);

    let orphan_blob = b"orphan blob pruned by remote compute compaction\n";
    let orphan_blob_oid = compute_object_oid(fmt, ObjectKind::Blob, orphan_blob);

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
    let patch_blob_oid = compute_object_oid(fmt, ObjectKind::Blob, patch_blob);
    let patch_tree = make_tree(&[("100644", "PATCH.md", patch_blob_oid)]);
    let patch_tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &patch_tree);
    let patch_commit = make_commit(
        patch_tree_oid,
        &[main_commit_oid],
        1_700_000_100,
        "PR patch commit\n",
    );
    let patch_commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &patch_commit);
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

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn finalize_raw_pack(format: ObjectFormat, count: u32, entries: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(12 + entries.len() + format.hash_len());
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(entries);
    let mut hasher = PackHasher::new(format);
    hasher.update(&out);
    let checksum = hasher.finalize();
    out.extend_from_slice(checksum.as_bytes());
    Bytes::from(out)
}

fn build_thin_ref_delta_pack(
    format: ObjectFormat,
    ref_deltas: &[(Oid, &[u8])],
    base_objects: &[(ObjectKind, &[u8])],
) -> Bytes {
    let mut entries = Vec::new();
    for &(base_oid, delta) in ref_deltas {
        encode_entry_header(7, delta.len() as u64, &mut entries);
        entries.extend_from_slice(base_oid.as_bytes());
        entries.extend_from_slice(&zlib_compress(delta));
    }
    for &(kind, data) in base_objects {
        compress_entry(kind, data, &mut entries).unwrap();
    }
    let count = (ref_deltas.len() + base_objects.len()) as u32;
    finalize_raw_pack(format, count, &entries)
}

#[tokio::test]
async fn m3_e2e_stateless_compute_metadata_closure() {
    let secret = "stateless-compute-secret-xyz";

    // Shared object storage (mirrors shared Cloudflare R2 bucket).
    let shared_objects = Arc::new(ObjectStoreAdapter::in_memory());

    // Stateless compute node: brand-new, EMPTY SQLite metadata & registry
    // stores sharing ONLY `shared_objects`.
    let compute_meta = Arc::new(SqliteRepoMetaStore::in_memory());
    let compute_registry = Arc::new(SqliteRegistryStore::in_memory().unwrap());
    let compute_state = Arc::new(ComputeServerState {
        objects: Arc::clone(&shared_objects) as Arc<dyn ObjectStore>,
        meta: Arc::clone(&compute_meta) as Arc<dyn RepoMetaStore>,
        registry: Arc::clone(&compute_registry) as Arc<dyn RegistryStore>,
        http: Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
        clock: Arc::new(SystemClock),
        entropy: Arc::new(OsEntropy),
        shared_secret: Some(secret.to_owned()),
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
    let offload = Arc::new(HttpComputeOffload::new(compute_url, secret).unwrap());

    // Primary knot (authoritative RepoMetaStore + RegistryStore + FirehoseHub)
    // configured to offload heavy pushes & compaction to the stateless compute
    // node.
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
    cfg.compute_offload_threshold_bytes = 1024 * 1024; // start high so Pack 1 stays inline

    let primary_meta = Arc::new(SqliteRepoMetaStore::in_memory());
    let primary_registry = Arc::new(SqliteRegistryStore::in_memory().unwrap());
    let primary_firehose = Arc::new(SqliteFirehoseHub::in_memory().unwrap());

    let make_primary_service = |cfg: KnotConfig| {
        KnotService::new(
            cfg,
            Arc::clone(&shared_objects),
            Arc::clone(&primary_meta),
            Arc::clone(&primary_registry),
            Arc::clone(&primary_firehose),
            Arc::clone(&http_client),
            Arc::new(SystemClock),
            Arc::new(OsEntropy),
            Arc::clone(&knot_signer),
        )
        .unwrap()
    };

    let primary_inline = make_primary_service(cfg.clone());

    // Create repository on Primary ONLY (compute SQLite knows nothing about
    // it).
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
    let repo_did_str = serde_json::from_slice::<Value>(&create_resp.body).unwrap()["did"]
        .as_str()
        .unwrap()
        .to_owned();
    let repo_did = RepoDid::new(&repo_did_str).unwrap();

    // Confirm compute server's own SQLite is completely empty.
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
    .unwrap();

    // -----------------------------------------------------------------------
    // Push 1 (inline hot pack in Primary SQLite, NOT in shared ObjectStore!)
    // -----------------------------------------------------------------------
    let inline_base_blob = b"inline pack base content line 1\ninline line 2\n";
    let inline_base_oid = compute_object_oid(fmt, ObjectKind::Blob, inline_base_blob);
    let t1 = make_tree(&[("100644", "README.md", inline_base_oid)]);
    let t1_oid = compute_object_oid(fmt, ObjectKind::Tree, &t1);
    let c1 = make_commit(t1_oid, &[], 1_700_000_000, "initial inline commit\n");
    let c1_oid = compute_object_oid(fmt, ObjectKind::Commit, &c1);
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
    assert!(String::from_utf8_lossy(&push1.body).contains("ok refs/heads/main"));
    let p1_list = primary_meta.list_packs(&repo_did).await.unwrap();
    assert_eq!(p1_list.len(), 1);
    assert!(
        p1_list[0].inline_bytes.is_some(),
        "pack 1 must live inline in primary SQLite"
    );

    // -----------------------------------------------------------------------
    // Push 2 (remote pack stored in shared ObjectStore, incl. orphan blob)
    // -----------------------------------------------------------------------
    let r2_base_blob = b"remote R2 base blob content line A\nline B\n";
    let r2_base_oid = compute_object_oid(fmt, ObjectKind::Blob, r2_base_blob);
    let orphan_blob = b"unreachable orphan blob that stateless compaction must prune\n";
    let orphan_oid = compute_object_oid(fmt, ObjectKind::Blob, orphan_blob);
    let t2 = make_tree(&[
        ("100644", "README.md", inline_base_oid),
        ("100644", "DATA.txt", r2_base_oid),
    ]);
    let t2_oid = compute_object_oid(fmt, ObjectKind::Tree, &t2);
    let c2 = make_commit(t2_oid, &[c1_oid], 1_700_000_100, "second remote commit\n");
    let c2_oid = compute_object_oid(fmt, ObjectKind::Commit, &c2);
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

    // Force remote storage + compute offload for all subsequent pushes!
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
    assert!(String::from_utf8_lossy(&push2.body).contains("ok refs/heads/main"));

    // -----------------------------------------------------------------------
    // (a) Push 3: Genuine incremental THIN-PACK with REF_DELTAs against BOTH
    //     the inline pack (Pack 1) and the remote R2 pack (Pack 2), plus
    //     cross-pack parent commit connectivity!
    // -----------------------------------------------------------------------
    let inline_suffix = b"appended via REF_DELTA from inline pack!\n";
    let mut derived_inline_blob = inline_base_blob.to_vec();
    derived_inline_blob.extend_from_slice(inline_suffix);
    let derived_inline_oid = compute_object_oid(fmt, ObjectKind::Blob, &derived_inline_blob);
    let inline_delta = encode_copy_insert_delta(
        inline_base_blob.len(),
        0,
        inline_base_blob.len(),
        inline_suffix,
    );

    let r2_suffix = b"appended via REF_DELTA from R2 pack!\n";
    let mut derived_r2_blob = r2_base_blob.to_vec();
    derived_r2_blob.extend_from_slice(r2_suffix);
    let derived_r2_oid = compute_object_oid(fmt, ObjectKind::Blob, &derived_r2_blob);
    let r2_delta = encode_copy_insert_delta(r2_base_blob.len(), 0, r2_base_blob.len(), r2_suffix);

    let t3 = make_tree(&[
        ("100644", "README.md", derived_inline_oid),
        ("100644", "DATA.txt", derived_r2_oid),
    ]);
    let t3_oid = compute_object_oid(fmt, ObjectKind::Tree, &t3);
    let c3 = make_commit(
        t3_oid,
        &[c2_oid],
        1_700_000_200,
        "thin-pack delta commit over inline + R2 bases\n",
    );
    let c3_oid = compute_object_oid(fmt, ObjectKind::Commit, &c3);

    let thin_pack3 = build_thin_ref_delta_pack(
        fmt,
        &[
            (inline_base_oid, inline_delta.as_slice()),
            (r2_base_oid, r2_delta.as_slice()),
        ],
        &[(ObjectKind::Tree, &t3), (ObjectKind::Commit, &c3)],
    );

    let push3 = primary_offload
        .handle_http(
            CoreRequest::post(
                format!("/{repo_did_str}/git-receive-pack"),
                build_receive_pack_body(c2_oid, c3_oid, "refs/heads/main", &thin_pack3),
            )
            .with_header(header::AUTHORIZATION, &format!("Bearer {push_jwt}")),
        )
        .await;
    assert_eq!(push3.status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&push3.body).contains("ok refs/heads/main"),
        "stateless thin-pack ingest failed: {}",
        String::from_utf8_lossy(&push3.body)
    );
    // Staging pack was cleaned up after offloaded ingest.
    assert!(
        shared_objects
            .list("staging/packs/", None, 100)
            .await
            .unwrap()
            .objects
            .is_empty()
    );
    assert!(compute_meta.get_repo(&repo_did).await.unwrap().is_none());

    // Primary reads back both thin-pack-reconstructed blobs cleanly!
    let primary_reader = PackObjectReader::new(
        repo_did.clone(),
        fmt,
        Arc::clone(&primary_meta) as Arc<dyn GitMetaReader>,
        Arc::clone(&shared_objects) as Arc<dyn ObjectStore>,
        PackLimits::native_default(),
    );
    assert_eq!(
        primary_reader
            .read(&derived_inline_oid, 64 * 1024)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        derived_inline_blob.as_slice()
    );
    assert_eq!(
        primary_reader
            .read(&derived_r2_oid, 64 * 1024)
            .await
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        derived_r2_blob.as_slice()
    );

    // -----------------------------------------------------------------------
    // (b) Stateless compaction preserving `refs/tngl/keep/*`, writing L1 to
    //     shared ObjectStore, returning `swap_tx`, and committing on Primary
    //     while compute SQLite remains untouched!
    // -----------------------------------------------------------------------
    let keep_blob = b"PR patch blob pinned solely by refs/tngl/keep/pr-77\n";
    let keep_blob_oid = compute_object_oid(fmt, ObjectKind::Blob, keep_blob);
    let keep_tree = make_tree(&[("100644", "PATCH.txt", keep_blob_oid)]);
    let keep_tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &keep_tree);
    let keep_commit = make_commit(keep_tree_oid, &[c3_oid], 1_700_000_250, "keep ref commit\n");
    let keep_commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &keep_commit);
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
        Some(&primary_reader),
        &[keep_commit_oid],
    )
    .await
    .unwrap();
    primary_meta
        .commit_push(
            &repo_did,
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

    let comp_summary = primary_offload.run_compaction(&repo_did).await.unwrap();
    let l1_id = comp_summary
        .new_pack_id
        .clone()
        .expect("compaction produced L1 pack");
    assert_eq!(comp_summary.packs_merged, 4);
    assert_eq!(comp_summary.packs_retired, 4);
    assert!(comp_summary.objects_pruned >= 1);
    assert!(comp_summary.swap_tx.is_none());

    // Compute server SQLite must STILL have zero repos!
    assert!(compute_meta.get_repo(&repo_did).await.unwrap().is_none());

    // L1 pack must exist in shared ObjectStore and be active in Primary SQLite!
    assert!(
        shared_objects
            .head(&pack_object_key(&repo_did, &l1_id))
            .await
            .unwrap()
            .is_some()
    );
    let post_packs = primary_meta.list_packs(&repo_did).await.unwrap();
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

    // Verify `keep_blob` survived compaction while `orphan_oid` was pruned!
    let post_reader = PackObjectReader::new(
        repo_did.clone(),
        fmt,
        Arc::clone(&primary_meta) as Arc<dyn GitMetaReader>,
        Arc::clone(&shared_objects) as Arc<dyn ObjectStore>,
        PackLimits::native_default(),
    );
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
            .read(&orphan_oid, 64 * 1024)
            .await
            .unwrap()
            .is_none()
    );

    // -----------------------------------------------------------------------
    // (c) Stateless heavy reads (`Archive`, `Blame`, `Diff`, `UploadPack`)
    //     against empty-SQLite compute server via `git_snapshot` &
    // `snapshot_key`
    // -----------------------------------------------------------------------
    let post_snap = primary_meta.export_git_snapshot(&repo_did).await.unwrap();

    // Archive (inline git_snapshot)
    let archive_stream = offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: repo_did.clone(),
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
    let blame_stream = offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: repo_did.clone(),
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

    // Diff (via `snapshot_key` in shared ObjectStore!)
    let read_snap_key = format!("staging/snapshots/{repo_did}/read-test.json");
    shared_objects
        .put(
            &read_snap_key,
            Bytes::from(serde_json::to_vec(&post_snap).unwrap()),
            PutOptions::default(),
        )
        .await
        .unwrap();
    let diff_stream = offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: repo_did.clone(),
            object_format: fmt,
            kind: HeavyReadKind::Diff {
                base: Some(c1_oid),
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
    shared_objects.delete_batch(&[read_snap_key]).await.unwrap();

    // UploadPack (inline git_snapshot)
    let upload_stream = offload
        .run_heavy_read(HeavyReadRequest {
            repo_did: repo_did.clone(),
            object_format: fmt,
            kind: HeavyReadKind::UploadPack {
                wants: vec![c3_oid],
                haves: vec![c1_oid],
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

    // -----------------------------------------------------------------------
    // (d) End-to-end streaming `prepare_streaming_receive_pack` ->
    //     `POST /_internal/compute/receive-pack` (gzip + thin-pack against
    //     historical compacted L1 pack) -> `commit_streaming_receive_pack`!
    // -----------------------------------------------------------------------
    // d1. Unauthorized prepare rejects immediately without staging snapshot.
    let unauth_prep = primary_offload
        .prepare_streaming_receive_pack(CoreRequest::post(
            format!("/{repo_did_str}/git-receive-pack"),
            Vec::new(),
        ))
        .await
        .unwrap_err();
    assert_eq!(unauth_prep.status, StatusCode::UNAUTHORIZED);
    assert!(
        shared_objects
            .list("staging/snapshots/", None, 100)
            .await
            .unwrap()
            .objects
            .is_empty()
    );

    // d2. Authorized prepare stages consistent snapshot in shared ObjectStore.
    let auth_stream_req = || {
        CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), Vec::new())
            .with_header(header::AUTHORIZATION, &format!("Bearer {push_jwt}"))
    };
    let plan = primary_offload
        .prepare_streaming_receive_pack(auth_stream_req())
        .await
        .unwrap();
    assert_eq!(plan.repo_did, repo_did);
    assert_eq!(plan.object_format, fmt);
    assert!(
        shared_objects
            .head(&plan.snapshot_key)
            .await
            .unwrap()
            .is_some()
    );

    // d3. Build gzip-compressed streaming receive-pack body with push-options
    //     and a REF_DELTA thin-pack against `derived_r2_blob` in compacted L1!
    let stream_suffix = b"streamed over gzip /_internal/compute/receive-pack!\n";
    let mut c4_blob = derived_r2_blob.clone();
    c4_blob.extend_from_slice(stream_suffix);
    let c4_blob_oid = compute_object_oid(fmt, ObjectKind::Blob, &c4_blob);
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
    let t4_oid = compute_object_oid(fmt, ObjectKind::Tree, &t4);
    let c4 = make_commit(t4_oid, &[c3_oid], 1_700_000_300, "streamed gzip commit\n");
    let c4_oid = compute_object_oid(fmt, ObjectKind::Commit, &c4);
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

    // d4. Corrupt pack to `/_internal/compute/receive-pack` returns HTTP 200
    //     JSON with `unpack_error: Some(...)` (NOT 500!).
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
            "http://{compute_addr}/_internal/compute/receive-pack"
        ))
        .bearer_auth(secret)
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

    // d4b. Bounded gzip rejection on `POST /_internal/compute/receive-pack`:
    //      gzip payload expanding beyond `limits.max_pack_bytes + 64 KiB`
    //      returns HTTP 413 PayloadTooLarge with zero local SQLite mutation!
    let tight_limits = PackLimits {
        max_pack_bytes: 1024,
        ..PackLimits::native_default()
    };
    let mut gz_over = GzEncoder::new(Vec::new(), Compression::fast());
    gz_over.write_all(&vec![0u8; 128 * 1024]).unwrap();
    let gz_over_bytes = gz_over.finish().unwrap();
    let over_resp = raw_http
        .post(format!(
            "http://{compute_addr}/_internal/compute/receive-pack"
        ))
        .bearer_auth(secret)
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
    assert!(compute_meta.get_repo(&repo_did).await.unwrap().is_none());

    // d5. Valid gzip thin-pack request to `/_internal/compute/receive-pack`.
    let seq_before = primary_firehose.latest_seq().await.unwrap();
    let ok_resp = raw_http
        .post(format!(
            "http://{compute_addr}/_internal/compute/receive-pack"
        ))
        .bearer_auth(secret)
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

    // Best-effort cleanup of snapshot key (just like Worker's `finally` block).
    shared_objects
        .delete_batch(&[plan.snapshot_key])
        .await
        .unwrap();

    // d6. Authoritative commit on Primary updates refs, stores pack, and emits
    //     ATProto `#commit` + `pushEvent` on Primary Firehose!
    let commit_resp = primary_offload
        .commit_streaming_receive_pack(auth_stream_req(), offloaded.clone())
        .await;
    assert_eq!(commit_resp.status, StatusCode::OK);
    let commit_body = String::from_utf8_lossy(&commit_resp.body);
    assert!(commit_body.contains("unpack ok"));
    assert!(commit_body.contains("ok refs/heads/main"));

    assert_eq!(
        primary_meta
            .list_refs(&repo_did)
            .await
            .unwrap()
            .refs
            .get(&RefName::new("refs/heads/main").unwrap()),
        Some(&c4_oid)
    );
    let final_reader = PackObjectReader::new(
        repo_did.clone(),
        fmt,
        Arc::clone(&primary_meta) as Arc<dyn GitMetaReader>,
        Arc::clone(&shared_objects) as Arc<dyn ObjectStore>,
        PackLimits::native_default(),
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
    let seq_after = primary_firehose.latest_seq().await.unwrap();
    assert!(
        seq_after >= seq_before + 2,
        "expected ATProto #commit and pushEvent frames on firehose"
    );

    // d7. Replaying stale c3 -> c4 offloaded result fails safely with CAS ng
    //     and MUST NOT delete the already-committed live pack!
    let cas_resp = primary_offload
        .commit_streaming_receive_pack(auth_stream_req(), offloaded)
        .await;
    assert_eq!(cas_resp.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&cas_resp.body).contains("ng refs/heads/main"));
    assert_eq!(
        primary_meta
            .list_refs(&repo_did)
            .await
            .unwrap()
            .refs
            .get(&RefName::new("refs/heads/main").unwrap()),
        Some(&c4_oid)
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

    // d8. Stateless compute server's own SQLite was NEVER populated or mutated!
    assert!(compute_meta.get_repo(&repo_did).await.unwrap().is_none());

    compute_task.abort();
}
