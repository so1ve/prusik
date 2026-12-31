use std::time::UNIX_EPOCH;

use bytes::Bytes;
use prusik_atproto::repo::identity_frame;
use prusik_ports::{
    Clock, CommitHead, HostedRepo, OutboxEntry, PushCommitTx, PutOptions, RecordCommitTx,
    RefUpdate, SignedAtCommit,
};
use prusik_protocol::lfs::{
    DEFAULT_PRESIGN_EXPIRES_SECS, LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS,
};
use prusik_testutil::ManualClock;
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RecordCid, RefName,
    RefTransition, RepoDid, RepoName, RepoRkey, Sha256Digest, Tid, UnixSeconds, Visibility,
};
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::MaintenanceSweepSummary;

fn open_disk_knot(
    dir: &Path,
    clock: Option<Arc<dyn Clock>>,
    max_open_repos: Option<usize>,
) -> NativeKnot {
    let mut config = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    let objects = ObjectStoreAdapter::local_fs(dir.join("objects")).unwrap();
    let mut meta = match max_open_repos {
        Some(limit) => SqliteRepoTransport::open_with_max_repos(dir, limit).unwrap(),
        None => SqliteRepoTransport::open(dir).unwrap(),
    };
    if let Some(clock) = clock {
        meta = meta.into_inner().with_clock(clock);
    }
    NativeKnot::from_parts(
        config,
        objects,
        meta,
        SqliteRegistryTransport::open(dir).unwrap(),
        SqliteFirehoseHub::open(dir).unwrap(),
        Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
        K256Signer::from_slice(&[9u8; 32]).unwrap(),
    )
    .unwrap()
}

async fn register_test_repo(
    knot: &NativeKnot,
    did: &str,
    rkey: &str,
    visibility: Visibility,
    created_at_secs: i64,
) -> HostedRepo {
    let repo = HostedRepo {
        did: RepoDid::new(did).unwrap(),
        owner: AccountDid::new("did:plc:owner").unwrap(),
        rkey: RepoRkey::new(rkey).unwrap(),
        name: RepoName::new(rkey).unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: UnixSeconds::new(created_at_secs),
    };
    knot.service
        .registry
        .register_repo(repo.clone())
        .await
        .unwrap();
    knot.service.meta.create_repo(repo.clone()).await.unwrap();
    repo
}

fn object_range_response(
    status: StatusCode,
    content_type: &'static str,
    key: &str,
    offset: Option<u64>,
    length: Option<u64>,
) -> CoreResponse {
    CoreResponse {
        status,
        headers: http::HeaderMap::new(),
        body: CoreBody::ObjectRange {
            key: key.to_owned(),
            offset,
            length,
        },
    }
    .with_static_header(header::CONTENT_TYPE, content_type)
}

#[tokio::test]
async fn axum_router_handles_http_xrpc_cors_and_body_limits() {
    let knot = test_knot();
    let app = router(Arc::clone(&knot));

    let home = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(home.status(), StatusCode::OK);
    assert_eq!(
        home.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        home.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "*"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/did.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "*"
    );
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let did_doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(did_doc["id"], "did:web:knot.example.test");

    let preflight = app
        .clone()
        .oneshot(
            Request::builder()
                .method(http::Method::OPTIONS)
                .uri("/xrpc/com.atproto.sync.subscribeRepos")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);

    let bad_cursor = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/xrpc/com.atproto.sync.subscribeRepos?cursor=-5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cursor.status(), StatusCode::BAD_REQUEST);
    let err_body = axum::body::to_bytes(bad_cursor.into_body(), 16 * 1024)
        .await
        .unwrap();
    let err_json: serde_json::Value = serde_json::from_slice(&err_body).unwrap();
    assert_eq!(err_json["error"], "InvalidRequest");

    // Transport read error on request body returns 400 InvalidRequest, not 413.
    let failing_body = Body::from_stream(futures::stream::once(async {
        Err::<Bytes, _>(std::io::Error::other("connection reset"))
    }));
    let io_err_resp = app
        .oneshot(
            Request::builder()
                .method(http::Method::POST)
                .uri("/xrpc/org.tangled.repo.createRepo")
                .body(failing_body)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(io_err_resp.status(), StatusCode::BAD_REQUEST);
    let io_err_bytes = axum::body::to_bytes(io_err_resp.into_body(), 16 * 1024)
        .await
        .unwrap();
    let io_err_json: serde_json::Value = serde_json::from_slice(&io_err_bytes).unwrap();
    assert_eq!(io_err_json["error"], "InvalidRequest");

    // Tight body limit rejects oversized request with 413 RequestTooLarge.
    let mut config = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    let tight = Arc::new(
        NativeKnot::in_memory(config, K256Signer::from_slice(&[8u8; 32]).unwrap())
            .unwrap()
            .with_max_body_bytes(8),
    );
    let too_big = router(tight)
        .oneshot(
            Request::builder()
                .method(http::Method::POST)
                .uri("/xrpc/org.tangled.repo.createRepo")
                .body(Body::from("0123456789abcdef"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn flush_all_outboxes_delivers_pending_public_frames_only() {
    let knot = test_knot();
    let pub_repo = register_test_repo(
        &knot,
        "did:plc:puboutbox",
        "pubrepo",
        Visibility::Public,
        100,
    )
    .await;
    let priv_repo = register_test_repo(
        &knot,
        "did:plc:privoutbox",
        "privrepo",
        Visibility::Private,
        100,
    )
    .await;

    for repo in [&pub_repo, &priv_repo] {
        let rev = Tid::from_parts(1_700_000_000_000_100, 1).unwrap();
        let dummy_cid = RecordCid::from_dag_cbor(b"commit");
        let frame = identity_frame(0, repo.did.as_str(), "2026-01-01T00:00:00Z").unwrap();
        knot.service
            .meta
            .commit_records(
                &repo.did,
                RecordCommitTx {
                    writes: vec![],
                    at_commit: SignedAtCommit {
                        head: CommitHead {
                            cid: dummy_cid,
                            rev,
                            data_cid: dummy_cid,
                        },
                        commit_bytes: Bytes::from_static(b"commit"),
                    },
                    outbox: Some(OutboxEntry {
                        repo_did: repo.did.clone(),
                        rev,
                        visibility: repo.visibility,
                        frame: Bytes::from(frame),
                        delivered: false,
                        attempts: 0,
                        next_retry_at_secs: UnixSeconds::new(0),
                    }),
                },
            )
            .await
            .unwrap();
    }

    assert_eq!(knot.flush_all_outboxes().await, 1);
    assert_eq!(knot.firehose_replay().latest_seq().await.unwrap(), 1);
    assert!(
        knot.service
            .meta
            .list_pending_outbox(
                &pub_repo.did,
                UnixSeconds::new(knot.service.clock.now_unix_seconds()),
                10,
            )
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(knot.flush_all_outboxes().await, 0);
}

#[tokio::test]
async fn core_response_to_axum_streams_full_and_ranged_object_bodies() {
    let objects = ObjectStoreAdapter::in_memory();
    objects
        .put(
            "blobs/did:plc:r1/testblob",
            Bytes::from_static(b"0123456789abcdef"),
            PutOptions::default(),
        )
        .await
        .unwrap();

    let full_resp = object_range_response(
        StatusCode::OK,
        "application/octet-stream",
        "blobs/did:plc:r1/testblob",
        None,
        None,
    );
    let axum_full = core_response_to_axum(full_resp, &objects, false, &Method::GET).await;
    assert_eq!(axum_full.status(), StatusCode::OK);
    let full_bytes = axum::body::to_bytes(axum_full.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(full_bytes.as_ref(), b"0123456789abcdef");

    let range_resp = object_range_response(
        StatusCode::PARTIAL_CONTENT,
        "application/octet-stream",
        "blobs/did:plc:r1/testblob",
        Some(4),
        Some(6),
    );
    let axum_range = core_response_to_axum(range_resp, &objects, false, &Method::GET).await;
    assert_eq!(axum_range.status(), StatusCode::PARTIAL_CONTENT);
    let range_bytes = axum::body::to_bytes(axum_range.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(range_bytes.as_ref(), b"456789");

    // HEAD on ObjectRange preserves Content-Length + headers with empty body
    // without streaming bytes from object storage.
    let mut head_obj_resp = object_range_response(
        StatusCode::OK,
        "image/png",
        "blobs/did:plc:r1/not-even-fetched",
        None,
        None,
    )
    .with_header(header::ETAG, "\"abcd\"")
    .with_static_header(header::CACHE_CONTROL, "no-cache");
    head_obj_resp
        .headers
        .insert(header::CONTENT_LENGTH, http::HeaderValue::from(16u64));
    let axum_head = core_response_to_axum(head_obj_resp, &objects, false, &Method::HEAD).await;
    assert_eq!(axum_head.status(), StatusCode::OK);
    assert_eq!(
        axum_head
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("16")
    );
    assert_eq!(
        axum_head
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some("\"abcd\"")
    );
    assert_eq!(
        axum_head
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert!(
        axum::body::to_bytes(axum_head.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );

    let missing_resp = object_range_response(
        StatusCode::OK,
        "application/octet-stream",
        "blobs/did:plc:r1/missing",
        None,
        None,
    );
    let axum_missing = core_response_to_axum(missing_resp, &objects, true, &Method::GET).await;
    assert_eq!(axum_missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        axum_missing
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test]
async fn pre_route_body_cap_limits_xrpc_to_4mib_but_allows_large_git_lfs_and_blob_routes() {
    let knot = test_knot();
    let app = router(Arc::clone(&knot));
    let over_xrpc_cap = vec![b'a'; DEFAULT_XRPC_MAX_BODY_BYTES + 1];

    for uri in [
        "/xrpc/org.tangled.repo.createRepo",
        "/did:plc:abc/info/lfs/objects/batch",
        "/did:plc:abc/info/lfs/objects/verify",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .body(Body::from(over_xrpc_cap.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "uri={uri}");
    }

    for (method, uri) in [
        (Method::POST, "/did:plc:abc/git-receive-pack"),
        (Method::POST, "/did%3Aplc%3Aabc/git-receive-pack"),
        (Method::POST, "/owner/repo/git-upload-pack"),
        (
            Method::PUT,
            "/did:plc:abc/info/lfs/objects/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        (Method::POST, "/xrpc/com.atproto.repo.uploadBlob"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::from(over_xrpc_cap.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "large-body route {uri} must not be rejected by 4 MiB XRPC cap"
        );
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected auth challenge from inner router for {uri}"
        );
    }
}

#[tokio::test]
async fn inbound_request_guard_enforces_concurrency_limit_timeout_and_exempts_health() {
    for mode in [GuardMode::PublicKnot, GuardMode::InternalCompute] {
        let guard = InboundRequestGuard::new(1, Duration::from_millis(80), mode);

        let gate = Arc::new(tokio::sync::Notify::new());
        let gate_for_route = Arc::clone(&gate);
        let app = Router::new()
            .route(
                "/slow",
                get(move || {
                    let notify = Arc::clone(&gate_for_route);
                    async move {
                        notify.notified().await;
                        StatusCode::OK
                    }
                }),
            )
            .route("/xrpc/_health", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(guard, inbound_request_guard));

        let first_app = app.clone();
        let first_task = tokio::spawn(async move {
            first_app
                .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Liveness probes MUST NOT 503 even when all concurrency slots are
        // saturated.
        for method in [Method::GET, Method::HEAD] {
            let health_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri("/xrpc/_health")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(health_resp.status(), StatusCode::OK);
        }

        let second_resp = app
            .clone()
            .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(second_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            second_resp
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let err_bytes = axum::body::to_bytes(second_resp.into_body(), 4096)
            .await
            .unwrap();
        let err_json: serde_json::Value = serde_json::from_slice(&err_bytes).unwrap();
        assert_eq!(err_json["error"], "Overloaded");

        let first_resp = first_task.await.unwrap();
        assert_eq!(first_resp.status(), StatusCode::GATEWAY_TIMEOUT);
        let timeout_bytes = axum::body::to_bytes(first_resp.into_body(), 4096)
            .await
            .unwrap();
        let timeout_json: serde_json::Value = serde_json::from_slice(&timeout_bytes).unwrap();
        assert_eq!(timeout_json["error"], "UpstreamUnavailable");
    }
}

#[tokio::test]
async fn disk_sweepers_skip_idle_untouched_repos_after_initial_scan() {
    let dir = tempfile::tempdir().unwrap();
    let knot = open_disk_knot(dir.path(), None, None);

    for i in 1..=3 {
        register_test_repo(
            &knot,
            &format!("did:plc:idlerepo{i}"),
            &format!("repo{i}"),
            Visibility::Public,
            100,
        )
        .await;
    }

    // Re-open fresh against disk so connection pool starts at 0 open FDs.
    let knot2 = open_disk_knot(dir.path(), None, Some(2));
    assert_eq!(knot2.maintenance_meta.open_connection_count(), 0);

    // First sweep scans existing repos once while respecting max_open_repos=2.
    assert_eq!(knot2.flush_all_outboxes().await, 0);
    assert_eq!(
        knot2.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );
    assert!(knot2.maintenance_meta.open_connection_count() <= 2);

    // Second sweep opens zero repos because no repo was mutated or pending.
    let opened_before = knot2.maintenance_meta.open_connection_count();
    assert_eq!(knot2.flush_all_outboxes().await, 0);
    assert_eq!(
        knot2.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );
    assert_eq!(
        knot2.maintenance_meta.open_connection_count(),
        opened_before
    );
}

#[tokio::test]
async fn delayed_unverified_lfs_upload_reschedules_exact_next_due_at_and_deletes_after_grace() {
    let t0: i64 = 1_700_000_000;
    let clock = Arc::new(ManualClock::new((t0 as u64) * 1_000_000));
    let dir = tempfile::tempdir().unwrap();
    let objects_dir = dir.path().join("objects");
    let knot = open_disk_knot(dir.path(), Some(Arc::clone(&clock) as Arc<dyn Clock>), None);
    let repo = register_test_repo(
        &knot,
        "did:plc:lfsdelayedupload01",
        "lfs-delayed",
        Visibility::Public,
        t0,
    )
    .await;

    assert_eq!(
        knot.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );

    let near_end_digest = Sha256Digest::hash(b"uploaded-near-end-of-presign-window");
    let delayed_digest = Sha256Digest::hash(b"uploaded-later-after-earlier-batch");
    assert!(
        knot.service
            .meta
            .lookup_lfs_objects(&repo.did, &[near_end_digest])
            .await
            .unwrap()
            .is_empty()
    );
    let first_due =
        UnixSeconds::new(t0 + LFS_UNVERIFIED_GRACE_SECS + DEFAULT_PRESIGN_EXPIRES_SECS as i64);
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (Some(first_due), None)
    );

    let near_end_key = format!("lfs/{}/{}", repo.did.as_str(), near_end_digest.to_hex());
    knot.service
        .objects
        .put(
            &near_end_key,
            Bytes::from_static(b"uploaded-near-end-of-presign-window"),
            PutOptions::default(),
        )
        .await
        .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(objects_dir.join(&near_end_key))
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs((t0 + 800) as u64))
        .unwrap();

    clock.advance_secs(600);
    assert!(
        knot.service
            .meta
            .lookup_lfs_objects(&repo.did, &[delayed_digest])
            .await
            .unwrap()
            .is_empty()
    );
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (Some(first_due), None)
    );
    let delayed_key = format!("lfs/{}/{}", repo.did.as_str(), delayed_digest.to_hex());
    knot.service
        .objects
        .put(
            &delayed_key,
            Bytes::from_static(b"uploaded-later-after-earlier-batch"),
            PutOptions::default(),
        )
        .await
        .unwrap();
    let delayed_mtime = t0 + 1_200;
    std::fs::OpenOptions::new()
        .write(true)
        .open(objects_dir.join(&delayed_key))
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(delayed_mtime as u64))
        .unwrap();

    clock.advance_secs((first_due.get() - (t0 + 600)) as u64);
    assert_eq!(knot.sweep_maintenance().await.lfs_unverified_deleted, 1);
    assert!(
        knot.service
            .objects
            .head(&near_end_key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        knot.service
            .objects
            .head(&delayed_key)
            .await
            .unwrap()
            .is_some()
    );
    let expected_next_due = UnixSeconds::new(delayed_mtime + LFS_UNVERIFIED_GRACE_SECS);
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (Some(expected_next_due), None)
    );

    clock.advance_secs((expected_next_due.get() - first_due.get() - 1) as u64);
    assert_eq!(
        knot.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );
    assert!(
        knot.service
            .objects
            .head(&delayed_key)
            .await
            .unwrap()
            .is_some()
    );
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (Some(expected_next_due), None)
    );

    clock.advance_secs(1);
    assert_eq!(knot.sweep_maintenance().await.lfs_unverified_deleted, 1);
    assert!(
        knot.service
            .objects
            .head(&delayed_key)
            .await
            .unwrap()
            .is_none()
    );
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (None, None)
    );
}

#[tokio::test]
async fn ref_delete_after_lfs_record_preserves_24h_unreferenced_gc_sweep() {
    let t0: i64 = 1_700_000_000;
    let clock = Arc::new(ManualClock::new((t0 as u64) * 1_000_000));
    let dir = tempfile::tempdir().unwrap();
    let knot = open_disk_knot(dir.path(), Some(Arc::clone(&clock) as Arc<dyn Clock>), None);
    let repo = register_test_repo(
        &knot,
        "did:plc:lfsrefdeleterepo01",
        "lfs-refdelete",
        Visibility::Public,
        t0,
    )
    .await;

    let ref_feature = RefName::new("refs/heads/feature").unwrap();
    let ref_other = RefName::new("refs/heads/other").unwrap();
    let dummy_oid = Oid::from_hex(&"a".repeat(40)).unwrap();
    knot.service
        .meta
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![
                    RefUpdate {
                        name: ref_feature.clone(),
                        transition: RefTransition::Create { new: dummy_oid },
                    },
                    RefUpdate {
                        name: ref_other.clone(),
                        transition: RefTransition::Create { new: dummy_oid },
                    },
                ],
                new_default_branch: None,
                pack: None,
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
        )
        .await
        .unwrap();

    assert_eq!(
        knot.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );

    let payload = b"verified-lfs-object-before-ref-delete";
    let orphan_digest = Sha256Digest::hash(payload);
    let orphan_key = format!("lfs/{}/{}", repo.did.as_str(), orphan_digest.to_hex());
    knot.service
        .objects
        .put(
            &orphan_key,
            Bytes::from_static(payload),
            PutOptions::default(),
        )
        .await
        .unwrap();
    knot.service
        .meta
        .record_lfs_object(&repo.did, orphan_digest, payload.len() as u64)
        .await
        .unwrap();
    let expected_due = UnixSeconds::new(t0 + LFS_GC_GRACE_SECS);
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (None, Some(expected_due))
    );

    clock.advance_secs(20);
    knot.service
        .meta
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: ref_feature,
                    transition: RefTransition::Delete { old: dummy_oid },
                }],
                new_default_branch: None,
                pack: None,
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
        )
        .await
        .unwrap();
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (None, Some(UnixSeconds::new(t0 + 20)))
    );

    clock.advance_secs(40);
    assert_eq!(
        knot.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );
    assert!(
        knot.service
            .objects
            .head(&orphan_key)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        knot.service
            .meta
            .list_lfs_objects(&repo.did)
            .await
            .unwrap()
            .len(),
        1
    );
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (None, Some(expected_due))
    );

    clock.advance_secs(60);
    knot.service
        .meta
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: ref_other,
                    transition: RefTransition::Delete { old: dummy_oid },
                }],
                new_default_branch: None,
                pack: None,
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
        )
        .await
        .unwrap();
    knot.service
        .meta
        .schedule_compaction(&repo.did, 0)
        .await
        .unwrap();
    assert_eq!(
        knot.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );
    assert!(
        knot.service
            .objects
            .head(&orphan_key)
            .await
            .unwrap()
            .is_some()
    );
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (None, Some(expected_due))
    );

    clock.advance_secs((expected_due.get() - (t0 + 120) - 1) as u64);
    assert_eq!(
        knot.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );
    assert!(
        knot.service
            .objects
            .head(&orphan_key)
            .await
            .unwrap()
            .is_some()
    );

    clock.advance_secs(1);
    assert_eq!(knot.sweep_maintenance().await.lfs_unreferenced_deleted, 1);
    assert!(
        knot.service
            .objects
            .head(&orphan_key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        knot.service
            .meta
            .list_lfs_objects(&repo.did)
            .await
            .unwrap()
            .is_empty()
    );
    let st = knot
        .service
        .meta
        .get_maintenance_state(&repo.did)
        .await
        .unwrap();
    assert_eq!(
        (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at),
        (None, None)
    );
}

#[tokio::test]
async fn core_response_to_axum_rejects_unexpected_compute_stream() {
    use prusik_core::ComputeStreamSpec;
    use prusik_ports::{ArchiveComputeRequest, ArchiveWireMode};

    let objects = ObjectStoreAdapter::in_memory();
    let resp = core_response_to_axum(
        CoreResponse {
            status: StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: CoreBody::compute_stream(ComputeStreamSpec::Archive(ArchiveComputeRequest {
                repo_did: RepoDid::new("did:plc:streamhttp01").unwrap(),
                object_format: ObjectFormat::Sha1,
                snapshot_key: "staging/snapshots/unused.ndjson.gz".into(),
                refspec: "main".into(),
                prefix: "repo".into(),
                format: "tar.gz".into(),
                wire: ArchiveWireMode::GitUploadArchive,
            })),
        },
        &objects,
        true,
        &Method::GET,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test]
async fn core_response_to_axum_streams_git_pack_stream_handles_head_and_missing_object() {
    use prusik_core::{GitPackStreamFraming, GitPackStreamSpec};
    use prusik_git::{PktLine, SidebandChannel, parse_pkt_lines, parse_sideband};

    let objects = ObjectStoreAdapter::in_memory();
    let sample_pack = Bytes::from(vec![0xab; 2_500]);
    let sample_key = "packs/did:plc:axumstream01/l1-sample.pack";
    objects
        .put(sample_key, sample_pack.clone(), PutOptions::default())
        .await
        .unwrap();

    let v1_resp = core_response_to_axum(
        CoreResponse {
            status: StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: CoreBody::git_pack_stream(GitPackStreamSpec {
                key: sample_key.to_owned(),
                framing: GitPackStreamFraming::V1 {
                    sideband_64k: false,
                },
            }),
        },
        &objects,
        false,
        &Method::POST,
    )
    .await;
    assert_eq!(v1_resp.status(), StatusCode::OK);
    let v1_wire = axum::body::to_bytes(v1_resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let pkts: Vec<PktLine<'_>> = parse_pkt_lines(&v1_wire, None)
        .map(|r| r.unwrap().0)
        .collect();
    assert_eq!(pkts.first(), Some(&PktLine::Data(b"NAK\n")));
    assert_eq!(pkts.last(), Some(&PktLine::Flush));
    let mut reassembled = Vec::new();
    for pkt in &pkts[1..pkts.len() - 1] {
        let PktLine::Data(payload) = pkt else {
            panic!("expected sideband data packet, got {pkt:?}");
        };
        let (ch, data) = parse_sideband(payload).unwrap();
        assert_eq!(ch, SidebandChannel::Data);
        assert!(data.len() <= 995);
        reassembled.extend_from_slice(data);
    }
    assert_eq!(reassembled, sample_pack.as_ref());

    let head_resp = core_response_to_axum(
        CoreResponse {
            status: StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: CoreBody::git_pack_stream(GitPackStreamSpec {
                key: "packs/did:plc:axumstream01/nonexistent.pack".to_owned(),
                framing: GitPackStreamFraming::V2Fetch {
                    sideband_all: false,
                },
            }),
        },
        &objects,
        false,
        &Method::HEAD,
    )
    .await;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert!(
        axum::body::to_bytes(head_resp.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );

    let missing_resp = core_response_to_axum(
        CoreResponse {
            status: StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: CoreBody::git_pack_stream(GitPackStreamSpec {
                key: "packs/did:plc:axumstream01/missing.pack".to_owned(),
                framing: GitPackStreamFraming::V2Fetch { sideband_all: true },
            }),
        },
        &objects,
        true,
        &Method::POST,
    )
    .await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        missing_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let err_bytes = axum::body::to_bytes(missing_resp.into_body(), 16 * 1024)
        .await
        .unwrap();
    let err_json: serde_json::Value = serde_json::from_slice(&err_bytes).unwrap();
    assert!(
        err_json["message"]
            .as_str()
            .unwrap()
            .contains("packs/did:plc:axumstream01/missing.pack")
    );
}

#[tokio::test]
async fn axum_router_and_live_server_preserve_head_headers_and_content_length() {
    let knot = test_knot();
    let repo = register_test_repo(
        &knot,
        "did:plc:headxrpcrepo001",
        "head-demo",
        Visibility::Public,
        100,
    )
    .await;
    let repo_did = repo.did;

    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png.extend_from_slice(b"axum-head-payload-bytes");
    let cid = prusik_types::BlobCid::from_bytes(&png);
    let blob_key = prusik_core::social::blob_object_key(&repo_did, cid);
    knot.service
        .objects
        .put(&blob_key, Bytes::from(png.clone()), PutOptions::default())
        .await
        .unwrap();

    let app = router(Arc::clone(&knot));

    let health_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/xrpc/_health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let health_len = axum::body::to_bytes(health_get.into_body(), 16 * 1024)
        .await
        .unwrap()
        .len()
        .to_string();

    let health_head = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/xrpc/_health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_head.status(), StatusCode::OK);
    assert_eq!(
        health_head
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(health_len.as_str())
    );
    assert!(
        axum::body::to_bytes(health_head.into_body(), 16 * 1024)
            .await
            .unwrap()
            .is_empty()
    );

    let blob_uri = format!("/xrpc/com.atproto.sync.getBlob?did={repo_did}&cid={cid}");
    let expected_etag = format!("\"{}\"", cid.digest().to_hex());
    let blob_head = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(&blob_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blob_head.status(), StatusCode::OK);
    assert_eq!(
        blob_head
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(
        blob_head
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(png.len().to_string().as_str())
    );
    assert_eq!(
        blob_head
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(expected_etag.as_str())
    );
    assert_eq!(
        blob_head
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert!(
        axum::body::to_bytes(blob_head.into_body(), 16 * 1024)
            .await
            .unwrap()
            .is_empty()
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let server_shutdown = shutdown.clone();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(server_shutdown.cancelled_owned())
            .await;
    });

    let client = reqwest::Client::new();
    let live_head = client
        .head(format!("http://{addr}{blob_uri}"))
        .send()
        .await
        .unwrap();
    assert_eq!(live_head.status(), StatusCode::OK);
    assert_eq!(
        live_head
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(png.len().to_string().as_str())
    );
    assert_eq!(
        live_head
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(expected_etag.as_str())
    );
    assert_eq!(
        live_head
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        live_head
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert!(live_head.bytes().await.unwrap().is_empty());

    let live_head_range = client
        .head(format!("http://{addr}{blob_uri}"))
        .header(header::RANGE, "bytes=0-7")
        .send()
        .await
        .unwrap();
    assert_eq!(live_head_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        live_head_range
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("8")
    );
    assert_eq!(
        live_head_range
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some(format!("bytes 0-7/{}", png.len()).as_str())
    );
    assert!(live_head_range.bytes().await.unwrap().is_empty());

    let live_head_refs = client
        .head(format!(
            "http://{addr}/xrpc/org.tangled.git.listRefs?repo={repo_did}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(live_head_refs.status(), StatusCode::OK);
    assert_eq!(
        live_head_refs
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=15, stale-while-revalidate=60")
    );
    let refs_etag = live_head_refs
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    let refs_len: usize = live_head_refs
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .parse()
        .unwrap();
    assert!(refs_len > 0);
    assert!(live_head_refs.bytes().await.unwrap().is_empty());

    let live_head_304 = client
        .head(format!(
            "http://{addr}/xrpc/org.tangled.git.listRefs?repo={repo_did}"
        ))
        .header(header::IF_NONE_MATCH, &refs_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(live_head_304.status(), StatusCode::NOT_MODIFIED);
    assert!(live_head_304.bytes().await.unwrap().is_empty());

    shutdown.cancel();
    server_task.await.unwrap();
}

#[tokio::test]
async fn serve_notifies_configured_crawlers_on_startup_and_shuts_down_cleanly() {
    let (crawl_tx, crawl_rx) =
        tokio::sync::oneshot::channel::<(Option<String>, serde_json::Value)>();
    let crawl_tx = Arc::new(std::sync::Mutex::new(Some(crawl_tx)));
    let crawler_app = Router::new().route(
        "/xrpc/com.atproto.sync.requestCrawl",
        axum::routing::post({
            let crawl_tx = Arc::clone(&crawl_tx);
            move |headers: http::HeaderMap, axum::Json(payload): axum::Json<serde_json::Value>| {
                let crawl_tx = Arc::clone(&crawl_tx);
                async move {
                    let content_type = headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    if let Some(tx) = crawl_tx.lock().unwrap().take() {
                        let _ = tx.send((content_type, payload));
                    }
                    StatusCode::OK
                }
            }
        }),
    );

    let crawler_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let crawler_addr = crawler_listener.local_addr().unwrap();
    let crawler_shutdown = CancellationToken::new();
    let crawler_task = tokio::spawn({
        let token = crawler_shutdown.clone();
        async move {
            let _ = axum::serve(crawler_listener, crawler_app)
                .with_graceful_shutdown(token.cancelled_owned())
                .await;
        }
    });

    let mut config = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    config.crawlers = vec![format!("http://{crawler_addr}")];
    let http: Arc<dyn HttpClient> = Arc::new(
        ReqwestHttpClient::new(HttpLimits {
            block_private_addresses: false,
            ..HttpLimits::default()
        })
        .unwrap(),
    );
    let knot = Arc::new(
        NativeKnot::from_parts(
            config,
            ObjectStoreAdapter::in_memory(),
            SqliteRepoTransport::in_memory(),
            SqliteRegistryTransport::in_memory().unwrap(),
            SqliteFirehoseHub::in_memory().unwrap(),
            http,
            K256Signer::from_slice(&[9u8; 32]).unwrap(),
        )
        .unwrap(),
    );

    let knot_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let knot_shutdown = CancellationToken::new();
    let serve_task = tokio::spawn(serve(
        knot_listener,
        knot,
        knot_shutdown.clone().cancelled_owned(),
    ));

    let (content_type, payload) = tokio::time::timeout(Duration::from_secs(5), crawl_rx)
        .await
        .expect("timed out waiting for startup requestCrawl")
        .unwrap();
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(
        payload,
        serde_json::json!({ "hostname": "knot.example.test" })
    );

    knot_shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), serve_task)
        .await
        .expect("serve did not shut down cleanly")
        .unwrap()
        .unwrap();

    crawler_shutdown.cancel();
    crawler_task.await.unwrap();
}
