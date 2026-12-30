use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use prusik_atrepo::identity_frame;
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
    RefTransition, RepoDid, RepoName, RepoRkey, Sha256Digest, Tid, Visibility,
};
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::SystemClock;

#[tokio::test]
async fn axum_router_handles_http_xrpc_cors_and_body_limits() {
    let knot = test_knot();
    let app = router(Arc::clone(&knot));

    // GET /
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

    // GET /.well-known/did.json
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

    // OPTIONS /xrpc/com.atproto.sync.subscribeRepos returns 204 CORS
    // preflight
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

    // Malformed cursor on subscribeRepos returns 400 InvalidRequest
    // pre-upgrade
    let bad_cursor = app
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

    // Tight body limit rejects oversized request with 413 RequestTooLarge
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
    let pub_did = RepoDid::new("did:plc:puboutbox").unwrap();
    let priv_did = RepoDid::new("did:plc:privoutbox").unwrap();

    let mk_hosted = |did: RepoDid, rkey: &str, visibility: Visibility| HostedRepo {
        did,
        owner: AccountDid::new("did:plc:owner").unwrap(),
        rkey: RepoRkey::new(rkey).unwrap(),
        name: RepoName::new(rkey).unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: 100,
    };

    let pub_repo = mk_hosted(pub_did.clone(), "pubrepo", Visibility::Public);
    let priv_repo = mk_hosted(priv_did.clone(), "privrepo", Visibility::Private);

    for repo in [&pub_repo, &priv_repo] {
        knot.service
            .registry
            .register_repo(repo.clone())
            .await
            .unwrap();
        knot.service.meta.create_repo(repo.clone()).await.unwrap();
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
                        next_retry_at_secs: 0,
                    }),
                },
            )
            .await
            .unwrap();
    }

    assert_eq!(knot.flush_all_outboxes().await, 1);
    assert_eq!(knot.firehose_replay().latest_seq().await.unwrap(), 1);
    assert!(
        knot.maintenance_meta
            .outbox_pending(&pub_did, 10)
            .await
            .unwrap()
            .is_empty()
    );
    // Second flush is idempotent no-op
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

    let full_resp = CoreResponse::object_range(
        StatusCode::OK,
        "application/octet-stream",
        "blobs/did:plc:r1/testblob".into(),
        None,
        None,
    );
    let axum_full = core_response_to_axum(full_resp, &objects, None, false).await;
    assert_eq!(axum_full.status(), StatusCode::OK);
    let full_bytes = axum::body::to_bytes(axum_full.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(full_bytes.as_ref(), b"0123456789abcdef");

    let range_resp = CoreResponse::object_range(
        StatusCode::PARTIAL_CONTENT,
        "application/octet-stream",
        "blobs/did:plc:r1/testblob".into(),
        Some(4),
        Some(6),
    );
    let axum_range = core_response_to_axum(range_resp, &objects, None, false).await;
    assert_eq!(axum_range.status(), StatusCode::PARTIAL_CONTENT);
    let range_bytes = axum::body::to_bytes(axum_range.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(range_bytes.as_ref(), b"456789");

    let missing_resp = CoreResponse::object_range(
        StatusCode::OK,
        "application/octet-stream",
        "blobs/did:plc:r1/missing".into(),
        None,
        None,
    );
    let axum_missing = core_response_to_axum(missing_resp, &objects, None, true).await;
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

    let xrpc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/xrpc/org.tangled.repo.createRepo")
                .body(Body::from(over_xrpc_cap.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xrpc_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let lfs_batch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/did:plc:abc/info/lfs/objects/batch")
                .body(Body::from(over_xrpc_cap.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lfs_batch_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let lfs_verify_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/did:plc:abc/info/lfs/objects/verify")
                .body(Body::from(over_xrpc_cap.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lfs_verify_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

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
async fn inbound_request_guard_enforces_concurrency_limit_and_timeout() {
    let guard = InboundRequestGuard::new(1, Duration::from_millis(80), GuardMode::PublicKnot);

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
        .layer(middleware::from_fn_with_state(guard, inbound_request_guard));

    let first_app = app.clone();
    let first_task = tokio::spawn(async move {
        first_app
            .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(15)).await;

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

#[tokio::test]
async fn disk_sweepers_skip_idle_untouched_repos_after_initial_scan() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    let signer = K256Signer::from_slice(&[5u8; 32]).unwrap();
    let objects = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
    let knot =
        NativeKnot::open(config, dir.path(), objects, HttpLimits::default(), signer).unwrap();

    for i in 1..=3 {
        let repo = HostedRepo {
            did: RepoDid::new(format!("did:plc:idlerepo{i}")).unwrap(),
            owner: AccountDid::new("did:plc:owner").unwrap(),
            rkey: RepoRkey::new(format!("repo{i}")).unwrap(),
            name: RepoName::new(format!("repo{i}")).unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 100,
        };
        knot.service
            .registry
            .register_repo(repo.clone())
            .await
            .unwrap();
        knot.service.meta.create_repo(repo).await.unwrap();
    }

    // Re-open fresh against disk so connection pool starts at 0 open FDs.
    let mut config2 = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    config2.plc_url = "local".to_owned();
    let objects2 = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
    let meta2 = SqliteRepoMetaStore::open_with_max_repos(dir.path(), 2).unwrap();
    let knot2 = NativeKnot::from_parts(
        config2,
        objects2,
        meta2,
        SqliteRegistryStore::open(dir.path()).unwrap(),
        SqliteFirehoseHub::open(dir.path()).unwrap(),
        Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
        K256Signer::from_slice(&[5u8; 32]).unwrap(),
    )
    .unwrap();

    assert_eq!(knot2.maintenance_meta.open_connection_count(), 0);
    // First sweep scans existing repos once while respecting max_open_repos=2.
    assert_eq!(knot2.flush_all_outboxes().await, 0);
    assert_eq!(knot2.sweep_compactions().await, 0);
    assert_eq!(knot2.sweep_retired_packs().await, 0);
    assert!(knot2.maintenance_meta.open_connection_count() <= 2);

    // Second sweep opens zero repos because no repo was mutated or pending.
    let opened_before = knot2.maintenance_meta.open_connection_count();
    assert_eq!(knot2.flush_all_outboxes().await, 0);
    assert_eq!(knot2.sweep_compactions().await, 0);
    assert_eq!(knot2.sweep_retired_packs().await, 0);
    assert_eq!(
        knot2.maintenance_meta.open_connection_count(),
        opened_before
    );
}

#[tokio::test]
async fn sweep_compactions_cleans_due_lfs_orphans_without_pack_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    let signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
    let objects_dir = dir.path().join("objects");
    let objects = ObjectStoreAdapter::local_fs(&objects_dir).unwrap();
    let knot =
        NativeKnot::open(config, dir.path(), objects, HttpLimits::default(), signer).unwrap();

    let repo = HostedRepo {
        did: RepoDid::new("did:plc:lfssweeprepo001").unwrap(),
        owner: AccountDid::new("did:plc:owner").unwrap(),
        rkey: RepoRkey::new("lfs-sweep").unwrap(),
        name: RepoName::new("lfs-sweep").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: 100,
    };
    knot.service
        .registry
        .register_repo(repo.clone())
        .await
        .unwrap();
    knot.service.meta.create_repo(repo.clone()).await.unwrap();

    // Complete initial scan while repo is clean so the next sweep exercises
    // scheduled due LFS sweeps rather than the startup scan.
    assert_eq!(knot.sweep_compactions().await, 0);

    // 1. Aged unverified blob on disk (not recorded in `lfs_objects`).
    let unverified_digest = Sha256Digest::hash(b"abandoned-unverified-lfs");
    let unverified_key = format!("lfs/{}/{}", repo.did.as_str(), unverified_digest.to_hex());
    knot.service
        .objects
        .put(
            &unverified_key,
            Bytes::from_static(b"abandoned-unverified-lfs"),
            PutOptions::default(),
        )
        .await
        .unwrap();
    let unverified_path = objects_dir.join(&unverified_key);
    let old_mtime = SystemTime::now() - Duration::from_secs(LFS_UNVERIFIED_GRACE_SECS as u64 + 120);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&unverified_path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    // 2. Aged verified unreferenced LFS object (no Git refs reference it).
    let orphan_digest = Sha256Digest::hash(b"aged-unreferenced-lfs");
    let orphan_key = format!("lfs/{}/{}", repo.did.as_str(), orphan_digest.to_hex());
    knot.service
        .objects
        .put(
            &orphan_key,
            Bytes::from_static(b"aged-unreferenced-lfs"),
            PutOptions::default(),
        )
        .await
        .unwrap();
    knot.service
        .meta
        .record_lfs_object(&repo.did, &orphan_digest, 21)
        .await
        .unwrap();
    let db_path = dir
        .path()
        .join("repos")
        .join("did_plc_lfssweeprepo001.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let old_ts = SystemClock.now_unix_seconds() - LFS_GC_GRACE_SECS - 120;
        conn.execute(
            "UPDATE lfs_objects SET created_at = ?1 WHERE oid = ?2",
            rusqlite::params![old_ts, orphan_digest.to_hex()],
        )
        .unwrap();
    }

    // Mark both LFS sweeps due now (simulating grace expiry) and verify
    // `sweep_compactions` cleans both without compacting any packs.
    knot.maintenance_meta.schedule_lfs_unverified(&repo.did, 0);
    knot.maintenance_meta
        .schedule_lfs_unreferenced(&repo.did, 0);
    assert_eq!(knot.sweep_compactions().await, 0);
    assert!(
        knot.service
            .objects
            .head(&unverified_key)
            .await
            .unwrap()
            .is_none()
    );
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
}

#[tokio::test]
async fn delayed_unverified_lfs_upload_reschedules_exact_next_due_at_and_deletes_after_grace() {
    let t0: i64 = 1_700_000_000;
    let clock = Arc::new(ManualClock::new((t0 as u64) * 1_000_000));
    let dir = tempfile::tempdir().unwrap();
    let mut config = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    let objects_dir = dir.path().join("objects");
    let objects = ObjectStoreAdapter::local_fs(&objects_dir).unwrap();
    let meta = SqliteRepoMetaStore::open(dir.path())
        .unwrap()
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let knot = NativeKnot::from_parts(
        config,
        objects,
        meta,
        SqliteRegistryStore::open(dir.path()).unwrap(),
        SqliteFirehoseHub::open(dir.path()).unwrap(),
        Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
        K256Signer::from_slice(&[9u8; 32]).unwrap(),
    )
    .unwrap();

    let repo = HostedRepo {
        did: RepoDid::new("did:plc:lfsdelayedupload01").unwrap(),
        owner: AccountDid::new("did:plc:owner").unwrap(),
        rkey: RepoRkey::new("lfs-delayed").unwrap(),
        name: RepoName::new("lfs-delayed").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: t0,
    };
    knot.service
        .registry
        .register_repo(repo.clone())
        .await
        .unwrap();
    knot.service.meta.create_repo(repo.clone()).await.unwrap();

    // Finish initial startup scan before LFS activity.
    assert_eq!(knot.sweep_compactions().await, 0);

    // Batch #1 miss at t0 schedules initial sweep at t0 + 3600 + 900.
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
    let first_due = t0 + LFS_UNVERIFIED_GRACE_SECS + DEFAULT_PRESIGN_EXPIRES_SECS as i64;
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (Some(first_due), None)
    );

    // Upload #1 finishes at t0 + 800s (within the 15-min presign window).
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

    // Batch #2 miss at t0 + 600s keeps the earlier `first_due` schedule,
    // while Upload #2 lands at t0 + 1200s (under grace at `first_due`).
    clock.advance_secs(600);
    assert!(
        knot.service
            .meta
            .lookup_lfs_objects(&repo.did, &[delayed_digest])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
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

    // First due sweep at `t0 + 4500`: deletes Upload #1 immediately, skips
    // Upload #2 (still 300s under 1h grace), and reschedules exact
    // `next_due_at = delayed_mtime + 3600`.
    clock.advance_secs((first_due - (t0 + 600)) as u64);
    assert_eq!(knot.sweep_compactions().await, 0);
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
    let expected_next_due = delayed_mtime + LFS_UNVERIFIED_GRACE_SECS;
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (Some(expected_next_due), None)
    );

    // One second before Upload #2's grace expires: still preserved and
    // still scheduled.
    clock.advance_secs((expected_next_due - first_due - 1) as u64);
    assert_eq!(knot.sweep_compactions().await, 0);
    assert!(
        knot.service
            .objects
            .head(&delayed_key)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (Some(expected_next_due), None)
    );

    // At exact `expected_next_due`: second sweep deletes Upload #2 and
    // clears the schedule.
    clock.advance_secs(1);
    assert_eq!(knot.sweep_compactions().await, 0);
    assert!(
        knot.service
            .objects
            .head(&delayed_key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (None, None)
    );
}

#[tokio::test]
async fn ref_delete_after_lfs_record_preserves_24h_unreferenced_gc_sweep() {
    let t0: i64 = 1_700_000_000;
    let clock = Arc::new(ManualClock::new((t0 as u64) * 1_000_000));
    let dir = tempfile::tempdir().unwrap();
    let mut config = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    let objects = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
    let meta = SqliteRepoMetaStore::open(dir.path())
        .unwrap()
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let knot = NativeKnot::from_parts(
        config,
        objects,
        meta,
        SqliteRegistryStore::open(dir.path()).unwrap(),
        SqliteFirehoseHub::open(dir.path()).unwrap(),
        Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
        K256Signer::from_slice(&[9u8; 32]).unwrap(),
    )
    .unwrap();

    let repo = HostedRepo {
        did: RepoDid::new("did:plc:lfsrefdeleterepo01").unwrap(),
        owner: AccountDid::new("did:plc:owner").unwrap(),
        rkey: RepoRkey::new("lfs-refdelete").unwrap(),
        name: RepoName::new("lfs-refdelete").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: None,
        created_at_secs: t0,
    };
    knot.service
        .registry
        .register_repo(repo.clone())
        .await
        .unwrap();
    knot.service.meta.create_repo(repo.clone()).await.unwrap();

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
                objects: vec![],
                commits: vec![],
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                index_key: None,
            },
        )
        .await
        .unwrap();

    // Finish initial startup scan while repo has no LFS objects.
    assert_eq!(knot.sweep_compactions().await, 0);

    // At t=0: record a verified LFS object -> schedules unreferenced GC at
    // t0 + 86400s.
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
        .record_lfs_object(&repo.did, &orphan_digest, payload.len() as u64)
        .await
        .unwrap();
    let expected_due = t0 + LFS_GC_GRACE_SECS;
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (None, Some(expected_due))
    );

    // At t=20s: ref deletion overwrites `unreferenced_at` with 0 via
    // `set_earlier_due`.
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
                objects: vec![],
                commits: vec![],
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                index_key: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (None, Some(0))
    );

    // At t=60s: early sweep runs `sweep_unreferenced_lfs` while object is
    // <24h old; object is kept and `t0 + 86400s` MUST be rescheduled.
    clock.advance_secs(40);
    assert_eq!(knot.sweep_compactions().await, 0);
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
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (None, Some(expected_due))
    );

    // At t=120s: deleting a second ref AND triggering `run_compaction` on
    // the same tick must ALSO preserve `t0 + 86400s` instead of wiping it.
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
                objects: vec![],
                commits: vec![],
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                index_key: None,
            },
        )
        .await
        .unwrap();
    knot.service
        .meta
        .schedule_compaction(&repo.did, 0)
        .await
        .unwrap();
    assert_eq!(knot.sweep_compactions().await, 0);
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
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (None, Some(expected_due))
    );

    // One second before 24h grace expires: object is still preserved.
    clock.advance_secs((expected_due - (t0 + 120) - 1) as u64);
    assert_eq!(knot.sweep_compactions().await, 0);
    assert!(
        knot.service
            .objects
            .head(&orphan_key)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (None, Some(expected_due))
    );

    // At exact `t0 + 86400s`: scheduled sweep deletes the unreferenced
    // object from both object storage and SQLite, and clears the schedule.
    clock.advance_secs(1);
    assert_eq!(knot.sweep_compactions().await, 0);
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
    assert_eq!(
        knot.maintenance_meta.lfs_sweep_schedule(&repo.did),
        (None, None)
    );
}

#[tokio::test]
async fn core_response_to_axum_streams_compute_spec_and_cleans_snapshot_on_success_and_error() {
    use std::collections::BTreeMap;

    use prusik_core::ComputeStreamSpec;
    use prusik_git::{ingest_pack, pack_object_key};
    use prusik_ports::{PackMeta, PackState, RepoGitSnapshot};
    use prusik_testutil::git_fixtures::{compute_object_oid, make_commit, make_tree};
    use prusik_testutil::write_pack_from_objects;
    use prusik_types::{ObjectKind, PackLimits};
    use tokio::net::TcpListener;

    use crate::compute::{DEFAULT_COMPUTE_MAX_BODY_BYTES, compute_service_router};

    let objects = Arc::new(ObjectStoreAdapter::in_memory());
    let repo_did = RepoDid::new("did:plc:streamhttp01").unwrap();
    let fmt = ObjectFormat::Sha1;

    let blob = b"streamed archive file\n";
    let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, blob);
    let tree = make_tree(&[("100644", "hello.txt", blob_oid)]);
    let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
    let commit = make_commit(tree_oid, &[], 1_700_000_000, "stream commit\n");
    let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
    let (pack_bytes, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, blob.as_slice()),
            (ObjectKind::Tree, &tree),
            (ObjectKind::Commit, &commit),
        ],
    );
    let pack_id = "p-stream".to_owned();
    let ingested = ingest_pack(
        &pack_bytes,
        &pack_id,
        fmt,
        PackLimits::native_default(),
        None,
        &[commit_oid],
    )
    .await
    .unwrap();
    objects
        .put(
            &pack_object_key(&repo_did, &pack_id),
            ingested.pack_bytes.clone(),
            PutOptions::default(),
        )
        .await
        .unwrap();

    let mut refs = BTreeMap::new();
    refs.insert(RefName::new("refs/heads/main").unwrap(), commit_oid);
    let snap_bytes = Bytes::from(
        serde_json::to_vec(&RepoGitSnapshot {
            object_format: fmt,
            default_branch: Some(BranchName::new("main").unwrap()),
            refs,
            packs: vec![PackMeta {
                pack_id,
                level: 0,
                byte_size: ingested.pack_bytes.len() as u64,
                object_count: ingested.object_count,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: 1_700_000_000,
            }],
            objects: ingested.objects,
            commits: ingested.commits,
        })
        .unwrap(),
    );

    let ok_snap_key = format!("staging/snapshots/{repo_did}/ok.json");
    objects
        .put(&ok_snap_key, snap_bytes.clone(), PutOptions::default())
        .await
        .unwrap();

    let compute_state = Arc::new(
        ComputeServerState::stateless(
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            HttpLimits::compute_default(),
            "stream-secret",
            DEFAULT_COMPUTE_MAX_BODY_BYTES,
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, compute_service_router(compute_state)).await;
    });

    let offload = HttpComputeOffload::new(
        Url::parse(&format!("http://{addr}")).unwrap(),
        "stream-secret",
    )
    .unwrap();

    // 1. Success streams archive bytes, applies CORS/no-store on auth, and
    //    deletes snapshot.
    let core_resp = CoreResponse {
        status: StatusCode::OK,
        headers: http::HeaderMap::new(),
        body: CoreBody::compute_stream(ComputeStreamSpec::Archive {
            repo_did: repo_did.clone(),
            object_format: fmt,
            snapshot_key: ok_snap_key.clone(),
            refspec: "main".into(),
            prefix: "repo".into(),
            format: "tar.gz".into(),
            git_wire: false,
            visibility: Some(Visibility::Public),
            service_url: Some("https://knot.example.test".into()),
            if_none_match: None,
            if_range: None,
            range: None,
        }),
    };
    let axum_resp = core_response_to_axum(core_resp, objects.as_ref(), Some(&offload), true).await;
    assert_eq!(axum_resp.status(), StatusCode::OK);
    assert_eq!(
        axum_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/gzip")
    );
    assert_eq!(
        axum_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        axum_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    let body = axum::body::to_bytes(axum_resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert!(body.starts_with(&[0x1f, 0x8b]));
    assert!(objects.head(&ok_snap_key).await.unwrap().is_none());

    // 2. Missing offload client (or transport error) still deletes snapshot
    //    best-effort.
    let err_snap_key = format!("staging/snapshots/{repo_did}/err.json");
    objects
        .put(&err_snap_key, snap_bytes, PutOptions::default())
        .await
        .unwrap();
    let err_resp = core_response_to_axum(
        CoreResponse {
            status: StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: CoreBody::compute_stream(ComputeStreamSpec::Archive {
                repo_did,
                object_format: fmt,
                snapshot_key: err_snap_key.clone(),
                refspec: "main".into(),
                prefix: "repo".into(),
                format: "tar.gz".into(),
                git_wire: false,
                visibility: Some(Visibility::Public),
                service_url: Some("https://knot.example.test".into()),
                if_none_match: None,
                if_range: None,
                range: None,
            }),
        },
        objects.as_ref(),
        None,
        false,
    )
    .await;
    assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(objects.head(&err_snap_key).await.unwrap().is_none());

    server.abort();
}
