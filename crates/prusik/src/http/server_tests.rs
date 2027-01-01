use std::time::UNIX_EPOCH;

use bytes::Bytes;
use prusik_atproto::repo::identity_frame;
use prusik_core::{ComputeStreamSpec, GitPackStreamFraming, GitPackStreamSpec};
use prusik_git::{PktLine, SidebandChannel, parse_pkt_lines, parse_sideband};
use prusik_ports::{
    ArchiveComputeRequest, ArchiveWireMode, Clock, CommitHead, HostedRepo, OutboxEntry,
    PushCommitTx, PutOptions, RecordCommitTx, RefUpdate, SignedAtCommit,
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

async fn send(app: &Router, method: Method, uri: &str, body: Body) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(body)
                .unwrap(),
        )
        .await
        .unwrap()
}

fn hdr<'a>(resp: &'a Response, name: &header::HeaderName) -> Option<&'a str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

async fn body_bytes(resp: Response) -> Bytes {
    axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap()
}

async fn body_json(resp: Response) -> serde_json::Value {
    serde_json::from_slice(&body_bytes(resp).await).unwrap()
}

async fn lfs_due(knot: &NativeKnot, repo: &RepoDid) -> (Option<UnixSeconds>, Option<UnixSeconds>) {
    let st = knot.service.meta.get_maintenance_state(repo).await.unwrap();
    (st.lfs_unverified_due_at, st.lfs_unreferenced_due_at)
}

async fn obj_exists(knot: &NativeKnot, key: &str) -> bool {
    knot.service.objects.head(key).await.unwrap().is_some()
}

async fn put_lfs_with_mtime(
    knot: &NativeKnot,
    objects_dir: &Path,
    repo: &RepoDid,
    payload: &'static [u8],
    mtime_secs: i64,
) -> (Sha256Digest, String) {
    let digest = Sha256Digest::hash(payload);
    let key = format!("lfs/{}/{}", repo.as_str(), digest.to_hex());

    knot.service
        .objects
        .put(&key, Bytes::from_static(payload), PutOptions::default())
        .await
        .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(objects_dir.join(&key))
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(mtime_secs as u64))
        .unwrap();

    (digest, key)
}

async fn push_refs(knot: &NativeKnot, repo: &RepoDid, ref_updates: Vec<RefUpdate>) {
    knot.service
        .meta
        .commit_push(
            repo,
            PushCommitTx {
                ref_updates,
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
}

#[tokio::test]
async fn axum_router_handles_cors_cursor_io_errors_and_body_caps() {
    let app = router(test_knot());

    let home = send(&app, Method::GET, "/", Body::empty()).await;
    assert_eq!(home.status(), StatusCode::OK);
    assert_eq!(
        hdr(&home, &header::CONTENT_TYPE),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(hdr(&home, &header::ACCESS_CONTROL_ALLOW_ORIGIN), Some("*"));

    assert_eq!(
        send(
            &app,
            Method::OPTIONS,
            "/xrpc/com.atproto.sync.subscribeRepos",
            Body::empty()
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );

    let bad_cursor = send(
        &app,
        Method::GET,
        "/xrpc/com.atproto.sync.subscribeRepos?cursor=-5",
        Body::empty(),
    )
    .await;
    assert_eq!(bad_cursor.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(bad_cursor).await["error"], "InvalidRequest");

    // Body transport read error maps to 400 InvalidRequest, not 413.
    let failing = Body::from_stream(futures::stream::once(async {
        Err::<Bytes, _>(std::io::Error::other("connection reset"))
    }));
    let io_err = send(
        &app,
        Method::POST,
        "/xrpc/org.tangled.repo.createRepo",
        failing,
    )
    .await;
    assert_eq!(io_err.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(io_err).await["error"], "InvalidRequest");

    // Pre-route 4 MiB XRPC cap vs large-body route allowance (full matrix
    // tested in prusik-core).
    let over_xrpc = vec![b'a'; DEFAULT_XRPC_MAX_BODY_BYTES + 1];
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/xrpc/org.tangled.repo.createRepo",
            Body::from(over_xrpc.clone())
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/did:plc:abc/git-receive-pack",
            Body::from(over_xrpc)
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    // Custom tight max_body_bytes rejects oversized request with 413.
    let mut cfg = KnotConfig::new(
        "knot.example.test",
        Url::parse("http://knot.example.test").unwrap(),
    );
    cfg.plc_url = "local".to_owned();
    let tight = router(Arc::new(
        NativeKnot::in_memory(cfg, K256Signer::from_slice(&[8u8; 32]).unwrap())
            .unwrap()
            .with_max_body_bytes(8),
    ));

    assert_eq!(
        send(
            &tight,
            Method::POST,
            "/xrpc/org.tangled.repo.createRepo",
            Body::from("0123456789abcdef")
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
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
                10
            )
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(knot.flush_all_outboxes().await, 0);
}

#[tokio::test]
async fn core_response_to_axum_streams_ranges_packs_and_maps_errors() {
    let objects = ObjectStoreAdapter::in_memory();
    objects
        .put(
            "blobs/did:plc:r1/testblob",
            Bytes::from_static(b"0123456789abcdef"),
            PutOptions::default(),
        )
        .await
        .unwrap();

    let sample_pack = Bytes::from(vec![0xab; 2_500]);
    let pack_key = "packs/did:plc:axumstream01/l1-sample.pack";
    objects
        .put(pack_key, sample_pack.clone(), PutOptions::default())
        .await
        .unwrap();

    let mk = |status, body| CoreResponse {
        status,
        headers: http::HeaderMap::new(),
        body,
    };

    // Full and ranged ObjectRange streaming.
    for (status, offset, len, expected) in [
        (StatusCode::OK, None, None, &b"0123456789abcdef"[..]),
        (
            StatusCode::PARTIAL_CONTENT,
            Some(4),
            Some(6),
            &b"456789"[..],
        ),
    ] {
        let r = core_response_to_axum(
            mk(
                status,
                prusik_core::CoreBody::ObjectRange {
                    key: "blobs/did:plc:r1/testblob".into(),
                    offset,
                    length: len,
                },
            ),
            &objects,
            false,
        )
        .await;
        assert_eq!(r.status(), status);
        assert_eq!(body_bytes(r).await.as_ref(), expected);
    }

    // GitPackStream sideband framing.
    let v1 = core_response_to_axum(
        mk(
            StatusCode::OK,
            prusik_core::CoreBody::git_pack_stream(GitPackStreamSpec {
                key: pack_key.to_owned(),
                framing: GitPackStreamFraming::V1 {
                    sideband_64k: false,
                },
            }),
        ),
        &objects,
        false,
    )
    .await;
    assert_eq!(v1.status(), StatusCode::OK);

    let wire = body_bytes(v1).await;
    let pkts: Vec<PktLine<'_>> = parse_pkt_lines(&wire, None).map(|r| r.unwrap().0).collect();
    assert_eq!(
        (pkts.first(), pkts.last()),
        (Some(&PktLine::Data(b"NAK\n")), Some(&PktLine::Flush))
    );

    let reassembled: Vec<u8> = pkts[1..pkts.len() - 1]
        .iter()
        .flat_map(|p| match p {
            PktLine::Data(d) => {
                let (ch, data) = parse_sideband(d).unwrap();
                assert_eq!(ch, SidebandChannel::Data);
                assert!(data.len() <= 995);

                data
            }
            other => panic!("unexpected pkt {other:?}"),
        })
        .copied()
        .collect();
    assert_eq!(reassembled, sample_pack.as_ref());

    // Missing object, missing pack, and unexpected ComputeStream map with
    // Cache-Control: no-store.
    for (body, expected_status) in [
        (
            prusik_core::CoreBody::ObjectRange {
                key: "blobs/r1/missing".into(),
                offset: None,
                length: None,
            },
            StatusCode::NOT_FOUND,
        ),
        (
            prusik_core::CoreBody::git_pack_stream(GitPackStreamSpec {
                key: "packs/r1/missing.pack".into(),
                framing: GitPackStreamFraming::V2Fetch { sideband_all: true },
            }),
            StatusCode::NOT_FOUND,
        ),
        (
            prusik_core::CoreBody::compute_stream(ComputeStreamSpec::Archive(
                ArchiveComputeRequest {
                    repo_did: RepoDid::new("did:plc:streamhttp01").unwrap(),
                    object_format: ObjectFormat::Sha1,
                    snapshot_key: "staging/snapshots/unused.ndjson.gz".into(),
                    refspec: "main".into(),
                    prefix: "repo".into(),
                    format: "tar.gz".into(),
                    wire: ArchiveWireMode::GitUploadArchive,
                },
            )),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ] {
        let r = core_response_to_axum(mk(StatusCode::OK, body), &objects, true).await;
        assert_eq!(r.status(), expected_status);
        assert_eq!(hdr(&r, &header::CACHE_CONTROL), Some("no-store"));
    }
}

#[tokio::test]
async fn inbound_request_guard_enforces_concurrency_limit_timeout_and_exempts_health() {
    for mode in [GuardMode::PublicKnot, GuardMode::InternalCompute] {
        let guard = InboundRequestGuard::new(1, Duration::from_millis(80), mode);
        let gate = Arc::new(tokio::sync::Notify::new());
        let gate_route = Arc::clone(&gate);
        let app = Router::new()
            .route(
                "/slow",
                get(move || {
                    let n = Arc::clone(&gate_route);

                    async move {
                        n.notified().await;
                        StatusCode::OK
                    }
                }),
            )
            .route("/xrpc/_health", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(guard, inbound_request_guard));

        let first_app = app.clone();
        let first_task =
            tokio::spawn(
                async move { send(&first_app, Method::GET, "/slow", Body::empty()).await },
            );
        tokio::time::sleep(Duration::from_millis(15)).await;

        for method in [Method::GET, Method::HEAD] {
            assert_eq!(
                send(&app, method, "/xrpc/_health", Body::empty())
                    .await
                    .status(),
                StatusCode::OK
            );
        }

        let second = send(&app, Method::GET, "/slow", Body::empty()).await;
        assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hdr(&second, &header::RETRY_AFTER), Some("1"));
        assert_eq!(body_json(second).await["error"], "Overloaded");

        let first = first_task.await.unwrap();
        assert_eq!(first.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(body_json(first).await["error"], "UpstreamUnavailable");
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

    let knot2 = open_disk_knot(dir.path(), None, Some(2));
    assert_eq!(knot2.maintenance_meta.open_connection_count(), 0);
    assert_eq!(knot2.flush_all_outboxes().await, 0);
    assert_eq!(
        knot2.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );
    assert!(knot2.maintenance_meta.open_connection_count() <= 2);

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
async fn disk_lfs_sweepers_honor_local_fs_mtime_and_ref_delete_24h_grace() {
    let t0: i64 = 1_700_000_000;
    let clock = Arc::new(ManualClock::new((t0 as u64) * 1_000_000));
    let dir = tempfile::tempdir().unwrap();
    let objects_dir = dir.path().join("objects");
    let knot = open_disk_knot(dir.path(), Some(Arc::clone(&clock) as Arc<dyn Clock>), None);

    // 1. Delayed unverified local_fs uploads reschedule exact next_due_at from
    //    file mtime.
    let r1 = register_test_repo(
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

    let (d_early, k_early) =
        put_lfs_with_mtime(&knot, &objects_dir, &r1.did, b"early-unverified", t0 + 800).await;
    assert!(
        knot.service
            .meta
            .lookup_lfs_objects(&r1.did, &[d_early])
            .await
            .unwrap()
            .is_empty()
    );
    let first_due =
        UnixSeconds::new(t0 + LFS_UNVERIFIED_GRACE_SECS + DEFAULT_PRESIGN_EXPIRES_SECS as i64);
    assert_eq!(lfs_due(&knot, &r1.did).await, (Some(first_due), None));

    clock.advance_secs(600);
    let delayed_mtime = t0 + 1_200;
    let (d_late, k_late) = put_lfs_with_mtime(
        &knot,
        &objects_dir,
        &r1.did,
        b"late-unverified",
        delayed_mtime,
    )
    .await;
    assert!(
        knot.service
            .meta
            .lookup_lfs_objects(&r1.did, &[d_late])
            .await
            .unwrap()
            .is_empty()
    );

    clock.advance_secs((first_due.get() - (t0 + 600)) as u64);
    assert_eq!(knot.sweep_maintenance().await.lfs_unverified_deleted, 1);
    assert!(!obj_exists(&knot, &k_early).await);
    assert!(obj_exists(&knot, &k_late).await);
    let next_due = UnixSeconds::new(delayed_mtime + LFS_UNVERIFIED_GRACE_SECS);
    assert_eq!(lfs_due(&knot, &r1.did).await, (Some(next_due), None));

    clock.advance_secs((next_due.get() - first_due.get()) as u64);
    assert_eq!(knot.sweep_maintenance().await.lfs_unverified_deleted, 1);
    assert!(!obj_exists(&knot, &k_late).await);
    assert_eq!(lfs_due(&knot, &r1.did).await, (None, None));

    // 2. Ref delete after LFS record preserves 24h unreferenced grace sweep.
    let t1 = clock.now_unix_seconds();
    let r2 = register_test_repo(
        &knot,
        "did:plc:lfsrefdeleterepo01",
        "lfs-refdelete",
        Visibility::Public,
        t1,
    )
    .await;
    let ref_feat = RefName::new("refs/heads/feature").unwrap();
    let dummy_oid = Oid::from_hex(&"a".repeat(40)).unwrap();
    push_refs(
        &knot,
        &r2.did,
        vec![RefUpdate {
            name: ref_feat.clone(),
            transition: RefTransition::Create { new: dummy_oid },
        }],
    )
    .await;

    let (orphan_digest, orphan_key) =
        put_lfs_with_mtime(&knot, &objects_dir, &r2.did, b"verified-lfs-orphan", t1).await;
    knot.service
        .meta
        .record_lfs_object(&r2.did, orphan_digest, 19)
        .await
        .unwrap();
    let expected_due = UnixSeconds::new(t1 + LFS_GC_GRACE_SECS);

    clock.advance_secs(20);
    push_refs(
        &knot,
        &r2.did,
        vec![RefUpdate {
            name: ref_feat,
            transition: RefTransition::Delete { old: dummy_oid },
        }],
    )
    .await;
    assert_eq!(
        knot.sweep_maintenance().await,
        MaintenanceSweepSummary::default()
    );
    assert!(obj_exists(&knot, &orphan_key).await);
    assert_eq!(lfs_due(&knot, &r2.did).await, (None, Some(expected_due)));

    clock.advance_secs((expected_due.get() - (t1 + 20)) as u64);
    assert_eq!(knot.sweep_maintenance().await.lfs_unreferenced_deleted, 1);
    assert!(!obj_exists(&knot, &orphan_key).await);
    assert_eq!(lfs_due(&knot, &r2.did).await, (None, None));
}

#[tokio::test]
async fn live_server_preserves_head_headers_and_content_length() {
    let knot = test_knot();
    let repo = register_test_repo(
        &knot,
        "did:plc:headxrpcrepo001",
        "head-demo",
        Visibility::Public,
        100,
    )
    .await;
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png.extend_from_slice(b"axum-head-payload-bytes");
    let cid = prusik_types::BlobCid::from_bytes(&png);

    knot.service
        .objects
        .put(
            &format!("blobs/{}/{cid}", repo.did),
            Bytes::from(png.clone()),
            PutOptions::default(),
        )
        .await
        .unwrap();

    let app = router(Arc::clone(&knot));
    let health_len = body_bytes(send(&app, Method::GET, "/xrpc/_health", Body::empty()).await)
        .await
        .len()
        .to_string();
    let health_head = send(&app, Method::HEAD, "/xrpc/_health", Body::empty()).await;
    assert_eq!(health_head.status(), StatusCode::OK);
    assert_eq!(
        hdr(&health_head, &header::CONTENT_LENGTH),
        Some(health_len.as_str())
    );
    assert!(body_bytes(health_head).await.is_empty());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let srv_shutdown = shutdown.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(srv_shutdown.cancelled_owned())
            .await;
    });

    let client = reqwest::Client::new();
    let blob_url = format!(
        "http://{addr}/xrpc/com.atproto.sync.getBlob?did={}&cid={cid}",
        repo.did
    );
    let expected_etag = format!("\"{}\"", cid.digest().to_hex());

    let live_head = client.head(&blob_url).send().await.unwrap();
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
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(
        live_head
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert!(live_head.bytes().await.unwrap().is_empty());

    let live_range = client
        .head(&blob_url)
        .header(header::RANGE, "bytes=0-7")
        .send()
        .await
        .unwrap();
    assert_eq!(live_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        live_range
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("8")
    );
    assert_eq!(
        live_range
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some(format!("bytes 0-7/{}", png.len()).as_str())
    );
    assert!(live_range.bytes().await.unwrap().is_empty());

    shutdown.cancel();
    srv.await.unwrap();
}

#[tokio::test]
async fn serve_notifies_configured_crawlers_on_startup_and_shuts_down_cleanly() {
    let (crawl_tx, crawl_rx) =
        tokio::sync::oneshot::channel::<(Option<String>, serde_json::Value)>();
    let crawl_tx = Arc::new(std::sync::Mutex::new(Some(crawl_tx)));
    let crawler_app = Router::new().route(
        "/xrpc/com.atproto.sync.requestCrawl",
        axum::routing::post(
            move |headers: http::HeaderMap, axum::Json(payload): axum::Json<serde_json::Value>| {
                let crawl_tx = Arc::clone(&crawl_tx);

                async move {
                    let ct = headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    if let Some(tx) = crawl_tx.lock().unwrap().take() {
                        let _ = tx.send((ct, payload));
                    }

                    StatusCode::OK
                }
            },
        ),
    );

    let crawler_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let crawler_addr = crawler_listener.local_addr().unwrap();
    let crawler_shutdown = CancellationToken::new();
    let crawler_task = tokio::spawn({
        let t = crawler_shutdown.clone();
        async move {
            let _ = axum::serve(crawler_listener, crawler_app)
                .with_graceful_shutdown(t.cancelled_owned())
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
    let dir = tempfile::tempdir().unwrap();
    let knot = Arc::new(
        NativeKnot::from_parts(
            config,
            ObjectStoreAdapter::in_memory(),
            SqliteRepoTransport::open(dir.path()).unwrap(),
            SqliteRegistryTransport::open(dir.path()).unwrap(),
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

    let (ct, payload) = tokio::time::timeout(Duration::from_secs(5), crawl_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ct.as_deref(), Some("application/json"));
    assert_eq!(
        payload,
        serde_json::json!({ "hostname": "knot.example.test" })
    );

    knot_shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), serve_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    crawler_shutdown.cancel();
    crawler_task.await.unwrap();
}
