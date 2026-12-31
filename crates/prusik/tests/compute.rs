#![forbid(unsafe_code)]
//! Integration tests for `prusik compute` stateless offload mode and cleartext
//! HTTP/2 (`h2c`) support.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use http::{StatusCode, Version, header};
use prusik::{
    ComputeServerState, DEFAULT_MAX_BODY_BYTES, HttpLimits, ObjectStoreAdapter, serve_compute,
};
use prusik_git::{ingest_pack, pack_object_key};
use prusik_ports::{
    ArchiveComputeRequest, ArchiveWireMode, COMPUTE_HEADER_OBJECT_FORMAT, COMPUTE_HEADER_REPO_DID,
    COMPUTE_HEADER_SIZE_LIMIT, COMPUTE_HEADER_SNAPSHOT_KEY, ObjectStore,
    OffloadedReceivePackResult, PackIndex, PackMeta, PackState, PutOptions, RepoGitSnapshot,
    staged_snapshot_key,
};
use prusik_testutil::git_fixtures::{
    build_receive_pack_body, compute_object_oid, make_commit, make_tree,
};
use prusik_testutil::{encode_git_snapshot_ndjson_gz, write_pack_from_objects};
use prusik_types::{
    BranchName, ObjectFormat, ObjectKind, Oid, PackLimits, RefName, RepoDid, Tid, UnixSeconds,
    Visibility,
};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn compute_serves_health_h2c_multi_gz_and_if_match_412_without_signing_key() {
    let secret = "compute-shared-secret";
    let dir = tempfile::tempdir().unwrap();
    let objects = Arc::new(ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap());
    let state = Arc::new(
        ComputeServerState::stateless(
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            HttpLimits::default(),
            secret,
            DEFAULT_MAX_BODY_BYTES,
        )
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let server_shutdown = shutdown.clone();
    let server = tokio::spawn(async move {
        serve_compute(listener, state, server_shutdown.cancelled_owned())
            .await
            .unwrap();
    });

    let http1_client = reqwest::Client::builder().http1_only().build().unwrap();
    let h2c_client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .unwrap();

    // 1. GET /xrpc/_health returns 200 over both HTTP/1.1 and cleartext HTTP/2
    //    (h2c); public knot routes return 404.
    for (client, expected_version) in [
        (&http1_client, Version::HTTP_11),
        (&h2c_client, Version::HTTP_2),
    ] {
        let resp = client
            .get(format!("http://{addr}/xrpc/_health"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), expected_version);
        let body: Value = resp.json().await.unwrap();
        assert!(body["version"].as_str().unwrap().starts_with("prusik "));
        assert_eq!(body["mode"], "compute");
    }

    for public_path in [
        "/.well-known/did.json",
        "/xrpc/com.atproto.sync.subscribeRepos",
        "/xrpc/org.tangled.knot.describeKnot",
    ] {
        let resp = http1_client
            .get(format!("http://{addr}{public_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path={public_path}");
    }

    // 2. Multi-member gzip receive-pack over cleartext HTTP/2 (h2c) succeeds
    //    and persists the pack in shared ObjectStore.
    let repo_did = RepoDid::new("did:plc:computemode0001").unwrap();
    let fmt = ObjectFormat::Sha1;
    let blob = b"stateless compute pack blob\n";
    let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, blob);
    let tree = make_tree(&[("100644", "README.md", blob_oid)]);
    let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
    let commit = make_commit(tree_oid, &[], 1_700_000_000, "compute initial\n");
    let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
    let (pack_bytes, _) = write_pack_from_objects(
        fmt,
        &[
            (ObjectKind::Blob, blob.as_slice()),
            (ObjectKind::Tree, &tree),
            (ObjectKind::Commit, &commit),
        ],
    );
    let snapshot_key = staged_snapshot_key(
        &repo_did,
        &Tid::from_parts(1_700_000_000_000_000, 1).unwrap(),
    );
    let empty_snap = RepoGitSnapshot {
        object_format: fmt,
        ..RepoGitSnapshot::default()
    };
    objects
        .put(
            &snapshot_key,
            encode_git_snapshot_ndjson_gz(&empty_snap).unwrap(),
            PutOptions {
                content_type: Some("application/gzip".into()),
                ..PutOptions::default()
            },
        )
        .await
        .unwrap();

    let rp_body = build_receive_pack_body(
        Oid::null(fmt),
        commit_oid,
        "refs/heads/main",
        "report-status",
        &pack_bytes,
    );
    // Split across two concatenated RFC 1952 gzip members to verify
    // `MultiGzDecoder` over real h2c transport.
    let split = rp_body.len() / 2;
    let mut multi_gz = Vec::new();
    for part in [&rp_body[..split], &rp_body[split..]] {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(part).unwrap();
        multi_gz.extend_from_slice(&enc.finish().unwrap());
    }

    let rp_authed = h2c_client
        .post(format!("http://{addr}/_internal/compute/receive-pack"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .header(header::CONTENT_ENCODING, "gzip")
        .header(COMPUTE_HEADER_REPO_DID, repo_did.as_str())
        .header(COMPUTE_HEADER_OBJECT_FORMAT, "sha1")
        .header(COMPUTE_HEADER_SNAPSHOT_KEY, &snapshot_key)
        .body(multi_gz)
        .send()
        .await
        .unwrap();
    assert_eq!(rp_authed.status(), StatusCode::OK);
    assert_eq!(rp_authed.version(), Version::HTTP_2);
    let rp_res: OffloadedReceivePackResult = rp_authed.json().await.unwrap();
    assert!(rp_res.unpack_error.is_none());
    let pack = rp_res.pack.expect("receive-pack produced pack summary");
    assert_eq!(pack.object_count, 3);
    let pack_key = pack_object_key(&repo_did, &pack.pack_id);
    let stored_pack = objects.get(&pack_key).await.unwrap().unwrap();
    match pack.index {
        PackIndex::Inline { objects, .. } => assert!(objects.iter().any(|o| o.oid == blob_oid)),
        PackIndex::Staged { .. } => panic!("expected inline index for 3-object pack"),
    }

    // 3. Unsupported Content-Encoding is rejected with 415 over h2c (no bogus
    //    `X-Prusik-Size-Limit`).
    let bad_enc = h2c_client
        .post(format!("http://{addr}/_internal/compute/receive-pack"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .header(header::CONTENT_ENCODING, "br")
        .header(COMPUTE_HEADER_REPO_DID, repo_did.as_str())
        .header(COMPUTE_HEADER_OBJECT_FORMAT, "sha1")
        .header(COMPUTE_HEADER_SNAPSHOT_KEY, &snapshot_key)
        .body(rp_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_enc.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(bad_enc.headers().get(COMPUTE_HEADER_SIZE_LIMIT).is_none());

    // 4. `ArchiveWireMode::Xrpc` enforces `If-Match` over h2c, returning 412
    //    Precondition Failed on ETag mismatch.
    let ingested = ingest_pack(
        stored_pack,
        &pack.pack_id,
        fmt,
        PackLimits::native_default(),
        None,
        &[commit_oid],
    )
    .await
    .unwrap();
    let mut refs = BTreeMap::new();
    refs.insert(RefName::new("refs/heads/main").unwrap(), commit_oid);
    let populated_snap_key = staged_snapshot_key(
        &repo_did,
        &Tid::from_parts(1_700_000_000_000_001, 1).unwrap(),
    );
    objects
        .put(
            &populated_snap_key,
            encode_git_snapshot_ndjson_gz(&RepoGitSnapshot {
                object_format: fmt,
                default_branch: Some(BranchName::new("main").unwrap()),
                refs,
                packs: vec![PackMeta {
                    pack_id: pack.pack_id,
                    level: 0,
                    byte_size: ingested.pack_bytes.len() as u64,
                    object_count: ingested.object_count,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: UnixSeconds::new(1_700_000_000),
                    clean: false,
                }],
                objects: ingested.objects,
                commits: ingested.commits,
            })
            .unwrap(),
            PutOptions::default(),
        )
        .await
        .unwrap();

    let arch_412 = h2c_client
        .post(format!("http://{addr}/_internal/compute/archive"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .json(&ArchiveComputeRequest {
            repo_did,
            object_format: fmt,
            snapshot_key: populated_snap_key,
            refspec: "main".into(),
            prefix: "demo".into(),
            format: "tar.gz".into(),
            wire: ArchiveWireMode::Xrpc {
                visibility: Visibility::Public,
                service_url: "https://knot.example.test".into(),
                if_match: Some("\"wrong-etag\"".into()),
                if_none_match: None,
                if_range: None,
                range: None,
            },
        })
        .send()
        .await
        .unwrap();
    assert_eq!(arch_412.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(arch_412.version(), Version::HTTP_2);

    // 5. No signing key file or local SQLite registry DB was created.
    assert!(!dir.path().join("signing.key").exists());
    assert!(!dir.path().join("registry.sqlite").exists());

    shutdown.cancel();
    server.await.unwrap();
}

#[tokio::test]
async fn prusik_compute_binary_serves_health_over_http1_and_h2c() {
    let dir = tempfile::tempdir().unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let child = Command::new(env!("CARGO_BIN_EXE_prusik"))
        .args([
            "compute",
            "--listen",
            &addr.to_string(),
            "--compute-secret",
            "binary-compute-secret",
            "--data-dir",
            dir.path().to_str().unwrap(),
        ])
        .env_remove("PRUSIK_COMPUTE_SECRET")
        .env_remove("PRUSIK_SIGNING_KEY_HEX")
        .env_remove("PRUSIK_SIGNING_KEY_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let http1_client = reqwest::Client::builder().http1_only().build().unwrap();
    let h2c_client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .unwrap();

    let mut ready = false;
    for _ in 0..50 {
        if let Ok(resp) = http1_client
            .get(format!("http://{addr}/xrpc/_health"))
            .send()
            .await
            && resp.status() == StatusCode::OK
        {
            assert_eq!(resp.version(), Version::HTTP_11);
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["mode"], "compute");
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "prusik compute binary did not become ready on {addr}"
    );

    let h2c_resp = h2c_client
        .get(format!("http://{addr}/xrpc/_health"))
        .send()
        .await
        .unwrap();
    assert_eq!(h2c_resp.status(), StatusCode::OK);
    assert_eq!(h2c_resp.version(), Version::HTTP_2);
    assert!(!dir.path().join("signing.key").exists());
}

#[test]
fn compute_binary_fails_fast_when_secret_missing() {
    let dir = tempfile::tempdir().unwrap();
    let missing_secret = Command::new(env!("CARGO_BIN_EXE_prusik"))
        .arg("compute")
        .arg("--data-dir")
        .arg(dir.path())
        .env_remove("PRUSIK_COMPUTE_SECRET")
        .env_remove("PRUSIK_SIGNING_KEY_HEX")
        .env_remove("PRUSIK_SIGNING_KEY_FILE")
        .output()
        .unwrap();
    assert!(
        !missing_secret.status.success(),
        "prusik compute must fail fast when PRUSIK_COMPUTE_SECRET is missing"
    );
    assert!(!dir.path().join("signing.key").exists());
}
