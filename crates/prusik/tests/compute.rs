#![forbid(unsafe_code)]
//! Integration tests for `prusik compute` stateless offload mode and cleartext
//! HTTP/2 (`h2c`) support.

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use http::{StatusCode, Version, header};
use prusik::compute::server::{HEADER_OBJECT_FORMAT, HEADER_REPO_DID, HEADER_SNAPSHOT_KEY};
use prusik::{
    ComputeServerState, DEFAULT_MAX_BODY_BYTES, HttpLimits, ObjectStoreAdapter, serve_compute,
};
use prusik_git::pack_object_key;
use prusik_ports::{
    CompactionRequest, ObjectStore, OffloadedCompactionResult, OffloadedReceivePackResult,
    PackIndex, PutOptions, RepoGitSnapshot, encode_git_snapshot_ndjson_gz, staged_snapshot_key,
};
use prusik_testutil::git_fixtures::{build_receive_pack_body, compute_object_oid};
use prusik_testutil::write_pack_from_objects;
use prusik_types::{ObjectFormat, ObjectKind, Oid, RepoDid, Tid};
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
async fn compute_serves_health_and_compute_over_http1_and_h2c_without_signing_key() {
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
    //    (h2c).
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

    // 2. Public knot routes, subscribeRepos WebSocket, and deleted ingest-pack
    //    return 404.
    for public_path in [
        "/.well-known/did.json",
        "/xrpc/com.atproto.sync.subscribeRepos",
        "/xrpc/org.tangled.knot.describeKnot",
        "/",
    ] {
        let resp = http1_client
            .get(format!("http://{addr}{public_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for {public_path} in compute mode"
        );
    }
    let removed_ingest = http1_client
        .post(format!("http://{addr}/_internal/compute/ingest-pack"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(removed_ingest.status(), StatusCode::NOT_FOUND);

    // 3. Stage an empty RepoGitSnapshot and test stateless
    //    /_internal/compute/receive-pack over cleartext HTTP/2 (h2c): 401
    //    without auth, 400 without X-Prusik-Snapshot-Key, 200 with both.
    let repo_did = RepoDid::new("did:plc:computemode0001").unwrap();
    let blob = b"stateless compute pack blob\n";
    let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob);
    let (pack_bytes, _) =
        write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, blob.as_slice())]);
    let snapshot_key = staged_snapshot_key(
        &repo_did,
        &Tid::from_parts(1_700_000_000_000_000, 1).unwrap(),
    );
    let empty_snap = RepoGitSnapshot {
        object_format: ObjectFormat::Sha1,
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
        Oid::null(ObjectFormat::Sha1),
        blob_oid,
        "refs/heads/main",
        "report-status",
        &pack_bytes,
    );
    let rp_unauth = h2c_client
        .post(format!("http://{addr}/_internal/compute/receive-pack"))
        .header(HEADER_REPO_DID, repo_did.as_str())
        .header(HEADER_OBJECT_FORMAT, "sha1")
        .header(HEADER_SNAPSHOT_KEY, &snapshot_key)
        .body(rp_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(rp_unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(rp_unauth.version(), Version::HTTP_2);

    let rp_no_snap = h2c_client
        .post(format!("http://{addr}/_internal/compute/receive-pack"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .header(HEADER_REPO_DID, repo_did.as_str())
        .header(HEADER_OBJECT_FORMAT, "sha1")
        .body(rp_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(rp_no_snap.status(), StatusCode::BAD_REQUEST);
    assert_eq!(rp_no_snap.version(), Version::HTTP_2);

    let rp_authed = h2c_client
        .post(format!("http://{addr}/_internal/compute/receive-pack"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .header(HEADER_REPO_DID, repo_did.as_str())
        .header(HEADER_OBJECT_FORMAT, "sha1")
        .header(HEADER_SNAPSHOT_KEY, &snapshot_key)
        .body(rp_body)
        .send()
        .await
        .unwrap();
    assert_eq!(rp_authed.status(), StatusCode::OK);
    assert_eq!(rp_authed.version(), Version::HTTP_2);
    let rp_res: OffloadedReceivePackResult = rp_authed.json().await.unwrap();
    assert!(rp_res.unpack_error.is_none());
    let pack = rp_res.pack.expect("receive-pack produced pack summary");
    assert_eq!(pack.object_count, 1);
    assert!(
        objects
            .head(&pack_object_key(&repo_did, &pack.pack_id))
            .await
            .unwrap()
            .is_some()
    );
    match pack.index {
        PackIndex::Inline { objects, .. } => assert_eq!(objects[0].oid, blob_oid),
        PackIndex::Staged { .. } => panic!("expected inline index for 1-object pack"),
    }

    // 4. /_internal/compute/compact rejects missing auth (401) and succeeds
    //    (200) against the staged empty snapshot.
    let compact_req = CompactionRequest {
        repo_did: repo_did.clone(),
        object_format: ObjectFormat::Sha1,
        snapshot_key: snapshot_key.clone(),
    };
    let compact_unauth = http1_client
        .post(format!("http://{addr}/_internal/compute/compact"))
        .json(&compact_req)
        .send()
        .await
        .unwrap();
    assert_eq!(compact_unauth.status(), StatusCode::UNAUTHORIZED);

    let compact_ok = http1_client
        .post(format!("http://{addr}/_internal/compute/compact"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .json(&compact_req)
        .send()
        .await
        .unwrap();
    assert_eq!(compact_ok.status(), StatusCode::OK);
    let compact_res: OffloadedCompactionResult = compact_ok.json().await.unwrap();
    assert!(compact_res.plan.is_none());
    assert!(compact_res.summary.new_pack_id.is_none());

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
