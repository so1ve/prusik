#![forbid(unsafe_code)]
//! Integration tests for `prusik compute` stateless offload mode and cleartext
//! HTTP/2 (`h2c`) support.

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use http::{StatusCode, Version, header};
use prusik::compute::server::{HEADER_OBJECT_FORMAT, HEADER_REPO_DID};
use prusik::{
    ComputeServerState, DEFAULT_MAX_BODY_BYTES, HttpLimits, ObjectStoreAdapter, serve_compute,
};
use prusik_git::{try_compute_object_oid, write_pack_from_objects};
use prusik_ports::{HeavyIngestRequest, ObjectStore, PortError, PreparedPackSummary};
use prusik_testutil::git_fixtures::build_receive_pack_body;
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimits, RepoDid};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve_compute(listener, state, async {
            let _ = shutdown_rx.await;
        })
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
        assert!(body["version"].as_str().unwrap().starts_with("knot "));
        assert_eq!(body["mode"], "compute");
    }

    // 2. Public knot routes and subscribeRepos WebSocket return 404.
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

    // 3. /_internal/compute/ingest-pack rejects missing/invalid Bearer with 401
    //    and succeeds with 200 when authenticated.
    let repo_did = RepoDid::new("did:plc:computemode0001").unwrap();
    let blob = b"stateless compute pack blob\n";
    let blob_oid = try_compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob).unwrap();
    let (pack_bytes, _) =
        write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, blob.as_slice())])
            .unwrap();
    let ingest_req = HeavyIngestRequest {
        repo_did: repo_did.clone(),
        object_format: ObjectFormat::Sha1,
        staging_key: None,
        pack_bytes: Some(pack_bytes.clone()),
        ref_commands: Vec::new(),
        limits: PackLimits::native_default(),
        git_snapshot: None,
        snapshot_key: None,
    };

    let unauth = http1_client
        .post(format!("http://{addr}/_internal/compute/ingest-pack"))
        .json(&ingest_req)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let authed = http1_client
        .post(format!("http://{addr}/_internal/compute/ingest-pack"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .json(&ingest_req)
        .send()
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);
    let summary: PreparedPackSummary = authed.json().await.unwrap();
    assert_eq!(summary.object_count, 1);
    assert_eq!(summary.objects[0].oid, blob_oid);
    assert!(
        objects
            .head(summary.pack_key.as_deref().unwrap())
            .await
            .unwrap()
            .is_some()
    );

    // 4. /_internal/compute/receive-pack works over cleartext HTTP/2 (h2c),
    //    requiring Bearer auth (401 without, 200 with).
    let rp_body = build_receive_pack_body(
        Oid::null_sha1(),
        blob_oid,
        "refs/heads/main",
        "report-status",
        &pack_bytes,
    );
    let rp_unauth = h2c_client
        .post(format!("http://{addr}/_internal/compute/receive-pack"))
        .header(HEADER_REPO_DID, repo_did.as_str())
        .header(HEADER_OBJECT_FORMAT, "sha1")
        .body(rp_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(rp_unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(rp_unauth.version(), Version::HTTP_2);

    let rp_authed = h2c_client
        .post(format!("http://{addr}/_internal/compute/receive-pack"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .header(HEADER_REPO_DID, repo_did.as_str())
        .header(HEADER_OBJECT_FORMAT, "sha1")
        .body(rp_body)
        .send()
        .await
        .unwrap();
    assert_eq!(rp_authed.status(), StatusCode::OK);
    assert_eq!(rp_authed.version(), Version::HTTP_2);
    let rp_json: Value = rp_authed.json().await.unwrap();
    assert!(rp_json["unpack_error"].is_null());
    assert_eq!(rp_json["pack"]["object_count"], 1);

    // 5. No signing key file or local SQLite registry DB was created.
    assert!(!dir.path().join("signing.key").exists());
    assert!(!dir.path().join("registry.sqlite").exists());

    let _ = shutdown_tx.send(());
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
fn compute_rejects_missing_or_blank_secret_at_startup() {
    let err = ComputeServerState::stateless(
        Arc::new(ObjectStoreAdapter::in_memory()),
        HttpLimits::default(),
        "   ",
        DEFAULT_MAX_BODY_BYTES,
    )
    .err()
    .unwrap();
    assert!(matches!(err, PortError::InvalidInput(_)));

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

    let blank_secret = Command::new(env!("CARGO_BIN_EXE_prusik"))
        .args(["compute", "--compute-secret", "   ", "--data-dir"])
        .arg(dir.path())
        .env_remove("PRUSIK_COMPUTE_SECRET")
        .output()
        .unwrap();
    assert!(
        !blank_secret.status.success(),
        "prusik compute must fail fast when --compute-secret is blank"
    );
    assert!(!dir.path().join("signing.key").exists());

    // Old `--compute-only` flag is removed from `prusik serve`.
    let removed_flag = Command::new(env!("CARGO_BIN_EXE_prusik"))
        .args(["serve", "--compute-only"])
        .output()
        .unwrap();
    assert!(
        !removed_flag.status.success(),
        "prusik serve --compute-only must be rejected"
    );

    // Zero-arg invocation prints usage and exits non-zero (explicit subcommand
    // required).
    let zero_arg = Command::new(env!("CARGO_BIN_EXE_prusik")).output().unwrap();
    assert!(!zero_arg.status.success());
}
