use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use prusik_atproto::parse_service_jwt;
use prusik_core::lfs::LFS_GC_GRACE_SECS;
use prusik_core::{CoreBody, CoreResponse, LfsSweepOutcome};
use prusik_ports::{
    BoxFuture, GitMetaReader, HttpClient, HttpRequest, NotifyRetryJob, NotifyRetryQueue,
    ObjectStore, PackLocation, PortError, PresignMethod, PresignRequest, PresignedUrl,
    RepoMetaStore, StoredLfsObject,
};
use prusik_types::{ObjectKind, Oid, RepoDid, ServiceDid, Sha256Digest, UnixSeconds};

use crate::adapters::BridgePorts;
use crate::bridge::{HostBridge, RawHttpFetchResponse};
use crate::dto::{R2StreamSpec, RpcEnvelope, WasmHttpRequest};
use crate::{
    build_car_bytes, core_response_to_outcome, execute_http, execute_run_lfs_gc,
    execute_sign_service_jwt, parse_signing_key,
};

const TEST_SIGNING_KEY_HEX: &str =
    "0303030303030303030303030303030303030303030303030303030303030303";

#[derive(Default)]
struct StubState {
    http_req_jsons: Vec<String>,
    http_response: Option<Result<RawHttpFetchResponse, PortError>>,
    presign_req_jsons: Vec<String>,
    presign_response: Option<Option<String>>,
    repo_rpc_calls: Vec<(String, String, String)>,
    repo_rpc_response: Option<String>,
    notify_retry_jobs: Vec<String>,
}

#[derive(Clone, Default)]
struct StubHostBridge {
    state: Arc<Mutex<StubState>>,
}

impl HostBridge for StubHostBridge {
    fn r2_head<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async { Ok(None) })
    }

    fn r2_get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async { Ok(None) })
    }

    fn r2_get_range<'a>(
        &'a self,
        key: &'a str,
        _start: u64,
        _end: u64,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        let key = key.to_owned();
        Box::pin(async move { Err(PortError::NotFound(key)) })
    }

    fn r2_put<'a>(
        &'a self,
        _key: &'a str,
        _body: Bytes,
        _opts_json: String,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }

    fn r2_delete_batch<'a>(&'a self, _keys_json: String) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }

    fn r2_list<'a>(
        &'a self,
        _prefix: &'a str,
        _cursor: Option<&'a str>,
        _limit: u32,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async { Ok(r#"{"objects":[],"next_cursor":null}"#.to_owned()) })
    }

    fn r2_presign<'a>(
        &'a self,
        req_json: String,
    ) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        let mut guard = self.state.lock().unwrap();
        guard.presign_req_jsons.push(req_json);
        let resp = guard.presign_response.clone().flatten();
        Box::pin(async move { Ok(resp) })
    }

    fn repo_rpc<'a>(
        &'a self,
        repo_did: &'a str,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let mut guard = self.state.lock().unwrap();
        guard
            .repo_rpc_calls
            .push((repo_did.to_owned(), method.to_owned(), payload_json));
        let resp = guard
            .repo_rpc_response
            .clone()
            .unwrap_or_else(|| r#"{"ok":null}"#.to_owned());
        Box::pin(async move { Ok(resp) })
    }

    fn registry_rpc<'a>(
        &'a self,
        method: &'a str,
        _payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let msg = format!("unexpected registryRpc: {method}");
        Box::pin(async move { Err(PortError::Unsupported(msg)) })
    }

    fn firehose_rpc<'a>(
        &'a self,
        method: &'a str,
        _payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let msg = format!("unexpected firehoseRpc: {method}");
        Box::pin(async move { Err(PortError::Unsupported(msg)) })
    }

    fn http_fetch<'a>(
        &'a self,
        req_json: String,
        _body: Bytes,
    ) -> BoxFuture<'a, Result<RawHttpFetchResponse, PortError>> {
        let mut guard = self.state.lock().unwrap();
        guard.http_req_jsons.push(req_json);
        let resp = guard.http_response.clone().unwrap_or_else(|| {
            Ok(RawHttpFetchResponse {
                status: 200,
                headers_json: r#"[["content-type","application/octet-stream"]]"#.to_owned(),
                body: Bytes::new(),
            })
        });
        Box::pin(async move { resp })
    }

    fn has_notify_retry(&self) -> bool {
        true
    }

    fn enqueue_notify_retry<'a>(
        &'a self,
        job_json: String,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.state.lock().unwrap().notify_retry_jobs.push(job_json);
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn core_response_to_outcome_marshals_bytes_and_r2_stream_specs() {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("image/png"));
    headers.insert("content-length", HeaderValue::from_static("2048"));

    let bytes_out = core_response_to_outcome(CoreResponse {
        status: StatusCode::OK,
        headers: headers.clone(),
        body: CoreBody::Bytes(Bytes::from_static(b"hello")),
    })
    .unwrap();
    assert_eq!(bytes_out.status, 200);
    assert_eq!(bytes_out.body, b"hello");
    assert_eq!(bytes_out.r2_stream_json, None);
    let pairs: Vec<(String, String)> = serde_json::from_str(&bytes_out.headers_json).unwrap();
    assert!(pairs.contains(&("content-type".to_owned(), "image/png".to_owned())));

    let range_out = core_response_to_outcome(CoreResponse {
        status: StatusCode::PARTIAL_CONTENT,
        headers,
        body: CoreBody::ObjectRange {
            key: "lfs/did:plc:repo/abcd".to_owned(),
            offset: Some(10),
            length: Some(20),
        },
    })
    .unwrap();
    assert_eq!(range_out.status, 206);
    assert!(range_out.body.is_empty());
    let spec: R2StreamSpec =
        serde_json::from_str(range_out.r2_stream_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        spec,
        R2StreamSpec {
            key: "lfs/did:plc:repo/abcd".to_owned(),
            offset: Some(10),
            length: Some(20),
        }
    );
}

#[test]
fn http_client_adapter_forwards_optional_max_response_bytes_and_validates_response() {
    let bridge = Arc::new(StubHostBridge::default());
    let ports = BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>);
    let url = url::Url::parse("https://git.example.com/repo.git/git-upload-pack").unwrap();

    futures::executor::block_on(async {
        let ok = ports
            .execute(HttpRequest::get(url.clone()).with_max_response_bytes(48 * 1024 * 1024))
            .await
            .unwrap();
        assert_eq!(ok.status, StatusCode::OK);
        let _ = ports.execute(HttpRequest::get(url.clone())).await.unwrap();

        bridge.state.lock().unwrap().http_response = Some(Ok(RawHttpFetchResponse {
            status: 99,
            headers_json: "[]".to_owned(),
            body: Bytes::new(),
        }));
        let bad_status = ports.execute(HttpRequest::get(url)).await.unwrap_err();
        assert!(matches!(bad_status, PortError::Corrupt(_)));
    });

    let recorded = &bridge.state.lock().unwrap().http_req_jsons;
    let first: serde_json::Value = serde_json::from_str(&recorded[0]).unwrap();
    let second: serde_json::Value = serde_json::from_str(&recorded[1]).unwrap();
    assert_eq!(
        first["max_response_bytes"],
        serde_json::json!(48 * 1024 * 1024)
    );
    assert!(second.get("max_response_bytes").is_none());
}

#[test]
fn lookup_objects_and_notify_retry_adapters_marshal_wire_payloads() {
    let bridge = Arc::new(StubHostBridge::default());
    let ports = BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>);
    let repo = RepoDid::new("did:plc:wasmrepo00000000000001").unwrap();
    let oid = Oid::from_hex(&"a".repeat(64)).unwrap();

    let expected_loc = PackLocation {
        oid,
        kind: ObjectKind::Blob,
        pack_id: "p1".to_owned(),
        pack_offset: 12,
        compressed_len: 10,
        uncompressed_len: 20,
        delta_base: None,
    };
    bridge.state.lock().unwrap().repo_rpc_response =
        Some(serde_json::to_string(&RpcEnvelope::Ok(vec![expected_loc.clone()])).unwrap());

    futures::executor::block_on(async {
        let found = ports.lookup_objects(&repo, &[oid], 50).await.unwrap();
        assert_eq!(found, vec![expected_loc]);

        bridge.state.lock().unwrap().repo_rpc_response = Some(
            serde_json::to_string(&RpcEnvelope::<Vec<PackLocation>>::Err(PortError::NotFound(
                "missing repo".into(),
            )))
            .unwrap(),
        );
        let err = ports.lookup_objects(&repo, &[oid], 0).await.unwrap_err();
        assert_eq!(err, PortError::NotFound("missing repo".into()));

        let job = NotifyRetryJob {
            audience: ServiceDid::new("did:web:indexer.example.com").unwrap(),
            url: "https://indexer.example.com/xrpc/org.tangled.space.notifyWrite".to_owned(),
            lxm: "org.tangled.space.notifyWrite".to_owned(),
            body_json: r#"{"space":"did:plc:wasmrepo00000000000001"}"#.to_owned(),
            repo_did: repo.clone(),
            rev: Some("3lubrptx57d22".to_owned()),
        };
        ports.enqueue(job.clone()).await.unwrap();

        let state = bridge.state.lock().unwrap();
        let (called_repo, method, payload) = &state.repo_rpc_calls[0];
        assert_eq!(called_repo, repo.as_str());
        assert_eq!(method, "lookupObjects");
        let parsed: serde_json::Value = serde_json::from_str(payload).unwrap();
        assert_eq!(parsed["max_delta_depth"], serde_json::json!(50));
        assert_eq!(parsed["oids"], serde_json::json!([oid.to_hex()]));

        assert_eq!(state.notify_retry_jobs.len(), 1);
        let decoded_job: NotifyRetryJob =
            serde_json::from_str(&state.notify_retry_jobs[0]).unwrap();
        assert_eq!(decoded_job, job);
    });
}

#[test]
fn lfs_repo_meta_and_presign_adapters_marshal_wire_payloads() {
    let bridge = Arc::new(StubHostBridge::default());
    let ports = BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>);
    let repo = RepoDid::new("did:plc:wasmlfs000000000000001").unwrap();
    let d1 = Sha256Digest::hash(b"lfs-one");
    let d2 = Sha256Digest::hash(b"lfs-two");

    futures::executor::block_on(async {
        let mut lookup_wire = HashMap::new();
        lookup_wire.insert(d1.to_hex(), 1234u64);
        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(lookup_wire)).unwrap());
        let found = ports.lookup_lfs_objects(&repo, &[d1, d2]).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found.get(&d1), Some(&1234));

        // Invalid hex key returned from RepoDO surfaces as PortError::Corrupt.
        let mut corrupt_wire = HashMap::new();
        corrupt_wire.insert("not-hex".to_owned(), 10u64);
        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(corrupt_wire)).unwrap());
        let err = ports.lookup_lfs_objects(&repo, &[d1]).await.unwrap_err();
        assert!(matches!(err, PortError::Corrupt(_)));

        let stored = vec![
            StoredLfsObject {
                oid: d1,
                size: 1234,
                created_at: UnixSeconds::new(1_700_000_001),
            },
            StoredLfsObject {
                oid: d2,
                size: 5678,
                created_at: UnixSeconds::new(1_700_000_002),
            },
        ];
        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(stored.clone())).unwrap());
        assert_eq!(ports.list_lfs_objects(&repo).await.unwrap(), stored);

        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(2u64)).unwrap());
        assert_eq!(ports.delete_lfs_objects(&repo, &[d1, d2]).await.unwrap(), 2);

        let presigned_resp = PresignedUrl {
            url: url::Url::parse("https://acct.r2.cloudflarestorage.com/bucket/key?sig=1").unwrap(),
            headers: vec![
                (
                    "Content-Type".to_owned(),
                    "application/octet-stream".to_owned(),
                ),
                ("If-None-Match".to_owned(), "*".to_owned()),
                (
                    "x-amz-checksum-sha256".to_owned(),
                    "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_owned(),
                ),
            ],
            expires_at_secs: 1_700_000_900,
        };
        bridge.state.lock().unwrap().presign_response =
            Some(Some(serde_json::to_string(&presigned_resp).unwrap()));

        let put_presigned = ports
            .presign(PresignRequest {
                method: PresignMethod::Put,
                key: format!("lfs/{repo}/{}", d1.to_hex()),
                expires_secs: 900,
                content_type: Some("application/octet-stream".to_owned()),
                content_length: Some(1234),
                checksum_sha256_b64: Some(
                    "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_owned(),
                ),
                if_none_match_star: true,
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(put_presigned, presigned_resp);

        bridge.state.lock().unwrap().presign_response = Some(None);
        assert_eq!(
            ports
                .presign(PresignRequest {
                    method: PresignMethod::Get,
                    key: format!("lfs/{repo}/{}", d1.to_hex()),
                    expires_secs: 900,
                    content_type: None,
                    content_length: None,
                    checksum_sha256_b64: None,
                    if_none_match_star: false,
                })
                .await
                .unwrap(),
            None
        );
    });

    let state = bridge.state.lock().unwrap();
    assert_eq!(state.repo_rpc_calls[0].1, "lookupLfsObjects");
    let lookup_payload: serde_json::Value =
        serde_json::from_str(&state.repo_rpc_calls[0].2).unwrap();
    assert_eq!(
        lookup_payload,
        serde_json::json!({ "oids": [d1.to_hex(), d2.to_hex()] })
    );
    assert_eq!(state.repo_rpc_calls[2].1, "listLfsObjects");
    assert_eq!(state.repo_rpc_calls[2].2, "{}");
    assert_eq!(state.repo_rpc_calls[3].1, "deleteLfsObjects");
    let delete_payload: serde_json::Value =
        serde_json::from_str(&state.repo_rpc_calls[3].2).unwrap();
    assert_eq!(
        delete_payload,
        serde_json::json!({ "oids": [d1.to_hex(), d2.to_hex()] })
    );

    let put_req: serde_json::Value = serde_json::from_str(&state.presign_req_jsons[0]).unwrap();
    assert_eq!(put_req["method"], serde_json::json!("PUT"));
    assert_eq!(put_req["content_length"], serde_json::json!(1234));
    assert_eq!(
        put_req["checksum_sha256_b64"],
        serde_json::json!("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=")
    );
    assert_eq!(put_req["if_none_match_star"], serde_json::json!(true));

    let get_req: serde_json::Value = serde_json::from_str(&state.presign_req_jsons[1]).unwrap();
    assert_eq!(get_req["method"], serde_json::json!("GET"));
    assert!(get_req.get("content_length").is_none());
    assert!(get_req.get("checksum_sha256_b64").is_none());
    assert!(get_req.get("if_none_match_star").is_none());
}

#[test]
fn sign_service_jwt_and_wasm_boundary_parsers_reject_invalid_inputs() {
    let tok1 = execute_sign_service_jwt(
        "knot.example.com",
        TEST_SIGNING_KEY_HEX,
        "did:web:indexer.example.com",
        "org.tangled.space.notifyWrite",
    )
    .unwrap();
    let tok2 = execute_sign_service_jwt(
        "knot.example.com",
        TEST_SIGNING_KEY_HEX,
        "did:web:indexer.example.com",
        "org.tangled.knot.notifyLeaseChanged",
    )
    .unwrap();

    let p1 = parse_service_jwt(&tok1).unwrap();
    let p2 = parse_service_jwt(&tok2).unwrap();
    assert_eq!(p1.claims.iss.as_str(), "did:web:knot.example.com");
    assert_eq!(p1.claims.aud_did, "did:web:indexer.example.com");
    assert_eq!(p1.claims.exp - p1.claims.iat, 60);
    assert_ne!(p1.claims.jti, p2.claims.jti);

    let pubkey = prusik_atproto::decode_multikey(
        &parse_signing_key(TEST_SIGNING_KEY_HEX).unwrap().multikey(),
    )
    .unwrap();
    p1.verify_signature(&pubkey).unwrap();
    p2.verify_signature(&pubkey).unwrap();

    assert!(
        execute_sign_service_jwt(
            "",
            TEST_SIGNING_KEY_HEX,
            "did:web:indexer.example.com",
            "org.tangled.space.notifyWrite",
        )
        .is_err()
    );
    assert!(
        execute_sign_service_jwt(
            "knot.example.com",
            "not-hex",
            "did:web:indexer.example.com",
            "org.tangled.space.notifyWrite",
        )
        .is_err()
    );
    assert!(
        execute_sign_service_jwt(
            "knot.example.com",
            TEST_SIGNING_KEY_HEX,
            "did:web:indexer.example.com",
            "not-an-nsid",
        )
        .is_err()
    );

    assert!(build_car_bytes("not-a-cid", b"", "[]", None).is_err());

    let bridge = Arc::new(StubHostBridge::default()) as Arc<dyn HostBridge>;
    futures::executor::block_on(async {
        let bad_req = execute_http(
            "{not-json",
            Vec::new(),
            "{}",
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await;
        assert!(bad_req.is_err());

        let bad_method = serde_json::to_string(&WasmHttpRequest {
            method: "BAD METHOD".to_owned(),
            path: "/".to_owned(),
            query: None,
            headers: Vec::new(),
        })
        .unwrap();
        assert!(
            execute_http(&bad_method, Vec::new(), "{}", TEST_SIGNING_KEY_HEX, bridge)
                .await
                .is_err()
        );
    });
}

#[test]
fn execute_run_lfs_gc_marshals_sweep_outcome_and_validates_repo_did() {
    let config_json =
        r#"{"hostname":"knot.example.com","service_url":"https://knot.example.com","admins":[]}"#;
    let repo_did = "did:plc:wasmlfsgc00000000000001";
    let bridge = Arc::new(StubHostBridge::default());
    let dyn_bridge = Arc::clone(&bridge) as Arc<dyn HostBridge>;

    futures::executor::block_on(async {
        assert!(
            execute_run_lfs_gc(
                "not-a-did",
                config_json,
                TEST_SIGNING_KEY_HEX,
                Arc::clone(&dyn_bridge),
            )
            .await
            .is_err()
        );

        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::<Vec<StoredLfsObject>>::Ok(vec![])).unwrap());
        let empty_json = execute_run_lfs_gc(
            repo_did,
            config_json,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&dyn_bridge),
        )
        .await
        .unwrap();
        let empty_outcome: LfsSweepOutcome = serde_json::from_str(&empty_json).unwrap();
        assert_eq!(empty_outcome, LfsSweepOutcome::default());

        let now_secs = (crate::bridge::platform_now_unix_micros() / 1_000_000) as i64;
        let fresh_created = UnixSeconds::new(now_secs.saturating_sub(60));
        let fresh_obj = StoredLfsObject {
            oid: Sha256Digest::hash(b"fresh-lfs-blob"),
            size: 14,
            created_at: fresh_created,
        };
        bridge.state.lock().unwrap().repo_rpc_calls.clear();
        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(vec![fresh_obj])).unwrap());

        let fresh_json = execute_run_lfs_gc(
            repo_did,
            config_json,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&dyn_bridge),
        )
        .await
        .unwrap();
        let fresh_outcome: LfsSweepOutcome = serde_json::from_str(&fresh_json).unwrap();
        assert_eq!(
            fresh_outcome,
            LfsSweepOutcome {
                deleted: 0,
                next_due_at: Some(fresh_created.saturating_add_secs(LFS_GC_GRACE_SECS)),
            }
        );

        let calls = &bridge.state.lock().unwrap().repo_rpc_calls;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, repo_did);
        assert_eq!(calls[0].1, "listLfsObjects");
    });
}
