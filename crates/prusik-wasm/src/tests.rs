use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use prusik_atproto::parse_service_jwt;
use prusik_core::{ComputeStreamSpec, CoreBody, CoreResponse};
use prusik_ports::{
    ArchiveComputeRequest, ArchiveWireMode, CommitHead, CompactionIndex, CompactionPlan,
    CompactionRequest, CompactionSummary, ComputeOffload, GitMetaReader, HttpClient, HttpRequest,
    ListPage, LocalForkRequest, NotifyRegistration, NotifyRetryJob, NotifyRetryQueue, ObjectMeta,
    ObjectStore, OffloadedCompactionResult, PackLocation, PackMeta, PackState, PortError,
    PresignMethod, PresignRequest, PresignedUrl, PushCommitTx, RecordCommitTx, RegistryStore,
    RemoteSyncSummary, RepoMetaStore, SignedAtCommit, StoredLfsObject, portable_async_trait,
};
use prusik_protocol::lfs::{LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS, LfsSweepOutcome};
use prusik_types::{
    AccountDid, ObjectFormat, ObjectKind, Oid, RecordCid, RecordCollection, RepoDid, ServiceDid,
    Sha256Digest, Tid, UnixSeconds, Visibility,
};

use crate::adapters::BridgePorts;
use crate::bridge::{HostBridge, RawHttpFetchResponse};
use crate::core_runtime::{
    build_car_bytes, build_service, core_response_to_outcome, handle_http_bridge,
    parse_signing_key, run_lfs_gc_bridge, run_unverified_lfs_sweep_bridge, sign_knot_jwt,
};
use crate::dto::{R2StreamSpec, RpcEnvelope, WasmHttpRequest};

const TEST_SIGNING_KEY_HEX: &str =
    "0303030303030303030303030303030303030303030303030303030303030303";

#[derive(Default)]
struct StubState {
    http_req_jsons: Vec<String>,
    http_response: Option<Result<RawHttpFetchResponse, PortError>>,
    presign_req_jsons: Vec<String>,
    presign_response: Option<Option<String>>,
    r2_list_response: Option<String>,
    r2_deleted_batches: Vec<String>,
    repo_rpc_calls: Vec<(String, String, String)>,
    repo_rpc_response: Option<String>,
    registry_rpc_calls: Vec<(String, String)>,
    registry_rpc_response: Option<String>,
    compute_rpc_calls: Vec<(String, String)>,
    compute_rpc_response: Option<String>,
    notify_retry_jobs: Vec<String>,
}

#[derive(Clone, Default)]
struct StubHostBridge {
    state: Arc<Mutex<StubState>>,
}

#[portable_async_trait]
impl HostBridge for StubHostBridge {
    async fn r2_head(&self, _key: &str) -> Result<Option<String>, PortError> {
        Ok(None)
    }

    async fn r2_get(&self, _key: &str) -> Result<Option<Bytes>, PortError> {
        Ok(None)
    }

    async fn r2_get_range(&self, key: &str, _start: u64, _end: u64) -> Result<Bytes, PortError> {
        Err(PortError::NotFound(key.to_owned()))
    }

    async fn r2_put(&self, _key: &str, _body: Bytes, _opts_json: String) -> Result<(), PortError> {
        Ok(())
    }

    async fn r2_delete_batch(&self, keys_json: String) -> Result<(), PortError> {
        self.state
            .lock()
            .unwrap()
            .r2_deleted_batches
            .push(keys_json);

        Ok(())
    }

    async fn r2_list(
        &self,
        _prefix: &str,
        _cursor: Option<&str>,
        _limit: u32,
    ) -> Result<String, PortError> {
        let resp = self
            .state
            .lock()
            .unwrap()
            .r2_list_response
            .clone()
            .unwrap_or_else(|| r#"{"objects":[],"next_cursor":null}"#.to_owned());

        Ok(resp)
    }

    async fn r2_presign(&self, req_json: String) -> Result<Option<String>, PortError> {
        let mut guard = self.state.lock().unwrap();
        guard.presign_req_jsons.push(req_json);

        Ok(guard.presign_response.clone().flatten())
    }

    async fn repo_rpc(
        &self,
        repo_did: &str,
        method: &str,
        payload_json: String,
    ) -> Result<String, PortError> {
        let mut guard = self.state.lock().unwrap();
        guard
            .repo_rpc_calls
            .push((repo_did.to_owned(), method.to_owned(), payload_json));
        let resp = guard
            .repo_rpc_response
            .clone()
            .unwrap_or_else(|| r#"{"ok":null}"#.to_owned());

        Ok(resp)
    }

    async fn registry_rpc(&self, method: &str, payload_json: String) -> Result<String, PortError> {
        let mut guard = self.state.lock().unwrap();
        guard
            .registry_rpc_calls
            .push((method.to_owned(), payload_json));
        if let Some(resp) = guard.registry_rpc_response.clone() {
            return Ok(resp);
        }

        Err(PortError::Unsupported(format!(
            "unexpected registryRpc: {method}"
        )))
    }

    async fn firehose_rpc(&self, method: &str, _payload_json: String) -> Result<String, PortError> {
        Err(PortError::Unsupported(format!(
            "unexpected firehoseRpc: {method}"
        )))
    }

    fn has_compute_rpc(&self) -> bool {
        self.state.lock().unwrap().compute_rpc_response.is_some()
    }

    async fn compute_rpc(&self, method: &str, payload_json: String) -> Result<String, PortError> {
        let mut guard = self.state.lock().unwrap();
        guard
            .compute_rpc_calls
            .push((method.to_owned(), payload_json));
        if let Some(resp) = guard.compute_rpc_response.clone() {
            return Ok(resp);
        }

        Err(PortError::Unsupported(format!(
            "unexpected computeRpc: {method}"
        )))
    }

    async fn http_fetch(
        &self,
        req_json: String,
        _body: Bytes,
    ) -> Result<RawHttpFetchResponse, PortError> {
        let mut guard = self.state.lock().unwrap();
        guard.http_req_jsons.push(req_json);

        guard.http_response.clone().unwrap_or_else(|| {
            Ok(RawHttpFetchResponse {
                status: 200,
                headers_json: r#"[["content-type","application/octet-stream"]]"#.to_owned(),
                body: Bytes::new(),
            })
        })
    }

    fn has_notify_retry(&self) -> bool {
        true
    }

    async fn enqueue_notify_retry(&self, job_json: String) -> Result<(), PortError> {
        self.state.lock().unwrap().notify_retry_jobs.push(job_json);

        Ok(())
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
    assert_eq!(bytes_out.compute_stream_json, None);
    let pairs: Vec<(String, String)> = serde_json::from_str(&bytes_out.headers_json).unwrap();
    assert!(pairs.contains(&("content-type".to_owned(), "image/png".to_owned())));

    let range_out = core_response_to_outcome(CoreResponse {
        status: StatusCode::PARTIAL_CONTENT,
        headers: headers.clone(),
        body: CoreBody::ObjectRange {
            key: "lfs/did:plc:repo/abcd".to_owned(),
            offset: Some(10),
            length: Some(20),
        },
    })
    .unwrap();
    assert_eq!(range_out.status, 206);
    assert!(range_out.body.is_empty());
    assert_eq!(range_out.compute_stream_json, None);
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

    let upload_pack_spec = ComputeStreamSpec::UploadPack {
        repo_did: RepoDid::new("did:plc:wasmstream000000000001").unwrap(),
        object_format: ObjectFormat::Sha256,
        snapshot_key: "staging/snapshots/did:plc:wasmstream000000000001/snap.ndjson.gz".to_owned(),
        request_body_b64: "MDAwMA==".to_owned(),
    };
    let upload_pack_out = core_response_to_outcome(CoreResponse {
        status: StatusCode::OK,
        headers: headers.clone(),
        body: CoreBody::compute_stream(upload_pack_spec.clone()),
    })
    .unwrap();
    assert_eq!(upload_pack_out.status, 200);
    assert!(upload_pack_out.body.is_empty());
    assert_eq!(upload_pack_out.r2_stream_json, None);
    let decoded_up: ComputeStreamSpec =
        serde_json::from_str(upload_pack_out.compute_stream_json.as_deref().unwrap()).unwrap();
    assert_eq!(decoded_up, upload_pack_spec);

    let archive_spec = ComputeStreamSpec::Archive(ArchiveComputeRequest {
        repo_did: RepoDid::new("did:plc:wasmstream000000000001").unwrap(),
        object_format: ObjectFormat::Sha1,
        snapshot_key: "staging/snapshots/did:plc:wasmstream000000000001/arch.ndjson.gz".to_owned(),
        refspec: "main".to_owned(),
        prefix: "demo/".to_owned(),
        format: "tar.gz".to_owned(),
        wire: ArchiveWireMode::Xrpc {
            visibility: Visibility::Public,
            service_url: "https://knot.example.com".to_owned(),
            if_none_match: Some("\"abc\"".to_owned()),
            if_range: None,
            range: Some("bytes=0-127".to_owned()),
        },
    });
    let archive_out = core_response_to_outcome(CoreResponse {
        status: StatusCode::OK,
        headers,
        body: CoreBody::compute_stream(archive_spec.clone()),
    })
    .unwrap();
    assert_eq!(archive_out.status, 200);
    assert!(archive_out.body.is_empty());
    assert_eq!(archive_out.r2_stream_json, None);
    let archive_val: serde_json::Value =
        serde_json::from_str(archive_out.compute_stream_json.as_deref().unwrap()).unwrap();
    assert_eq!(archive_val["kind"], serde_json::json!("archive"));
    assert_eq!(archive_val["mode"], serde_json::json!("xrpc"));
    let decoded_arch: ComputeStreamSpec = serde_json::from_value(archive_val).unwrap();
    assert_eq!(decoded_arch, archive_spec);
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
    assert!(first.get("has_body").is_none());
    assert!(second.get("max_response_bytes").is_none());
    assert!(second.get("has_body").is_none());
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
        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(())).unwrap());
        ports.record_lfs_object(&repo, &d1, 1234).await.unwrap();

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
    assert_eq!(state.repo_rpc_calls[0].1, "recordLfsObject");
    let record_payload: serde_json::Value =
        serde_json::from_str(&state.repo_rpc_calls[0].2).unwrap();
    assert_eq!(
        record_payload,
        serde_json::json!({ "oid": d1.to_hex(), "size": 1234 })
    );
    assert_eq!(state.repo_rpc_calls[1].1, "lookupLfsObjects");
    let lookup_payload: serde_json::Value =
        serde_json::from_str(&state.repo_rpc_calls[1].2).unwrap();
    assert_eq!(
        lookup_payload,
        serde_json::json!({ "oids": [d1.to_hex(), d2.to_hex()] })
    );
    assert_eq!(state.repo_rpc_calls[3].1, "listLfsObjects");
    assert_eq!(state.repo_rpc_calls[3].2, "{}");
    assert_eq!(state.repo_rpc_calls[4].1, "deleteLfsObjects");
    let delete_payload: serde_json::Value =
        serde_json::from_str(&state.repo_rpc_calls[4].2).unwrap();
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
    let tok1 = sign_knot_jwt(
        "knot.example.com",
        TEST_SIGNING_KEY_HEX,
        "did:web:indexer.example.com",
        "org.tangled.space.notifyWrite",
    )
    .unwrap();
    let tok2 = sign_knot_jwt(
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
        sign_knot_jwt(
            "",
            TEST_SIGNING_KEY_HEX,
            "did:web:indexer.example.com",
            "org.tangled.space.notifyWrite",
        )
        .is_err()
    );
    assert!(
        sign_knot_jwt(
            "knot.example.com",
            "not-hex",
            "did:web:indexer.example.com",
            "org.tangled.space.notifyWrite",
        )
        .is_err()
    );
    assert!(
        sign_knot_jwt(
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
        let bad_req = handle_http_bridge(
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
            handle_http_bridge(&bad_method, Vec::new(), "{}", TEST_SIGNING_KEY_HEX, bridge)
                .await
                .is_err()
        );
    });
}

#[test]
fn run_lfs_gc_marshals_sweep_outcome_and_validates_repo_did() {
    let config_json =
        r#"{"hostname":"knot.example.com","service_url":"https://knot.example.com","admins":[]}"#;
    let repo_did = "did:plc:wasmlfsgc00000000000001";
    let bridge = Arc::new(StubHostBridge::default());
    let dyn_bridge = Arc::clone(&bridge) as Arc<dyn HostBridge>;

    futures::executor::block_on(async {
        assert!(
            run_lfs_gc_bridge(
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
        let empty_json = run_lfs_gc_bridge(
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

        let fresh_json = run_lfs_gc_bridge(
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

#[test]
fn unregister_repo_max_numeric_social_rkey_and_run_local_fork_marshal_wire_payloads() {
    let bridge = Arc::new(StubHostBridge::default());
    let ports = BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>);
    let repo = RepoDid::new("did:plc:wasmnewrpc000000000001").unwrap();
    let dest_repo = RepoDid::new("did:plc:wasmnewrpc000000000002").unwrap();
    let collection = RecordCollection::new("org.tangled.track.ticket").unwrap();

    futures::executor::block_on(async {
        bridge.state.lock().unwrap().registry_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(())).unwrap());
        ports.unregister_repo(&repo).await.unwrap();

        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(42u32)).unwrap());
        let max_rkey = ports
            .max_numeric_social_rkey(&repo, &collection)
            .await
            .unwrap();
        assert_eq!(max_rkey, 42);

        let expected_summary = RemoteSyncSummary {
            object_format: ObjectFormat::Sha256,
            default_branch: None,
            pack: None,
            refs: BTreeMap::new(),
        };
        bridge.state.lock().unwrap().compute_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(expected_summary.clone())).unwrap());
        let fork_req = LocalForkRequest {
            source_repo_did: repo.clone(),
            dest_repo_did: dest_repo.clone(),
            object_format: ObjectFormat::Sha256,
            snapshot_key: "staging/snapshots/did:plc:wasmnewrpc000000000001/snap.ndjson.gz"
                .to_owned(),
        };
        let summary = ports.run_local_fork(fork_req.clone()).await.unwrap();
        assert_eq!(summary, expected_summary);

        let state = bridge.state.lock().unwrap();
        assert_eq!(state.registry_rpc_calls.len(), 1);
        assert_eq!(state.registry_rpc_calls[0].0, "unregisterRepo");
        let unreg_payload: serde_json::Value =
            serde_json::from_str(&state.registry_rpc_calls[0].1).unwrap();
        assert_eq!(unreg_payload, serde_json::json!({ "did": repo.as_str() }));

        assert_eq!(state.repo_rpc_calls.len(), 1);
        assert_eq!(state.repo_rpc_calls[0].0, repo.as_str());
        assert_eq!(state.repo_rpc_calls[0].1, "maxNumericSocialRkey");
        let max_rkey_payload: serde_json::Value =
            serde_json::from_str(&state.repo_rpc_calls[0].2).unwrap();
        assert_eq!(
            max_rkey_payload,
            serde_json::json!({ "collection": collection.as_str() })
        );

        assert_eq!(state.compute_rpc_calls.len(), 1);
        assert_eq!(state.compute_rpc_calls[0].0, "runLocalFork");
        let decoded_fork: LocalForkRequest =
            serde_json::from_str(&state.compute_rpc_calls[0].1).unwrap();
        assert_eq!(decoded_fork, fork_req);
    });
}

#[test]
fn run_unverified_lfs_sweep_marshals_outcome_and_deletes_stale_objects() {
    let config_json =
        r#"{"hostname":"knot.example.com","service_url":"https://knot.example.com","admins":[]}"#;
    let repo_did = "did:plc:wasmunverifiedlfs0000001";
    let bridge = Arc::new(StubHostBridge::default());
    let dyn_bridge = Arc::clone(&bridge) as Arc<dyn HostBridge>;

    let stale_oid = Sha256Digest::hash(b"stale-unverified");
    let fresh_oid = Sha256Digest::hash(b"fresh-unverified");
    let now_secs = (crate::bridge::platform_now_unix_micros() / 1_000_000) as i64;
    let stale_ts = now_secs.saturating_sub(LFS_UNVERIFIED_GRACE_SECS + 120);
    let fresh_ts = now_secs.saturating_sub(60);
    let stale_key = format!("lfs/{repo_did}/{}", stale_oid.to_hex());
    let fresh_key = format!("lfs/{repo_did}/{}", fresh_oid.to_hex());

    let page = ListPage {
        objects: vec![
            ObjectMeta {
                key: stale_key.clone(),
                size: 16,
                last_modified_secs: Some(stale_ts),
            },
            ObjectMeta {
                key: fresh_key,
                size: 16,
                last_modified_secs: Some(fresh_ts),
            },
        ],
        next_cursor: None,
    };

    futures::executor::block_on(async {
        assert!(
            run_unverified_lfs_sweep_bridge(
                "not-a-did",
                config_json,
                TEST_SIGNING_KEY_HEX,
                Arc::clone(&dyn_bridge),
            )
            .await
            .is_err()
        );

        {
            let mut guard = bridge.state.lock().unwrap();
            guard.r2_list_response = Some(serde_json::to_string(&page).unwrap());
            guard.repo_rpc_response = Some(
                serde_json::to_string(&RpcEnvelope::<Vec<StoredLfsObject>>::Ok(vec![])).unwrap(),
            );
        }

        let outcome_json = run_unverified_lfs_sweep_bridge(
            repo_did,
            config_json,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&dyn_bridge),
        )
        .await
        .unwrap();
        let outcome: LfsSweepOutcome = serde_json::from_str(&outcome_json).unwrap();
        assert_eq!(
            outcome,
            LfsSweepOutcome {
                deleted: 1,
                next_due_at: Some(UnixSeconds::new(fresh_ts + LFS_UNVERIFIED_GRACE_SECS)),
            }
        );

        let guard = bridge.state.lock().unwrap();
        assert_eq!(guard.r2_deleted_batches.len(), 1);
        let deleted: Vec<String> = serde_json::from_str(&guard.r2_deleted_batches[0]).unwrap();
        assert_eq!(deleted, vec![stale_key]);
    });
}

#[test]
fn repo_meta_stage_git_snapshot_and_updated_port_adapters_marshal_wire_payloads() {
    let bridge = Arc::new(StubHostBridge::default());
    let ports = BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>);
    let repo = RepoDid::new("did:plc:wasmstaged00000000000001").unwrap();
    let actor = AccountDid::new("did:plc:wasminvitee0000000000001").unwrap();
    let service = ServiceDid::new("did:web:indexer.example.com").unwrap();
    let snapshot_key = "staging/snapshots/did:plc:wasmstaged00000000000001/snap.ndjson.gz";

    futures::executor::block_on(async {
        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(())).unwrap());
        ports.stage_git_snapshot(&repo, snapshot_key).await.unwrap();
        ports
            .commit_push(
                &repo,
                PushCommitTx {
                    ref_updates: Vec::new(),
                    new_default_branch: None,
                    pack: None,
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();
        let cid = RecordCid::from_dag_cbor(b"commit");
        ports
            .commit_records(
                &repo,
                RecordCommitTx {
                    writes: Vec::new(),
                    at_commit: SignedAtCommit {
                        head: CommitHead {
                            cid,
                            rev: Tid::from_parts(1_700_000_000_000_000, 1).unwrap(),
                            data_cid: cid,
                        },
                        commit_bytes: Bytes::from_static(b"commit"),
                    },
                    outbox: None,
                },
            )
            .await
            .unwrap();

        bridge.state.lock().unwrap().repo_rpc_response = Some(
            serde_json::to_string(&RpcEnvelope::<()>::Err(PortError::NotFound(
                "repository not found".into(),
            )))
            .unwrap(),
        );
        let err = ports
            .stage_git_snapshot(&repo, snapshot_key)
            .await
            .unwrap_err();
        assert_eq!(err, PortError::NotFound("repository not found".into()));

        let expected_compaction = OffloadedCompactionResult {
            summary: CompactionSummary {
                new_pack_id: Some("l1-1".to_owned()),
                packs_retired: 2,
                objects_kept: 10,
                objects_pruned: 1,
                bytes_written: 1024,
                bytes_reclaimed: 256,
            },
            plan: Some(CompactionPlan {
                new_pack: PackMeta {
                    pack_id: "l1-1".to_owned(),
                    level: 1,
                    byte_size: 1024,
                    object_count: 10,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: 1_700_000_000,
                },
                objects: CompactionIndex::Staged {
                    index_key: "staging/indexes/did:plc:wasmstaged00000000000001/l1-1.ndjson"
                        .to_owned(),
                },
                retire_pack_ids: vec!["p0".to_owned(), "p1".to_owned()],
            }),
        };
        bridge.state.lock().unwrap().compute_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(expected_compaction.clone())).unwrap());
        let compact_req = CompactionRequest {
            repo_did: repo.clone(),
            object_format: ObjectFormat::Sha256,
            snapshot_key: snapshot_key.to_owned(),
        };
        let compact_res = ports.run_compaction(compact_req).await.unwrap();
        assert_eq!(compact_res, expected_compaction);

        bridge.state.lock().unwrap().registry_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(())).unwrap());
        ports
            .redeem_invite_code("CODE-123", &actor, UnixSeconds::new(1_700_000_000))
            .await
            .unwrap();

        let expected_reg = NotifyRegistration {
            service: service.clone(),
            endpoint: "https://indexer.example.com".to_owned(),
            token_hash: None,
            registered_at: UnixSeconds::new(1_700_000_000),
        };
        bridge.state.lock().unwrap().registry_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(vec![expected_reg.clone()])).unwrap());
        let targets = ports.list_notify_targets(service.as_str()).await.unwrap();
        assert_eq!(targets, vec![expected_reg]);
    });

    let config_json =
        r#"{"hostname":"knot.example.com","service_url":"https://knot.example.com","admins":[]}"#;
    let svc_with_offload = build_service(
        config_json,
        TEST_SIGNING_KEY_HEX,
        Arc::clone(&bridge) as Arc<dyn HostBridge>,
    )
    .unwrap();
    assert!(svc_with_offload.config.compute_offload.is_some());

    let no_offload_bridge = Arc::new(StubHostBridge::default()) as Arc<dyn HostBridge>;
    let svc_without_offload =
        build_service(config_json, TEST_SIGNING_KEY_HEX, no_offload_bridge).unwrap();
    assert!(svc_without_offload.config.compute_offload.is_none());

    let state = bridge.state.lock().unwrap();
    assert_eq!(state.repo_rpc_calls.len(), 4);
    assert_eq!(state.repo_rpc_calls[0].0, repo.as_str());
    assert_eq!(state.repo_rpc_calls[0].1, "stageGitSnapshot");
    assert_eq!(state.repo_rpc_calls[1].1, "commitPush");
    assert_eq!(state.repo_rpc_calls[2].1, "commitRecords");
    let payload: serde_json::Value = serde_json::from_str(&state.repo_rpc_calls[0].2).unwrap();
    assert_eq!(payload, serde_json::json!({ "snapshot_key": snapshot_key }));

    assert_eq!(state.compute_rpc_calls.len(), 1);
    assert_eq!(state.compute_rpc_calls[0].0, "runCompaction");

    assert_eq!(state.registry_rpc_calls.len(), 2);
    assert_eq!(state.registry_rpc_calls[0].0, "redeemInviteCode");
    assert_eq!(state.registry_rpc_calls[1].0, "listNotifyTargets");
    let list_payload: serde_json::Value =
        serde_json::from_str(&state.registry_rpc_calls[1].1).unwrap();
    assert_eq!(
        list_payload,
        serde_json::json!({ "service": service.as_str() })
    );
}

#[test]
fn count_reachable_commits_adapter_marshals_wire_payloads() {
    let bridge = Arc::new(StubHostBridge::default());
    let ports = BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>);
    let repo = RepoDid::new("did:plc:wasmcount0000000000001").unwrap();
    let tip = Oid::from_hex(&"c".repeat(64)).unwrap();

    futures::executor::block_on(async {
        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(123u64)).unwrap());
        let count = ports.count_reachable_commits(&repo, tip).await.unwrap();
        assert_eq!(count, 123);

        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(0u64)).unwrap());
        let missing_tip_count = ports.count_reachable_commits(&repo, tip).await.unwrap();
        assert_eq!(missing_tip_count, 0);

        bridge.state.lock().unwrap().repo_rpc_response = Some(
            serde_json::to_string(&RpcEnvelope::<u64>::Err(PortError::NotFound(
                "missing repo".into(),
            )))
            .unwrap(),
        );
        let err = ports.count_reachable_commits(&repo, tip).await.unwrap_err();
        assert_eq!(err, PortError::NotFound("missing repo".into()));
    });

    let state = bridge.state.lock().unwrap();
    assert_eq!(state.repo_rpc_calls.len(), 3);
    assert_eq!(state.repo_rpc_calls[0].0, repo.as_str());
    assert_eq!(state.repo_rpc_calls[0].1, "countReachableCommits");
    let payload: serde_json::Value = serde_json::from_str(&state.repo_rpc_calls[0].2).unwrap();
    assert_eq!(payload, serde_json::json!({ "tip": tip.to_hex() }));
}
