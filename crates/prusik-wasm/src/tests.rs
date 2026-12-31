use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use prusik_atproto::parse_service_jwt;
use prusik_core::{
    ComputeStreamSpec, CoreBody, CoreResponse, GitPackStreamFraming, GitPackStreamSpec,
    KnotSettings, MaintenanceTickOutcome, RuntimeProfile,
};
use prusik_ports::{
    ArchiveComputeRequest, ArchiveWireMode, COMPUTE_ENDPOINT_ARCHIVE, COMPUTE_ENDPOINT_COMPACT,
    COMPUTE_ENDPOINT_UPLOAD_PACK, COMPUTE_HEADER_OBJECT_FORMAT, COMPUTE_HEADER_REPO_DID,
    COMPUTE_HEADER_SNAPSHOT_KEY, CompactionRequest, CompactionSummary, ComputeOffload, FirehoseHub,
    HttpClient, HttpRequest, NotifyRetryJob, NotifyRetryQueue, ObjectStore,
    OffloadedCompactionResult, PortError, PresignMethod, PresignRequest, PresignedUrl,
    RegistryStore, RepoMaintenanceState, RepoMetaStore, portable_async_trait,
};
use prusik_sqlite::rpc_util::{RpcEnvelope, encode_b64};
use prusik_sqlite::{RegistryStoreClient, RepoStoreClient};
use prusik_types::{
    AccountDid, ObjectFormat, RepoDid, ServiceDid, Sha256Digest, Tid, UnixSeconds, Visibility,
};

use crate::adapters::BridgePorts;
use crate::bridge::{HostBridge, RawHttpFetchResponse};
use crate::dto::WasmHttpRequest;
use crate::runtime::{
    WasmBody, build_service, core_response_to_outcome, parse_core_request,
    parse_knot_settings_env_json, parse_signing_key, run_repo_maintenance_tick_bridge,
    sign_knot_jwt,
};

const TEST_SIGNING_KEY_HEX: &str =
    "0303030303030303030303030303030303030303030303030303030303030303";
const TEST_CONFIG_JSON: &str =
    r#"{"hostname":"knot.example.com","service_url":"https://knot.example.com","admins":[]}"#;

#[derive(Default)]
struct StubState {
    http_req_jsons: Vec<String>,
    http_response: Option<Result<RawHttpFetchResponse, PortError>>,
    presign_req_jsons: Vec<String>,
    presign_response: Option<Option<String>>,
    repo_rpc_calls: Vec<(String, String, String)>,
    repo_rpc_response: Option<String>,
    repo_rpc_by_method: BTreeMap<String, String>,
    registry_rpc_calls: Vec<(String, String)>,
    registry_rpc_response: Option<String>,
    firehose_rpc_calls: Vec<(String, String)>,
    firehose_rpc_response: Option<String>,
    compute_rpc_calls: Vec<(String, String, String)>,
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

    async fn r2_delete_batch(&self, _keys_json: String) -> Result<(), PortError> {
        Ok(())
    }

    async fn r2_list(
        &self,
        _prefix: &str,
        _cursor: Option<&str>,
        _limit: u32,
    ) -> Result<String, PortError> {
        Ok(r#"{"objects":[],"next_cursor":null}"#.to_owned())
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
        if let Some(resp) = guard.repo_rpc_by_method.get(method) {
            return Ok(resp.clone());
        }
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

    async fn firehose_rpc(&self, method: &str, payload_json: String) -> Result<String, PortError> {
        let mut guard = self.state.lock().unwrap();
        guard
            .firehose_rpc_calls
            .push((method.to_owned(), payload_json));
        if let Some(resp) = guard.firehose_rpc_response.clone() {
            return Ok(resp);
        }

        Err(PortError::Unsupported(format!(
            "unexpected firehoseRpc: {method}"
        )))
    }

    fn has_compute_rpc(&self) -> bool {
        self.state.lock().unwrap().compute_rpc_response.is_some()
    }

    async fn compute_rpc(
        &self,
        endpoint_path: &str,
        shard_key: &str,
        payload_json: String,
    ) -> Result<String, PortError> {
        let mut guard = self.state.lock().unwrap();
        guard.compute_rpc_calls.push((
            endpoint_path.to_owned(),
            shard_key.to_owned(),
            payload_json,
        ));
        if let Some(resp) = guard.compute_rpc_response.clone() {
            return Ok(resp);
        }

        Err(PortError::Unsupported(format!(
            "unexpected computeRpc: {endpoint_path}"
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
fn core_response_to_outcome_marshals_bytes_and_stream_specs() {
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
    assert_eq!(bytes_out.body, WasmBody::Bytes(b"hello".to_vec()));
    assert!(
        bytes_out
            .headers
            .contains(&("content-type".to_owned(), "image/png".to_owned()))
    );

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
    assert_eq!(
        range_out.body,
        WasmBody::ObjectRange {
            key: "lfs/did:plc:repo/abcd".to_owned(),
            offset: Some(10),
            length: Some(20),
        }
    );

    let upload_pack_spec = ComputeStreamSpec::UploadPack {
        repo_did: RepoDid::new("did:plc:wasmstream000000000001").unwrap(),
        object_format: ObjectFormat::Sha256,
        snapshot_key: "staging/snapshots/did:plc:wasmstream000000000001/snap.ndjson.gz".to_owned(),
        request_body: Bytes::from_static(b"0000"),
    };
    let upload_pack_out = core_response_to_outcome(CoreResponse {
        status: StatusCode::OK,
        headers: headers.clone(),
        body: CoreBody::compute_stream(upload_pack_spec.clone()),
    })
    .unwrap();
    assert_eq!(upload_pack_out.status, 200);
    let WasmBody::ComputeStream(up_post) = upload_pack_out.body else {
        panic!("expected WasmBody::ComputeStream");
    };
    assert_eq!(up_post.endpoint, COMPUTE_ENDPOINT_UPLOAD_PACK);
    assert_eq!(up_post.repo_did, "did:plc:wasmstream000000000001");
    assert_eq!(
        up_post.snapshot_key,
        "staging/snapshots/did:plc:wasmstream000000000001/snap.ndjson.gz"
    );
    assert_eq!(up_post.body, b"0000");
    assert!(up_post.headers.contains(&(
        COMPUTE_HEADER_REPO_DID.to_owned(),
        "did:plc:wasmstream000000000001".to_owned()
    )));
    assert!(
        up_post
            .headers
            .contains(&(COMPUTE_HEADER_OBJECT_FORMAT.to_owned(), "sha256".to_owned()))
    );
    assert!(up_post.headers.contains(&(
        COMPUTE_HEADER_SNAPSHOT_KEY.to_owned(),
        "staging/snapshots/did:plc:wasmstream000000000001/snap.ndjson.gz".to_owned()
    )));

    let archive_req = ArchiveComputeRequest {
        repo_did: RepoDid::new("did:plc:wasmstream000000000001").unwrap(),
        object_format: ObjectFormat::Sha1,
        snapshot_key: "staging/snapshots/did:plc:wasmstream000000000001/arch.ndjson.gz".to_owned(),
        refspec: "main".to_owned(),
        prefix: "demo/".to_owned(),
        format: "tar.gz".to_owned(),
        wire: ArchiveWireMode::Xrpc {
            visibility: Visibility::Public,
            service_url: "https://knot.example.com".to_owned(),
            if_match: Some("\"match\"".to_owned()),
            if_none_match: Some("\"abc\"".to_owned()),
            if_range: None,
            range: Some("bytes=0-127".to_owned()),
        },
    };
    let archive_out = core_response_to_outcome(CoreResponse {
        status: StatusCode::OK,
        headers: headers.clone(),
        body: CoreBody::compute_stream(ComputeStreamSpec::Archive(archive_req.clone())),
    })
    .unwrap();
    assert_eq!(archive_out.status, 200);
    let WasmBody::ComputeStream(archive_post) = archive_out.body else {
        panic!("expected WasmBody::ComputeStream");
    };
    assert_eq!(archive_post.endpoint, COMPUTE_ENDPOINT_ARCHIVE);
    assert_eq!(archive_post.repo_did, "did:plc:wasmstream000000000001");
    let archive_val: serde_json::Value = serde_json::from_slice(&archive_post.body).unwrap();
    assert_eq!(archive_val["mode"], serde_json::json!("xrpc"));
    assert_eq!(archive_val["if_match"], serde_json::json!("\"match\""));
    let decoded_arch: ArchiveComputeRequest = serde_json::from_value(archive_val).unwrap();
    assert_eq!(decoded_arch, archive_req);

    let git_pack_cases = [
        (
            GitPackStreamSpec {
                key: "packs/did:plc:wasmstream000000000001/l1-v2-plain.pack".to_owned(),
                framing: GitPackStreamFraming::V2Fetch {
                    sideband_all: false,
                },
            },
            b"000dpackfile\n".as_slice(),
            65_515usize,
        ),
        (
            GitPackStreamSpec {
                key: "packs/did:plc:wasmstream000000000001/l1-v2-sb.pack".to_owned(),
                framing: GitPackStreamFraming::V2Fetch { sideband_all: true },
            },
            b"000e\x01packfile\n".as_slice(),
            65_515usize,
        ),
        (
            GitPackStreamSpec {
                key: "packs/did:plc:wasmstream000000000001/l1-v1-64k.pack".to_owned(),
                framing: GitPackStreamFraming::V1 { sideband_64k: true },
            },
            b"0008NAK\n".as_slice(),
            65_515usize,
        ),
        (
            GitPackStreamSpec {
                key: "packs/did:plc:wasmstream000000000001/l1-v1-std.pack".to_owned(),
                framing: GitPackStreamFraming::V1 {
                    sideband_64k: false,
                },
            },
            b"0008NAK\n".as_slice(),
            995usize,
        ),
    ];
    for (pack_spec, expected_prefix, expected_chunk) in git_pack_cases {
        let pack_out = core_response_to_outcome(CoreResponse {
            status: StatusCode::OK,
            headers: headers.clone(),
            body: CoreBody::git_pack_stream(pack_spec.clone()),
        })
        .unwrap();
        assert_eq!(pack_out.status, 200);
        let WasmBody::GitPackStream(got) = pack_out.body else {
            panic!("expected WasmBody::GitPackStream");
        };
        assert_eq!(*got, pack_spec);
        assert_eq!(got.prefix_bytes(), expected_prefix);
        assert_eq!(got.max_chunk_bytes(), expected_chunk);
        assert_eq!(got.trailer_bytes(), b"0000");
    }
}

#[test]
fn parse_knot_settings_env_roundtrips_with_build_service_and_fails_fast() {
    let env_json = serde_json::json!({
        "PRUSIK_HOSTNAME": "knot.example.com",
        "PRUSIK_SERVICE_URL": "https://knot.example.com",
        "PRUSIK_ADMINS": "did:plc:admin000000000000000001",
        "PRUSIK_OBJECT_FORMAT": "sha256",
        "PRUSIK_OPEN_ADMISSION": "true",
        "PRUSIK_QUOTA_REPO_BYTES": "1048576",
        "PRUSIK_COMPACTION_MIN_L0_PACKS": "8",
        "PRUSIK_ADMIN_SECRET": "  s3cr3t  ",
        "PRUSIK_UNRELATED_WORKER_VAR": "ignored"
    })
    .to_string();

    let (canonical_json, threshold) = parse_knot_settings_env_json(&env_json).unwrap();
    let parsed =
        KnotSettings::from_json_for_profile(&canonical_json, RuntimeProfile::Wasm).unwrap();
    assert_eq!(threshold, parsed.compute_offload_threshold_bytes);
    assert_eq!(parsed.hostname, "knot.example.com");
    assert_eq!(parsed.default_object_format, ObjectFormat::Sha256);
    assert_eq!(parsed.compaction_policy.min_l0_packs, 8);
    assert_eq!(parsed.storage_quota.max_repo_bytes, Some(1_048_576));
    assert_eq!(parsed.admin_secret.as_deref(), Some("s3cr3t"));

    let bridge = Arc::new(StubHostBridge::default()) as Arc<dyn HostBridge>;
    let service = build_service(&canonical_json, TEST_SIGNING_KEY_HEX, bridge).unwrap();
    assert_eq!(service.config.settings, parsed);

    for (key, bad_val) in [
        ("PRUSIK_QUOTA_REPO_BYTES", "1GB"),
        ("PRUSIK_OBJECT_FORMAT", "md5"),
        ("PRUSIK_OPEN_ADMISSION", "maybe"),
        ("PRUSIK_COMPACTION_MIN_L0_PACKS", "1.5"),
    ] {
        let bad_env = serde_json::json!({ key: bad_val }).to_string();
        let err = parse_knot_settings_env_json(&bad_env).unwrap_err();
        assert!(err.contains(key), "expected {key} in error: {err}");
    }
    assert!(parse_knot_settings_env_json("not-json").is_err());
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

    assert!(parse_core_request("{not-json", Vec::new()).is_err());

    let bad_method = serde_json::to_string(&WasmHttpRequest {
        method: "BAD METHOD".to_owned(),
        path: "/".to_owned(),
        query: None,
        headers: Vec::new(),
    })
    .unwrap();
    assert!(parse_core_request(&bad_method, Vec::new()).is_err());
}

#[test]
fn bridge_ports_boundary_decodes_envelopes_base64_presign_compute_and_notify_wiring() {
    let bridge = Arc::new(StubHostBridge::default());
    let dyn_bridge = Arc::clone(&bridge) as Arc<dyn HostBridge>;
    let ports = BridgePorts::new(Arc::clone(&dyn_bridge));
    let repo_store = RepoStoreClient::new(ports.clone());
    let registry_store = RegistryStoreClient::new(ports.clone());
    let repo = RepoDid::new("did:plc:wasmbound0000000000001").unwrap();
    let actor = AccountDid::new("did:plc:wasmactor0000000000001").unwrap();
    let rev = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let d1 = Sha256Digest::hash(b"lfs-boundary");

    futures::executor::block_on(async {
        // ObjectStore::get_range rejects inverted ranges before touching host.
        let bad_range = ports
            .get_range("packs/a.pack", std::ops::Range { start: 10, end: 4 })
            .await
            .unwrap_err();
        assert!(matches!(bad_range, PortError::InvalidInput(_)));

        // RpcEnvelope error propagation + corrupt payload rejection.
        bridge.state.lock().unwrap().repo_rpc_response = Some(
            serde_json::to_string(&RpcEnvelope::<()>::Err(PortError::NotFound(
                "missing repo".into(),
            )))
            .unwrap(),
        );
        assert_eq!(
            repo_store
                .stage_git_snapshot(&repo, "staging/snapshots/k.ndjson.gz", false)
                .await
                .unwrap_err(),
            PortError::NotFound("missing repo".into())
        );

        bridge.state.lock().unwrap().repo_rpc_response = Some("not-json".to_owned());
        assert!(matches!(
            repo_store
                .lookup_lfs_objects(&repo, &[d1])
                .await
                .unwrap_err(),
            PortError::Corrupt(_)
        ));

        // Base64 decode on export_car: valid -> Bytes, corrupt base64 ->
        // Corrupt.
        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(Some(encode_b64(b"car-bytes")))).unwrap());
        assert_eq!(
            repo_store.export_car(&repo, None).await.unwrap(),
            Some(Bytes::from_static(b"car-bytes"))
        );

        bridge.state.lock().unwrap().repo_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(Some("!!!not-base64!!!"))).unwrap());
        assert!(matches!(
            repo_store.export_car(&repo, None).await.unwrap_err(),
            PortError::Corrupt(_)
        ));

        // RegistryOpTransport + FirehoseHub typed RPC forwarding.
        bridge.state.lock().unwrap().registry_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(true)).unwrap());
        assert!(registry_store.is_member(&actor).await.unwrap());

        bridge.state.lock().unwrap().firehose_rpc_response =
            Some(serde_json::to_string(&RpcEnvelope::Ok(42i64)).unwrap());
        assert_eq!(
            ports
                .deliver_public_frame(&repo, &rev, Bytes::from_static(b"frame"))
                .await
                .unwrap(),
            42
        );

        // Presign request/response marshalling (Some & None).
        let presigned_resp = PresignedUrl {
            url: url::Url::parse("https://acct.r2.cloudflarestorage.com/bucket/key?sig=1").unwrap(),
            headers: vec![("If-None-Match".to_owned(), "*".to_owned())],
        };
        bridge.state.lock().unwrap().presign_response =
            Some(Some(serde_json::to_string(&presigned_resp).unwrap()));
        let got = ports
            .presign(PresignRequest {
                method: PresignMethod::Put,
                key: format!("lfs/{repo}/{}", d1.to_hex()),
                expires_secs: 900,
                content_type: Some("application/octet-stream".to_owned()),
                content_length: Some(1234),
                checksum_sha256_b64: None,
                if_none_match_star: true,
            })
            .await
            .unwrap();
        assert_eq!(got, Some(presigned_resp));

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

        // ComputeOffload + NotifyRetryQueue wiring through build_service.
        let expected_compaction = OffloadedCompactionResult {
            summary: CompactionSummary::default(),
            plan: None,
        };
        bridge.state.lock().unwrap().compute_rpc_response =
            Some(serde_json::to_string(&expected_compaction).unwrap());
        let compact_res = ports
            .run_compaction(CompactionRequest {
                repo_did: repo.clone(),
                object_format: ObjectFormat::Sha256,
                snapshot_key: "staging/snapshots/k.ndjson.gz".to_owned(),
            })
            .await
            .unwrap();
        assert_eq!(compact_res, expected_compaction);

        let job = NotifyRetryJob {
            audience: ServiceDid::new("did:web:indexer.example.com").unwrap(),
            url: "https://indexer.example.com/xrpc/org.tangled.space.notifyWrite".to_owned(),
            lxm: "org.tangled.space.notifyWrite".to_owned(),
            body_json: "{}".to_owned(),
            repo_did: repo.clone(),
            rev: Some("3lubrptx57d22".to_owned()),
        };
        ports.enqueue(job.clone()).await.unwrap();

        let state = bridge.state.lock().unwrap();
        assert_eq!(state.repo_rpc_calls[0].1, "stageGitSnapshot");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&state.repo_rpc_calls[0].2).unwrap(),
            serde_json::json!({
                "snapshot_key": "staging/snapshots/k.ndjson.gz",
                "include_commits": false,
            })
        );
        assert_eq!(state.registry_rpc_calls[0].0, "isMember");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&state.registry_rpc_calls[0].1).unwrap(),
            serde_json::json!({ "did": actor.as_str() })
        );
        assert_eq!(state.firehose_rpc_calls[0].0, "deliverPublicFrame");
        assert_eq!(state.compute_rpc_calls[0].0, COMPUTE_ENDPOINT_COMPACT);
        assert_eq!(state.compute_rpc_calls[0].1, repo.as_str());
        assert_eq!(
            serde_json::from_str::<NotifyRetryJob>(&state.notify_retry_jobs[0]).unwrap(),
            job
        );
    });

    let svc_with_offload =
        build_service(TEST_CONFIG_JSON, TEST_SIGNING_KEY_HEX, dyn_bridge).unwrap();
    assert!(svc_with_offload.config.compute_offload.is_some());
    assert!(svc_with_offload.config.notify_retry.is_some());

    let no_offload = Arc::new(StubHostBridge::default()) as Arc<dyn HostBridge>;
    let svc_without_offload =
        build_service(TEST_CONFIG_JSON, TEST_SIGNING_KEY_HEX, no_offload).unwrap();
    assert!(svc_without_offload.config.compute_offload.is_none());
}

#[test]
fn run_repo_maintenance_tick_bridge_dispatches_typed_maintenance_rpcs() {
    let bridge = Arc::new(StubHostBridge::default());
    let dyn_bridge = Arc::clone(&bridge) as Arc<dyn HostBridge>;
    let repo = RepoDid::new("did:plc:wasmmaint0000000000001").unwrap();

    {
        let mut state = bridge.state.lock().unwrap();
        state.repo_rpc_by_method.insert(
            "getMaintenanceState".to_owned(),
            serde_json::to_string(&RpcEnvelope::Ok(RepoMaintenanceState::default())).unwrap(),
        );
        state.repo_rpc_by_method.insert(
            "listPendingOutbox".to_owned(),
            serde_json::to_string(&RpcEnvelope::Ok(Vec::<serde_json::Value>::new())).unwrap(),
        );
        state.repo_rpc_by_method.insert(
            "takeDueCompaction".to_owned(),
            serde_json::to_string(&RpcEnvelope::Ok(false)).unwrap(),
        );
        state.repo_rpc_by_method.insert(
            "expiredRetiringPacks".to_owned(),
            serde_json::to_string(&RpcEnvelope::Ok(Vec::<serde_json::Value>::new())).unwrap(),
        );
        state.repo_rpc_by_method.insert(
            "getPullMirror".to_owned(),
            serde_json::to_string(&RpcEnvelope::Ok(Option::<serde_json::Value>::None)).unwrap(),
        );
        state.repo_rpc_by_method.insert(
            "nextMaintenanceDueAt".to_owned(),
            serde_json::to_string(&RpcEnvelope::Ok(Some(UnixSeconds::new(1_700_005_000)))).unwrap(),
        );
    }

    futures::executor::block_on(async {
        assert!(
            run_repo_maintenance_tick_bridge(
                "not-a-did",
                TEST_CONFIG_JSON,
                TEST_SIGNING_KEY_HEX,
                Arc::clone(&dyn_bridge),
            )
            .await
            .is_err()
        );

        let outcome = run_repo_maintenance_tick_bridge(
            repo.as_str(),
            TEST_CONFIG_JSON,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&dyn_bridge),
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            MaintenanceTickOutcome {
                outbox_flushed: 0,
                compaction_ran: false,
                retired_packs_deleted: 0,
                lfs_unverified_deleted: 0,
                lfs_unreferenced_deleted: 0,
                mirror_synced: false,
                next_due_at: Some(UnixSeconds::new(1_700_005_000)),
            }
        );
    });

    let methods: Vec<String> = bridge
        .state
        .lock()
        .unwrap()
        .repo_rpc_calls
        .iter()
        .map(|(_, method, _)| method.clone())
        .collect();
    assert_eq!(
        methods,
        vec![
            "getMaintenanceState",
            "listPendingOutbox",
            "takeDueCompaction",
            "expiredRetiringPacks",
            "getPullMirror",
            "nextMaintenanceDueAt",
        ]
    );
}

mod do_bridge_tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use prusik_ports::{
        CommitRow, HostedRepo, PackIndex, PackLocation, PackMeta, PackState, PortError,
        PushCommitTx, PushPack, RefUpdate, encode_staged_pack_index_ndjson,
    };
    use prusik_sqlite::codec::encode_rows;
    use prusik_sqlite::firehose::rpc::dispatch_firehose_rpc;
    use prusik_sqlite::firehose::{
        MAX_SYNC_REPLAY_BYTES, MAX_SYNC_REPLAY_FRAMES, ReplayPlan, plan_sync_replay_window,
    };
    use prusik_sqlite::migrations::REPO_MIGRATIONS;
    use prusik_sqlite::repo::rpc::{
        CreateRepoReq, StagedRpcPlan, dispatch_repo_rpc, prepare_staged_repo_rpc,
    };
    use prusik_sqlite::repo::snapshot::{
        cleanup_staged_index, encode_snapshot_commits_page_ndjson, encode_snapshot_header_ndjson,
        encode_snapshot_objects_page_ndjson, ingest_staged_index_chunk,
    };
    use prusik_sqlite::rpc_util::{RpcEnvelope, encode_b64};
    use prusik_sqlite::{
        MAX_PORTABLE_SQL_INT, MAX_SQL_BIND_PARAMS, MIN_PORTABLE_SQL_INT, RpcMethod,
        RusqliteSession, SqlParam, SqlRow, SqlSession, SqlValue, open_sqlite,
    };
    use prusik_types::{
        AccountDid, BranchName, ContributionPolicy, ObjectFormat, ObjectKind, Oid, RefName,
        RefTransition, RepoDid, RepoName, RepoRkey, Tid, UnixSeconds, Visibility,
    };
    use serde::de::DeserializeOwned;

    use crate::do_bridge::{
        HostSqlSession, SqlHostBridge, TX_ROLLBACK_SENTINEL, js_f64_to_i64, js_f64_to_u64,
        map_host_err, migrate_repo_bridge, safe_i64_to_f64, safe_u64_to_f64,
    };

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum OwnedParam {
        Null,
        Int(i64),
        Text(String),
        Blob(Vec<u8>),
    }

    impl From<&SqlParam<'_>> for OwnedParam {
        fn from(param: &SqlParam<'_>) -> Self {
            match *param {
                SqlParam::Null => Self::Null,
                SqlParam::Int(v) => Self::Int(v),
                SqlParam::Text(s) => Self::Text(s.to_owned()),
                SqlParam::Blob(b) => Self::Blob(b.to_vec()),
            }
        }
    }

    #[derive(Default)]
    enum TxBehavior {
        #[default]
        Normal,
        BeginErr(String),
        CommitErr(String),
        SkipCallback,
        UnexpectedSentinel,
    }

    #[derive(Default)]
    struct MockSqlState {
        exec_calls: Vec<(String, Vec<OwnedParam>)>,
        query_calls: Vec<(String, Vec<OwnedParam>)>,
        batch_calls: Vec<String>,
        exec_responses: VecDeque<Result<(), String>>,
        query_responses: VecDeque<Result<Vec<u8>, String>>,
        batch_responses: VecDeque<Result<(), String>>,
        tx_behavior: TxBehavior,
        tx_commits: usize,
        tx_rollbacks: usize,
        last_tx_err: Option<String>,
    }

    #[derive(Default)]
    struct MockSqlHost {
        state: RefCell<MockSqlState>,
    }

    impl MockSqlHost {
        fn push_exec(&self, res: Result<(), String>) {
            self.state.borrow_mut().exec_responses.push_back(res);
        }

        fn push_rows(&self, rows: &[SqlRow]) {
            self.state
                .borrow_mut()
                .query_responses
                .push_back(Ok(encode_rows(rows)));
        }

        fn push_query_raw(&self, res: Result<Vec<u8>, String>) {
            self.state.borrow_mut().query_responses.push_back(res);
        }

        fn push_batch(&self, res: Result<(), String>) {
            self.state.borrow_mut().batch_responses.push_back(res);
        }

        fn set_tx_behavior(&self, behavior: TxBehavior) {
            self.state.borrow_mut().tx_behavior = behavior;
        }
    }

    impl SqlHostBridge for MockSqlHost {
        fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<(), String> {
            let mut state = self.state.borrow_mut();
            state.exec_calls.push((
                sql.to_owned(),
                params.iter().map(OwnedParam::from).collect(),
            ));
            state.exec_responses.pop_front().unwrap_or(Ok(()))
        }

        fn query_raw(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<u8>, String> {
            let mut state = self.state.borrow_mut();
            state.query_calls.push((
                sql.to_owned(),
                params.iter().map(OwnedParam::from).collect(),
            ));
            state
                .query_responses
                .pop_front()
                .unwrap_or_else(|| Ok(encode_rows(&[])))
        }

        fn exec_batch(&self, sql: &str) -> Result<(), String> {
            let mut state = self.state.borrow_mut();
            state.batch_calls.push(sql.to_owned());
            state.batch_responses.pop_front().unwrap_or(Ok(()))
        }

        fn transaction_sync(
            &self,
            f: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            let behavior = std::mem::take(&mut self.state.borrow_mut().tx_behavior);
            match behavior {
                TxBehavior::Normal => match f() {
                    Ok(()) => {
                        self.state.borrow_mut().tx_commits += 1;
                        Ok(())
                    }
                    Err(err) => {
                        let mut state = self.state.borrow_mut();
                        state.tx_rollbacks += 1;
                        state.last_tx_err = Some(err.clone());
                        Err(err)
                    }
                },
                TxBehavior::BeginErr(err) => Err(err),
                TxBehavior::CommitErr(err) => {
                    f()?;
                    Err(err)
                }
                TxBehavior::SkipCallback => Ok(()),
                TxBehavior::UnexpectedSentinel => {
                    f()?;
                    Err(TX_ROLLBACK_SENTINEL.to_owned())
                }
            }
        }
    }

    /// Real in-memory SQLite host implementing [`SqlHostBridge`] via
    /// [`RusqliteSession`] + binary row encoding so snapshot/staging bridge
    /// paths exercise end-to-end SQL + wire codecs.
    struct RusqliteSqlHost<'a> {
        inner: RusqliteSession<'a>,
    }

    impl SqlHostBridge for RusqliteSqlHost<'_> {
        fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<(), String> {
            self.inner.exec(sql, params).map_err(|err| err.to_string())
        }

        fn query_raw(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<u8>, String> {
            let rows = self
                .inner
                .query(sql, params)
                .map_err(|err| err.to_string())?;

            Ok(encode_rows(&rows))
        }

        fn exec_batch(&self, sql: &str) -> Result<(), String> {
            self.inner.exec_batch(sql).map_err(|err| err.to_string())
        }

        fn transaction_sync(
            &self,
            f: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            self.inner
                .transaction(|_| f().map_err(PortError::Internal))
                .map_err(|err| match err {
                    PortError::Internal(msg) => msg,
                    other => other.to_string(),
                })
        }
    }

    fn decode_envelope<T: DeserializeOwned>(json: &str) -> Result<T, PortError> {
        let env: RpcEnvelope<T> = serde_json::from_str(json).unwrap();
        env.into_result()
    }

    fn hosted_repo_row(repo: &HostedRepo) -> SqlRow {
        SqlRow(vec![
            SqlValue::Text(repo.did.as_str().to_owned()),
            SqlValue::Text(repo.owner.as_str().to_owned()),
            SqlValue::Text(repo.rkey.as_str().to_owned()),
            SqlValue::Text(repo.name.as_str().to_owned()),
            SqlValue::Text(repo.object_format.as_str().to_owned()),
            SqlValue::Text(repo.visibility.as_str().to_owned()),
            SqlValue::Text(repo.contribution_policy.as_str().to_owned()),
            SqlValue::Text(repo.default_branch.as_str().to_owned()),
            match &repo.description {
                Some(desc) => SqlValue::Text(desc.clone()),
                None => SqlValue::Null,
            },
            SqlValue::Int(repo.created_at_secs.get()),
        ])
    }

    #[test]
    fn host_sql_session_enforces_safe_ints_maps_errors_and_decodes_binary_rows() {
        let host = MockSqlHost::default();
        let session = HostSqlSession::new(&host);

        // Safe integer and parameter-count bounds enforced before calling host.
        assert!(matches!(
            session.exec(
                "INSERT INTO t VALUES (?)",
                &[SqlParam::Int(MAX_PORTABLE_SQL_INT + 1)]
            ),
            Err(PortError::InvalidInput(_))
        ));
        assert!(matches!(
            session.query("SELECT ?", &[SqlParam::Int(MIN_PORTABLE_SQL_INT - 1)]),
            Err(PortError::InvalidInput(_))
        ));
        let too_many_params = vec![SqlParam::Null; MAX_SQL_BIND_PARAMS + 1];
        assert!(matches!(
            session.exec("SELECT 1", &too_many_params),
            Err(PortError::InvalidInput(_))
        ));
        assert!(host.state.borrow().exec_calls.is_empty());
        assert!(host.state.borrow().query_calls.is_empty());

        // Exact boundaries pass through with all parameter variants.
        host.push_exec(Ok(()));
        session
            .exec(
                "INSERT INTO t VALUES (?, ?, ?, ?, ?)",
                &[
                    SqlParam::Null,
                    SqlParam::Int(MIN_PORTABLE_SQL_INT),
                    SqlParam::Int(MAX_PORTABLE_SQL_INT),
                    SqlParam::Text("hello"),
                    SqlParam::Blob(&[1, 2, 3]),
                ],
            )
            .unwrap();
        assert_eq!(
            host.state.borrow().exec_calls[0].1,
            vec![
                OwnedParam::Null,
                OwnedParam::Int(MIN_PORTABLE_SQL_INT),
                OwnedParam::Int(MAX_PORTABLE_SQL_INT),
                OwnedParam::Text("hello".to_owned()),
                OwnedParam::Blob(vec![1, 2, 3]),
            ]
        );

        // Constraint failures map to AlreadyExists; other errors map to
        // Internal.
        assert!(matches!(
            map_host_err("UNIQUE constraint failed: repos.did".to_owned()),
            PortError::AlreadyExists(_)
        ));
        assert!(matches!(
            map_host_err("PRIMARY KEY constraint failed".to_owned()),
            PortError::AlreadyExists(_)
        ));
        assert!(matches!(
            map_host_err("database is locked".to_owned()),
            PortError::Internal(_)
        ));

        host.push_exec(Err("UNIQUE constraint failed: repos.did".to_owned()));
        assert!(matches!(
            session.exec("INSERT INTO repos VALUES (?)", &[SqlParam::Text("x")]),
            Err(PortError::AlreadyExists(_))
        ));

        host.push_batch(Err("syntax error".to_owned()));
        assert!(matches!(
            session.exec_batch("BAD SQL"),
            Err(PortError::Internal(_))
        ));

        // Binary row decoding round-trips all value variants and catches
        // corrupt wire bytes.
        let expected_rows = vec![SqlRow(vec![
            SqlValue::Null,
            SqlValue::Int(-42),
            SqlValue::Text("prusik".to_owned()),
            SqlValue::Blob(vec![0xde, 0xad, 0xbe, 0xef]),
        ])];
        host.push_rows(&expected_rows);
        assert_eq!(session.query("SELECT 1", &[]).unwrap(), expected_rows);

        host.push_query_raw(Ok(vec![1, 0, 0, 0, 1, 0, 99]));
        assert!(matches!(
            session.query("SELECT 1", &[]),
            Err(PortError::Corrupt(_))
        ));
    }

    #[test]
    fn host_sql_session_transaction_handles_commit_rollback_sentinel_and_host_errors() {
        let host = MockSqlHost::default();
        let session = HostSqlSession::new(&host);

        let ok_val = session.transaction(|_tx| Ok(42u32)).unwrap();
        assert_eq!(ok_val, 42);
        assert_eq!(host.state.borrow().tx_commits, 1);
        assert_eq!(host.state.borrow().tx_rollbacks, 0);

        let conflict = session
            .transaction::<()>(|_tx| Err(PortError::CasConflict("ref moved".to_owned())))
            .unwrap_err();
        assert_eq!(conflict, PortError::CasConflict("ref moved".to_owned()));
        assert_eq!(host.state.borrow().tx_rollbacks, 1);
        assert_eq!(
            host.state.borrow().last_tx_err.as_deref(),
            Some(TX_ROLLBACK_SENTINEL)
        );

        host.set_tx_behavior(TxBehavior::CommitErr("database is full".to_owned()));
        assert!(matches!(
            session.transaction(|_tx| Ok(7)),
            Err(PortError::Internal(msg)) if msg == "database is full"
        ));

        host.set_tx_behavior(TxBehavior::CommitErr(
            "UNIQUE constraint failed: git_refs.name".to_owned(),
        ));
        assert!(matches!(
            session.transaction(|_tx| Ok(7)),
            Err(PortError::AlreadyExists(_))
        ));

        host.set_tx_behavior(TxBehavior::BeginErr("cannot start tx".to_owned()));
        assert!(matches!(
            session.transaction(|_tx| Ok(1)),
            Err(PortError::Internal(msg)) if msg == "cannot start tx"
        ));

        host.set_tx_behavior(TxBehavior::SkipCallback);
        assert!(matches!(
            session.transaction(|_tx| Ok(1)),
            Err(PortError::Internal(_))
        ));

        host.set_tx_behavior(TxBehavior::UnexpectedSentinel);
        assert!(matches!(
            session.transaction(|_tx| Ok(1)),
            Err(PortError::Internal(_))
        ));
    }

    #[test]
    fn js_safe_integer_conversions_validate_bounds_and_fractional_values() {
        assert_eq!(js_f64_to_i64(0.0, "v").unwrap(), 0);
        assert_eq!(
            js_f64_to_i64(MAX_PORTABLE_SQL_INT as f64, "v").unwrap(),
            MAX_PORTABLE_SQL_INT
        );
        assert_eq!(
            js_f64_to_i64(MIN_PORTABLE_SQL_INT as f64, "v").unwrap(),
            MIN_PORTABLE_SQL_INT
        );
        assert!(js_f64_to_i64(f64::NAN, "v").is_err());
        assert!(js_f64_to_i64(f64::INFINITY, "v").is_err());
        assert!(js_f64_to_i64(1.5, "v").is_err());
        assert!(js_f64_to_i64(1e20, "v").is_err());

        assert_eq!(js_f64_to_u64(0.0, "v").unwrap(), 0);
        assert_eq!(
            js_f64_to_u64(MAX_PORTABLE_SQL_INT as f64, "v").unwrap(),
            MAX_PORTABLE_SQL_INT as u64
        );
        assert!(js_f64_to_u64(-1.0, "v").is_err());
        assert!(js_f64_to_u64(2.25, "v").is_err());

        assert_eq!(
            safe_i64_to_f64(MAX_PORTABLE_SQL_INT, "v").unwrap(),
            MAX_PORTABLE_SQL_INT as f64
        );
        assert!(safe_i64_to_f64(MAX_PORTABLE_SQL_INT + 1, "v").is_err());
        assert!(safe_i64_to_f64(MIN_PORTABLE_SQL_INT - 1, "v").is_err());

        assert_eq!(
            safe_u64_to_f64(MAX_PORTABLE_SQL_INT as u64, "v").unwrap(),
            MAX_PORTABLE_SQL_INT as f64
        );
        assert!(safe_u64_to_f64(MAX_PORTABLE_SQL_INT as u64 + 1, "v").is_err());
    }

    #[test]
    fn do_bridge_migrate_preflight_and_firehose_input_validation() {
        let now = UnixSeconds::new(1_700_000_000);
        let repo = HostedRepo {
            did: RepoDid::new("did:plc:wasmdo0000000000000001").unwrap(),
            owner: AccountDid::new("did:plc:wasmowner0000000000001").unwrap(),
            rkey: RepoRkey::new("demo-repo").unwrap(),
            name: RepoName::new("demo-repo").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: Some("DO bridge test repo".to_owned()),
            created_at_secs: now,
        };

        // migrate_repo_bridge runs schema migrations and initializes transient
        // staged tables.
        let migrate_host = MockSqlHost::default();
        for _ in REPO_MIGRATIONS {
            migrate_host.push_rows(&[SqlRow(vec![SqlValue::Int(1)])]);
        }
        migrate_repo_bridge(&migrate_host, now).unwrap();
        assert!(
            migrate_host
                .state
                .borrow()
                .batch_calls
                .iter()
                .any(|sql| sql.contains("_staged_git_objects"))
        );

        // prepare_staged_repo_rpc_bridge returns Staged { index_key } and rolls
        // back on CAS conflict.
        let host = MockSqlHost::default();
        let new_oid = Oid::from_hex(&"a".repeat(40)).unwrap();
        let staged_tx = PushCommitTx {
            ref_updates: vec![RefUpdate {
                name: RefName::new("refs/heads/main").unwrap(),
                transition: RefTransition::Create { new: new_oid },
            }],
            new_default_branch: None,
            pack: Some(PushPack {
                meta: PackMeta {
                    pack_id: "pack-staged-1".to_owned(),
                    level: 0,
                    byte_size: 4096,
                    object_count: 10,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: UnixSeconds::new(1_700_000_300),
                    clean: false,
                },
                index: PackIndex::Staged {
                    index_key: "staging/indexes/demo/pack-staged-1.ndjson".to_owned(),
                },
            }),
            record_writes: Vec::new(),
            at_commit: None,
            outbox: None,
            reflog: None,
        };
        let staged_json = serde_json::to_string(&staged_tx).unwrap();

        host.push_rows(&[hosted_repo_row(&repo)]);
        host.push_rows(&[]);
        assert_eq!(
            prepare_staged_repo_rpc(&HostSqlSession::new(&host), "commitPush", &staged_json)
                .unwrap(),
            StagedRpcPlan::Staged {
                index_key: "staging/indexes/demo/pack-staged-1.ndjson".to_owned(),
            }
        );

        host.push_rows(&[hosted_repo_row(&repo)]);
        host.push_rows(&[SqlRow(vec![SqlValue::Blob(new_oid.as_bytes().to_vec())])]);
        assert!(matches!(
            prepare_staged_repo_rpc(&HostSqlSession::new(&host), "commitPush", &staged_json),
            Err(PortError::CasConflict(_))
        ));
        assert_eq!(host.state.borrow().tx_rollbacks, 1);

        // dispatch_firehose_rpc validates RepoDid and Tid before touching
        // SQLite.
        let fh_host = MockSqlHost::default();
        let rev = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let bad_did_out = dispatch_firehose_rpc(
            &HostSqlSession::new(&fh_host),
            "deliverPublicFrame",
            &serde_json::json!({
                "repo_did": "bad-did",
                "rev": rev.as_str(),
                "frame_b64": encode_b64(b"frame"),
            })
            .to_string(),
            now,
        );
        assert!(matches!(
            decode_envelope::<i64>(&bad_did_out.envelope_json),
            Err(PortError::InvalidInput(_))
        ));
        let bad_rev_out = dispatch_firehose_rpc(
            &HostSqlSession::new(&fh_host),
            "deliverPublicFrame",
            &serde_json::json!({
                "repo_did": repo.did.as_str(),
                "rev": "bad-rev",
                "frame_b64": encode_b64(b"frame"),
            })
            .to_string(),
            now,
        );
        assert!(matches!(
            decode_envelope::<i64>(&bad_rev_out.envelope_json),
            Err(PortError::InvalidInput(_))
        ));
        assert!(fh_host.state.borrow().query_calls.is_empty());
        assert!(fh_host.state.borrow().exec_calls.is_empty());
    }

    #[test]
    fn do_bridge_snapshot_export_and_staged_index_ingest_roundtrip() {
        let now = UnixSeconds::new(1_700_000_000);
        let conn = open_sqlite(None, &[], false, now).unwrap();
        let host = RusqliteSqlHost {
            inner: RusqliteSession::new(&conn),
        };
        migrate_repo_bridge(&host, now).unwrap();
        let session = HostSqlSession::new(&host);

        let repo = HostedRepo {
            did: RepoDid::new("did:plc:wasmsnap00000000000001").unwrap(),
            owner: AccountDid::new("did:plc:wasmowner0000000000001").unwrap(),
            rkey: RepoRkey::new("snap-repo").unwrap(),
            name: RepoName::new("snap-repo").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: now,
        };
        let create_payload = serde_json::to_string(&CreateRepoReq(repo)).unwrap();
        let create_out = dispatch_repo_rpc(
            &session,
            CreateRepoReq::METHOD,
            &create_payload,
            now,
            1_700_000_000_000_000,
            None,
        );
        decode_envelope::<()>(&create_out.envelope_json).unwrap();

        let blob_oid = Oid::from_hex(&"1".repeat(40)).unwrap();
        let tree_oid = Oid::from_hex(&"2".repeat(40)).unwrap();
        let commit_oid = Oid::from_hex(&"3".repeat(40)).unwrap();
        let objects = vec![
            PackLocation {
                oid: blob_oid,
                kind: ObjectKind::Blob,
                pack_id: "p-stage".to_owned(),
                pack_offset: 12,
                compressed_len: 10,
                uncompressed_len: 20,
                delta_base: None,
            },
            PackLocation {
                oid: commit_oid,
                kind: ObjectKind::Commit,
                pack_id: "p-stage".to_owned(),
                pack_offset: 32,
                compressed_len: 40,
                uncompressed_len: 80,
                delta_base: None,
            },
        ];
        let commits = vec![CommitRow {
            oid: commit_oid,
            tree_oid,
            parents: Vec::new(),
            author_time: 1_700_000_010,
            committer_time: 1_700_000_010,
            author_line: "Alice <a@example.test>".to_owned(),
            summary: "initial commit".to_owned(),
        }];

        let ndjson_bytes = encode_staged_pack_index_ndjson(&objects, &commits).unwrap();
        let ndjson = std::str::from_utf8(&ndjson_bytes).unwrap();
        let stage_id = "stage-1";
        let ingested = ingest_staged_index_chunk(&session, stage_id, ndjson).unwrap();
        assert_eq!(ingested, 3);

        // Corrupt chunk fails cleanly with PortError::Corrupt.
        assert!(matches!(
            ingest_staged_index_chunk(&session, "stage-bad", "[\"o\",\"bad\",9,0,0,0,null]\n"),
            Err(PortError::Corrupt(_))
        ));

        // Commit staged push via dispatch_repo_rpc.
        let push_tx = PushCommitTx {
            ref_updates: vec![RefUpdate {
                name: RefName::new("refs/heads/main").unwrap(),
                transition: RefTransition::Create { new: commit_oid },
            }],
            new_default_branch: None,
            pack: Some(PushPack {
                meta: PackMeta {
                    pack_id: "p-stage".to_owned(),
                    level: 0,
                    byte_size: 256,
                    object_count: 2,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: now,
                    clean: true,
                },
                index: PackIndex::Staged {
                    index_key: "staging/indexes/demo/p-stage.ndjson".to_owned(),
                },
            }),
            record_writes: Vec::new(),
            at_commit: None,
            outbox: None,
            reflog: None,
        };
        let push_out = dispatch_repo_rpc(
            &session,
            PushCommitTx::METHOD,
            &serde_json::to_string(&push_tx).unwrap(),
            now,
            1_700_000_000_000_000,
            Some(stage_id),
        );
        decode_envelope::<()>(&push_out.envelope_json).unwrap();

        // Snapshot header, object page, and commit page export cleanly over
        // HostSqlSession.
        let header = encode_snapshot_header_ndjson(&session).unwrap();
        let header_val: serde_json::Value = serde_json::from_str(header.trim()).unwrap();
        assert_eq!(header_val[0], serde_json::json!("h"));
        assert_eq!(header_val[1], serde_json::json!("sha1"));
        assert_eq!(
            header_val[3]["refs/heads/main"],
            serde_json::json!(commit_oid.to_hex())
        );

        let obj_page = encode_snapshot_objects_page_ndjson(&session, 0, 1).unwrap();
        assert_eq!(obj_page.count, 1);
        let obj_page2 =
            encode_snapshot_objects_page_ndjson(&session, obj_page.last_rowid, 10).unwrap();
        assert_eq!(obj_page2.count, 1);

        let commit_page = encode_snapshot_commits_page_ndjson(&session, 0, 10).unwrap();
        assert_eq!(commit_page.count, 1);
        assert!(commit_page.ndjson.contains("initial commit"));

        // Cleanup staged rows removes abandoned staging data.
        ingest_staged_index_chunk(&session, "stage-cleanup", ndjson).unwrap();
        cleanup_staged_index(&session, "stage-cleanup").unwrap();
        let remaining = session
            .query(
                "SELECT COUNT(*) FROM _staged_git_objects WHERE stage_id = ?",
                &[SqlParam::Text("stage-cleanup")],
            )
            .unwrap();
        assert_eq!(remaining[0].0[0], SqlValue::Int(0));
    }

    #[test]
    fn firehose_plan_replay_handles_i64_cursors_above_js_safe_integer_bound() {
        for raw_cursor in ["9007199254740992", "9223372036854775807"] {
            let parsed = prusik_core::store::firehose::parse_firehose_cursor(Some(raw_cursor))
                .expect("valid i64 firehose cursor");
            assert!(parsed.unwrap() > MAX_PORTABLE_SQL_INT);

            let host = MockSqlHost::default();
            host.push_rows(&[SqlRow(vec![SqlValue::Int(1)])]); // MIN(seq)
            host.push_rows(&[SqlRow(vec![SqlValue::Int(9)])]); // firehose_meta.latest_seq
            host.push_rows(&[SqlRow(vec![SqlValue::Int(9)])]); // MAX(seq)

            let plan = plan_sync_replay_window(
                &HostSqlSession::new(&host),
                parsed,
                MAX_SYNC_REPLAY_FRAMES,
                MAX_SYNC_REPLAY_BYTES,
            )
            .expect("cursors > 2^53 - 1 must return FutureCursor, not SQL safe-int error");

            match plan {
                ReplayPlan::FutureCursor {
                    latest_seq,
                    error_frame,
                } => {
                    assert_eq!(latest_seq, 9);
                    assert!(!error_frame.is_empty());
                }
                other => panic!("expected FutureCursor for cursor {raw_cursor}, got {other:?}"),
            }
        }

        let host = MockSqlHost::default();
        assert!(matches!(
            plan_sync_replay_window(
                &HostSqlSession::new(&host),
                Some(-1),
                MAX_SYNC_REPLAY_FRAMES,
                MAX_SYNC_REPLAY_BYTES,
            ),
            Err(PortError::InvalidInput(_))
        ));
    }
}
