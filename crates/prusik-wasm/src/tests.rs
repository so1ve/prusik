use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use prusik_atproto::parse_service_jwt;
use prusik_core::{CoreBody, CoreResponse};
use prusik_ports::{
    BoxFuture, GitMetaReader, HttpClient, HttpRequest, NotifyRetryJob, NotifyRetryQueue,
    PackLocation, PortError,
};
use prusik_types::{ObjectKind, Oid, RepoDid, ServiceDid};

use crate::adapters::BridgePorts;
use crate::bridge::{HostBridge, RawHttpFetchResponse};
use crate::dto::{R2StreamSpec, RpcEnvelope, WasmHttpRequest};
use crate::{
    build_car_bytes, core_response_to_outcome, execute_http, execute_sign_service_jwt,
    parse_signing_key,
};

const TEST_SIGNING_KEY_HEX: &str =
    "0303030303030303030303030303030303030303030303030303030303030303";

#[derive(Default)]
struct StubState {
    http_req_jsons: Vec<String>,
    http_response: Option<Result<RawHttpFetchResponse, PortError>>,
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
        _req_json: String,
    ) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async { Ok(None) })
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
