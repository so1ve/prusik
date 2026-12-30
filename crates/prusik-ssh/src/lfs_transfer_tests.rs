use std::collections::BTreeMap;
use std::sync::Mutex;

use base64::Engine;
use prusik_atproto::{ResolvedIdentity, SshPublicKey};
use prusik_git::{
    PktLine, parse_pkt_lines, write_data, write_delim, write_flush, write_line_truncated,
};
use prusik_ports::portable_async_trait;
use prusik_protocol::ssh::SshRepoAccessResponse;
use serde_json::{Value, json};
use url::Url;

use super::*;
use crate::backend::BackendHttpResponse;
use crate::identity::OwnerClaim;

#[derive(Debug, PartialEq, Eq)]
enum PktItem {
    Text(String),
    Bin(Vec<u8>),
    Delim,
}

fn split_pkt_turns(raw: &[u8]) -> Vec<Vec<PktItem>> {
    let mut turns = Vec::new();
    let mut cur = Vec::new();
    for frame in parse_pkt_lines(raw, None) {
        match frame.unwrap().0 {
            PktLine::Flush => turns.push(std::mem::take(&mut cur)),
            PktLine::Delim => cur.push(PktItem::Delim),
            PktLine::Data(bytes) => {
                if let Ok(text) = std::str::from_utf8(bytes)
                    && let Some(stripped) = text.strip_suffix('\n')
                {
                    cur.push(PktItem::Text(stripped.to_owned()));
                } else {
                    cur.push(PktItem::Bin(bytes.to_vec()));
                }
            }
            PktLine::ResponseEnd => {}
        }
    }

    turns
}

#[test]
fn action_headers_rejects_invalid_header_names_and_values() {
    let bad_val = BatchAction {
        href: Url::parse("https://r2.example.test/bucket/obj").unwrap(),
        header: Some(BTreeMap::from([(
            "x-custom".to_owned(),
            "bad\r\nheader".to_owned(),
        )])),
        expires_in: Some(900),
    };
    assert!(matches!(
        action_headers(&bad_val),
        Err(WireBridgeError::Backend(SshBackendError::Decode(_)))
    ));

    let bad_name = BatchAction {
        href: Url::parse("https://r2.example.test/bucket/obj").unwrap(),
        header: Some(BTreeMap::from([("bad name".to_owned(), "ok".to_owned())])),
        expires_in: Some(900),
    };
    assert!(matches!(
        action_headers(&bad_name),
        Err(WireBridgeError::Backend(SshBackendError::Decode(_)))
    ));
}

#[tokio::test]
async fn read_verified_lfs_body_aborts_promptly_on_unbounded_oversize_stream() {
    let oid = LfsOid::new(lowercase_hex(&Sha256::digest(b"x"))).unwrap();

    // Small mismatch within drain cap -> returns clean 400 error so session
    // stays framed.
    let mut small_over = Vec::new();
    write_data(&mut small_over, b"0123456789abcdef").unwrap();
    write_flush(&mut small_over);
    let res = read_verified_lfs_body(&mut small_over.as_slice(), &oid, 1)
        .await
        .unwrap();
    assert!(matches!(res, Err((400, _))));

    // Stream exceeding `declared_size + MAX_OVERSIZE_DRAIN_BYTES` aborts
    // immediately with `WireBridgeError::TooLarge` even before any flush.
    let mut huge = Vec::new();
    let chunk = vec![b'A'; 65_000];
    for _ in 0..20 {
        write_data(&mut huge, &chunk).unwrap();
    }
    let err = read_verified_lfs_body(&mut huge.as_slice(), &oid, 1).await;
    assert!(matches!(err, Err(WireBridgeError::TooLarge)));
}

#[tokio::test]
async fn verified_lfs_payload_file_streams_multi_chunk_via_reader_stream() {
    let mut file = tempfile::tempfile().unwrap();
    let data: Vec<u8> = (0..(FILE_STREAM_CHUNK_BYTES * 2 + 123))
        .map(|i| (i % 251) as u8)
        .collect();
    file.write_all(&data).unwrap();
    file.flush().unwrap();

    let body = VerifiedLfsPayload::File(file).into_backend_body().unwrap();
    assert!(matches!(body, BackendHttpBody::Stream(_)));
    let streamed = body.into_bytes(data.len()).await.unwrap();
    assert_eq!(streamed.as_ref(), data.as_slice());
}

struct RecordedExternalCall {
    method: Method,
    url: String,
    has_auth: bool,
    has_prusik_ssh: bool,
    checksum_sha256: Option<String>,
    if_none_match: Option<String>,
    content_type: Option<String>,
    content_length: Option<String>,
    custom_header: Option<String>,
}

struct RecordedVerifyCall {
    method: Method,
    path_and_query: String,
    actor: Option<AccountDid>,
    content_type: Option<String>,
    accept: Option<String>,
    has_auth_header: bool,
    extra_header: Option<String>,
    body: LfsVerifyRequest,
    stored_before_verify: bool,
}

struct RecordedHeadCall {
    path_and_query: String,
    actor: Option<AccountDid>,
}

struct RecordedBatchCall {
    operation: String,
    objects: Vec<(String, u64)>,
}

struct PresignMockBackend {
    stored: Mutex<HashMap<String, Vec<u8>>>,
    verified: Mutex<HashMap<String, u64>>,
    external_calls: Mutex<Vec<RecordedExternalCall>>,
    verify_calls: Mutex<Vec<RecordedVerifyCall>>,
    head_calls: Mutex<Vec<RecordedHeadCall>>,
    batch_calls: Mutex<Vec<RecordedBatchCall>>,
    verify_error: Option<(StatusCode, String)>,
    head_error: Mutex<Option<(StatusCode, String)>>,
}

impl PresignMockBackend {
    fn new(verify_error: Option<(StatusCode, String)>) -> Self {
        Self {
            stored: Mutex::new(HashMap::new()),
            verified: Mutex::new(HashMap::new()),
            external_calls: Mutex::new(Vec::new()),
            verify_calls: Mutex::new(Vec::new()),
            head_calls: Mutex::new(Vec::new()),
            batch_calls: Mutex::new(Vec::new()),
            verify_error,
            head_error: Mutex::new(None),
        }
    }
}

#[portable_async_trait]
impl SshBackend for PresignMockBackend {
    fn knot_hostname(&self) -> &'static str {
        "presign.test"
    }

    async fn resolve_identity_and_keys(
        &self,
        _claim: &OwnerClaim,
    ) -> Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError> {
        Err(SshBackendError::InvalidConfig("unused".into()))
    }

    async fn resolve_identity_by_did(
        &self,
        _did: &AccountDid,
    ) -> Result<ResolvedIdentity, SshBackendError> {
        Err(SshBackendError::InvalidConfig("unused".into()))
    }

    async fn repo_access(
        &self,
        _seg1: &str,
        _seg2: Option<&str>,
    ) -> Result<Option<SshRepoAccessResponse>, SshBackendError> {
        Ok(None)
    }

    async fn git_http_request(
        &self,
        actor: Option<&AccountDid>,
        req: BackendHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError> {
        let bytes = req.body.into_bytes(1024 * 1024).await?;
        if req.method == Method::HEAD
            && let Some((_, oid_str)) = req.path_and_query.split_once("/info/lfs/objects/")
        {
            let oid_str = oid_str.to_owned();
            self.head_calls.lock().unwrap().push(RecordedHeadCall {
                path_and_query: req.path_and_query,
                actor: actor.cloned(),
            });
            if let Some((status, message)) = self.head_error.lock().unwrap().clone() {
                let err_body = serde_json::to_vec(&json!({ "message": message })).unwrap();

                return Ok(BackendHttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: BackendHttpBody::Bytes(Bytes::from(err_body)),
                });
            }
            if let Some(&existing_size) = self.verified.lock().unwrap().get(&oid_str) {
                let mut headers = HeaderMap::new();
                headers.insert(header::CONTENT_LENGTH, existing_size.into());

                return Ok(BackendHttpResponse {
                    status: StatusCode::OK,
                    headers,
                    body: BackendHttpBody::empty(),
                });
            }

            return Ok(BackendHttpResponse {
                status: StatusCode::NOT_FOUND,
                headers: HeaderMap::new(),
                body: BackendHttpBody::empty(),
            });
        }

        if req.path_and_query.ends_with("/info/lfs/objects/verify") {
            let parsed: LfsVerifyRequest = serde_json::from_slice(&bytes).unwrap();
            let stored_before_verify = self
                .stored
                .lock()
                .unwrap()
                .get(parsed.oid.as_str())
                .map(|buf| buf.len() as u64 == parsed.size)
                .unwrap_or(false);
            let header_str = |name: &HeaderName| {
                req.headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            let extra_header = req
                .headers
                .get("x-verify-extra")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            self.verify_calls.lock().unwrap().push(RecordedVerifyCall {
                method: req.method,
                path_and_query: req.path_and_query,
                actor: actor.cloned(),
                content_type: header_str(&header::CONTENT_TYPE),
                accept: header_str(&header::ACCEPT),
                has_auth_header: req.headers.contains_key(header::AUTHORIZATION),
                extra_header,
                body: parsed.clone(),
                stored_before_verify,
            });

            if let Some((status, message)) = &self.verify_error {
                let err_body = serde_json::to_vec(&json!({ "message": message })).unwrap();

                return Ok(BackendHttpResponse {
                    status: *status,
                    headers: HeaderMap::new(),
                    body: BackendHttpBody::Bytes(Bytes::from(err_body)),
                });
            }
            if !stored_before_verify {
                let err_body =
                    serde_json::to_vec(&json!({ "message": "object not found" })).unwrap();

                return Ok(BackendHttpResponse {
                    status: StatusCode::NOT_FOUND,
                    headers: HeaderMap::new(),
                    body: BackendHttpBody::Bytes(Bytes::from(err_body)),
                });
            }
            self.verified
                .lock()
                .unwrap()
                .insert(parsed.oid.as_str().to_owned(), parsed.size);

            return Ok(BackendHttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: BackendHttpBody::Bytes(Bytes::from_static(b"{}")),
            });
        }

        assert!(
            req.path_and_query.ends_with("/info/lfs/objects/batch"),
            "unexpected git_http_request path: {} {}",
            req.method,
            req.path_and_query
        );
        let batch_req: Value = serde_json::from_slice(&bytes).unwrap();
        let op = batch_req["operation"].as_str().unwrap();
        let req_objects: Vec<(String, u64)> = batch_req["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|obj| {
                (
                    obj["oid"].as_str().unwrap().to_owned(),
                    obj["size"].as_u64().unwrap(),
                )
            })
            .collect();
        self.batch_calls.lock().unwrap().push(RecordedBatchCall {
            operation: op.to_owned(),
            objects: req_objects,
        });

        let mut objs = Vec::new();
        let verified = self.verified.lock().unwrap();
        let verify_path = req
            .path_and_query
            .replace("/info/lfs/objects/batch", "/info/lfs/objects/verify");
        for obj in batch_req["objects"].as_array().unwrap() {
            let oid_str = obj["oid"].as_str().unwrap();
            let size = obj["size"].as_u64().unwrap();
            if op == "upload" {
                if let Some(&existing_size) = verified.get(oid_str) {
                    if existing_size == size {
                        objs.push(json!({
                            "oid": oid_str,
                            "size": existing_size,
                            "authenticated": true,
                        }));
                    } else {
                        objs.push(json!({
                            "oid": oid_str,
                            "size": size,
                            "error": { "code": 422, "message": "Object size mismatch" }
                        }));
                    }
                } else {
                    let digest = LfsOid::new(oid_str).unwrap().digest();
                    let checksum_b64 =
                        base64::engine::general_purpose::STANDARD.encode(digest.bytes());
                    objs.push(json!({
                        "oid": oid_str,
                        "size": size,
                        "authenticated": true,
                        "actions": {
                            "upload": {
                                "href": format!("https://r2.example.test/bucket/{oid_str}?X-Amz-Signature=sig"),
                                "header": {
                                    "Content-Type": "application/octet-stream",
                                    "If-None-Match": "*",
                                    "x-amz-checksum-sha256": checksum_b64,
                                    "x-amz-meta-presigned": "yes"
                                },
                                "expires_in": 900
                            },
                            "verify": {
                                "href": format!("https://presign.test{verify_path}"),
                                "header": {
                                    "x-verify-extra": "trace-1",
                                    "Authorization": "Bearer should-be-stripped"
                                }
                            }
                        }
                    }));
                }
            } else if let Some(&existing_size) = verified.get(oid_str) {
                if existing_size == size {
                    objs.push(json!({
                        "oid": oid_str,
                        "size": existing_size,
                        "authenticated": true,
                        "actions": {
                            "download": {
                                "href": format!("https://r2.example.test/bucket/{oid_str}?X-Amz-Signature=sig"),
                                "header": { "x-amz-meta-presigned": "yes" },
                                "expires_in": 900
                            }
                        }
                    }));
                } else {
                    objs.push(json!({
                        "oid": oid_str,
                        "size": size,
                        "error": { "code": 422, "message": "Object size mismatch" }
                    }));
                }
            } else {
                objs.push(json!({
                    "oid": oid_str,
                    "size": size,
                    "error": { "code": 404, "message": "object not found" }
                }));
            }
        }

        let body = serde_json::to_vec(&json!({
            "transfer": "basic",
            "hash_algo": "sha256",
            "objects": objs,
        }))
        .unwrap();

        Ok(BackendHttpResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: BackendHttpBody::Bytes(Bytes::from(body)),
        })
    }

    async fn external_http_request(
        &self,
        req: ExternalHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError> {
        let has_auth = req.headers.contains_key(header::AUTHORIZATION);
        let has_prusik_ssh = req.headers.iter().any(|(_, val)| {
            val.to_str()
                .map(|s| s.contains("PrusikSsh"))
                .unwrap_or(false)
        });
        let get_header = |name: &str| {
            req.headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let oid = req
            .url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .unwrap()
            .to_owned();
        self.external_calls
            .lock()
            .unwrap()
            .push(RecordedExternalCall {
                method: req.method.clone(),
                url: req.url.as_str().to_owned(),
                has_auth,
                has_prusik_ssh,
                checksum_sha256: get_header("x-amz-checksum-sha256"),
                if_none_match: get_header("if-none-match"),
                content_type: get_header("content-type"),
                content_length: get_header("content-length"),
                custom_header: get_header("x-amz-meta-presigned"),
            });

        if req.method == Method::PUT {
            let bytes = req.body.into_bytes(1024 * 1024).await?;
            self.stored.lock().unwrap().insert(oid, bytes.to_vec());

            Ok(BackendHttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: BackendHttpBody::empty(),
            })
        } else {
            let data = self.stored.lock().unwrap().get(&oid).cloned().unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_LENGTH, data.len().into());

            Ok(BackendHttpResponse {
                status: StatusCode::OK,
                headers,
                body: BackendHttpBody::Bytes(Bytes::from(data)),
            })
        }
    }
}

#[tokio::test]
async fn lfs_transfer_routes_presigned_urls_directly_without_leaking_gateway_auth() {
    let mock_backend = Arc::new(PresignMockBackend::new(None));
    let backend: Arc<dyn SshBackend> = Arc::clone(&mock_backend) as Arc<dyn SshBackend>;
    let writer = AccountDid::new("did:plc:writer1234567890123").unwrap();
    let target = RepoPathTarget {
        seg1: "did:plc:r2presigntest123456".into(),
        seg2: None,
    };

    let payload = b"direct presigned R2 LFS object bytes";
    let digest = Sha256::digest(payload);
    let oid = lowercase_hex(&digest);
    let expected_checksum_b64 = base64::engine::general_purpose::STANDARD.encode(digest);

    let mut up_in = Vec::new();
    write_line_truncated(&mut up_in, "version 1");
    write_flush(&mut up_in);
    write_line_truncated(&mut up_in, "batch");
    write_delim(&mut up_in);
    write_line_truncated(&mut up_in, &format!("{oid} {}", payload.len()));
    write_flush(&mut up_in);
    write_line_truncated(&mut up_in, &format!("put-object {oid}"));
    write_line_truncated(&mut up_in, &format!("size={}", payload.len()));
    write_delim(&mut up_in);
    write_data(&mut up_in, payload).unwrap();
    write_flush(&mut up_in);
    write_line_truncated(&mut up_in, &format!("verify-object {oid}"));
    write_line_truncated(&mut up_in, &format!("size={}", payload.len()));
    write_flush(&mut up_in);
    write_line_truncated(&mut up_in, "quit");
    write_flush(&mut up_in);

    let mut up_out = Vec::new();
    serve_lfs_transfer(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        &mut up_in.as_slice(),
        &mut up_out,
    )
    .await
    .unwrap();
    let up_turns = split_pkt_turns(&up_out);
    assert_eq!(up_turns[3], vec![PktItem::Text("status 200".into())]);
    assert_eq!(up_turns[4], vec![PktItem::Text("status 200".into())]);

    let mut dl_in = Vec::new();
    write_line_truncated(&mut dl_in, "version 1");
    write_flush(&mut dl_in);
    write_line_truncated(&mut dl_in, &format!("get-object {oid}"));
    write_flush(&mut dl_in);
    write_line_truncated(&mut dl_in, "quit");
    write_flush(&mut dl_in);

    let mut dl_out = Vec::new();
    serve_lfs_transfer(
        &backend,
        None,
        &target,
        TransferOp::Download,
        &mut dl_in.as_slice(),
        &mut dl_out,
    )
    .await
    .unwrap();
    let dl_turns = split_pkt_turns(&dl_out);
    assert_eq!(dl_turns[2][0], PktItem::Text("status 200".into()));
    assert_eq!(dl_turns[2][3], PktItem::Bin(payload.to_vec()));

    let calls = mock_backend.external_calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].method, Method::PUT);
    assert!(calls[0].url.starts_with("https://r2.example.test/bucket/"));
    assert!(!calls[0].has_auth);
    assert!(!calls[0].has_prusik_ssh);
    assert_eq!(
        calls[0].checksum_sha256.as_deref(),
        Some(expected_checksum_b64.as_str())
    );
    assert_eq!(calls[0].if_none_match.as_deref(), Some("*"));
    assert_eq!(
        calls[0].content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(
        calls[0].content_length.as_deref(),
        Some(payload.len().to_string().as_str())
    );
    assert_eq!(calls[0].custom_header.as_deref(), Some("yes"));

    assert_eq!(calls[1].method, Method::GET);
    assert!(!calls[1].has_auth);
    assert!(!calls[1].has_prusik_ssh);
    assert_eq!(calls[1].custom_header.as_deref(), Some("yes"));

    let verify_calls = mock_backend.verify_calls.lock().unwrap();
    assert_eq!(verify_calls.len(), 1);
    assert_eq!(verify_calls[0].method, Method::POST);
    assert_eq!(
        verify_calls[0].path_and_query,
        "/did:plc:r2presigntest123456/info/lfs/objects/verify"
    );
    assert_eq!(verify_calls[0].actor.as_ref(), Some(&writer));
    assert_eq!(
        verify_calls[0].content_type.as_deref(),
        Some(BATCH_MEDIA_TYPE)
    );
    assert_eq!(verify_calls[0].accept.as_deref(), Some(BATCH_MEDIA_TYPE));
    assert!(!verify_calls[0].has_auth_header);
    assert_eq!(verify_calls[0].extra_header.as_deref(), Some("trace-1"));
    assert_eq!(
        verify_calls[0].body,
        LfsVerifyRequest {
            oid: LfsOid::new(&oid).unwrap(),
            size: payload.len() as u64,
        }
    );
    assert!(verify_calls[0].stored_before_verify);
}

#[tokio::test]
async fn lfs_transfer_put_object_propagates_verify_507_error() {
    let mock_backend = Arc::new(PresignMockBackend::new(Some((
        StatusCode::INSUFFICIENT_STORAGE,
        "storage quota exceeded".to_owned(),
    ))));
    let backend: Arc<dyn SshBackend> = Arc::clone(&mock_backend) as Arc<dyn SshBackend>;
    let writer = AccountDid::new("did:plc:writer1234567890123").unwrap();
    let target = RepoPathTarget {
        seg1: "so1ve.dev".into(),
        seg2: Some("prusik.git".into()),
    };

    let payload = b"over-quota presigned LFS object";
    let oid = lowercase_hex(&Sha256::digest(payload));

    // Both batched `put-object` and unbatched `put-object` must invoke
    // `verify` and propagate `507` rather than reporting `status 200`.
    let mut batched_in = Vec::new();
    write_line_truncated(&mut batched_in, "version 1");
    write_flush(&mut batched_in);
    write_line_truncated(&mut batched_in, "batch");
    write_delim(&mut batched_in);
    write_line_truncated(&mut batched_in, &format!("{oid} {}", payload.len()));
    write_flush(&mut batched_in);
    write_line_truncated(&mut batched_in, &format!("put-object {oid}"));
    write_line_truncated(&mut batched_in, &format!("size={}", payload.len()));
    write_delim(&mut batched_in);
    write_data(&mut batched_in, payload).unwrap();
    write_flush(&mut batched_in);
    write_line_truncated(&mut batched_in, "quit");
    write_flush(&mut batched_in);

    let mut batched_out = Vec::new();
    serve_lfs_transfer(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        &mut batched_in.as_slice(),
        &mut batched_out,
    )
    .await
    .unwrap();
    let batched_turns = split_pkt_turns(&batched_out);
    assert_eq!(
        batched_turns[3],
        vec![
            PktItem::Text("status 507".into()),
            PktItem::Delim,
            PktItem::Text("error: storage quota exceeded".into()),
        ]
    );

    let mut unbatched_in = Vec::new();
    write_line_truncated(&mut unbatched_in, "version 1");
    write_flush(&mut unbatched_in);
    write_line_truncated(&mut unbatched_in, &format!("put-object {oid}"));
    write_line_truncated(&mut unbatched_in, &format!("size={}", payload.len()));
    write_delim(&mut unbatched_in);
    write_data(&mut unbatched_in, payload).unwrap();
    write_flush(&mut unbatched_in);
    write_line_truncated(&mut unbatched_in, "quit");
    write_flush(&mut unbatched_in);

    let mut unbatched_out = Vec::new();
    serve_lfs_transfer(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        &mut unbatched_in.as_slice(),
        &mut unbatched_out,
    )
    .await
    .unwrap();
    let unbatched_turns = split_pkt_turns(&unbatched_out);
    assert_eq!(
        unbatched_turns[2],
        vec![
            PktItem::Text("status 507".into()),
            PktItem::Delim,
            PktItem::Text("error: storage quota exceeded".into()),
        ]
    );

    let verify_calls = mock_backend.verify_calls.lock().unwrap();
    assert_eq!(verify_calls.len(), 2);
    for call in verify_calls.iter() {
        assert_eq!(call.method, Method::POST);
        assert_eq!(
            call.path_and_query,
            "/so1ve.dev/prusik.git/info/lfs/objects/verify"
        );
        assert_eq!(call.actor.as_ref(), Some(&writer));
        assert_eq!(
            call.body,
            LfsVerifyRequest {
                oid: LfsOid::new(&oid).unwrap(),
                size: payload.len() as u64,
            }
        );
        assert!(call.stored_before_verify);
    }
}

#[tokio::test]
async fn lfs_transfer_unbatched_get_and_sizeless_verify_against_strict_batch() {
    let mock_backend = Arc::new(PresignMockBackend::new(None));
    let backend: Arc<dyn SshBackend> = Arc::clone(&mock_backend) as Arc<dyn SshBackend>;
    let writer = AccountDid::new("did:plc:writer1234567890123").unwrap();
    let target = RepoPathTarget {
        seg1: "so1ve.dev".into(),
        seg2: Some("prusik.git".into()),
    };

    let payload = b"strict size-checked LFS object payload";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let missing_oid = lowercase_hex(&Sha256::digest(b"does-not-exist"));

    // Seed stored + verified object directly so we isolate verify-object
    // and unbatched get-object behavior.
    mock_backend
        .stored
        .lock()
        .unwrap()
        .insert(oid.clone(), payload.to_vec());
    mock_backend
        .verified
        .lock()
        .unwrap()
        .insert(oid.clone(), payload.len() as u64);

    // 1. Upload session: verify-object without `size=` uses HEAD (200 / 404)
    //    instead of sending bogus `size: 0` to strict batch upload;
    //    verify-object with explicit `size=` still calls batch upload and
    //    propagates 422 on size mismatch.
    let mut verify_in = Vec::new();
    write_line_truncated(&mut verify_in, "version 1");
    write_flush(&mut verify_in);
    write_line_truncated(&mut verify_in, &format!("verify-object {oid}"));
    write_flush(&mut verify_in);
    write_line_truncated(&mut verify_in, &format!("verify-object {missing_oid}"));
    write_flush(&mut verify_in);
    write_line_truncated(&mut verify_in, &format!("verify-object {oid}"));
    write_line_truncated(&mut verify_in, "size=0");
    write_flush(&mut verify_in);
    write_line_truncated(&mut verify_in, &format!("verify-object {oid}"));
    write_line_truncated(&mut verify_in, &format!("size={}", payload.len()));
    write_flush(&mut verify_in);
    write_line_truncated(&mut verify_in, "quit");
    write_flush(&mut verify_in);

    let mut verify_out = Vec::new();
    serve_lfs_transfer(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        &mut verify_in.as_slice(),
        &mut verify_out,
    )
    .await
    .unwrap();
    let verify_turns = split_pkt_turns(&verify_out);
    assert_eq!(verify_turns[2], vec![PktItem::Text("status 200".into())]);
    assert_eq!(verify_turns[3][0], PktItem::Text("status 404".into()));
    assert_eq!(
        verify_turns[4],
        vec![
            PktItem::Text("status 422".into()),
            PktItem::Delim,
            PktItem::Text("error: Object size mismatch".into()),
        ]
    );
    assert_eq!(verify_turns[5], vec![PktItem::Text("status 200".into())]);

    {
        let head_calls = mock_backend.head_calls.lock().unwrap();
        assert_eq!(head_calls.len(), 2);
        assert_eq!(
            head_calls[0].path_and_query,
            format!("/so1ve.dev/prusik.git/info/lfs/objects/{oid}")
        );
        assert_eq!(head_calls[0].actor.as_ref(), Some(&writer));
        assert_eq!(
            head_calls[1].path_and_query,
            format!("/so1ve.dev/prusik.git/info/lfs/objects/{missing_oid}")
        );

        let batch_calls = mock_backend.batch_calls.lock().unwrap();
        assert_eq!(batch_calls.len(), 2);
        assert_eq!(batch_calls[0].operation, "upload");
        assert_eq!(batch_calls[0].objects, vec![(oid.clone(), 0)]);
        assert_eq!(batch_calls[1].operation, "upload");
        assert_eq!(
            batch_calls[1].objects,
            vec![(oid.clone(), payload.len() as u64)]
        );
    }

    // 2. Download session: unbatched get-object issues HEAD first, passes
    //    discovered exact Content-Length into strict batch download, and
    //    returns 404 immediately on missing object without calling batch.
    mock_backend.head_calls.lock().unwrap().clear();
    mock_backend.batch_calls.lock().unwrap().clear();

    let mut dl_in = Vec::new();
    write_line_truncated(&mut dl_in, "version 1");
    write_flush(&mut dl_in);
    write_line_truncated(&mut dl_in, &format!("get-object {oid}"));
    write_flush(&mut dl_in);
    write_line_truncated(&mut dl_in, &format!("get-object {missing_oid}"));
    write_flush(&mut dl_in);
    write_line_truncated(&mut dl_in, "quit");
    write_flush(&mut dl_in);

    let mut dl_out = Vec::new();
    serve_lfs_transfer(
        &backend,
        None,
        &target,
        TransferOp::Download,
        &mut dl_in.as_slice(),
        &mut dl_out,
    )
    .await
    .unwrap();
    let dl_turns = split_pkt_turns(&dl_out);
    assert_eq!(dl_turns[2][0], PktItem::Text("status 200".into()));
    assert_eq!(
        dl_turns[2][1],
        PktItem::Text(format!("size={}", payload.len()))
    );
    assert_eq!(dl_turns[2][2], PktItem::Delim);
    assert_eq!(dl_turns[2][3], PktItem::Bin(payload.to_vec()));
    assert_eq!(dl_turns[3][0], PktItem::Text("status 404".into()));

    {
        let head_calls = mock_backend.head_calls.lock().unwrap();
        assert_eq!(head_calls.len(), 2);
        assert_eq!(
            head_calls[0].path_and_query,
            format!("/so1ve.dev/prusik.git/info/lfs/objects/{oid}")
        );
        assert_eq!(
            head_calls[1].path_and_query,
            format!("/so1ve.dev/prusik.git/info/lfs/objects/{missing_oid}")
        );

        let batch_calls = mock_backend.batch_calls.lock().unwrap();
        assert_eq!(batch_calls.len(), 1);
        assert_eq!(batch_calls[0].operation, "download");
        assert_eq!(
            batch_calls[0].objects,
            vec![(oid.clone(), payload.len() as u64)]
        );
    }

    // 3. Non-404 HEAD error (e.g. 403 Forbidden) is returned immediately for
    //    both unbatched get-object and sizeless verify-object.
    mock_backend.batch_calls.lock().unwrap().clear();
    *mock_backend.head_error.lock().unwrap() =
        Some((StatusCode::FORBIDDEN, "access denied".to_owned()));

    let mut forbidden_dl_in = Vec::new();
    write_line_truncated(&mut forbidden_dl_in, "version 1");
    write_flush(&mut forbidden_dl_in);
    write_line_truncated(&mut forbidden_dl_in, &format!("get-object {oid}"));
    write_flush(&mut forbidden_dl_in);
    write_line_truncated(&mut forbidden_dl_in, "quit");
    write_flush(&mut forbidden_dl_in);

    let mut forbidden_dl_out = Vec::new();
    serve_lfs_transfer(
        &backend,
        None,
        &target,
        TransferOp::Download,
        &mut forbidden_dl_in.as_slice(),
        &mut forbidden_dl_out,
    )
    .await
    .unwrap();
    let forbidden_dl_turns = split_pkt_turns(&forbidden_dl_out);
    assert_eq!(
        forbidden_dl_turns[2],
        vec![
            PktItem::Text("status 403".into()),
            PktItem::Delim,
            PktItem::Text("error: access denied".into()),
        ]
    );

    let mut forbidden_verify_in = Vec::new();
    write_line_truncated(&mut forbidden_verify_in, "version 1");
    write_flush(&mut forbidden_verify_in);
    write_line_truncated(&mut forbidden_verify_in, &format!("verify-object {oid}"));
    write_flush(&mut forbidden_verify_in);
    write_line_truncated(&mut forbidden_verify_in, "quit");
    write_flush(&mut forbidden_verify_in);

    let mut forbidden_verify_out = Vec::new();
    serve_lfs_transfer(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        &mut forbidden_verify_in.as_slice(),
        &mut forbidden_verify_out,
    )
    .await
    .unwrap();
    let forbidden_verify_turns = split_pkt_turns(&forbidden_verify_out);
    assert_eq!(
        forbidden_verify_turns[2],
        vec![
            PktItem::Text("status 403".into()),
            PktItem::Delim,
            PktItem::Text("error: access denied".into()),
        ]
    );
    assert!(mock_backend.batch_calls.lock().unwrap().is_empty());
}
