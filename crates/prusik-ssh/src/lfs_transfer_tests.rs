use std::sync::Mutex;

use base64::Engine;
use prusik_atproto::{ResolvedIdentity, SshPublicKey};
use prusik_git::{
    PktLine, parse_pkt_lines, write_data, write_delim, write_flush, write_line_truncated,
};
use prusik_ports::portable_async_trait;
use prusik_protocol::lfs::{BatchActions, BatchObjectError, BatchResponseObject, LfsErrorBody};
use prusik_protocol::ssh::SshRepoAccessResponse;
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

#[derive(Default)]
struct LfsScript(Vec<u8>);

impl LfsScript {
    fn new() -> Self {
        let mut s = Self::default();
        write_line_truncated(&mut s.0, "version 1");
        write_flush(&mut s.0);
        s
    }

    fn batch(mut self, items: &[(&str, u64)]) -> Self {
        write_line_truncated(&mut self.0, "batch");
        write_delim(&mut self.0);
        for &(oid, size) in items {
            write_line_truncated(&mut self.0, &format!("{oid} {size}"));
        }
        write_flush(&mut self.0);
        self
    }

    fn put_object(mut self, oid: &str, size: u64, payload: &[u8]) -> Self {
        write_line_truncated(&mut self.0, &format!("put-object {oid}"));
        write_line_truncated(&mut self.0, &format!("size={size}"));
        write_delim(&mut self.0);
        if !payload.is_empty() {
            write_data(&mut self.0, payload).unwrap();
        }
        write_flush(&mut self.0);
        self
    }

    fn verify_object(mut self, oid: &str, size: Option<u64>) -> Self {
        write_line_truncated(&mut self.0, &format!("verify-object {oid}"));
        if let Some(size) = size {
            write_line_truncated(&mut self.0, &format!("size={size}"));
        }
        write_flush(&mut self.0);
        self
    }

    fn get_object(mut self, oid: &str) -> Self {
        write_line_truncated(&mut self.0, &format!("get-object {oid}"));
        write_flush(&mut self.0);
        self
    }

    fn quit(mut self) -> Vec<u8> {
        write_line_truncated(&mut self.0, "quit");
        write_flush(&mut self.0);
        self.0
    }
}

async fn run_lfs_session(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    op: TransferOp,
    input: Vec<u8>,
) -> Vec<Vec<PktItem>> {
    let mut out = Vec::new();
    serve_lfs_transfer(backend, actor, target, op, &mut input.as_slice(), &mut out)
        .await
        .unwrap();
    split_pkt_turns(&out)
}

fn ok_turn() -> Vec<PktItem> {
    vec![PktItem::Text("status 200".into())]
}

fn err_turn(code: u16, msg: &str) -> Vec<PktItem> {
    vec![
        PktItem::Text(format!("status {code:03}")),
        PktItem::Delim,
        PktItem::Text(format!("error: {msg}")),
    ]
}

fn writer_did() -> AccountDid {
    AccountDid::new("did:plc:writer1234567890123").unwrap()
}

fn handle_target() -> RepoPathTarget {
    RepoPathTarget {
        seg1: "so1ve.dev".into(),
        seg2: Some("prusik.git".into()),
    }
}

fn resp_with(status: StatusCode, headers: HeaderMap, body: Bytes) -> BackendHttpResponse {
    BackendHttpResponse {
        status,
        headers,
        body: BackendHttpBody::Bytes(body),
    }
}

fn json_error_response(status: StatusCode, message: impl Into<String>) -> BackendHttpResponse {
    let body = serde_json::to_vec(&LfsErrorBody {
        message: message.into(),
    })
    .unwrap();
    resp_with(status, HeaderMap::new(), Bytes::from(body))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn make_action(url: &str, headers: &[(&str, &str)], expires_in: Option<u64>) -> BatchAction {
    let header = (!headers.is_empty()).then(|| {
        headers
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    });
    BatchAction {
        href: Url::parse(url).unwrap(),
        header,
        expires_in,
    }
}

fn batch_error_obj(oid: LfsOid, size: u64, code: u16, message: &str) -> BatchResponseObject {
    BatchResponseObject {
        oid,
        size,
        authenticated: None,
        actions: None,
        error: Some(BatchObjectError {
            code,
            message: message.to_owned(),
        }),
    }
}

type RecordedBatchCall = (BatchOperation, Vec<(String, u64)>);

struct RecordedExternalCall {
    method: Method,
    url: String,
    headers: HeaderMap,
}

struct RecordedVerifyCall {
    method: Method,
    path_and_query: String,
    actor: Option<AccountDid>,
    headers: HeaderMap,
    body: LfsVerifyRequest,
    stored_before_verify: bool,
}

struct PresignMockBackend {
    stored: Mutex<HashMap<String, Vec<u8>>>,
    verified: Mutex<HashMap<String, u64>>,
    external_calls: Mutex<Vec<RecordedExternalCall>>,
    verify_calls: Mutex<Vec<RecordedVerifyCall>>,
    head_calls: Mutex<Vec<(String, Option<AccountDid>)>>,
    batch_calls: Mutex<Vec<RecordedBatchCall>>,
    verify_error: Option<(StatusCode, String)>,
    head_error: Mutex<Option<(StatusCode, String)>>,
    batch_error: Mutex<Option<(StatusCode, String)>>,
    presign_uploads: bool,
    put_body_limit: Option<usize>,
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
            batch_error: Mutex::new(None),
            presign_uploads: true,
            put_body_limit: None,
        }
    }

    fn build_batch_obj(
        &self,
        op: BatchOperation,
        obj: BatchObject,
        existing: Option<u64>,
        verify_path: &str,
    ) -> BatchResponseObject {
        let oid_str = obj.oid.as_str();
        let r2_url = format!("https://r2.example.test/bucket/{oid_str}?X-Amz-Signature=sig");
        match (op, existing) {
            (BatchOperation::Upload, Some(sz)) if sz == obj.size => BatchResponseObject {
                oid: obj.oid,
                size: sz,
                authenticated: Some(true),
                actions: None,
                error: None,
            },
            (BatchOperation::Download, Some(sz)) if sz == obj.size => BatchResponseObject {
                oid: obj.oid,
                size: sz,
                authenticated: Some(true),
                actions: Some(BatchActions {
                    download: Some(make_action(
                        &r2_url,
                        &[("x-amz-meta-presigned", "yes")],
                        Some(900),
                    )),
                    upload: None,
                    verify: None,
                }),
                error: None,
            },
            (BatchOperation::Upload | BatchOperation::Download, Some(_)) => {
                batch_error_obj(obj.oid, obj.size, 422, "Object size mismatch")
            }
            (BatchOperation::Download, None) => {
                batch_error_obj(obj.oid, obj.size, 404, "object not found")
            }
            (BatchOperation::Upload, None) => {
                let (upload, verify) = if self.presign_uploads {
                    let csum =
                        base64::engine::general_purpose::STANDARD.encode(obj.oid.digest().bytes());
                    (
                        make_action(
                            &r2_url,
                            &[
                                ("Content-Type", "application/octet-stream"),
                                ("If-None-Match", "*"),
                                ("x-amz-checksum-sha256", &csum),
                                ("x-amz-meta-presigned", "yes"),
                            ],
                            Some(900),
                        ),
                        Some(make_action(
                            &format!("https://presign.test{verify_path}"),
                            &[
                                ("x-verify-extra", "trace-1"),
                                ("Authorization", "Bearer should-be-stripped"),
                            ],
                            None,
                        )),
                    )
                } else {
                    (
                        make_action(
                            &format!("https://presign.test/info/lfs/objects/{oid_str}"),
                            &[],
                            None,
                        ),
                        None,
                    )
                };
                BatchResponseObject {
                    oid: obj.oid,
                    size: obj.size,
                    authenticated: Some(true),
                    actions: Some(BatchActions {
                        download: None,
                        upload: Some(upload),
                        verify,
                    }),
                    error: None,
                }
            }
        }
    }
}

#[portable_async_trait]
impl SshBackendOps for PresignMockBackend {
    fn knot_hostname(&self) -> &'static str {
        "presign.test"
    }

    async fn resolve_identity_and_keys(
        &self,
        _claim: &OwnerClaim,
    ) -> Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError> {
        unreachable!()
    }

    async fn resolve_identity_by_did(
        &self,
        _did: &AccountDid,
    ) -> Result<ResolvedIdentity, SshBackendError> {
        unreachable!()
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
        if req.method == Method::PUT
            && let Some((_, oid_str)) = req.path_and_query.split_once("/info/lfs/objects/")
        {
            let bytes = req
                .body
                .into_bytes(self.put_body_limit.unwrap_or(1024 * 1024))
                .await?;
            self.stored
                .lock()
                .unwrap()
                .insert(oid_str.to_owned(), bytes.to_vec());
            self.verified
                .lock()
                .unwrap()
                .insert(oid_str.to_owned(), bytes.len() as u64);
            return Ok(resp_with(StatusCode::OK, HeaderMap::new(), Bytes::new()));
        }

        let bytes = req.body.into_bytes(1024 * 1024).await?;
        if req.method == Method::HEAD
            && let Some((_, oid_str)) = req.path_and_query.split_once("/info/lfs/objects/")
        {
            let oid_str = oid_str.to_owned();
            self.head_calls
                .lock()
                .unwrap()
                .push((req.path_and_query, actor.cloned()));
            if let Some((status, message)) = self.head_error.lock().unwrap().clone() {
                return Ok(json_error_response(status, message));
            }
            if let Some(&sz) = self.verified.lock().unwrap().get(&oid_str) {
                let mut headers = HeaderMap::new();
                headers.insert(header::CONTENT_LENGTH, sz.into());
                return Ok(resp_with(StatusCode::OK, headers, Bytes::new()));
            }
            return Ok(resp_with(
                StatusCode::NOT_FOUND,
                HeaderMap::new(),
                Bytes::new(),
            ));
        }

        if req.path_and_query.ends_with("/info/lfs/objects/verify") {
            let parsed: LfsVerifyRequest = serde_json::from_slice(&bytes).unwrap();
            let stored_before_verify = self
                .stored
                .lock()
                .unwrap()
                .get(parsed.oid.as_str())
                .is_some_and(|buf| buf.len() as u64 == parsed.size);
            self.verify_calls.lock().unwrap().push(RecordedVerifyCall {
                method: req.method,
                path_and_query: req.path_and_query,
                actor: actor.cloned(),
                headers: req.headers,
                body: parsed.clone(),
                stored_before_verify,
            });
            if let Some((status, message)) = &self.verify_error {
                return Ok(json_error_response(*status, message.clone()));
            }
            if !stored_before_verify {
                return Ok(json_error_response(
                    StatusCode::NOT_FOUND,
                    "object not found",
                ));
            }
            self.verified
                .lock()
                .unwrap()
                .insert(parsed.oid.as_str().to_owned(), parsed.size);
            return Ok(resp_with(
                StatusCode::OK,
                HeaderMap::new(),
                Bytes::from_static(b"{}"),
            ));
        }

        assert!(req.path_and_query.ends_with("/info/lfs/objects/batch"));
        let batch_req: BatchRequest = serde_json::from_slice(&bytes).unwrap();
        self.batch_calls.lock().unwrap().push((
            batch_req.operation,
            batch_req
                .objects
                .iter()
                .map(|o| (o.oid.as_str().to_owned(), o.size))
                .collect(),
        ));
        if let Some((status, message)) = self.batch_error.lock().unwrap().clone() {
            return Ok(json_error_response(status, message));
        }

        let verified = self.verified.lock().unwrap();
        let verify_path = req
            .path_and_query
            .replace("/info/lfs/objects/batch", "/info/lfs/objects/verify");
        let objects = batch_req
            .objects
            .into_iter()
            .map(|obj| {
                let existing = verified.get(obj.oid.as_str()).copied();
                self.build_batch_obj(batch_req.operation, obj, existing, &verify_path)
            })
            .collect();
        let body = serde_json::to_vec(&BatchResponse {
            transfer: TransferAdapter::Basic,
            objects,
            hash_algo: Some(HashAlgo::Sha256),
        })
        .unwrap();
        Ok(resp_with(
            StatusCode::OK,
            HeaderMap::new(),
            Bytes::from(body),
        ))
    }

    async fn external_http_request(
        &self,
        req: ExternalHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError> {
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
                headers: req.headers,
            });
        if req.method == Method::PUT {
            let bytes = req.body.into_bytes(1024 * 1024).await?;
            self.stored.lock().unwrap().insert(oid, bytes.to_vec());
            Ok(resp_with(StatusCode::OK, HeaderMap::new(), Bytes::new()))
        } else {
            let data = self.stored.lock().unwrap().get(&oid).cloned().unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_LENGTH, data.len().into());
            Ok(resp_with(StatusCode::OK, headers, Bytes::from(data)))
        }
    }
}

#[test]
fn action_headers_rejects_invalid_header_names_and_values() {
    for (k, v) in [("x-custom", "bad\r\nheader"), ("bad name", "ok")] {
        let bad = make_action("https://r2.example.test/bucket/obj", &[(k, v)], Some(900));
        assert!(matches!(
            action_headers(&bad),
            Err(WireBridgeError::Backend(SshBackendError::Decode(_)))
        ));
    }
}

#[tokio::test]
async fn read_verified_lfs_body_aborts_promptly_on_unbounded_oversize_stream() {
    let oid = LfsOid::new(lowercase_hex(&Sha256::digest(b"x"))).unwrap();

    let mut small_over = Vec::new();
    write_data(&mut small_over, b"0123456789abcdef").unwrap();
    write_flush(&mut small_over);
    assert!(matches!(
        read_verified_lfs_body(&mut small_over.as_slice(), &oid, 1).await,
        Err(LfsErr::Client { code: 400, .. })
    ));

    let mut huge = Vec::new();
    let chunk = vec![b'A'; 65_000];
    for _ in 0..20 {
        write_data(&mut huge, &chunk).unwrap();
    }
    assert!(matches!(
        read_verified_lfs_body(&mut huge.as_slice(), &oid, 1).await,
        Err(LfsErr::Wire(WireBridgeError::TooLarge))
    ));
}

#[tokio::test]
async fn verified_lfs_payload_file_streams_multi_chunk_via_reader_stream() {
    let mut file = create_async_tempfile().await.unwrap();
    let data: Vec<u8> = (0..(FILE_STREAM_CHUNK_BYTES * 2 + 123))
        .map(|i| (i % 251) as u8)
        .collect();
    file.write_all(&data).await.unwrap();
    file.flush().await.unwrap();

    let body = VerifiedLfsPayload::File(file)
        .into_backend_body()
        .await
        .unwrap();
    assert!(matches!(body, BackendHttpBody::Stream(_)));
    assert_eq!(
        body.into_bytes(data.len()).await.unwrap().as_ref(),
        data.as_slice()
    );
}

#[tokio::test]
async fn lfs_transfer_routes_presigned_urls_directly_without_leaking_gateway_auth() {
    let mock = Arc::new(PresignMockBackend::new(None));
    let backend: Arc<dyn SshBackendOps> = Arc::clone(&mock) as Arc<dyn SshBackendOps>;
    let writer = writer_did();
    let target = RepoPathTarget {
        seg1: "did:plc:r2presigntest123456".into(),
        seg2: None,
    };

    let payload = b"direct presigned R2 LFS object bytes";
    let digest = Sha256::digest(payload);
    let oid = lowercase_hex(&digest);
    let expected_csum = base64::engine::general_purpose::STANDARD.encode(digest);
    let len = payload.len() as u64;

    let up_turns = run_lfs_session(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        LfsScript::new()
            .batch(&[(&oid, len)])
            .put_object(&oid, len, payload)
            .verify_object(&oid, Some(len))
            .quit(),
    )
    .await;
    assert_eq!(up_turns[3], ok_turn());
    assert_eq!(up_turns[4], ok_turn());

    let dl_turns = run_lfs_session(
        &backend,
        None,
        &target,
        TransferOp::Download,
        LfsScript::new().get_object(&oid).quit(),
    )
    .await;
    assert_eq!(dl_turns[2][0], PktItem::Text("status 200".into()));
    assert_eq!(dl_turns[2][3], PktItem::Bin(payload.to_vec()));

    let calls = mock.external_calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].method, Method::PUT);
    assert!(calls[0].url.starts_with("https://r2.example.test/bucket/"));
    assert!(!calls[0].headers.contains_key(header::AUTHORIZATION));
    assert!(
        !calls[0]
            .headers
            .values()
            .any(|v| v.to_str().is_ok_and(|s| s.contains("PrusikSsh")))
    );
    assert_eq!(
        header_str(&calls[0].headers, "x-amz-checksum-sha256"),
        Some(expected_csum.as_str())
    );
    assert_eq!(header_str(&calls[0].headers, "if-none-match"), Some("*"));
    assert_eq!(
        header_str(&calls[0].headers, "content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        header_str(&calls[0].headers, "content-length"),
        Some(len.to_string().as_str())
    );
    assert_eq!(
        header_str(&calls[0].headers, "x-amz-meta-presigned"),
        Some("yes")
    );

    assert_eq!(calls[1].method, Method::GET);
    assert!(!calls[1].headers.contains_key(header::AUTHORIZATION));
    assert_eq!(
        header_str(&calls[1].headers, "x-amz-meta-presigned"),
        Some("yes")
    );

    let verify_calls = mock.verify_calls.lock().unwrap();
    assert_eq!(verify_calls.len(), 1);
    assert_eq!(verify_calls[0].method, Method::POST);
    assert_eq!(
        verify_calls[0].path_and_query,
        "/did:plc:r2presigntest123456/info/lfs/objects/verify"
    );
    assert_eq!(verify_calls[0].actor.as_ref(), Some(&writer));
    assert_eq!(
        header_str(&verify_calls[0].headers, "content-type"),
        Some(BATCH_MEDIA_TYPE)
    );
    assert_eq!(
        header_str(&verify_calls[0].headers, "accept"),
        Some(BATCH_MEDIA_TYPE)
    );
    assert!(!verify_calls[0].headers.contains_key(header::AUTHORIZATION));
    assert_eq!(
        header_str(&verify_calls[0].headers, "x-verify-extra"),
        Some("trace-1")
    );
    assert_eq!(
        verify_calls[0].body,
        LfsVerifyRequest {
            oid: LfsOid::new(&oid).unwrap(),
            size: len,
        }
    );
    assert!(verify_calls[0].stored_before_verify);
}

#[tokio::test]
async fn lfs_transfer_put_object_propagates_verify_507_error() {
    let mock = Arc::new(PresignMockBackend::new(Some((
        StatusCode::INSUFFICIENT_STORAGE,
        "storage quota exceeded".to_owned(),
    ))));
    let backend: Arc<dyn SshBackendOps> = Arc::clone(&mock) as Arc<dyn SshBackendOps>;
    let writer = writer_did();
    let target = handle_target();

    let payload = b"over-quota presigned LFS object";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let len = payload.len() as u64;
    let expected = err_turn(507, "storage quota exceeded");

    let batched = run_lfs_session(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        LfsScript::new()
            .batch(&[(&oid, len)])
            .put_object(&oid, len, payload)
            .quit(),
    )
    .await;
    assert_eq!(batched[3], expected);

    let unbatched = run_lfs_session(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        LfsScript::new().put_object(&oid, len, payload).quit(),
    )
    .await;
    assert_eq!(unbatched[2], expected);

    let verify_calls = mock.verify_calls.lock().unwrap();
    assert_eq!(verify_calls.len(), 2);
    for call in verify_calls.iter() {
        assert_eq!(
            call.path_and_query,
            "/so1ve.dev/prusik.git/info/lfs/objects/verify"
        );
        assert_eq!(call.actor.as_ref(), Some(&writer));
        assert_eq!(
            call.body,
            LfsVerifyRequest {
                oid: LfsOid::new(&oid).unwrap(),
                size: len,
            }
        );
        assert!(call.stored_before_verify);
    }
}

#[tokio::test]
async fn lfs_transfer_unbatched_get_and_sizeless_verify_against_strict_batch() {
    let mock = Arc::new(PresignMockBackend::new(None));
    let backend: Arc<dyn SshBackendOps> = Arc::clone(&mock) as Arc<dyn SshBackendOps>;
    let writer = writer_did();
    let target = handle_target();

    let payload = b"strict size-checked LFS object payload";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let missing_oid = lowercase_hex(&Sha256::digest(b"does-not-exist"));
    let len = payload.len() as u64;

    mock.stored
        .lock()
        .unwrap()
        .insert(oid.clone(), payload.to_vec());
    mock.verified.lock().unwrap().insert(oid.clone(), len);

    // 1. Sizeless verify-object uses HEAD; sized verify-object uses strict
    //    batch.
    let verify_turns = run_lfs_session(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        LfsScript::new()
            .verify_object(&oid, None)
            .verify_object(&missing_oid, None)
            .verify_object(&oid, Some(0))
            .verify_object(&oid, Some(len))
            .quit(),
    )
    .await;
    assert_eq!(verify_turns[2], ok_turn());
    assert_eq!(verify_turns[3][0], PktItem::Text("status 404".into()));
    assert_eq!(verify_turns[4], err_turn(422, "Object size mismatch"));
    assert_eq!(verify_turns[5], ok_turn());
    assert_eq!(mock.head_calls.lock().unwrap().len(), 2);
    assert_eq!(
        *mock.batch_calls.lock().unwrap(),
        vec![
            (BatchOperation::Upload, vec![(oid.clone(), 0)]),
            (BatchOperation::Upload, vec![(oid.clone(), len)]),
        ]
    );

    // 2. Unbatched get-object runs HEAD first, passing Content-Length to batch.
    mock.head_calls.lock().unwrap().clear();
    mock.batch_calls.lock().unwrap().clear();
    let dl_turns = run_lfs_session(
        &backend,
        None,
        &target,
        TransferOp::Download,
        LfsScript::new()
            .get_object(&oid)
            .get_object(&missing_oid)
            .quit(),
    )
    .await;
    assert_eq!(
        dl_turns[2],
        vec![
            PktItem::Text("status 200".into()),
            PktItem::Text(format!("size={len}")),
            PktItem::Delim,
            PktItem::Bin(payload.to_vec()),
        ]
    );
    assert_eq!(dl_turns[3][0], PktItem::Text("status 404".into()));
    assert_eq!(mock.head_calls.lock().unwrap().len(), 2);
    assert_eq!(
        *mock.batch_calls.lock().unwrap(),
        vec![(BatchOperation::Download, vec![(oid.clone(), len)])]
    );

    // 3. Non-404 HEAD error propagates immediately without calling batch.
    mock.batch_calls.lock().unwrap().clear();
    *mock.head_error.lock().unwrap() = Some((StatusCode::FORBIDDEN, "access denied".to_owned()));
    let forbidden = err_turn(403, "access denied");
    assert_eq!(
        run_lfs_session(
            &backend,
            None,
            &target,
            TransferOp::Download,
            LfsScript::new().get_object(&oid).quit(),
        )
        .await[2],
        forbidden
    );
    assert_eq!(
        run_lfs_session(
            &backend,
            Some(&writer),
            &target,
            TransferOp::Upload,
            LfsScript::new().verify_object(&oid, None).quit(),
        )
        .await[2],
        forbidden
    );
    assert!(mock.batch_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn put_object_rejects_planned_size_mismatch_with_422_and_handles_noop_and_413() {
    let mock = Arc::new(PresignMockBackend::new(None));
    let backend: Arc<dyn SshBackendOps> = Arc::clone(&mock) as Arc<dyn SshBackendOps>;
    let writer = writer_did();
    let target = handle_target();

    let payload = b"actual payload bytes for mismatch test";
    let oid = lowercase_hex(&Sha256::digest(payload));
    let real_len = payload.len() as u64;

    // 1. Batch with size=4 then put-object with real_len -> 422, no external
    //    PUT.
    let mismatch = run_lfs_session(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        LfsScript::new()
            .batch(&[(&oid, 4)])
            .put_object(&oid, real_len, payload)
            .quit(),
    )
    .await;
    assert_eq!(mismatch[3][0], PktItem::Text("status 422".into()));
    assert!(mock.external_calls.lock().unwrap().is_empty());
    assert_eq!(mismatch[4], ok_turn());

    // 2. Unbatched put-object against pre-existing object (`noop`) -> 200, no
    //    PUT.
    mock.stored
        .lock()
        .unwrap()
        .insert(oid.clone(), payload.to_vec());
    mock.verified.lock().unwrap().insert(oid.clone(), real_len);
    let noop = run_lfs_session(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        LfsScript::new().put_object(&oid, real_len, payload).quit(),
    )
    .await;
    assert_eq!(noop[2], ok_turn());
    assert!(mock.external_calls.lock().unwrap().is_empty());

    // 3. Unbatched put-object with batch 507 drains body and returns 507, no
    //    PUT.
    let fresh = b"fresh over-quota payload";
    let fresh_oid = lowercase_hex(&Sha256::digest(fresh));
    *mock.batch_error.lock().unwrap() = Some((
        StatusCode::INSUFFICIENT_STORAGE,
        "quota exceeded".to_owned(),
    ));
    let quota = run_lfs_session(
        &backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        LfsScript::new()
            .put_object(&fresh_oid, fresh.len() as u64, fresh)
            .quit(),
    )
    .await;
    assert_eq!(quota[2], err_turn(507, "quota exceeded"));
    assert!(mock.external_calls.lock().unwrap().is_empty());

    // 4. Backend BodyTooLarge on knot-hosted PUT -> framed 413, session stays
    //    open.
    let mut direct_mock = PresignMockBackend::new(None);
    direct_mock.presign_uploads = false;
    direct_mock.put_body_limit = Some(8);
    let direct_backend: Arc<dyn SshBackendOps> = Arc::new(direct_mock);
    let too_large = run_lfs_session(
        &direct_backend,
        Some(&writer),
        &target,
        TransferOp::Upload,
        LfsScript::new()
            .put_object(&fresh_oid, fresh.len() as u64, fresh)
            .quit(),
    )
    .await;
    assert_eq!(too_large[2][0], PktItem::Text("status 413".into()));
    assert_eq!(too_large[3], ok_turn());
}

#[tokio::test]
async fn batch_caps_planned_map_without_unbounded_growth() {
    let mock = Arc::new(PresignMockBackend::new(None));
    let backend: Arc<dyn SshBackendOps> = Arc::clone(&mock) as Arc<dyn SshBackendOps>;
    let target = RepoPathTarget {
        seg1: "did:plc:captest1234567890".into(),
        seg2: None,
    };

    let mut script = LfsScript::new();
    for batch_idx in 0..12u32 {
        let items: Vec<(String, u64)> = (0..100u32)
            .map(|i| {
                let n = batch_idx * 100 + i;
                (lowercase_hex(&Sha256::digest(n.to_be_bytes())), 16)
            })
            .collect();
        let refs: Vec<(&str, u64)> = items.iter().map(|(s, sz)| (s.as_str(), *sz)).collect();
        script = script.batch(&refs);
    }
    let input = script.quit();

    let mut out = Vec::new();
    let mut reader = input.as_slice();
    let mut session = LfsTransferSession {
        backend,
        actor: None,
        target,
        op: TransferOp::Upload,
        reader: &mut reader,
        writer: &mut out,
        planned: HashMap::new(),
    };
    session.write_line(CAPABILITY_VERSION).await.unwrap();
    session.write_flush().await.unwrap();
    loop {
        if session.step().await.unwrap() == SessionFlow::Quit {
            break;
        }
        assert!(session.planned.len() <= MAX_PLANNED_OBJECTS);
    }
    assert!(session.planned.len() <= MAX_PLANNED_OBJECTS);
}
