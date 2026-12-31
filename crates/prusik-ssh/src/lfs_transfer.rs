//! Pure SSH `git-lfs-transfer` v1 protocol implementation backed by the knot's
//! Git LFS Batch API (`POST /{repo}/info/lfs/objects/batch`) and direct
//! presigned R2/S3 or knot-hosted object transfers.

use std::collections::HashMap;
use std::io::SeekFrom;
use std::sync::Arc;

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use prusik_git::{DELIM_PKT, FLUSH_PKT, MAX_PKT_DATA};
use prusik_ports::{ByteStream, PortError};
use prusik_protocol::lfs::{
    BATCH_MEDIA_TYPE, BatchAction, BatchObject, BatchOperation, BatchRef, BatchRequest,
    BatchResponse, BatchResponseObject, DEFAULT_MAX_OBJECT_BYTES, HASH_ALGO_SHA256, HashAlgo,
    LFS_BATCH_ROUTE_SUFFIX, LFS_OBJECTS_ROUTE_PREFIX, LFS_VERIFY_ROUTE_SUFFIX, LfsErrorBody,
    LfsOid, LfsVerifyRequest, MAX_BATCH_OBJECTS, TransferAdapter,
};
use prusik_types::{AccountDid, RefName, lowercase_hex};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::backend::{
    BackendHttpBody, BackendHttpRequest, BackendHttpResponse, ExternalHttpRequest, SshBackendError,
    SshBackendOps,
};
use crate::command::{RepoPathTarget, TransferOp};
use crate::git_wire::{OwnedPktLine, WireBridgeError, read_pkt_line, write_raw_pkt_data};

const CAPABILITY_VERSION: &str = "version=1";
const MAX_MESSAGE_ARGS: usize = 64;
const MAX_PLANNED_OBJECTS: usize = 1024;
const MAX_BATCH_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MEMORY_SPOOL_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
const INITIAL_MEM_CAPACITY_CAP: usize = 64 * 1024;
const MAX_OVERSIZE_DRAIN_BYTES: u64 = 1024 * 1024;
const FILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgEnd {
    Flush,
    Delim,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionFlow {
    Continue,
    Quit,
}

enum LfsErr {
    Client {
        code: u16,
        msg: String,
        drain_body: bool,
    },
    Wire(WireBridgeError),
}

impl LfsErr {
    fn client(code: u16, msg: impl Into<String>) -> Self {
        Self::Client {
            code,
            msg: msg.into(),
            drain_body: false,
        }
    }

    fn client_drain(code: u16, msg: impl Into<String>, end: ArgEnd) -> Self {
        Self::Client {
            code,
            msg: msg.into(),
            drain_body: end == ArgEnd::Delim,
        }
    }

    fn with_drain(mut self, end: ArgEnd) -> Self {
        if let Self::Client { drain_body, .. } = &mut self {
            *drain_body = end == ArgEnd::Delim;
        }
        self
    }
}

impl From<WireBridgeError> for LfsErr {
    fn from(err: WireBridgeError) -> Self {
        Self::Wire(err)
    }
}

impl From<SshBackendError> for LfsErr {
    fn from(err: SshBackendError) -> Self {
        Self::Wire(err.into())
    }
}

struct PlannedObject {
    size: u64,
    action: Option<BatchAction>,
    verify: Option<BatchAction>,
}

impl PlannedObject {
    fn from_upload_object(obj: BatchResponseObject) -> Result<(LfsOid, Self), LfsErr> {
        if let Some(err) = obj.error {
            return Err(LfsErr::client(err.code, err.message));
        }
        let (action, verify) = match obj.actions {
            Some(actions) => (actions.upload, actions.verify),
            None => (None, None),
        };
        Ok((
            obj.oid,
            Self {
                size: obj.size,
                action,
                verify,
            },
        ))
    }

    fn from_download_object(obj: BatchResponseObject) -> Result<(LfsOid, Self), LfsErr> {
        if let Some(err) = obj.error {
            return Err(LfsErr::client(err.code, err.message));
        }
        let action = obj.actions.and_then(|a| a.download);
        Ok((
            obj.oid,
            Self {
                size: obj.size,
                action,
                verify: None,
            },
        ))
    }
}

/// Sends a Git LFS Batch API request (`POST /{repo}/info/lfs/objects/batch`)
/// through `backend`. Shared between `exec::probe_lfs_access` and
/// `LfsTransferSession::call_batch_api`.
pub async fn post_lfs_batch(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    operation: BatchOperation,
    objects: Vec<BatchObject>,
    ref_name: Option<RefName>,
) -> Result<BackendHttpResponse, WireBridgeError> {
    let batch_req = BatchRequest {
        operation,
        transfers: vec![TransferAdapter::Basic],
        reference: ref_name.map(|name| BatchRef { name }),
        objects,
        hash_algo: Some(HashAlgo::Sha256),
    };
    let payload =
        serde_json::to_vec(&batch_req).map_err(|err| WireBridgeError::Protocol(err.to_string()))?;
    let req = BackendHttpRequest::post(
        target.http_path(LFS_BATCH_ROUTE_SUFFIX),
        BackendHttpBody::Bytes(Bytes::from(payload)),
    )
    .with_static_header(header::CONTENT_TYPE, BATCH_MEDIA_TYPE)
    .with_static_header(header::ACCEPT, BATCH_MEDIA_TYPE);

    Ok(backend.git_http_request(actor, req).await?)
}

/// Runs a pure SSH `git-lfs-transfer` v1 session until `quit` or client EOF.
pub async fn serve_lfs_transfer<R, W>(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    op: TransferOp,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), WireBridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut session = LfsTransferSession {
        backend: Arc::clone(backend),
        actor: actor.cloned(),
        target: target.clone(),
        op,
        reader,
        writer,
        planned: HashMap::new(),
    };

    session.write_line(CAPABILITY_VERSION).await?;
    session.write_flush().await?;

    loop {
        match session.step().await? {
            SessionFlow::Continue => {}
            SessionFlow::Quit => return Ok(()),
        }
    }
}

struct LfsTransferSession<'a, R, W> {
    backend: Arc<dyn SshBackendOps>,
    actor: Option<AccountDid>,
    target: RepoPathTarget,
    op: TransferOp,
    reader: &'a mut R,
    writer: &'a mut W,
    planned: HashMap<LfsOid, PlannedObject>,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> LfsTransferSession<'_, R, W> {
    async fn write_line(&mut self, line: &str) -> Result<(), WireBridgeError> {
        let trimmed = line.strip_suffix('\n').unwrap_or(line);
        let mut buf = Vec::with_capacity(trimmed.len() + 1);
        buf.extend_from_slice(trimmed.as_bytes());
        buf.push(b'\n');

        write_raw_pkt_data(self.writer, &buf).await
    }

    async fn write_delim(&mut self) -> Result<(), WireBridgeError> {
        self.writer.write_all(DELIM_PKT).await?;

        Ok(())
    }

    async fn write_flush(&mut self) -> Result<(), WireBridgeError> {
        self.writer.write_all(FLUSH_PKT).await?;
        self.writer.flush().await?;

        Ok(())
    }

    async fn respond_ok(&mut self) -> Result<(), WireBridgeError> {
        self.write_line("status 200").await?;
        self.write_flush().await
    }

    async fn respond_error(&mut self, code: u16, message: &str) -> Result<(), WireBridgeError> {
        self.write_line(&format!("status {code:03}")).await?;
        self.write_delim().await?;
        let clean = message.replace(['\r', '\n', '\0'], " ");
        self.write_line(&format!("error: {clean}")).await?;

        self.write_flush().await
    }

    async fn read_args(&mut self) -> Result<(Vec<String>, ArgEnd), WireBridgeError> {
        let mut args = Vec::new();
        loop {
            match read_pkt_line(self.reader).await? {
                Some(OwnedPktLine::Data(payload)) => {
                    if args.len() >= MAX_MESSAGE_ARGS {
                        return Err(WireBridgeError::Protocol(
                            "too many arguments in git-lfs-transfer message".to_owned(),
                        ));
                    }
                    let text = String::from_utf8(payload)
                        .map_err(|_| WireBridgeError::Protocol("non-UTF-8 argument".to_owned()))?;
                    args.push(text.trim_end_matches('\n').to_owned());
                }
                Some(OwnedPktLine::Flush) => return Ok((args, ArgEnd::Flush)),
                Some(OwnedPktLine::Delim) => return Ok((args, ArgEnd::Delim)),
                None | Some(OwnedPktLine::ResponseEnd) => {
                    return Err(WireBridgeError::Protocol(
                        "git-lfs-transfer message truncated before flush".to_owned(),
                    ));
                }
            }
        }
    }

    async fn drain_to_flush_bounded(&mut self, max_bytes: u64) -> Result<(), WireBridgeError> {
        let mut discarded = 0u64;
        loop {
            match read_pkt_line(self.reader).await? {
                Some(OwnedPktLine::Flush) => return Ok(()),
                Some(OwnedPktLine::Data(payload)) => {
                    discarded = discarded.saturating_add(payload.len() as u64);
                    if discarded > max_bytes {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
                Some(OwnedPktLine::Delim) => {}
                None | Some(OwnedPktLine::ResponseEnd) => {
                    return Err(WireBridgeError::Protocol(
                        "git-lfs-transfer body truncated before flush".to_owned(),
                    ));
                }
            }
        }
    }

    async fn drain_if_delim(&mut self, end: ArgEnd) -> Result<(), WireBridgeError> {
        if end == ArgEnd::Delim {
            self.drain_to_flush_bounded(MAX_OVERSIZE_DRAIN_BYTES)
                .await?;
        }
        Ok(())
    }

    async fn drain_message(&mut self) -> Result<(), WireBridgeError> {
        let (_, end) = self.read_args().await?;
        self.drain_if_delim(end).await
    }

    fn insert_planned(&mut self, oid: LfsOid, entry: PlannedObject) {
        if self.planned.contains_key(&oid) || self.planned.len() < MAX_PLANNED_OBJECTS {
            self.planned.insert(oid, entry);
        }
    }

    async fn require_op(&mut self, expected: TransferOp, verb: &str) -> Result<(), LfsErr> {
        if self.op == expected {
            return Ok(());
        }
        self.drain_message().await?;
        let mode = match self.op {
            TransferOp::Upload => "an upload",
            TransferOp::Download => "a download",
        };
        Err(LfsErr::client(
            403,
            format!("{verb} is not permitted in {mode} session"),
        ))
    }

    async fn step(&mut self) -> Result<SessionFlow, WireBridgeError> {
        let Some(pkt) = read_pkt_line(self.reader).await? else {
            return Ok(SessionFlow::Quit);
        };
        let OwnedPktLine::Data(payload) = pkt else {
            return Err(WireBridgeError::Protocol(
                "expected git-lfs-transfer command packet".to_owned(),
            ));
        };

        let text = String::from_utf8(payload)
            .map_err(|_| WireBridgeError::Protocol("non-UTF-8 LFS command".to_owned()))?;
        let command = text.trim_end_matches('\n');
        let (verb, rest) = command.split_once(' ').unwrap_or((command, ""));

        if verb == "quit" {
            self.drain_message().await?;
            self.respond_ok().await?;
            return Ok(SessionFlow::Quit);
        }

        let res = match verb {
            "version" => self.handle_version(rest).await,
            "batch" => self.handle_batch().await,
            "put-object" => self.handle_put_object(rest.trim()).await,
            "verify-object" => self.handle_verify_object(rest.trim()).await,
            "get-object" => self.handle_get_object(rest.trim()).await,
            other => {
                self.drain_message().await?;
                Err(LfsErr::client(400, format!("unknown command {other:?}")))
            }
        };

        match res {
            Ok(()) => Ok(SessionFlow::Continue),
            Err(LfsErr::Client {
                code,
                msg,
                drain_body,
            }) => {
                if drain_body {
                    self.drain_to_flush_bounded(MAX_OVERSIZE_DRAIN_BYTES)
                        .await?;
                }
                self.respond_error(code, &msg).await?;
                Ok(SessionFlow::Continue)
            }
            Err(LfsErr::Wire(err)) => Err(err),
        }
    }

    async fn handle_version(&mut self, rest: &str) -> Result<(), LfsErr> {
        self.drain_message().await?;
        if rest.trim() == "1" {
            self.respond_ok().await?;
            Ok(())
        } else {
            Err(LfsErr::client(
                400,
                format!("unsupported version {:?}", rest.trim()),
            ))
        }
    }

    async fn call_batch_api(
        &self,
        operation: BatchOperation,
        objects: Vec<BatchObject>,
        ref_name: Option<RefName>,
    ) -> Result<BatchResponse, LfsErr> {
        let resp = post_lfs_batch(
            &self.backend,
            self.actor.as_ref(),
            &self.target,
            operation,
            objects,
            ref_name,
        )
        .await?;
        let resp = ensure_lfs_ok(resp).await?;
        let body = resp.body.into_bytes(MAX_BATCH_RESPONSE_BYTES).await?;
        let parsed: BatchResponse = serde_json::from_slice(&body)
            .map_err(|err| WireBridgeError::Backend(SshBackendError::Decode(err.to_string())))?;

        Ok(parsed)
    }

    async fn resolve_planned_object(
        &self,
        operation: BatchOperation,
        oid: &LfsOid,
        size: u64,
    ) -> Result<Option<PlannedObject>, LfsErr> {
        let resp = self
            .call_batch_api(
                operation,
                vec![BatchObject {
                    oid: oid.clone(),
                    size,
                }],
                None,
            )
            .await?;
        let Some(obj) = resp.objects.into_iter().next() else {
            return Ok(None);
        };
        let (_, planned) = match operation {
            BatchOperation::Upload => PlannedObject::from_upload_object(obj)?,
            BatchOperation::Download => PlannedObject::from_download_object(obj)?,
        };

        Ok(Some(planned))
    }

    async fn head_lfs_object(&self, oid: &LfsOid) -> Result<Option<u64>, LfsErr> {
        let req = BackendHttpRequest::new(
            Method::HEAD,
            self.target
                .http_path(&format!("{LFS_OBJECTS_ROUTE_PREFIX}/{oid}")),
            BackendHttpBody::empty(),
        );
        let resp = self
            .backend
            .git_http_request(self.actor.as_ref(), req)
            .await?;
        let resp = ensure_lfs_ok(resp).await?;
        let size = resp
            .header_str(&header::CONTENT_LENGTH)
            .and_then(|v| v.trim().parse::<u64>().ok());

        Ok(size)
    }

    async fn call_verify_api(
        &self,
        oid: LfsOid,
        size: u64,
        verify_action: &BatchAction,
    ) -> Result<(), LfsErr> {
        let payload = serde_json::to_vec(&LfsVerifyRequest { oid, size })
            .map_err(|err| WireBridgeError::Protocol(err.to_string()))?;

        let mut headers = action_headers(verify_action)?;
        headers.remove(header::AUTHORIZATION);
        headers.remove(header::PROXY_AUTHORIZATION);
        headers.remove(header::HOST);
        headers.remove(header::CONTENT_LENGTH);
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(BATCH_MEDIA_TYPE),
        );
        headers.insert(header::ACCEPT, HeaderValue::from_static(BATCH_MEDIA_TYPE));

        let mut req = BackendHttpRequest::post(
            self.target.http_path(LFS_VERIFY_ROUTE_SUFFIX),
            BackendHttpBody::Bytes(Bytes::from(payload)),
        );
        req.headers = headers;

        let resp = self
            .backend
            .git_http_request(self.actor.as_ref(), req)
            .await?;
        ensure_lfs_ok(resp).await?;

        Ok(())
    }

    async fn dispatch_object_transfer(
        &self,
        method: Method,
        oid: &LfsOid,
        action: BatchAction,
        body: BackendHttpBody,
        content_length: Option<u64>,
    ) -> Result<BackendHttpResponse, LfsErr> {
        let res = if action.expires_in.is_some() {
            // Direct presigned R2/S3 URL: never send `PrusikSsh` auth.
            let mut headers = action_headers(&action)?;
            if let Some(len) = content_length {
                headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
                headers
                    .entry(header::CONTENT_TYPE)
                    .or_insert_with(|| HeaderValue::from_static("application/octet-stream"));
            }

            self.backend
                .external_http_request(ExternalHttpRequest {
                    method,
                    url: action.href,
                    headers,
                    body,
                })
                .await
        } else {
            // Knot-hosted fallback endpoint: route through `git_http_request`
            // so embedded and gateway modes both avoid public DNS hairpinning.
            let mut req = BackendHttpRequest::new(
                method,
                self.target
                    .http_path(&format!("{LFS_OBJECTS_ROUTE_PREFIX}/{oid}")),
                body,
            );
            if let Some(len) = content_length {
                req = req
                    .with_header(header::CONTENT_LENGTH, HeaderValue::from(len))
                    .with_static_header(header::CONTENT_TYPE, "application/octet-stream");
            }

            self.backend
                .git_http_request(self.actor.as_ref(), req)
                .await
        };

        res.map_err(|err| match err {
            SshBackendError::BodyTooLarge { limit } => {
                LfsErr::client(413, format!("object exceeds {limit} byte upload limit"))
            }
            other => other.into(),
        })
    }

    async fn handle_batch(&mut self) -> Result<(), LfsErr> {
        let (args, end) = self.read_args().await?;
        if let Some(algo) = arg_value(&args, "hash-algo")
            && algo != HASH_ALGO_SHA256
        {
            return Err(LfsErr::client_drain(
                400,
                format!("unsupported hash algorithm {algo:?}"),
                end,
            ));
        }

        let ref_name = arg_value(&args, "refname").and_then(|r| RefName::new(r).ok());

        let mut items = Vec::new();
        if end == ArgEnd::Delim {
            loop {
                match read_pkt_line(self.reader).await? {
                    Some(OwnedPktLine::Flush) => break,
                    Some(OwnedPktLine::Data(payload)) => {
                        if items.len() >= MAX_BATCH_OBJECTS {
                            return Err(LfsErr::client_drain(
                                400,
                                "too many objects in batch",
                                end,
                            ));
                        }
                        let line = String::from_utf8(payload)
                            .map_err(|_| LfsErr::client_drain(400, "non-UTF-8 batch item", end))?;
                        let item = parse_batch_item(line.trim_end_matches('\n'))
                            .map_err(|msg| LfsErr::client_drain(400, msg, end))?;
                        items.push(item);
                    }
                    None | Some(OwnedPktLine::Delim | OwnedPktLine::ResponseEnd) => {
                        return Err(WireBridgeError::Protocol(
                            "batch items truncated before flush".to_owned(),
                        )
                        .into());
                    }
                }
            }
        }

        let operation = match self.op {
            TransferOp::Upload => BatchOperation::Upload,
            TransferOp::Download => BatchOperation::Download,
        };
        let batch_resp = self.call_batch_api(operation, items, ref_name).await?;

        if self.planned.len().saturating_add(batch_resp.objects.len()) > MAX_PLANNED_OBJECTS {
            self.planned.clear();
        }

        let mut lines = Vec::with_capacity(batch_resp.objects.len());
        for obj in batch_resp.objects {
            match self.op {
                TransferOp::Upload => {
                    let (oid, planned) = PlannedObject::from_upload_object(obj)?;
                    let verb = if planned.action.is_some() {
                        "upload"
                    } else {
                        "noop"
                    };
                    lines.push(format!("{oid} {} {verb}", planned.size));
                    self.insert_planned(oid, planned);
                }
                TransferOp::Download => {
                    // Report `"download"` even when an object is absent so the
                    // client's subsequent per-object `get-object` receives a
                    // clean `status 404` frame.
                    lines.push(format!("{} {} download", obj.oid, obj.size));
                    if let Ok((oid, planned)) = PlannedObject::from_download_object(obj)
                        && planned.action.is_some()
                    {
                        self.insert_planned(oid, planned);
                    }
                }
            }
        }

        self.write_line("status 200").await?;
        self.write_line(&format!("hash-algo={HASH_ALGO_SHA256}"))
            .await?;
        self.write_delim().await?;
        for line in lines {
            self.write_line(&line).await?;
        }
        self.write_flush().await?;

        Ok(())
    }

    async fn handle_put_object(&mut self, oid_raw: &str) -> Result<(), LfsErr> {
        self.require_op(TransferOp::Upload, "put-object").await?;

        let (args, end) = self.read_args().await?;
        let oid =
            LfsOid::new(oid_raw).map_err(|err| LfsErr::client_drain(400, err.to_string(), end))?;
        let declared_size = arg_value(&args, "size")
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| {
                LfsErr::client_drain(400, "put-object requires a numeric size argument", end)
            })?;
        if declared_size > DEFAULT_MAX_OBJECT_BYTES {
            return Err(LfsErr::client_drain(
                413,
                "object exceeds maximum size limit",
                end,
            ));
        }
        if end == ArgEnd::Flush {
            return Err(LfsErr::client(400, "put-object requires an object body"));
        }

        let size_mismatch = |planned_size| {
            LfsErr::client_drain(
                422,
                format!("size mismatch: planned {planned_size}, declared {declared_size}"),
                end,
            )
        };

        // Resolve batch plan (quota, noop, direct-upload limit, and presigned
        // target) BEFORE spooling >4 MiB payloads to disk.
        if let Some(existing) = self.planned.get(&oid)
            && existing.size != declared_size
        {
            return Err(size_mismatch(existing.size));
        }

        let planned = match self.planned.remove(&oid) {
            Some(entry) => entry,
            None => self
                .resolve_planned_object(BatchOperation::Upload, &oid, declared_size)
                .await
                .map_err(|err| err.with_drain(end))?
                .ok_or_else(|| LfsErr::client_drain(500, "empty batch response", end))?,
        };

        if planned.size != declared_size {
            return Err(size_mismatch(planned.size));
        }

        // Object already exists on storage (batch returned `noop`): consume the
        // body frames without buffering to RAM or disk and reply 200.
        let Some(action) = planned.action else {
            let noop_drain_limit = declared_size
                .saturating_add(MAX_OVERSIZE_DRAIN_BYTES)
                .min(DEFAULT_MAX_OBJECT_BYTES);
            self.drain_to_flush_bounded(noop_drain_limit).await?;
            self.respond_ok().await?;
            return Ok(());
        };

        if action.expires_in.is_none()
            && let Some(limit) = self.backend.max_direct_upload_bytes()
            && declared_size > limit
        {
            return Err(LfsErr::client_drain(
                413,
                format!("object exceeds {limit} byte upload limit"),
                end,
            ));
        }

        // Read and hash the entire pkt-line payload, spooling objects above 4
        // MiB to an async tempfile so memory stays bounded while verifying
        // SHA-256 and exact declared size before uploading to R2/knot.
        let payload = match read_verified_lfs_body(self.reader, &oid, declared_size).await {
            Ok(payload) => payload,
            Err(err @ LfsErr::Client { .. }) => {
                // Keep the planned entry available in case the client retries.
                self.insert_planned(
                    oid,
                    PlannedObject {
                        size: planned.size,
                        action: Some(action),
                        verify: planned.verify,
                    },
                );
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        let body = payload.into_backend_body().await?;
        let put_resp = self
            .dispatch_object_transfer(Method::PUT, &oid, action, body, Some(declared_size))
            .await?;
        ensure_lfs_ok(put_resp).await?;

        if let Some(verify_action) = planned.verify {
            self.call_verify_api(oid, declared_size, &verify_action)
                .await?;
        }

        self.respond_ok().await?;
        Ok(())
    }

    async fn handle_verify_object(&mut self, oid_raw: &str) -> Result<(), LfsErr> {
        self.require_op(TransferOp::Upload, "verify-object").await?;

        let (args, end) = self.read_args().await?;
        self.drain_if_delim(end).await?;

        let oid = LfsOid::new(oid_raw).map_err(|err| LfsErr::client(400, err.to_string()))?;
        let declared =
            match arg_value(&args, "size") {
                Some(raw) => Some(raw.parse::<u64>().map_err(|_| {
                    LfsErr::client(400, "verify-object size argument must be numeric")
                })?),
                None => None,
            };

        let Some(expected) = declared else {
            self.head_lfs_object(&oid).await?;
            self.respond_ok().await?;
            return Ok(());
        };

        // Ask the batch API (`operation: "upload"`): existing objects come back
        // with `actions: None` and their actual stored `size`.
        let planned = self
            .resolve_planned_object(BatchOperation::Upload, &oid, expected)
            .await?
            .ok_or_else(|| LfsErr::client(404, "object not found"))?;
        if planned.action.is_some() || planned.verify.is_some() {
            return Err(LfsErr::client(404, "object not found"));
        }
        if planned.size != expected {
            return Err(LfsErr::client(
                400,
                format!(
                    "size mismatch: declared {expected}, stored {}",
                    planned.size
                ),
            ));
        }

        self.respond_ok().await?;
        Ok(())
    }

    async fn handle_get_object(&mut self, oid_raw: &str) -> Result<(), LfsErr> {
        self.require_op(TransferOp::Download, "get-object").await?;

        self.drain_message().await?;
        let oid = LfsOid::new(oid_raw).map_err(|err| LfsErr::client(400, err.to_string()))?;

        let planned = match self.planned.remove(&oid) {
            Some(entry) => Some(entry),
            None => {
                let size = self.head_lfs_object(&oid).await?.ok_or_else(|| {
                    LfsErr::client(502, "missing Content-Length on LFS HEAD response")
                })?;
                self.resolve_planned_object(BatchOperation::Download, &oid, size)
                    .await?
            }
        };

        let Some(PlannedObject {
            size: planned_size,
            action: Some(action),
            ..
        }) = planned
        else {
            return Err(LfsErr::client(404, "object not found"));
        };

        let resp = self
            .dispatch_object_transfer(Method::GET, &oid, action, BackendHttpBody::empty(), None)
            .await?;
        let resp = ensure_lfs_ok(resp).await?;

        let actual_size = resp
            .header_str(&header::CONTENT_LENGTH)
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(planned_size);

        self.write_line("status 200").await?;
        self.write_line(&format!("size={actual_size}")).await?;
        self.write_delim().await?;

        let mut stream = resp.body.into_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(SshBackendError::from)?;
            for piece in chunk.chunks(MAX_PKT_DATA) {
                write_raw_pkt_data(self.writer, piece).await?;
            }
        }
        self.write_flush().await?;

        Ok(())
    }
}

async fn ensure_lfs_ok(resp: BackendHttpResponse) -> Result<BackendHttpResponse, LfsErr> {
    if resp.status.is_success() {
        return Ok(resp);
    }
    let status = resp.status;
    let err_bytes = resp.body.into_bytes(64 * 1024).await.unwrap_or_default();
    let msg = if err_bytes.is_empty() && status == StatusCode::NOT_FOUND {
        "object not found".to_owned()
    } else {
        extract_lfs_error_message(&err_bytes, status.as_u16())
    };

    Err(LfsErr::client(status.as_u16(), msg))
}

enum VerifiedLfsPayload {
    Memory(Bytes),
    File(tokio::fs::File),
}

impl VerifiedLfsPayload {
    async fn into_backend_body(self) -> Result<BackendHttpBody, WireBridgeError> {
        match self {
            Self::Memory(bytes) => Ok(BackendHttpBody::Bytes(bytes)),
            Self::File(mut file) => {
                file.seek(SeekFrom::Start(0)).await?;
                let stream: ByteStream = Box::pin(
                    ReaderStream::with_capacity(file, FILE_STREAM_CHUNK_BYTES)
                        .map_err(|err| PortError::Internal(err.to_string())),
                );

                Ok(BackendHttpBody::Stream(stream))
            }
        }
    }
}

async fn create_async_tempfile() -> Result<tokio::fs::File, WireBridgeError> {
    let std_file = tokio::task::spawn_blocking(tempfile::tempfile)
        .await
        .map_err(|err| WireBridgeError::Io(std::io::Error::other(err)))??;
    Ok(tokio::fs::File::from_std(std_file))
}

enum SpoolSink {
    Memory(Vec<u8>),
    File(tokio::fs::File),
}

impl SpoolSink {
    async fn new(declared_size: u64) -> Result<Self, WireBridgeError> {
        if declared_size <= MEMORY_SPOOL_THRESHOLD_BYTES {
            let initial_cap = usize::try_from(declared_size)
                .unwrap_or(INITIAL_MEM_CAPACITY_CAP)
                .min(INITIAL_MEM_CAPACITY_CAP);
            Ok(Self::Memory(Vec::with_capacity(initial_cap)))
        } else {
            Ok(Self::File(create_async_tempfile().await?))
        }
    }

    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), WireBridgeError> {
        match self {
            Self::Memory(buf) => buf.extend_from_slice(chunk),
            Self::File(file) => file.write_all(chunk).await?,
        }
        Ok(())
    }

    async fn finish(self) -> Result<VerifiedLfsPayload, WireBridgeError> {
        match self {
            Self::Memory(buf) => Ok(VerifiedLfsPayload::Memory(Bytes::from(buf))),
            Self::File(mut file) => {
                file.flush().await?;
                Ok(VerifiedLfsPayload::File(file))
            }
        }
    }
}

async fn read_verified_lfs_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_oid: &LfsOid,
    declared_size: u64,
) -> Result<VerifiedLfsPayload, LfsErr> {
    let mut hasher = Sha256::new();
    let mut received = 0u64;
    let mut oversize = false;
    let max_drain_bytes = declared_size
        .saturating_add(MAX_OVERSIZE_DRAIN_BYTES)
        .min(DEFAULT_MAX_OBJECT_BYTES);
    let mut sink = SpoolSink::new(declared_size).await?;

    loop {
        match read_pkt_line(reader).await? {
            Some(OwnedPktLine::Flush) => break,
            Some(OwnedPktLine::Data(chunk)) => {
                received = received.saturating_add(chunk.len() as u64);
                if received > max_drain_bytes {
                    return Err(WireBridgeError::TooLarge.into());
                }
                if received > declared_size {
                    oversize = true;
                    continue;
                }
                hasher.update(&chunk);
                sink.write_chunk(&chunk).await?;
            }
            None | Some(OwnedPktLine::Delim | OwnedPktLine::ResponseEnd) => {
                return Err(WireBridgeError::Protocol(
                    "put-object body truncated before flush".to_owned(),
                )
                .into());
            }
        }
    }

    if oversize || received != declared_size {
        return Err(LfsErr::client(
            400,
            format!("size mismatch: declared {declared_size}, received {received}"),
        ));
    }

    let computed = lowercase_hex(&hasher.finalize());
    if computed != expected_oid.as_str() {
        return Err(LfsErr::client(
            400,
            format!(
                "oid mismatch: declared {}, computed {computed}",
                expected_oid.as_str()
            ),
        ));
    }

    Ok(sink.finish().await?)
}

fn arg_value<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter().find_map(|arg| {
        arg.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

fn parse_batch_item(line: &str) -> Result<BatchObject, String> {
    let mut tokens = line.split(' ');
    let oid_raw = tokens.next().unwrap_or_default();
    let oid = LfsOid::new(oid_raw).map_err(|err| err.to_string())?;
    let size = tokens
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("malformed batch item {line:?}"))?;

    Ok(BatchObject { oid, size })
}

fn action_headers(action: &BatchAction) -> Result<HeaderMap, WireBridgeError> {
    let mut headers = HeaderMap::new();
    if let Some(map) = &action.header {
        for (k, v) in map {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                WireBridgeError::Backend(SshBackendError::Decode(format!(
                    "invalid LFS action header name {k:?}: {err}"
                )))
            })?;
            let val = HeaderValue::from_str(v).map_err(|err| {
                WireBridgeError::Backend(SshBackendError::Decode(format!(
                    "invalid LFS action header value for {k:?}: {err}"
                )))
            })?;
            headers.insert(name, val);
        }
    }

    Ok(headers)
}

fn extract_lfs_error_message(body: &[u8], status: u16) -> String {
    if let Ok(parsed) = serde_json::from_slice::<LfsErrorBody>(body)
        && !parsed.message.is_empty()
    {
        return parsed.message;
    }

    let text = String::from_utf8_lossy(body).trim().to_owned();
    if text.is_empty() {
        format!("upstream returned HTTP {status}")
    } else {
        text
    }
}

#[cfg(test)]
#[path = "lfs_transfer_tests.rs"]
mod tests;
