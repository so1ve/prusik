//! Pure SSH `git-lfs-transfer` v1 protocol implementation backed by the knot's
//! Git LFS Batch API (`POST /{repo}/info/lfs/objects/batch`) and direct
//! presigned R2/S3 or knot-hosted object transfers.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use bytes::Bytes;
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use prusik_git::{DELIM_PKT, FLUSH_PKT, MAX_PKT_DATA};
use prusik_lfs::{
    BATCH_MEDIA_TYPE, BatchAction, BatchObject, BatchOperation, BatchRef, BatchRequest,
    BatchResponse, DEFAULT_MAX_OBJECT_BYTES, HASH_ALGO_SHA256, HashAlgo, LfsOid, MAX_BATCH_OBJECTS,
    TransferAdapter,
};
use prusik_ports::{ByteStream, PortError};
use prusik_types::{AccountDid, RefName, lowercase_hex};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::backend::{
    BackendHttpBody, BackendHttpRequest, ExternalHttpRequest, SshBackend, SshBackendError,
};
use crate::command::{RepoPathTarget, TransferOp};
use crate::git_wire::{OwnedPktLine, WireBridgeError, read_pkt_line, write_raw_pkt_data};

const CAPABILITY_VERSION: &str = "version=1";
const MAX_MESSAGE_ARGS: usize = 64;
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

struct PlannedObject {
    size: u64,
    action: Option<BatchAction>,
}

/// Runs a pure SSH `git-lfs-transfer` v1 session until `quit` or client EOF.
pub async fn serve_lfs_transfer<R, W>(
    backend: &Arc<dyn SshBackend>,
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
    backend: Arc<dyn SshBackend>,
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

    async fn respond_ok(&mut self, args: &[String]) -> Result<(), WireBridgeError> {
        self.write_line("status 200").await?;
        for arg in args {
            self.write_line(arg).await?;
        }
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
                OwnedPktLine::Data(payload) => {
                    if args.len() >= MAX_MESSAGE_ARGS {
                        return Err(WireBridgeError::Protocol(
                            "too many arguments in git-lfs-transfer message".to_owned(),
                        ));
                    }
                    let text = String::from_utf8(payload)
                        .map_err(|_| WireBridgeError::Protocol("non-UTF-8 argument".to_owned()))?;
                    args.push(text.trim_end_matches('\n').to_owned());
                }
                OwnedPktLine::Flush => return Ok((args, ArgEnd::Flush)),
                OwnedPktLine::Delim => return Ok((args, ArgEnd::Delim)),
                OwnedPktLine::Eof | OwnedPktLine::ResponseEnd => {
                    return Err(WireBridgeError::Protocol(
                        "git-lfs-transfer message truncated before flush".to_owned(),
                    ));
                }
            }
        }
    }

    async fn drain_to_flush(&mut self) -> Result<(), WireBridgeError> {
        let mut discarded = 0u64;
        loop {
            match read_pkt_line(self.reader).await? {
                OwnedPktLine::Flush => return Ok(()),
                OwnedPktLine::Data(payload) => {
                    discarded = discarded.saturating_add(payload.len() as u64);
                    if discarded > DEFAULT_MAX_OBJECT_BYTES {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
                OwnedPktLine::Delim => {}
                OwnedPktLine::Eof | OwnedPktLine::ResponseEnd => {
                    return Err(WireBridgeError::Protocol(
                        "git-lfs-transfer body truncated before flush".to_owned(),
                    ));
                }
            }
        }
    }

    async fn drain_message(&mut self) -> Result<(), WireBridgeError> {
        let (_, end) = self.read_args().await?;
        if end == ArgEnd::Delim {
            self.drain_to_flush().await?;
        }
        Ok(())
    }

    async fn step(&mut self) -> Result<SessionFlow, WireBridgeError> {
        match read_pkt_line(self.reader).await? {
            OwnedPktLine::Eof => Ok(SessionFlow::Quit),
            OwnedPktLine::Data(payload) => {
                let text = String::from_utf8(payload)
                    .map_err(|_| WireBridgeError::Protocol("non-UTF-8 LFS command".to_owned()))?;
                let command = text.trim_end_matches('\n');
                let (verb, rest) = match command.split_once(' ') {
                    Some((v, r)) => (v, r),
                    None => (command, ""),
                };
                match verb {
                    "version" => self.handle_version(rest).await,
                    "batch" => self.handle_batch().await,
                    "put-object" => self.handle_put_object(rest.trim()).await,
                    "verify-object" => self.handle_verify_object(rest.trim()).await,
                    "get-object" => self.handle_get_object(rest.trim()).await,
                    "quit" => {
                        self.drain_message().await?;
                        self.respond_ok(&[]).await?;
                        Ok(SessionFlow::Quit)
                    }
                    other => {
                        self.drain_message().await?;
                        self.respond_error(400, &format!("unknown command {other:?}"))
                            .await?;
                        Ok(SessionFlow::Continue)
                    }
                }
            }
            OwnedPktLine::Flush | OwnedPktLine::Delim | OwnedPktLine::ResponseEnd => Err(
                WireBridgeError::Protocol("expected git-lfs-transfer command packet".to_owned()),
            ),
        }
    }

    async fn handle_version(&mut self, rest: &str) -> Result<SessionFlow, WireBridgeError> {
        self.drain_message().await?;
        if rest.trim() == "1" {
            self.respond_ok(&[]).await?;
        } else {
            self.respond_error(400, &format!("unsupported version {:?}", rest.trim()))
                .await?;
        }
        Ok(SessionFlow::Continue)
    }

    async fn call_batch_api(
        &self,
        operation: BatchOperation,
        objects: Vec<BatchObject>,
        ref_name: Option<RefName>,
    ) -> Result<Result<BatchResponse, (u16, String)>, WireBridgeError> {
        let batch_req = BatchRequest {
            operation,
            transfers: vec![TransferAdapter::Basic],
            reference: ref_name.map(|name| BatchRef { name }),
            objects,
            hash_algo: Some(HashAlgo::Sha256),
        };
        let payload = serde_json::to_vec(&batch_req)
            .map_err(|err| WireBridgeError::Protocol(err.to_string()))?;
        let req = BackendHttpRequest::post(
            self.target.http_path("info/lfs/objects/batch"),
            BackendHttpBody::Bytes(Bytes::from(payload)),
        )
        .with_header(header::CONTENT_TYPE, BATCH_MEDIA_TYPE)
        .with_header(header::ACCEPT, BATCH_MEDIA_TYPE);

        let resp = self
            .backend
            .git_http_request(self.actor.as_ref(), req)
            .await?;
        let status = resp.status;
        let body = resp.body.into_bytes(MAX_BATCH_RESPONSE_BYTES).await?;
        if !status.is_success() {
            let msg = extract_lfs_error_message(&body, status.as_u16());
            return Ok(Err((status.as_u16(), msg)));
        }
        let parsed: BatchResponse = serde_json::from_slice(&body)
            .map_err(|err| WireBridgeError::Backend(SshBackendError::Decode(err.to_string())))?;
        Ok(Ok(parsed))
    }

    async fn handle_batch(&mut self) -> Result<SessionFlow, WireBridgeError> {
        let (args, end) = self.read_args().await?;
        if let Some(algo) = arg_value(&args, "hash-algo")
            && algo != HASH_ALGO_SHA256
        {
            if end == ArgEnd::Delim {
                self.drain_to_flush().await?;
            }
            self.respond_error(400, &format!("unsupported hash algorithm {algo:?}"))
                .await?;
            return Ok(SessionFlow::Continue);
        }

        let ref_name = arg_value(&args, "refname").and_then(|r| RefName::new(r).ok());

        let mut items = Vec::new();
        if end == ArgEnd::Delim {
            loop {
                match read_pkt_line(self.reader).await? {
                    OwnedPktLine::Flush => break,
                    OwnedPktLine::Data(payload) => {
                        if items.len() >= MAX_BATCH_OBJECTS {
                            self.drain_to_flush().await?;
                            self.respond_error(400, "too many objects in batch").await?;
                            return Ok(SessionFlow::Continue);
                        }
                        let Ok(line) = String::from_utf8(payload) else {
                            self.drain_to_flush().await?;
                            self.respond_error(400, "non-UTF-8 batch item").await?;
                            return Ok(SessionFlow::Continue);
                        };
                        match parse_batch_item(line.trim_end_matches('\n')) {
                            Ok(item) => items.push(item),
                            Err(msg) => {
                                self.drain_to_flush().await?;
                                self.respond_error(400, &msg).await?;
                                return Ok(SessionFlow::Continue);
                            }
                        }
                    }
                    OwnedPktLine::Delim | OwnedPktLine::Eof | OwnedPktLine::ResponseEnd => {
                        return Err(WireBridgeError::Protocol(
                            "batch items truncated before flush".to_owned(),
                        ));
                    }
                }
            }
        }

        let operation = match self.op {
            TransferOp::Upload => BatchOperation::Upload,
            TransferOp::Download => BatchOperation::Download,
        };
        let batch_resp = match self.call_batch_api(operation, items, ref_name).await? {
            Ok(resp) => resp,
            Err((code, msg)) => {
                self.respond_error(code, &msg).await?;
                return Ok(SessionFlow::Continue);
            }
        };

        let mut lines = Vec::with_capacity(batch_resp.objects.len());
        for obj in batch_resp.objects {
            match self.op {
                TransferOp::Upload => {
                    if let Some(err) = obj.error {
                        self.respond_error(err.code, &err.message).await?;
                        return Ok(SessionFlow::Continue);
                    }
                    let upload_action = obj.actions.and_then(|a| a.upload);
                    let verb = if upload_action.is_some() {
                        "upload"
                    } else {
                        "noop"
                    };
                    lines.push(format!("{} {} {verb}", obj.oid, obj.size));
                    self.planned.insert(
                        obj.oid,
                        PlannedObject {
                            size: obj.size,
                            action: upload_action,
                        },
                    );
                }
                TransferOp::Download => {
                    let download_action = obj.actions.and_then(|a| a.download);
                    // Report `"download"` even when 404 so per-object
                    // `get-object` returns 404 cleanly (matching `knot2`).
                    lines.push(format!("{} {} download", obj.oid, obj.size));
                    if download_action.is_some() {
                        self.planned.insert(
                            obj.oid,
                            PlannedObject {
                                size: obj.size,
                                action: download_action,
                            },
                        );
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
        Ok(SessionFlow::Continue)
    }

    async fn handle_put_object(&mut self, oid_raw: &str) -> Result<SessionFlow, WireBridgeError> {
        if self.op != TransferOp::Upload {
            self.drain_message().await?;
            self.respond_error(403, "put-object is not permitted in a download session")
                .await?;
            return Ok(SessionFlow::Continue);
        }

        let (args, end) = self.read_args().await?;
        let oid = match LfsOid::new(oid_raw) {
            Ok(oid) => oid,
            Err(err) => {
                if end == ArgEnd::Delim {
                    self.drain_to_flush().await?;
                }
                self.respond_error(400, &err.to_string()).await?;
                return Ok(SessionFlow::Continue);
            }
        };
        let Some(declared_size) = arg_value(&args, "size").and_then(|v| v.parse::<u64>().ok())
        else {
            if end == ArgEnd::Delim {
                self.drain_to_flush().await?;
            }
            self.respond_error(400, "put-object requires a numeric size argument")
                .await?;
            return Ok(SessionFlow::Continue);
        };
        if declared_size > DEFAULT_MAX_OBJECT_BYTES {
            if end == ArgEnd::Delim {
                self.drain_to_flush().await?;
            }
            self.respond_error(413, "object exceeds maximum size limit")
                .await?;
            return Ok(SessionFlow::Continue);
        }
        if end == ArgEnd::Flush {
            self.respond_error(400, "put-object requires an object body")
                .await?;
            return Ok(SessionFlow::Continue);
        }

        // Read and hash the entire pkt-line payload, spooling objects above 4
        // MiB to an anonymous tempfile so memory stays bounded while verifying
        // SHA-256 and exact declared size before uploading to R2/knot.
        let payload = match read_verified_lfs_body(self.reader, &oid, declared_size).await? {
            Ok(payload) => payload,
            Err((code, msg)) => {
                self.respond_error(code, &msg).await?;
                return Ok(SessionFlow::Continue);
            }
        };

        // Ensure we have a batch action (in case client skipped `batch`).
        let planned = if let Some(entry) = self.planned.remove(&oid) {
            entry
        } else {
            match self
                .call_batch_api(
                    BatchOperation::Upload,
                    vec![BatchObject {
                        oid: oid.clone(),
                        size: declared_size,
                    }],
                    None,
                )
                .await?
            {
                Ok(resp) => match resp.objects.into_iter().next() {
                    Some(obj) if obj.error.is_some() => {
                        let err = obj.error.unwrap();
                        self.respond_error(err.code, &err.message).await?;
                        return Ok(SessionFlow::Continue);
                    }
                    Some(obj) => PlannedObject {
                        size: obj.size,
                        action: obj.actions.and_then(|a| a.upload),
                    },
                    None => {
                        self.respond_error(500, "empty batch response").await?;
                        return Ok(SessionFlow::Continue);
                    }
                },
                Err((code, msg)) => {
                    self.respond_error(code, &msg).await?;
                    return Ok(SessionFlow::Continue);
                }
            }
        };

        // Object already exists on storage (batch returned `noop`) -> done!
        let Some(action) = planned.action else {
            self.respond_ok(&[]).await?;
            return Ok(SessionFlow::Continue);
        };

        let body = payload.into_backend_body()?;
        let put_resp = if action.expires_in.is_some() {
            // Direct presigned R2/S3 URL: never send `PrusikSsh` auth.
            let mut headers = action_headers(&action);
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(declared_size));
            if !headers.contains_key(header::CONTENT_TYPE) {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
            }
            self.backend
                .external_http_request(ExternalHttpRequest {
                    method: Method::PUT,
                    url: action.href,
                    headers,
                    body,
                })
                .await?
        } else {
            // Knot-hosted fallback endpoint: route through `git_http_request`
            // so embedded and gateway modes both avoid public DNS hairpinning.
            let mut req = BackendHttpRequest::put(
                self.target.http_path(&format!("info/lfs/objects/{oid}")),
                body,
            );
            req.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(declared_size));
            req.headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            self.backend
                .git_http_request(self.actor.as_ref(), req)
                .await?
        };

        if put_resp.status.is_success() {
            self.respond_ok(&[]).await?;
        } else {
            let err_bytes = put_resp
                .body
                .into_bytes(64 * 1024)
                .await
                .unwrap_or_default();
            let msg = extract_lfs_error_message(&err_bytes, put_resp.status.as_u16());
            self.respond_error(put_resp.status.as_u16(), &msg).await?;
        }
        Ok(SessionFlow::Continue)
    }

    async fn handle_verify_object(
        &mut self,
        oid_raw: &str,
    ) -> Result<SessionFlow, WireBridgeError> {
        if self.op != TransferOp::Upload {
            self.drain_message().await?;
            self.respond_error(403, "verify-object is not permitted in a download session")
                .await?;
            return Ok(SessionFlow::Continue);
        }

        let (args, end) = self.read_args().await?;
        if end == ArgEnd::Delim {
            self.drain_to_flush().await?;
        }
        let oid = match LfsOid::new(oid_raw) {
            Ok(oid) => oid,
            Err(err) => {
                self.respond_error(400, &err.to_string()).await?;
                return Ok(SessionFlow::Continue);
            }
        };
        let declared = arg_value(&args, "size").and_then(|v| v.parse::<u64>().ok());

        // Ask the batch API (`operation: "upload"`): existing objects come back
        // with `actions: None` and their actual stored `size`.
        match self
            .call_batch_api(
                BatchOperation::Upload,
                vec![BatchObject {
                    oid: oid.clone(),
                    size: declared.unwrap_or(0),
                }],
                None,
            )
            .await?
        {
            Ok(resp) => match resp.objects.into_iter().next() {
                Some(obj) if obj.error.is_none() && obj.actions.is_none() => {
                    if let Some(expected) = declared
                        && obj.size != expected
                    {
                        self.respond_error(
                            400,
                            &format!("size mismatch: declared {expected}, stored {}", obj.size),
                        )
                        .await?;
                    } else {
                        self.respond_ok(&[]).await?;
                    }
                }
                _ => {
                    self.respond_error(404, "object not found").await?;
                }
            },
            Err((code, msg)) => {
                self.respond_error(code, &msg).await?;
            }
        }
        Ok(SessionFlow::Continue)
    }

    async fn handle_get_object(&mut self, oid_raw: &str) -> Result<SessionFlow, WireBridgeError> {
        if self.op != TransferOp::Download {
            self.drain_message().await?;
            self.respond_error(403, "get-object is not permitted in an upload session")
                .await?;
            return Ok(SessionFlow::Continue);
        }

        self.drain_message().await?;
        let oid = match LfsOid::new(oid_raw) {
            Ok(oid) => oid,
            Err(err) => {
                self.respond_error(400, &err.to_string()).await?;
                return Ok(SessionFlow::Continue);
            }
        };

        let planned = if let Some(entry) = self.planned.remove(&oid) {
            Some(entry)
        } else {
            match self
                .call_batch_api(
                    BatchOperation::Download,
                    vec![BatchObject {
                        oid: oid.clone(),
                        size: 0,
                    }],
                    None,
                )
                .await?
            {
                Ok(resp) => resp.objects.into_iter().next().and_then(|obj| {
                    if obj.error.is_some() {
                        None
                    } else {
                        Some(PlannedObject {
                            size: obj.size,
                            action: obj.actions.and_then(|a| a.download),
                        })
                    }
                }),
                Err((code, msg)) => {
                    self.respond_error(code, &msg).await?;
                    return Ok(SessionFlow::Continue);
                }
            }
        };

        let Some(PlannedObject {
            size: planned_size,
            action: Some(action),
        }) = planned
        else {
            self.respond_error(404, "object not found").await?;
            return Ok(SessionFlow::Continue);
        };

        let resp = if action.expires_in.is_some() {
            let headers = action_headers(&action);
            self.backend
                .external_http_request(ExternalHttpRequest {
                    method: Method::GET,
                    url: action.href,
                    headers,
                    body: BackendHttpBody::empty(),
                })
                .await?
        } else {
            let req =
                BackendHttpRequest::get(self.target.http_path(&format!("info/lfs/objects/{oid}")));
            self.backend
                .git_http_request(self.actor.as_ref(), req)
                .await?
        };

        if !resp.status.is_success() {
            let err_bytes = resp.body.into_bytes(64 * 1024).await.unwrap_or_default();
            let msg = extract_lfs_error_message(&err_bytes, resp.status.as_u16());
            self.respond_error(resp.status.as_u16(), &msg).await?;
            return Ok(SessionFlow::Continue);
        }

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
        Ok(SessionFlow::Continue)
    }
}

enum VerifiedLfsPayload {
    Memory(Bytes),
    File(std::fs::File),
}

impl VerifiedLfsPayload {
    fn into_backend_body(self) -> Result<BackendHttpBody, WireBridgeError> {
        match self {
            Self::Memory(bytes) => Ok(BackendHttpBody::Bytes(bytes)),
            Self::File(mut file) => {
                file.seek(SeekFrom::Start(0))?;
                let stream: ByteStream =
                    Box::pin(futures::stream::try_unfold(file, |mut file| async move {
                        let (file, chunk) = tokio::task::spawn_blocking(move || {
                            let mut buf = vec![0u8; FILE_STREAM_CHUNK_BYTES];
                            let n = file.read(&mut buf)?;
                            buf.truncate(n);
                            Ok::<_, std::io::Error>((file, buf))
                        })
                        .await
                        .map_err(|err| PortError::Internal(err.to_string()))?
                        .map_err(|err| PortError::Internal(err.to_string()))?;

                        if chunk.is_empty() {
                            Ok(None)
                        } else {
                            Ok(Some((Bytes::from(chunk), file)))
                        }
                    }));
                Ok(BackendHttpBody::Stream(stream))
            }
        }
    }
}

async fn read_verified_lfs_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_oid: &LfsOid,
    declared_size: u64,
) -> Result<Result<VerifiedLfsPayload, (u16, String)>, WireBridgeError> {
    let mut hasher = Sha256::new();
    let mut received = 0u64;
    let mut oversize = false;
    let max_drain_bytes = declared_size
        .saturating_add(MAX_OVERSIZE_DRAIN_BYTES)
        .min(DEFAULT_MAX_OBJECT_BYTES);

    let mut mem_buf = if declared_size <= MEMORY_SPOOL_THRESHOLD_BYTES {
        let initial_cap = usize::try_from(declared_size)
            .unwrap_or(INITIAL_MEM_CAPACITY_CAP)
            .min(INITIAL_MEM_CAPACITY_CAP);
        Some(Vec::with_capacity(initial_cap))
    } else {
        None
    };
    let mut file_buf = if declared_size > MEMORY_SPOOL_THRESHOLD_BYTES {
        Some(tempfile::tempfile()?)
    } else {
        None
    };

    loop {
        match read_pkt_line(reader).await? {
            OwnedPktLine::Flush => break,
            OwnedPktLine::Data(chunk) => {
                received = received.saturating_add(chunk.len() as u64);
                if received > max_drain_bytes {
                    return Err(WireBridgeError::TooLarge);
                }
                if received > declared_size {
                    oversize = true;
                    continue;
                }
                hasher.update(&chunk);
                if let Some(buf) = mem_buf.as_mut() {
                    buf.extend_from_slice(&chunk);
                } else if let Some(file) = file_buf.as_mut() {
                    file.write_all(&chunk)?;
                }
            }
            OwnedPktLine::Delim | OwnedPktLine::Eof | OwnedPktLine::ResponseEnd => {
                return Err(WireBridgeError::Protocol(
                    "put-object body truncated before flush".to_owned(),
                ));
            }
        }
    }

    if oversize || received != declared_size {
        return Ok(Err((
            400,
            format!("size mismatch: declared {declared_size}, received {received}"),
        )));
    }

    let computed = lowercase_hex(&hasher.finalize());
    if computed != expected_oid.as_str() {
        return Ok(Err((
            400,
            format!(
                "oid mismatch: declared {}, computed {computed}",
                expected_oid.as_str()
            ),
        )));
    }

    if let Some(buf) = mem_buf {
        Ok(Ok(VerifiedLfsPayload::Memory(Bytes::from(buf))))
    } else {
        let mut file = file_buf.expect("file buffer allocated when mem_buf is None");
        file.flush()?;
        Ok(Ok(VerifiedLfsPayload::File(file)))
    }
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

fn action_headers(action: &BatchAction) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(map) = &action.header {
        for (k, v) in map {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(name, val);
            }
        }
    }
    headers
}

fn extract_lfs_error_message(body: &[u8], status: u16) -> String {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(msg) = json.get("message").and_then(|v| v.as_str())
    {
        return msg.to_owned();
    }
    let text = String::from_utf8_lossy(body).trim().to_owned();
    if text.is_empty() {
        format!("upstream returned HTTP {status}")
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use prusik_git::{write_data, write_flush};

    use super::*;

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
}
