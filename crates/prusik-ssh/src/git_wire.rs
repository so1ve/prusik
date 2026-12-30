//! Git SSH <-> Smart HTTP wire bridge (`git-upload-pack` v0/v1 & v2,
//! `git-receive-pack` with streaming pack framing, and `git-upload-archive`).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use http::{HeaderName, StatusCode, header};
use prusik_git::{
    DELIM_PKT, FLUSH_PKT, GitError, MAX_PKT_DATA, MAX_PKT_LEN, PackFeedStatus, PackStreamFramer,
    PktLine, RESPONSE_END_PKT, parse_hex_len, parse_pkt_lines, push_hex_len,
};
use prusik_ports::{ByteStream, PortError};
use prusik_types::{AccountDid, ObjectFormat, PackLimits};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::backend::{
    BackendHttpBody, BackendHttpRequest, BackendHttpResponse, SshBackend, SshBackendError,
};
use crate::command::RepoPathTarget;

const MAX_UPLOAD_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_ARCHIVE_REQUEST_BYTES: usize = 64 * 1024;
const MAX_ADVERTISEMENT_BYTES: usize = 16 * 1024 * 1024;
const RECEIVE_BODY_DEADLINE: Duration = Duration::from_secs(1800);
const ARCHIVE_REQUEST_DEADLINE: Duration = Duration::from_secs(60);
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Errors surfaced by the Git SSH wire bridge.
#[derive(Debug, thiserror::Error)]
pub enum WireBridgeError {
    #[error("repository not found")]
    RepoNotFound,
    #[error("not authorized to push to this repository")]
    PushForbidden,
    #[error("push exceeds size limit")]
    TooLarge,
    #[error("storage quota exceeded")]
    QuotaExceeded,
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("transfer timed out")]
    Timeout,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("backend error: {0}")]
    Backend(#[from] SshBackendError),
}

impl WireBridgeError {
    /// Returns a concise client-facing error message suitable for SSH stderr.
    pub fn client_message(&self) -> &'static str {
        match self {
            Self::RepoNotFound => "knot: repository not found",
            Self::PushForbidden => "knot: not authorized to push to this repository",
            Self::TooLarge => "knot: push exceeds size limit",
            Self::QuotaExceeded => "knot: storage quota exceeded",
            Self::Timeout => "knot: transfer timed out",
            Self::Protocol(_) => "knot: malformed git protocol request",
            Self::Io(_) | Self::Backend(_) => "knot: transfer failed",
        }
    }
}

/// Owned Git pkt-line frame read asynchronously from an SSH channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedPktLine {
    Data(Vec<u8>),
    Flush,
    Delim,
    ResponseEnd,
    Eof,
}

impl OwnedPktLine {
    /// Appends the exact wire encoding of this pkt-line to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Flush => out.extend_from_slice(FLUSH_PKT),
            Self::Delim => out.extend_from_slice(DELIM_PKT),
            Self::ResponseEnd => out.extend_from_slice(RESPONSE_END_PKT),
            Self::Data(payload) => {
                let len = payload.len() + 4;
                push_hex_len(out, len);
                out.extend_from_slice(payload);
            }
            Self::Eof => {}
        }
    }
}

/// Reads a single pkt-line frame asynchronously from `reader`.
pub async fn read_pkt_line<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<OwnedPktLine, WireBridgeError> {
    let mut prefix = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let n = reader.read(&mut prefix[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(OwnedPktLine::Eof);
            }
            return Err(WireBridgeError::Protocol(
                "truncated pkt-line length prefix".to_owned(),
            ));
        }
        filled += n;
    }

    let len = parse_hex_len(&prefix).map_err(|err| WireBridgeError::Protocol(err.to_string()))?;
    match len {
        0 => Ok(OwnedPktLine::Flush),
        1 => Ok(OwnedPktLine::Delim),
        2 => Ok(OwnedPktLine::ResponseEnd),
        3 => Err(WireBridgeError::Protocol(
            "reserved pkt-line length 0003".to_owned(),
        )),
        n if n > MAX_PKT_LEN => Err(WireBridgeError::Protocol(format!(
            "pkt-line length {n} exceeds maximum {MAX_PKT_LEN}"
        ))),
        n => {
            let mut payload = vec![0u8; n - 4];
            reader.read_exact(&mut payload).await.map_err(|err| {
                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    WireBridgeError::Protocol("truncated pkt-line payload".to_owned())
                } else {
                    WireBridgeError::Io(err)
                }
            })?;

            Ok(OwnedPktLine::Data(payload))
        }
    }
}

/// Strips the Smart HTTP `# service=<service>\n0000` preamble from an
/// `info/refs` response body, returning the raw SSH wire advertisement.
pub fn strip_http_service_preamble<'a>(
    body: &'a [u8],
    expected_service: &str,
) -> Result<&'a [u8], WireBridgeError> {
    let mut iter = parse_pkt_lines(body, Some(1));
    let expected_line = format!("# service={expected_service}");
    let first = iter
        .next()
        .ok_or_else(|| WireBridgeError::Protocol("empty info/refs advertisement".to_owned()))?
        .map_err(|err| WireBridgeError::Protocol(err.to_string()))?;
    match first.0 {
        PktLine::Data(payload) => {
            let text = std::str::from_utf8(payload)
                .map_err(|_| WireBridgeError::Protocol("non-UTF-8 service preamble".to_owned()))?;
            let line = text.strip_suffix('\n').unwrap_or(text);
            if line != expected_line {
                return Err(WireBridgeError::Protocol(format!(
                    "unexpected Smart HTTP preamble {line:?}, expected {expected_line:?}"
                )));
            }
        }
        _ => {
            return Err(WireBridgeError::Protocol(
                "missing Smart HTTP # service= preamble".to_owned(),
            ));
        }
    }
    let second = iter
        .next()
        .ok_or_else(|| {
            WireBridgeError::Protocol("missing flush after service preamble".to_owned())
        })?
        .map_err(|err| WireBridgeError::Protocol(err.to_string()))?;
    if second.0 != PktLine::Flush {
        return Err(WireBridgeError::Protocol(
            "expected 0000 flush after Smart HTTP service preamble".to_owned(),
        ));
    }

    Ok(&body[second.1..])
}

fn map_http_status_error(status: StatusCode, is_write: bool) -> WireBridgeError {
    match status {
        StatusCode::NOT_FOUND => WireBridgeError::RepoNotFound,
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => {
            if is_write {
                WireBridgeError::PushForbidden
            } else {
                WireBridgeError::RepoNotFound
            }
        }
        StatusCode::PAYLOAD_TOO_LARGE => WireBridgeError::TooLarge,
        StatusCode::INSUFFICIENT_STORAGE => WireBridgeError::QuotaExceeded,
        other => WireBridgeError::Backend(SshBackendError::UpstreamStatus {
            status: other.as_u16(),
            message: other.canonical_reason().unwrap_or("error").to_owned(),
        }),
    }
}

async fn stream_response_to_writer<W: AsyncWrite + Unpin>(
    resp: BackendHttpResponse,
    writer: &mut W,
) -> Result<(), WireBridgeError> {
    let mut stream = resp.body.into_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(SshBackendError::from)?;
        writer.write_all(&chunk).await?;
    }
    writer.flush().await?;

    Ok(())
}

/// Bridges `git-upload-pack` over SSH (protocol v2 when `protocol_v2 == true`,
/// stateful protocol v0/v1 otherwise) against Smart HTTP endpoints.
pub async fn serve_upload_pack<R, W>(
    backend: &Arc<dyn SshBackend>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    protocol_v2: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), WireBridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut advert_req =
        BackendHttpRequest::get(target.http_path("info/refs?service=git-upload-pack"));
    if protocol_v2 {
        advert_req =
            advert_req.with_static_header(HeaderName::from_static("git-protocol"), "version=2");
    }
    let advert_resp = backend.git_http_request(actor, advert_req).await?;
    if !advert_resp.status.is_success() {
        return Err(map_http_status_error(advert_resp.status, false));
    }
    let advert_bytes = advert_resp.body.into_bytes(MAX_ADVERTISEMENT_BYTES).await?;
    let raw_advert = strip_http_service_preamble(&advert_bytes, "git-upload-pack")?;
    writer.write_all(raw_advert).await?;
    writer.flush().await?;

    if protocol_v2 {
        serve_upload_pack_v2_loop(backend, actor, target, reader, writer).await
    } else {
        serve_upload_pack_v1_loop(backend, actor, target, reader, writer).await
    }
}

async fn serve_upload_pack_v2_loop<R, W>(
    backend: &Arc<dyn SshBackend>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), WireBridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let post_path = target.http_path("git-upload-pack");
    loop {
        let mut cmd_buf = Vec::new();
        let mut saw_any = false;
        loop {
            let pkt = read_pkt_line(reader).await?;
            match pkt {
                OwnedPktLine::Eof => {
                    if !saw_any {
                        return Ok(());
                    }
                    return Err(WireBridgeError::Protocol(
                        "EOF inside protocol v2 upload-pack command".to_owned(),
                    ));
                }
                OwnedPktLine::Flush => {
                    if !saw_any {
                        // Bare `0000` cleanly terminates a v2 session.
                        return Ok(());
                    }
                    cmd_buf.extend_from_slice(FLUSH_PKT);
                    break;
                }
                other => {
                    saw_any = true;
                    other.encode_into(&mut cmd_buf);
                    if cmd_buf.len() > MAX_UPLOAD_REQUEST_BYTES {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
            }
        }

        let req =
            BackendHttpRequest::post(&post_path, BackendHttpBody::Bytes(Bytes::from(cmd_buf)))
                .with_static_header(
                    header::CONTENT_TYPE,
                    "application/x-git-upload-pack-request",
                )
                .with_static_header(HeaderName::from_static("git-protocol"), "version=2");
        let resp = backend.git_http_request(actor, req).await?;
        if !resp.status.is_success() {
            return Err(map_http_status_error(resp.status, false));
        }
        stream_response_to_writer(resp, writer).await?;
    }
}

/// Inspects a protocol v1 `upload-pack` HTTP response while streaming it to
/// detect whether the server already emitted a packfile (under
/// `multi_ack_detailed` + `no-done` when a common have was found).
#[derive(Default)]
struct V1ResponseInspector {
    buf: Vec<u8>,
    saw_ready_or_post_nak_data: bool,
    saw_nak: bool,
    inspect_done: bool,
}

impl V1ResponseInspector {
    fn feed(&mut self, chunk: &[u8]) {
        if self.inspect_done {
            return;
        }
        if self.saw_nak {
            if !chunk.is_empty() {
                self.saw_ready_or_post_nak_data = true;
                self.inspect_done = true;
            }
            return;
        }
        self.buf.extend_from_slice(chunk);
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let Ok(len) = parse_hex_len(&self.buf[..4]) else {
                self.saw_ready_or_post_nak_data = true;
                self.inspect_done = true;
                break;
            };
            if len == 0 {
                // Flush after shallow/unshallow lines; consume and keep
                // scanning.
                self.buf.drain(..4);
                continue;
            }
            if !(4..=MAX_PKT_LEN).contains(&len) {
                self.saw_ready_or_post_nak_data = true;
                self.inspect_done = true;
                break;
            }
            if self.buf.len() < len {
                break;
            }
            let payload = &self.buf[4..len];
            let line = std::str::from_utf8(payload)
                .ok()
                .map(|s| s.strip_suffix('\n').unwrap_or(s));
            match line {
                Some("NAK") => {
                    self.saw_nak = true;
                    self.buf.drain(..len);
                    if !self.buf.is_empty() {
                        self.saw_ready_or_post_nak_data = true;
                        self.inspect_done = true;
                    }
                    break;
                }
                Some(text) if text.starts_with("ACK ") && text.ends_with(" ready") => {
                    self.saw_ready_or_post_nak_data = true;
                    self.inspect_done = true;
                    break;
                }
                Some(text)
                    if text.starts_with("ACK ")
                        || text.starts_with("shallow ")
                        || text.starts_with("unshallow ") =>
                {
                    self.buf.drain(..len);
                }
                _ => {
                    // Non-ACK/NAK frame (e.g. raw packfile or sideband data).
                    self.saw_ready_or_post_nak_data = true;
                    self.inspect_done = true;
                    break;
                }
            }
        }
    }
}

async fn serve_upload_pack_v1_loop<R, W>(
    backend: &Arc<dyn SshBackend>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), WireBridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Phase 1: read wants / shallow / deepen / filter preamble up to `0000`.
    let mut wants_preamble = Vec::new();
    let mut seen_first_want = false;
    let mut multi_ack_detailed = false;
    let mut no_done = false;

    loop {
        let pkt = read_pkt_line(reader).await?;
        match pkt {
            OwnedPktLine::Eof => return Ok(()),
            OwnedPktLine::Flush => break,
            OwnedPktLine::Data(payload) => {
                if !seen_first_want
                    && let Ok(text) = std::str::from_utf8(&payload)
                    && let Some(rest) = text
                        .strip_suffix('\n')
                        .unwrap_or(text)
                        .strip_prefix("want ")
                {
                    seen_first_want = true;
                    for cap in rest.split_whitespace().skip(1) {
                        if cap == "multi_ack_detailed" {
                            multi_ack_detailed = true;
                        } else if cap == "no-done" {
                            no_done = true;
                        }
                    }
                }
                OwnedPktLine::Data(payload).encode_into(&mut wants_preamble);
                if wants_preamble.len() > MAX_UPLOAD_REQUEST_BYTES {
                    return Err(WireBridgeError::TooLarge);
                }
            }
            other => {
                other.encode_into(&mut wants_preamble);
            }
        }
    }

    if wants_preamble.is_empty() {
        return Ok(());
    }

    // Phase 2: stateful negotiation rounds accumulating `have` lines for each
    // stateless Smart HTTP POST until `done` or a packfile is transmitted.
    let post_path = target.http_path("git-upload-pack");
    let mut accumulated_haves = Vec::new();

    loop {
        let mut is_done = false;
        let mut saw_round_packet = false;

        loop {
            let pkt = read_pkt_line(reader).await?;
            match pkt {
                OwnedPktLine::Eof => {
                    if !saw_round_packet {
                        return Ok(());
                    }
                    break;
                }
                OwnedPktLine::Flush => {
                    break;
                }
                OwnedPktLine::Data(payload) => {
                    saw_round_packet = true;
                    if payload == b"done\n" || payload == b"done" {
                        is_done = true;
                        break;
                    }
                    OwnedPktLine::Data(payload).encode_into(&mut accumulated_haves);
                    if wants_preamble.len() + accumulated_haves.len() > MAX_UPLOAD_REQUEST_BYTES {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
                other => {
                    saw_round_packet = true;
                    other.encode_into(&mut accumulated_haves);
                }
            }
        }

        let mut body = Vec::with_capacity(wants_preamble.len() + accumulated_haves.len() + 16);
        body.extend_from_slice(&wants_preamble);
        body.extend_from_slice(FLUSH_PKT);
        body.extend_from_slice(&accumulated_haves);
        if is_done {
            body.extend_from_slice(b"0009done\n");
        } else {
            body.extend_from_slice(FLUSH_PKT);
        }

        let req = BackendHttpRequest::post(&post_path, BackendHttpBody::Bytes(Bytes::from(body)))
            .with_static_header(
                header::CONTENT_TYPE,
                "application/x-git-upload-pack-request",
            );
        let resp = backend.git_http_request(actor, req).await?;
        if !resp.status.is_success() {
            return Err(map_http_status_error(resp.status, false));
        }

        if is_done {
            stream_response_to_writer(resp, writer).await?;
            return Ok(());
        }

        let check_for_pack = multi_ack_detailed && no_done;
        let mut inspector = V1ResponseInspector::default();
        let mut stream = resp.body.into_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(SshBackendError::from)?;
            if check_for_pack {
                inspector.feed(&chunk);
            }
            writer.write_all(&chunk).await?;
        }
        writer.flush().await?;

        if check_for_pack && inspector.saw_ready_or_post_nak_data {
            return Ok(());
        }
    }
}

fn map_pack_framer_error(err: GitError) -> WireBridgeError {
    match err {
        GitError::LimitExceeded(_) => WireBridgeError::TooLarge,
        other => WireBridgeError::Protocol(other.to_string()),
    }
}

fn is_all_zero_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b == b'0')
}

/// Bridges `git-receive-pack` over SSH to streaming `POST
/// /{repo}/git-receive-pack`.
pub async fn serve_receive_pack<R, W>(
    backend: &Arc<dyn SshBackend>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    pack_limits: PackLimits,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), WireBridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let advert_req =
        BackendHttpRequest::get(target.http_path("info/refs?service=git-receive-pack"));
    let advert_resp = backend.git_http_request(actor, advert_req).await?;
    if !advert_resp.status.is_success() {
        return Err(map_http_status_error(advert_resp.status, true));
    }
    let advert_bytes = advert_resp.body.into_bytes(MAX_ADVERTISEMENT_BYTES).await?;
    let raw_advert = strip_http_service_preamble(&advert_bytes, "git-receive-pack")?;
    writer.write_all(raw_advert).await?;
    writer.flush().await?;

    // Read ref-update commands up to the first `0000` flush packet.
    let mut header_bytes = Vec::new();
    let mut command_count = 0usize;
    let mut has_push_options = false;
    let mut needs_pack = false;
    let mut object_format = ObjectFormat::Sha1;

    loop {
        let pkt = tokio::time::timeout(RECEIVE_BODY_DEADLINE, read_pkt_line(reader))
            .await
            .map_err(|_| WireBridgeError::Timeout)??;
        match pkt {
            OwnedPktLine::Eof => {
                if command_count == 0 {
                    return Ok(());
                }
                return Err(WireBridgeError::Protocol(
                    "EOF before receive-pack command flush".to_owned(),
                ));
            }
            OwnedPktLine::Flush => {
                header_bytes.extend_from_slice(FLUSH_PKT);
                break;
            }
            OwnedPktLine::Data(payload) => {
                let is_first = command_count == 0;
                if !payload.starts_with(b"shallow ") {
                    let (cmd_part, cap_part) = if is_first {
                        match payload.iter().position(|&b| b == 0) {
                            Some(nul) => (&payload[..nul], Some(&payload[nul + 1..])),
                            None => (payload.as_slice(), None),
                        }
                    } else {
                        (payload.as_slice(), None)
                    };
                    if let Some(cap_bytes) = cap_part
                        && let Ok(cap_str) = std::str::from_utf8(cap_bytes)
                        && cap_str
                            .strip_suffix('\n')
                            .unwrap_or(cap_str)
                            .split_whitespace()
                            .any(|tok| tok == "push-options")
                    {
                        has_push_options = true;
                    }
                    if let Ok(cmd_str) = std::str::from_utf8(cmd_part) {
                        let trimmed = cmd_str.strip_suffix('\n').unwrap_or(cmd_str);
                        let mut parts = trimmed.splitn(3, ' ');
                        if let (Some(old_hex), Some(new_hex), Some(_refname)) =
                            (parts.next(), parts.next(), parts.next())
                        {
                            if old_hex.len() == 64 || new_hex.len() == 64 {
                                object_format = ObjectFormat::Sha256;
                            }
                            if !is_all_zero_hex(new_hex) {
                                needs_pack = true;
                            }
                        }
                    }
                    command_count += 1;
                }
                OwnedPktLine::Data(payload).encode_into(&mut header_bytes);
                if header_bytes.len() > MAX_UPLOAD_REQUEST_BYTES {
                    return Err(WireBridgeError::TooLarge);
                }
            }
            other => {
                other.encode_into(&mut header_bytes);
            }
        }
    }

    if command_count == 0 {
        // Client had nothing to push (bare `0000`).
        return Ok(());
    }

    if has_push_options {
        loop {
            let pkt = tokio::time::timeout(RECEIVE_BODY_DEADLINE, read_pkt_line(reader))
                .await
                .map_err(|_| WireBridgeError::Timeout)??;
            match pkt {
                OwnedPktLine::Flush => {
                    header_bytes.extend_from_slice(FLUSH_PKT);
                    break;
                }
                OwnedPktLine::Data(payload) => {
                    OwnedPktLine::Data(payload).encode_into(&mut header_bytes);
                    if header_bytes.len() > MAX_UPLOAD_REQUEST_BYTES {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
                OwnedPktLine::Eof | OwnedPktLine::Delim | OwnedPktLine::ResponseEnd => {
                    return Err(WireBridgeError::Protocol(
                        "unexpected frame in receive-pack push-options".to_owned(),
                    ));
                }
            }
        }
    }

    let post_path = target.http_path("git-receive-pack");

    let resp = if !needs_pack {
        // Pure delete push: no trailing packfile; send immediately.
        let req = BackendHttpRequest::post(
            &post_path,
            BackendHttpBody::Bytes(Bytes::from(header_bytes)),
        )
        .with_static_header(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-request",
        );
        backend.git_http_request(actor, req).await?
    } else {
        // Stream commands + packfile directly to upstream HTTP POST while
        // framing the packfile incrementally so we finish the HTTP body on the
        // exact pack trailer without waiting for SSH EOF.
        let (tx, rx) = mpsc::channel::<Result<Bytes, PortError>>(16);
        let body_stream: ByteStream = Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }));

        let req = BackendHttpRequest::post(&post_path, BackendHttpBody::Stream(body_stream))
            .with_static_header(
                header::CONTENT_TYPE,
                "application/x-git-receive-pack-request",
            );

        let backend_cloned = Arc::clone(backend);
        let actor_owned = actor.cloned();
        let http_task = tokio::spawn(async move {
            backend_cloned
                .git_http_request(actor_owned.as_ref(), req)
                .await
        });

        let pump_result: Result<(), WireBridgeError> =
            tokio::time::timeout(RECEIVE_BODY_DEADLINE, async {
                if tx.send(Ok(Bytes::from(header_bytes))).await.is_err() {
                    return Ok(());
                }
                let mut framer = PackStreamFramer::new(object_format, pack_limits);
                let mut buf = vec![0u8; READ_CHUNK_BYTES];
                loop {
                    let n = reader.read(&mut buf).await?;
                    if n == 0 {
                        return Err(WireBridgeError::Protocol(
                            "EOF before receive-pack packfile completed".to_owned(),
                        ));
                    }
                    match framer.feed(&buf[..n]).map_err(map_pack_framer_error)? {
                        PackFeedStatus::NeedMore => {
                            if tx
                                .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                .await
                                .is_err()
                            {
                                return Ok(());
                            }
                        }
                        PackFeedStatus::Done { consumed } => {
                            if consumed > 0 {
                                let _ = tx.send(Ok(Bytes::copy_from_slice(&buf[..consumed]))).await;
                            }
                            return Ok(());
                        }
                    }
                }
            })
            .await
            .map_err(|_| WireBridgeError::Timeout)?;

        drop(tx);

        if let Err(err) = pump_result {
            http_task.abort();
            return Err(err);
        }

        http_task.await.map_err(|err| {
            WireBridgeError::Protocol(format!("receive-pack task panicked: {err}"))
        })??
    };

    if !resp.status.is_success() {
        return Err(map_http_status_error(resp.status, true));
    }

    stream_response_to_writer(resp, writer).await
}

/// Bridges `git-upload-archive` over SSH to `POST /{repo}/git-upload-archive`.
pub async fn serve_upload_archive<R, W>(
    backend: &Arc<dyn SshBackend>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), WireBridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let req_bytes = tokio::time::timeout(ARCHIVE_REQUEST_DEADLINE, async {
        let mut buf = Vec::new();
        loop {
            let pkt = read_pkt_line(reader).await?;
            match pkt {
                OwnedPktLine::Flush => {
                    buf.extend_from_slice(FLUSH_PKT);
                    return Ok(buf);
                }
                OwnedPktLine::Data(payload) => {
                    OwnedPktLine::Data(payload).encode_into(&mut buf);
                    if buf.len() > MAX_ARCHIVE_REQUEST_BYTES {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
                OwnedPktLine::Eof => {
                    return Err(WireBridgeError::Protocol(
                        "EOF before upload-archive request flush".to_owned(),
                    ));
                }
                other => other.encode_into(&mut buf),
            }
        }
    })
    .await
    .map_err(|_| WireBridgeError::Timeout)??;

    let req = BackendHttpRequest::post(
        target.http_path("git-upload-archive"),
        BackendHttpBody::Bytes(Bytes::from(req_bytes)),
    )
    .with_static_header(
        header::CONTENT_TYPE,
        "application/x-git-upload-archive-request",
    );
    let resp = backend.git_http_request(actor, req).await?;
    if !resp.status.is_success() {
        return Err(map_http_status_error(resp.status, false));
    }

    stream_response_to_writer(resp, writer).await
}

/// Writes a single raw data pkt-line (without forcing a trailing newline) to
/// `writer`.
pub async fn write_raw_pkt_data<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), WireBridgeError> {
    if payload.len() > MAX_PKT_DATA {
        return Err(WireBridgeError::Protocol(format!(
            "pkt-line payload {} exceeds {MAX_PKT_DATA}",
            payload.len()
        )));
    }
    let mut header = Vec::with_capacity(4);
    push_hex_len(&mut header, payload.len() + 4);
    writer.write_all(&header).await?;
    writer.write_all(payload).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use prusik_git::{advertise_receive_pack, advertise_upload_pack_v2};
    use prusik_ports::RefSnapshot;
    use prusik_types::BranchName;

    use super::*;

    #[test]
    fn strip_http_service_preamble_removes_service_header_and_flush() {
        let v2 = advertise_upload_pack_v2(ObjectFormat::Sha256, None);
        let stripped = strip_http_service_preamble(&v2, "git-upload-pack").unwrap();
        assert!(stripped.starts_with(b"000eversion 2\n"));
        assert!(strip_http_service_preamble(&v2, "git-receive-pack").is_err());

        let refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: std::collections::BTreeMap::new(),
        };
        let rp = advertise_receive_pack(ObjectFormat::Sha1, &refs, None);
        let rp_stripped = strip_http_service_preamble(&rp, "git-receive-pack").unwrap();
        assert!(rp_stripped.contains(&b'\0'));
        assert!(!rp_stripped.starts_with(b"001f# service="));
    }

    #[test]
    fn v1_response_inspector_distinguishes_acks_only_from_ready_and_pack() {
        let mut acks_only = V1ResponseInspector::default();
        acks_only.feed(b"0038ACK 1111111111111111111111111111111111111111 common\n0008NAK\n");
        assert!(!acks_only.saw_ready_or_post_nak_data);

        let mut ready = V1ResponseInspector::default();
        ready.feed(
            b"0037ACK 1111111111111111111111111111111111111111 ready\n0008NAK\n0031ACK 1111111111111111111111111111111111111111\nPACK...",
        );
        assert!(ready.saw_ready_or_post_nak_data);
    }

    #[test]
    fn v1_response_inspector_handles_split_pkt_line_headers() {
        // Split 4-byte hex length prefixes across chunks for shallow + flush +
        // common ACK + NAK -> still negotiation-only.
        let negotiation = b"0035shallow 2222222222222222222222222222222222222222\n00000038ACK 1111111111111111111111111111111111111111 common\n0008NAK\n";
        let mut acks_only = V1ResponseInspector::default();
        for chunk in negotiation.chunks(2) {
            acks_only.feed(chunk);
        }
        assert!(!acks_only.saw_ready_or_post_nak_data);

        // Post-NAK bytes arriving in a later chunk flip the detector to true.
        acks_only.feed(b"PACK");
        assert!(acks_only.saw_ready_or_post_nak_data);

        // Split 4-byte header on `ACK <oid> ready\n` detects readiness cleanly.
        let ready_wire = b"0037ACK 1111111111111111111111111111111111111111 ready\n0008NAK\n";
        let mut ready = V1ResponseInspector::default();
        for chunk in ready_wire.chunks(1) {
            ready.feed(chunk);
        }
        assert!(ready.saw_ready_or_post_nak_data);
    }

    #[tokio::test]
    async fn serve_receive_pack_enforces_configured_pack_limits() {
        use std::io::Cursor;

        use prusik_atproto::{ResolvedIdentity, SshPublicKey};
        use prusik_ports::portable_async_trait;
        use prusik_protocol::ssh::SshRepoAccessResponse;
        use prusik_testutil::git_fixtures::{build_receive_pack_body, compute_object_oid};
        use prusik_testutil::write_pack_from_objects;
        use prusik_types::{ObjectKind, Oid};

        use crate::backend::ExternalHttpRequest;
        use crate::identity::OwnerClaim;

        struct StubReceiveBackend {
            advert: Bytes,
        }

        #[portable_async_trait]
        impl SshBackend for StubReceiveBackend {
            fn knot_hostname(&self) -> &'static str {
                "stub.test"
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
                unreachable!()
            }

            async fn git_http_request(
                &self,
                _actor: Option<&AccountDid>,
                req: BackendHttpRequest,
            ) -> Result<BackendHttpResponse, SshBackendError> {
                if req.path_and_query.contains("info/refs") {
                    Ok(BackendHttpResponse {
                        status: StatusCode::OK,
                        headers: http::HeaderMap::new(),
                        body: BackendHttpBody::Bytes(self.advert.clone()),
                    })
                } else {
                    let _ = req.body.into_bytes(1024 * 1024).await;
                    Ok(BackendHttpResponse {
                        status: StatusCode::OK,
                        headers: http::HeaderMap::new(),
                        body: BackendHttpBody::Bytes(Bytes::from_static(b"000eunpack ok\n0000")),
                    })
                }
            }

            async fn external_http_request(
                &self,
                _req: ExternalHttpRequest,
            ) -> Result<BackendHttpResponse, SshBackendError> {
                unreachable!()
            }
        }

        let refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: std::collections::BTreeMap::new(),
        };
        let advert = Bytes::from(advertise_receive_pack(ObjectFormat::Sha1, &refs, None));
        let backend: Arc<dyn SshBackend> = Arc::new(StubReceiveBackend { advert });
        let target = RepoPathTarget {
            seg1: "did:plc:limitstest01".to_owned(),
            seg2: None,
        };

        let payload = vec![b'x'; 2048];
        let oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &payload);
        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[(ObjectKind::Blob, payload.as_slice())],
        );
        let wire = build_receive_pack_body(
            Oid::null(ObjectFormat::Sha1),
            oid,
            "refs/heads/main",
            "report-status",
            &pack,
        );

        let tight = PackLimits {
            max_pack_bytes: 32,
            ..PackLimits::native_default()
        };
        let mut reader = Cursor::new(wire.clone());
        let mut writer = Vec::new();
        let err = serve_receive_pack(&backend, None, &target, tight, &mut reader, &mut writer)
            .await
            .unwrap_err();
        assert!(matches!(err, WireBridgeError::TooLarge));

        let mut reader_ok = Cursor::new(wire);
        let mut writer_ok = Vec::new();
        serve_receive_pack(
            &backend,
            None,
            &target,
            PackLimits::native_default(),
            &mut reader_ok,
            &mut writer_ok,
        )
        .await
        .unwrap();
    }
}
