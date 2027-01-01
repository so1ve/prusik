//! Git SSH <-> Smart HTTP wire bridge (`git-upload-pack` v0/v1 & v2,
//! `git-receive-pack` with streaming pack framing, and `git-upload-archive`).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use http::{StatusCode, header};
use prusik_git::{
    DELIM_PKT, FLUSH_PKT, GIT_PROTOCOL_HEADER, GIT_PROTOCOL_V2, GitError, MAX_PKT_DATA,
    MAX_PKT_LEN, PackFeedStatus, PackStreamFramer, PktLine, RECEIVE_PACK_REQUEST_MIME,
    RESPONSE_END_PKT, UPLOAD_ARCHIVE_REQUEST_MIME, UPLOAD_PACK_REQUEST_MIME, parse_hex_len,
    parse_pkt_lines, push_hex_len,
};
use prusik_ports::{ByteStream, PortError};
use prusik_types::{AccountDid, ObjectFormat, PackLimits};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::backend::{
    BackendHttpBody, BackendHttpRequest, BackendHttpResponse, SshBackendError, SshBackendOps,
};
use crate::command::RepoPathTarget;

const MAX_PKT_CONTROL_BYTES: usize = 16 * 1024 * 1024;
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
    #[error("shallow fetch over SSH requires Git protocol v2")]
    ShallowV1Unsupported,
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("transfer timed out")]
    Timeout,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("backend error: {0}")]
    Backend(SshBackendError),
}

impl From<SshBackendError> for WireBridgeError {
    fn from(err: SshBackendError) -> Self {
        match err {
            SshBackendError::BodyTooLarge { .. } => Self::TooLarge,
            other => Self::Backend(other),
        }
    }
}

impl WireBridgeError {
    /// Returns a concise client-facing error message suitable for SSH stderr.
    pub fn client_message(&self) -> &'static str {
        match self {
            Self::RepoNotFound => "knot: repository not found",
            Self::PushForbidden => "knot: not authorized to push to this repository",
            Self::TooLarge => "knot: push exceeds size limit",
            Self::QuotaExceeded => "knot: storage quota exceeded",
            Self::ShallowV1Unsupported => "knot: shallow fetch over SSH requires Git protocol v2",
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
}

/// Appends the wire encoding of a data pkt-line to `out`.
fn encode_pkt_data(payload: &[u8], out: &mut Vec<u8>) {
    push_hex_len(out, payload.len() + 4);
    out.extend_from_slice(payload);
}

impl OwnedPktLine {
    /// Appends the exact wire encoding of this pkt-line to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Flush => out.extend_from_slice(FLUSH_PKT),
            Self::Delim => out.extend_from_slice(DELIM_PKT),
            Self::ResponseEnd => out.extend_from_slice(RESPONSE_END_PKT),
            Self::Data(payload) => encode_pkt_data(payload, out),
        }
    }
}

/// Reads a single pkt-line frame asynchronously from `reader`, returning
/// `Ok(None)` on clean EOF at a frame boundary.
pub async fn read_pkt_line<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<OwnedPktLine>, WireBridgeError> {
    let mut prefix = [0u8; 4];
    let mut filled = 0usize;

    while filled < 4 {
        let n = reader.read(&mut prefix[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }

            return Err(WireBridgeError::Protocol(
                "truncated pkt-line length prefix".to_owned(),
            ));
        }
        filled += n;
    }

    let len = parse_hex_len(&prefix).map_err(|err| WireBridgeError::Protocol(err.to_string()))?;

    match len {
        0 => Ok(Some(OwnedPktLine::Flush)),
        1 => Ok(Some(OwnedPktLine::Delim)),
        2 => Ok(Some(OwnedPktLine::ResponseEnd)),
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

            Ok(Some(OwnedPktLine::Data(payload)))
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
        .map_err(|e| WireBridgeError::Protocol(e.to_string()))?;
    let PktLine::Data(payload) = first.0 else {
        return Err(WireBridgeError::Protocol(
            "missing Smart HTTP # service= preamble".to_owned(),
        ));
    };

    let text = std::str::from_utf8(payload)
        .map_err(|_| WireBridgeError::Protocol("non-UTF-8 service preamble".to_owned()))?;
    let line = text.strip_suffix('\n').unwrap_or(text);
    if line != expected_line {
        return Err(WireBridgeError::Protocol(format!(
            "unexpected Smart HTTP preamble {line:?}, expected {expected_line:?}"
        )));
    }

    let second = iter
        .next()
        .ok_or_else(|| {
            WireBridgeError::Protocol("missing flush after service preamble".to_owned())
        })?
        .map_err(|e| WireBridgeError::Protocol(e.to_string()))?;

    if second.0 != PktLine::Flush {
        return Err(WireBridgeError::Protocol(
            "expected 0000 flush after Smart HTTP service preamble".to_owned(),
        ));
    }

    Ok(&body[second.1..])
}

/// Removes protocol v0/v1 shallow capabilities from the first pkt-line of an
/// SSH `git-upload-pack` advertisement. Stateless Smart HTTP v1 does not
/// support SSH's interactive pre-`have` shallow-info round, whereas protocol v2
/// over SSH advertises and supports `fetch=shallow` natively.
fn strip_v1_shallow_capabilities(raw_advert: &[u8]) -> Vec<u8> {
    let Some(Ok((PktLine::Data(first_payload), next_offset))) =
        parse_pkt_lines(raw_advert, Some(1)).next()
    else {
        return raw_advert.to_vec();
    };
    let Some(nul_pos) = first_payload.iter().position(|&b| b == 0) else {
        return raw_advert.to_vec();
    };
    let Ok(caps_raw) = std::str::from_utf8(&first_payload[nul_pos + 1..]) else {
        return raw_advert.to_vec();
    };

    let has_lf = caps_raw.ends_with('\n');
    let filtered_caps: Vec<&str> = caps_raw
        .trim_end_matches('\n')
        .split_whitespace()
        .filter(|cap| {
            !matches!(
                *cap,
                "shallow" | "deepen-since" | "deepen-not" | "deepen-relative"
            )
        })
        .collect();

    let mut rebuilt_payload = Vec::with_capacity(first_payload.len());
    rebuilt_payload.extend_from_slice(&first_payload[..=nul_pos]);
    for (idx, cap) in filtered_caps.iter().enumerate() {
        if idx > 0 {
            rebuilt_payload.push(b' ');
        }
        rebuilt_payload.extend_from_slice(cap.as_bytes());
    }

    if has_lf {
        rebuilt_payload.push(b'\n');
    }

    let mut out = Vec::with_capacity(raw_advert.len());
    encode_pkt_data(&rebuilt_payload, &mut out);
    out.extend_from_slice(&raw_advert[next_offset..]);

    out
}

fn is_v1_deepen_line(payload: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(payload) else {
        return false;
    };

    let line = text.strip_suffix('\n').unwrap_or(text);

    line.starts_with("deepen ")
        || line.starts_with("deepen-since ")
        || line.starts_with("deepen-not ")
        || line == "deepen-relative"
}

pub fn map_http_status_error(status: StatusCode, is_write: bool) -> WireBridgeError {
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

async fn fetch_service_advertisement(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    service: &str,
    protocol_v2: bool,
    is_write: bool,
) -> Result<Bytes, WireBridgeError> {
    let mut req =
        BackendHttpRequest::get(target.http_path(&format!("info/refs?service={service}")));
    if protocol_v2 {
        req = req.with_static_header(GIT_PROTOCOL_HEADER, GIT_PROTOCOL_V2);
    }

    let resp = backend.git_http_request(actor, req).await?;
    if !resp.status.is_success() {
        return Err(map_http_status_error(resp.status, is_write));
    }

    let body = resp.body.into_bytes(MAX_ADVERTISEMENT_BYTES).await?;
    let raw = strip_http_service_preamble(&body, service)?;

    Ok(body.slice_ref(raw))
}

async fn read_data_pkts_until_flush<R: AsyncRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
    deadline: Duration,
    context: &str,
) -> Result<(), WireBridgeError> {
    tokio::time::timeout(deadline, async {
        loop {
            match read_pkt_line(reader).await? {
                Some(OwnedPktLine::Flush) => {
                    out.extend_from_slice(FLUSH_PKT);
                    return Ok(());
                }
                Some(OwnedPktLine::Data(payload)) => {
                    encode_pkt_data(&payload, out);
                    if out.len() > max_bytes {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
                None => {
                    return Err(WireBridgeError::Protocol(format!(
                        "EOF before {context} flush"
                    )));
                }
                Some(OwnedPktLine::Delim | OwnedPktLine::ResponseEnd) => {
                    return Err(WireBridgeError::Protocol(format!(
                        "unexpected control pkt-line in {context}"
                    )));
                }
            }
        }
    })
    .await
    .map_err(|_| WireBridgeError::Timeout)?
}

/// Bridges `git-upload-pack` over SSH (protocol v2 when `protocol_v2 == true`,
/// stateful protocol v0/v1 otherwise) against Smart HTTP endpoints.
pub async fn serve_upload_pack<R, W>(
    backend: &Arc<dyn SshBackendOps>,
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
    let raw_advert = fetch_service_advertisement(
        backend,
        actor,
        target,
        "git-upload-pack",
        protocol_v2,
        false,
    )
    .await?;
    if protocol_v2 {
        writer.write_all(&raw_advert).await?;
    } else {
        let v1_advert = strip_v1_shallow_capabilities(&raw_advert);
        writer.write_all(&v1_advert).await?;
    }

    writer.flush().await?;

    if protocol_v2 {
        serve_upload_pack_v2_loop(backend, actor, target, reader, writer).await
    } else {
        serve_upload_pack_v1_loop(backend, actor, target, reader, writer).await
    }
}

async fn post_git_http(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    path: &str,
    content_type: &'static str,
    protocol_v2: bool,
    is_write: bool,
    body: Vec<u8>,
) -> Result<BackendHttpResponse, WireBridgeError> {
    let mut req = BackendHttpRequest::post(path, BackendHttpBody::Bytes(Bytes::from(body)))
        .with_static_header(header::CONTENT_TYPE, content_type);
    if protocol_v2 {
        req = req.with_static_header(GIT_PROTOCOL_HEADER, GIT_PROTOCOL_V2);
    }

    let resp = backend.git_http_request(actor, req).await?;
    if !resp.status.is_success() {
        return Err(map_http_status_error(resp.status, is_write));
    }

    Ok(resp)
}

async fn serve_upload_pack_v2_loop<R, W>(
    backend: &Arc<dyn SshBackendOps>,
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
            match read_pkt_line(reader).await? {
                None | Some(OwnedPktLine::Flush) if !saw_any => return Ok(()),
                None => {
                    return Err(WireBridgeError::Protocol(
                        "EOF inside protocol v2 upload-pack command".to_owned(),
                    ));
                }
                Some(OwnedPktLine::Flush) => {
                    cmd_buf.extend_from_slice(FLUSH_PKT);
                    break;
                }
                Some(OwnedPktLine::ResponseEnd) => {
                    return Err(WireBridgeError::Protocol(
                        "unexpected response-end frame in protocol v2 upload-pack request"
                            .to_owned(),
                    ));
                }
                Some(frame @ (OwnedPktLine::Data(_) | OwnedPktLine::Delim)) => {
                    saw_any = true;
                    frame.encode_into(&mut cmd_buf);
                    if cmd_buf.len() > MAX_PKT_CONTROL_BYTES {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
            }
        }

        let resp = post_git_http(
            backend,
            actor,
            &post_path,
            UPLOAD_PACK_REQUEST_MIME,
            true,
            false,
            cmd_buf,
        )
        .await?;
        stream_response_to_writer(resp, writer).await?;
    }
}

/// Inspects a protocol v1 `upload-pack` HTTP response while streaming it to
/// detect whether the server already emitted a packfile (under
/// `multi_ack_detailed` + `no-done` when a common have was found).
#[derive(Default)]
struct V1ResponseInspector {
    buf: Vec<u8>,
    pack_started: bool,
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
                self.pack_started = true;
                self.inspect_done = true;
            }

            return;
        }

        self.buf.extend_from_slice(chunk);
        while self.buf.len() >= 4 {
            let Ok(len) = parse_hex_len(&self.buf[..4]) else {
                self.pack_started = true;
                self.inspect_done = true;
                return;
            };
            if len == 0 {
                self.buf.drain(..4);
                continue;
            }

            if !(4..=MAX_PKT_LEN).contains(&len) {
                self.pack_started = true;
                self.inspect_done = true;
                return;
            }

            if self.buf.len() < len {
                return;
            }

            let line = std::str::from_utf8(&self.buf[4..len])
                .ok()
                .map(|s| s.strip_suffix('\n').unwrap_or(s));

            match line {
                Some("NAK") => {
                    self.saw_nak = true;
                    self.buf.drain(..len);
                    if !self.buf.is_empty() {
                        self.pack_started = true;
                        self.inspect_done = true;
                    }

                    return;
                }
                Some(t)
                    if !(t.starts_with("ACK ") && t.ends_with(" ready"))
                        && (t.starts_with("ACK ")
                            || t.starts_with("shallow ")
                            || t.starts_with("unshallow ")) =>
                {
                    self.buf.drain(..len);
                }
                _ => {
                    self.pack_started = true;
                    self.inspect_done = true;
                    return;
                }
            }
        }
    }
}

async fn serve_upload_pack_v1_loop<R, W>(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), WireBridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Phase 1: read wants / shallow / filter preamble up to `0000`.
    let mut wants_preamble = Vec::new();
    let mut seen_first_want = false;
    let mut multi_ack_detailed = false;
    let mut no_done = false;

    loop {
        match read_pkt_line(reader).await? {
            None => return Ok(()),
            Some(OwnedPktLine::Flush) => break,
            Some(OwnedPktLine::Data(payload)) => {
                if is_v1_deepen_line(&payload) {
                    return Err(WireBridgeError::ShallowV1Unsupported);
                }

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

                encode_pkt_data(&payload, &mut wants_preamble);
                if wants_preamble.len() > MAX_PKT_CONTROL_BYTES {
                    return Err(WireBridgeError::TooLarge);
                }
            }
            Some(OwnedPktLine::Delim | OwnedPktLine::ResponseEnd) => {
                return Err(WireBridgeError::Protocol(
                    "unexpected control pkt-line in v1 upload-pack wants".to_owned(),
                ));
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
            match read_pkt_line(reader).await? {
                None => {
                    if !saw_round_packet {
                        return Ok(());
                    }
                    break;
                }
                Some(OwnedPktLine::Flush) => break,
                Some(OwnedPktLine::Data(payload)) => {
                    saw_round_packet = true;
                    if payload == b"done\n" || payload == b"done" {
                        is_done = true;
                        break;
                    }

                    encode_pkt_data(&payload, &mut accumulated_haves);
                    if wants_preamble.len() + accumulated_haves.len() > MAX_PKT_CONTROL_BYTES {
                        return Err(WireBridgeError::TooLarge);
                    }
                }
                Some(OwnedPktLine::Delim | OwnedPktLine::ResponseEnd) => {
                    return Err(WireBridgeError::Protocol(
                        "unexpected control pkt-line in v1 upload-pack negotiation".to_owned(),
                    ));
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

        let resp = post_git_http(
            backend,
            actor,
            &post_path,
            UPLOAD_PACK_REQUEST_MIME,
            false,
            false,
            body,
        )
        .await?;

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

        if check_for_pack && inspector.pack_started {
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

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ReceiveHeader {
    bytes: Vec<u8>,
    needs_pack: bool,
    object_format: ObjectFormat,
}

async fn read_receive_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ReceiveHeader>, WireBridgeError> {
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
            None => {
                if command_count == 0 {
                    return Ok(None);
                }

                return Err(WireBridgeError::Protocol(
                    "EOF before receive-pack command flush".to_owned(),
                ));
            }
            Some(OwnedPktLine::Flush) => {
                header_bytes.extend_from_slice(FLUSH_PKT);
                break;
            }
            Some(OwnedPktLine::Data(payload)) => {
                if !payload.starts_with(b"shallow ") {
                    let (cmd_part, cap_part) = if command_count == 0 {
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

                encode_pkt_data(&payload, &mut header_bytes);
                if header_bytes.len() > MAX_PKT_CONTROL_BYTES {
                    return Err(WireBridgeError::TooLarge);
                }
            }
            Some(OwnedPktLine::Delim | OwnedPktLine::ResponseEnd) => {
                return Err(WireBridgeError::Protocol(
                    "unexpected control pkt-line in receive-pack commands".to_owned(),
                ));
            }
        }
    }

    if command_count == 0 {
        // Client had nothing to push (bare `0000`).
        return Ok(None);
    }

    if has_push_options {
        read_data_pkts_until_flush(
            reader,
            &mut header_bytes,
            MAX_PKT_CONTROL_BYTES,
            RECEIVE_BODY_DEADLINE,
            "receive-pack push-options",
        )
        .await?;
    }

    Ok(Some(ReceiveHeader {
        bytes: header_bytes,
        needs_pack,
        object_format,
    }))
}

async fn post_streaming_receive_pack<R: AsyncRead + Unpin>(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    post_path: &str,
    header: ReceiveHeader,
    pack_limits: PackLimits,
    reader: &mut R,
) -> Result<BackendHttpResponse, WireBridgeError> {
    // Stream commands + packfile directly to upstream HTTP POST while
    // framing the packfile incrementally so we finish the HTTP body on the
    // exact pack trailer without waiting for SSH EOF.
    let (tx, rx) = mpsc::channel::<Result<Bytes, PortError>>(16);
    let body_stream: ByteStream = Box::pin(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }));

    let req = BackendHttpRequest::post(post_path, BackendHttpBody::Stream(body_stream))
        .with_static_header(header::CONTENT_TYPE, RECEIVE_PACK_REQUEST_MIME);

    let backend_cloned = Arc::clone(backend);
    let actor_owned = actor.cloned();
    let mut http_task = AbortOnDrop(tokio::spawn(async move {
        backend_cloned
            .git_http_request(actor_owned.as_ref(), req)
            .await
    }));

    let pump_result: Result<(), WireBridgeError> =
        tokio::time::timeout(RECEIVE_BODY_DEADLINE, async {
            if tx.send(Ok(Bytes::from(header.bytes))).await.is_err() {
                return Ok(());
            }

            let mut framer = PackStreamFramer::new(header.object_format, pack_limits);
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
    pump_result?;

    (&mut http_task.0)
        .await
        .map_err(|err| WireBridgeError::Protocol(format!("receive-pack task panicked: {err}")))?
        .map_err(Into::into)
}

/// Bridges `git-receive-pack` over SSH to streaming `POST
/// /{repo}/git-receive-pack`.
pub async fn serve_receive_pack<R, W>(
    backend: &Arc<dyn SshBackendOps>,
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
    let raw_advert =
        fetch_service_advertisement(backend, actor, target, "git-receive-pack", false, true)
            .await?;
    writer.write_all(&raw_advert).await?;
    writer.flush().await?;

    let Some(header) = read_receive_header(reader).await? else {
        return Ok(());
    };

    let post_path = target.http_path("git-receive-pack");
    let resp = if header.needs_pack {
        let r =
            post_streaming_receive_pack(backend, actor, &post_path, header, pack_limits, reader)
                .await?;
        if !r.status.is_success() {
            return Err(map_http_status_error(r.status, true));
        }
        r
    } else {
        post_git_http(
            backend,
            actor,
            &post_path,
            RECEIVE_PACK_REQUEST_MIME,
            false,
            true,
            header.bytes,
        )
        .await?
    };

    stream_response_to_writer(resp, writer).await
}

/// Bridges `git-upload-archive` over SSH to `POST /{repo}/git-upload-archive`.
pub async fn serve_upload_archive<R, W>(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), WireBridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut req_bytes = Vec::new();
    read_data_pkts_until_flush(
        reader,
        &mut req_bytes,
        MAX_ARCHIVE_REQUEST_BYTES,
        ARCHIVE_REQUEST_DEADLINE,
        "upload-archive request",
    )
    .await?;

    let resp = post_git_http(
        backend,
        actor,
        &target.http_path("git-upload-archive"),
        UPLOAD_ARCHIVE_REQUEST_MIME,
        false,
        false,
        req_bytes,
    )
    .await?;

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
    use std::collections::BTreeMap;
    use std::io::Cursor;

    use prusik_git::{
        advertise_receive_pack, advertise_upload_pack_v1, advertise_upload_pack_v2, write_flush,
        write_str,
    };
    use prusik_ports::RefSnapshot;
    use prusik_testutil::git_fixtures::{build_receive_pack_body, compute_object_oid};
    use prusik_testutil::write_pack_from_objects;
    use prusik_types::{BranchName, ObjectKind, Oid, RefName};

    use super::*;
    use crate::backend::test_support::StubSshBackend;

    fn stub_wire_backend(
        refs: &RefSnapshot,
        post_body_limit: Option<usize>,
    ) -> Arc<dyn SshBackendOps> {
        let upload_advert = Bytes::from(advertise_upload_pack_v1(
            ObjectFormat::Sha1,
            refs,
            &BTreeMap::new(),
            None,
        ));
        let receive_advert = Bytes::from(advertise_receive_pack(ObjectFormat::Sha1, refs, None));

        Arc::new(StubSshBackend {
            repo_access: None,
            on_git_http: Box::new(move |_actor, req| {
                let (ua, ra) = (upload_advert.clone(), receive_advert.clone());

                Box::pin(async move {
                    if req.path_and_query.contains("service=git-upload-pack") {
                        return Ok(BackendHttpResponse {
                            status: StatusCode::OK,
                            headers: http::HeaderMap::new(),
                            body: BackendHttpBody::Bytes(ua),
                        });
                    }

                    if req.path_and_query.contains("service=git-receive-pack") {
                        return Ok(BackendHttpResponse {
                            status: StatusCode::OK,
                            headers: http::HeaderMap::new(),
                            body: BackendHttpBody::Bytes(ra),
                        });
                    }

                    let _ = req
                        .body
                        .into_bytes(post_body_limit.unwrap_or(1024 * 1024))
                        .await?;

                    Ok(BackendHttpResponse {
                        status: StatusCode::OK,
                        headers: http::HeaderMap::new(),
                        body: BackendHttpBody::Bytes(Bytes::from_static(b"000eunpack ok\n0000")),
                    })
                })
            }),
        })
    }

    fn test_target() -> RepoPathTarget {
        RepoPathTarget {
            seg1: "did:plc:limitstest01".to_owned(),
            seg2: None,
        }
    }

    #[test]
    fn strip_http_service_preamble_and_v1_response_inspector() {
        let v2 = advertise_upload_pack_v2(ObjectFormat::Sha256, None);
        assert!(
            strip_http_service_preamble(&v2, "git-upload-pack")
                .unwrap()
                .starts_with(b"000eversion 2\n")
        );
        assert!(strip_http_service_preamble(&v2, "git-receive-pack").is_err());

        let refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let rp = advertise_receive_pack(ObjectFormat::Sha1, &refs, None);
        let rp_s = strip_http_service_preamble(&rp, "git-receive-pack").unwrap();
        assert!(rp_s.contains(&b'\0') && !rp_s.starts_with(b"001f# service="));

        // Split-chunk negotiation stays false until post-NAK bytes arrive.
        let negotiation = b"0035shallow 2222222222222222222222222222222222222222\n00000038ACK 1111111111111111111111111111111111111111 common\n0008NAK\n";
        let mut acks_only = V1ResponseInspector::default();
        for chunk in negotiation.chunks(2) {
            acks_only.feed(chunk);
        }

        assert!(!acks_only.pack_started);
        acks_only.feed(b"PACK");
        assert!(acks_only.pack_started);

        let mut ready = V1ResponseInspector::default();
        for chunk in b"0037ACK 1111111111111111111111111111111111111111 ready\n0008NAK\n".chunks(1)
        {
            ready.feed(chunk);
        }

        assert!(ready.pack_started);
    }

    #[tokio::test]
    async fn serve_receive_pack_enforces_pack_limits_and_maps_backend_body_too_large() {
        let refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let backend = stub_wire_backend(&refs, None);
        let target = test_target();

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
        assert!(matches!(
            serve_receive_pack(
                &backend,
                None,
                &target,
                tight,
                &mut Cursor::new(wire.clone()),
                &mut Vec::new()
            )
            .await,
            Err(WireBridgeError::TooLarge)
        ));

        let tiny = stub_wire_backend(&refs, Some(16));
        let err_tiny = serve_receive_pack(
            &tiny,
            None,
            &target,
            PackLimits::native_default(),
            &mut Cursor::new(wire.clone()),
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err_tiny, WireBridgeError::TooLarge));
        assert_eq!(err_tiny.client_message(), "knot: push exceeds size limit");

        serve_receive_pack(
            &backend,
            None,
            &target,
            PackLimits::native_default(),
            &mut Cursor::new(wire),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn control_frames_0001_and_0002_rejected_and_v1_shallow_fails_fast() {
        let oid = Oid::from_hex(&"a".repeat(40)).unwrap();
        let refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::from([(RefName::new("refs/heads/main").unwrap(), oid)]),
        };
        let backend = stub_wire_backend(&refs, None);
        let target = test_target();

        for ctrl in [DELIM_PKT, RESPONSE_END_PKT] {
            assert!(matches!(
                serve_upload_pack(
                    &backend,
                    None,
                    &target,
                    false,
                    &mut &ctrl[..],
                    &mut Vec::new()
                )
                .await,
                Err(WireBridgeError::Protocol(_))
            ));

            let mut phase2 = Vec::new();
            write_str(&mut phase2, &format!("want {oid}\n")).unwrap();
            write_flush(&mut phase2);
            phase2.extend_from_slice(ctrl);
            assert!(matches!(
                serve_upload_pack(
                    &backend,
                    None,
                    &target,
                    false,
                    &mut phase2.as_slice(),
                    &mut Vec::new()
                )
                .await,
                Err(WireBridgeError::Protocol(_))
            ));

            assert!(matches!(
                serve_receive_pack(
                    &backend,
                    None,
                    &target,
                    PackLimits::native_default(),
                    &mut &ctrl[..],
                    &mut Vec::new()
                )
                .await,
                Err(WireBridgeError::Protocol(_))
            ));
            assert!(matches!(
                serve_upload_archive(&backend, None, &target, &mut &ctrl[..], &mut Vec::new())
                    .await,
                Err(WireBridgeError::Protocol(_))
            ));
        }

        // Stateful v1 client sending `deepen 1` fails fast without deadlocking,
        // and shallow caps are stripped.
        let (mut client_w, mut server_r) = tokio::io::duplex(4096);
        let mut req = Vec::new();
        write_str(&mut req, &format!("want {oid} multi_ack_detailed\n")).unwrap();
        write_str(&mut req, "deepen 1\n").unwrap();
        write_flush(&mut req);
        client_w.write_all(&req).await.unwrap();

        let mut server_w = Vec::new();
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            serve_upload_pack(&backend, None, &target, false, &mut server_r, &mut server_w),
        )
        .await
        .expect("v1 deepen must not deadlock")
        .unwrap_err();
        assert!(matches!(err, WireBridgeError::ShallowV1Unsupported));

        let PktLine::Data(first_line) = parse_pkt_lines(&server_w, Some(1))
            .next()
            .unwrap()
            .unwrap()
            .0
        else {
            panic!("expected ref advert");
        };

        let (_, caps) = std::str::from_utf8(first_line)
            .unwrap()
            .split_once('\0')
            .unwrap();

        let tokens: Vec<&str> = caps.split_whitespace().collect();
        assert!(
            tokens.contains(&"multi_ack_detailed")
                && tokens.contains(&"side-band-64k")
                && tokens.contains(&"filter")
        );
        assert!(
            !tokens
                .iter()
                .any(|t| matches!(*t, "shallow" | "deepen-since" | "deepen-not"))
        );
    }
}
