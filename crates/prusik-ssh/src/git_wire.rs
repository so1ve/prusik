//! Git SSH <-> Smart HTTP wire bridge (`git-upload-pack` v0/v1 & v2,
//! `git-receive-pack` with streaming pack framing, and `git-upload-archive`).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use flate2::{Decompress, FlushDecompress, Status as FlateStatus};
use futures::StreamExt;
use http::{HeaderName, StatusCode, header};
use prusik_git::{
    DELIM_PKT, FLUSH_PKT, MAX_PKT_DATA, MAX_PKT_LEN, PktLine, RESPONSE_END_PKT, parse_pkt_lines,
};
use prusik_ports::{ByteStream, PortError};
use prusik_types::{AccountDid, PackLimits};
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

fn push_hex_len(out: &mut Vec<u8>, len: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(HEX[(len >> 12) & 0xf]);
    out.push(HEX[(len >> 8) & 0xf]);
    out.push(HEX[(len >> 4) & 0xf]);
    out.push(HEX[len & 0xf]);
}

fn parse_hex_len(prefix: &[u8; 4]) -> Result<usize, WireBridgeError> {
    let mut len = 0usize;
    for &b in prefix {
        let nibble = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => {
                return Err(WireBridgeError::Protocol(format!(
                    "invalid pkt-line length {:?}",
                    String::from_utf8_lossy(prefix)
                )));
            }
        };
        len = (len << 4) | nibble;
    }
    Ok(len)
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

    let len = parse_hex_len(&prefix)?;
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
        advert_req = advert_req.with_header(HeaderName::from_static("git-protocol"), "version=2");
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
                .with_header(
                    header::CONTENT_TYPE,
                    "application/x-git-upload-pack-request",
                )
                .with_header(HeaderName::from_static("git-protocol"), "version=2");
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
            let prefix: [u8; 4] = [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
            let Ok(len) = parse_hex_len(&prefix) else {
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
            .with_header(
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

/// Incremental, O(1)-RAM Git packfile stream boundary detector with strict
/// [`PackLimits`] enforcement.
///
/// Over SSH, `git send-pack` writes the packfile and immediately waits for
/// `report-status` without closing stdin. This framer tracks entry headers,
/// varint bounds, and zlib stream boundaries using a fixed 8 KiB scratch buffer
/// so the HTTP streaming upload terminates on the exact final checksum byte
/// without buffering the packfile in memory, deadlocking on SSH EOF, or
/// allowing zlib bombs / varint DoS to spin the runtime.
pub struct PackStreamFramer {
    hash_len: usize,
    limits: PackLimits,
    total_pack_bytes: u64,
    total_inflated_bytes: u64,
    state: PackFramerState,
    objects_remaining: u32,
}

enum PackFramerState {
    Header {
        buf: [u8; 12],
        filled: usize,
    },
    EntryHeader {
        first_byte: bool,
        obj_type: u8,
        declared_size: u64,
        shift: u32,
    },
    OfsDeltaOffset {
        first_byte: bool,
        back_offset: u64,
        declared_size: u64,
    },
    RefDeltaBase {
        remaining: usize,
        declared_size: u64,
    },
    Zlib {
        decomp: Box<Decompress>,
        declared_size: u64,
    },
    Trailer {
        remaining: usize,
    },
    Done,
}

/// Result of feeding a chunk into [`PackStreamFramer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackFeedStatus {
    /// Need more bytes from the input stream.
    NeedMore,
    /// Packfile ended cleanly at `consumed` bytes within the fed slice.
    Done { consumed: usize },
}

impl PackStreamFramer {
    pub fn new(hash_len: usize) -> Self {
        Self::with_limits(hash_len, PackLimits::native_default())
    }

    pub fn with_limits(hash_len: usize, limits: PackLimits) -> Self {
        Self {
            hash_len,
            limits,
            total_pack_bytes: 0,
            total_inflated_bytes: 0,
            state: PackFramerState::Header {
                buf: [0u8; 12],
                filled: 0,
            },
            objects_remaining: 0,
        }
    }

    fn account_pack_bytes(&mut self, delta: usize) -> Result<(), WireBridgeError> {
        self.total_pack_bytes = self.total_pack_bytes.saturating_add(delta as u64);
        self.limits
            .check_pack_bytes(self.total_pack_bytes)
            .map_err(|_| WireBridgeError::TooLarge)
    }

    pub fn feed(&mut self, input: &[u8]) -> Result<PackFeedStatus, WireBridgeError> {
        let mut pos = 0usize;
        let mut scratch = [0u8; 8192];

        loop {
            let prev_pos = pos;
            match &mut self.state {
                PackFramerState::Done => {
                    return Ok(PackFeedStatus::Done { consumed: pos });
                }
                PackFramerState::Header { buf, filled } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let take = (12 - *filled).min(input.len() - pos);
                    buf[*filled..*filled + take].copy_from_slice(&input[pos..pos + take]);
                    *filled += take;
                    pos += take;
                    let completed_header = (*filled == 12).then_some(*buf);
                    self.account_pack_bytes(pos - prev_pos)?;
                    if let Some(hdr) = completed_header {
                        if &hdr[0..4] != b"PACK" {
                            return Err(WireBridgeError::Protocol(
                                "invalid packfile magic".to_owned(),
                            ));
                        }
                        let version = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                        if version != 2 && version != 3 {
                            return Err(WireBridgeError::Protocol(format!(
                                "unsupported packfile version {version}"
                            )));
                        }
                        let count = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                        self.limits
                            .check_objects(count as usize)
                            .map_err(|_| WireBridgeError::TooLarge)?;
                        self.objects_remaining = count;
                        self.state = if count == 0 {
                            PackFramerState::Trailer {
                                remaining: self.hash_len,
                            }
                        } else {
                            PackFramerState::EntryHeader {
                                first_byte: true,
                                obj_type: 0,
                                declared_size: 0,
                                shift: 0,
                            }
                        };
                    }
                }
                PackFramerState::EntryHeader {
                    first_byte,
                    obj_type,
                    declared_size,
                    shift,
                } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let byte = input[pos];
                    pos += 1;
                    if *first_byte {
                        let kind = (byte >> 4) & 0x07;
                        if matches!(kind, 0 | 5) {
                            return Err(WireBridgeError::Protocol(format!(
                                "invalid pack entry type {kind}"
                            )));
                        }
                        *obj_type = kind;
                        *declared_size = u64::from(byte & 0x0f);
                        *shift = 4;
                        *first_byte = false;
                    } else {
                        let bits = u64::from(byte & 0x7f);
                        if *shift >= 64 || (*shift > 57 && (bits >> (64 - *shift)) != 0) {
                            return Err(WireBridgeError::Protocol(
                                "pack entry size varint overflow".to_owned(),
                            ));
                        }
                        *declared_size |= bits << *shift;
                        *shift += 7;
                    }
                    let finished = byte & 0x80 == 0;
                    let kind = *obj_type;
                    let size = *declared_size;
                    self.account_pack_bytes(pos - prev_pos)?;
                    if finished {
                        self.limits
                            .check_object_bytes(size)
                            .map_err(|_| WireBridgeError::TooLarge)?;
                        self.limits
                            .check_total_inflated_bytes(
                                self.total_inflated_bytes.saturating_add(size),
                            )
                            .map_err(|_| WireBridgeError::TooLarge)?;
                        self.state = match kind {
                            6 => PackFramerState::OfsDeltaOffset {
                                first_byte: true,
                                back_offset: 0,
                                declared_size: size,
                            },
                            7 => PackFramerState::RefDeltaBase {
                                remaining: self.hash_len,
                                declared_size: size,
                            },
                            _ => PackFramerState::Zlib {
                                decomp: Box::new(Decompress::new(true)),
                                declared_size: size,
                            },
                        };
                    }
                }
                PackFramerState::OfsDeltaOffset {
                    first_byte,
                    back_offset,
                    declared_size,
                } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let byte = input[pos];
                    pos += 1;
                    if *first_byte {
                        *back_offset = u64::from(byte & 0x7f);
                        *first_byte = false;
                    } else {
                        *back_offset = back_offset
                            .checked_add(1)
                            .and_then(|v| v.checked_mul(128))
                            .ok_or_else(|| {
                                WireBridgeError::Protocol(
                                    "pack OFS_DELTA offset varint overflow".to_owned(),
                                )
                            })?
                            | u64::from(byte & 0x7f);
                    }
                    let finished = byte & 0x80 == 0;
                    let offset = *back_offset;
                    let size = *declared_size;
                    self.account_pack_bytes(pos - prev_pos)?;
                    if finished {
                        if offset == 0 {
                            return Err(WireBridgeError::Protocol(
                                "pack OFS_DELTA back offset must be positive".to_owned(),
                            ));
                        }
                        self.state = PackFramerState::Zlib {
                            decomp: Box::new(Decompress::new(true)),
                            declared_size: size,
                        };
                    }
                }
                PackFramerState::RefDeltaBase {
                    remaining,
                    declared_size,
                } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let take = (*remaining).min(input.len() - pos);
                    *remaining -= take;
                    pos += take;
                    let done_base = *remaining == 0;
                    let size = *declared_size;
                    self.account_pack_bytes(pos - prev_pos)?;
                    if done_base {
                        self.state = PackFramerState::Zlib {
                            decomp: Box::new(Decompress::new(true)),
                            declared_size: size,
                        };
                    }
                }
                PackFramerState::Zlib {
                    decomp,
                    declared_size,
                } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let before_in = decomp.total_in();
                    let before_out = decomp.total_out();
                    let status = decomp
                        .decompress(&input[pos..], &mut scratch, FlushDecompress::None)
                        .map_err(|err| {
                            WireBridgeError::Protocol(format!("pack zlib stream error: {err}"))
                        })?;
                    let consumed_in = (decomp.total_in() - before_in) as usize;
                    let produced_out = decomp.total_out() - before_out;
                    let total_entry_out = decomp.total_out();
                    let expected_size = *declared_size;
                    pos += consumed_in;

                    self.account_pack_bytes(pos - prev_pos)?;
                    self.total_inflated_bytes =
                        self.total_inflated_bytes.saturating_add(produced_out);

                    if total_entry_out > expected_size {
                        return Err(WireBridgeError::Protocol(format!(
                            "pack entry inflated bytes {total_entry_out} exceed declared size {expected_size}"
                        )));
                    }
                    self.limits
                        .check_total_inflated_bytes(self.total_inflated_bytes)
                        .map_err(|_| WireBridgeError::TooLarge)?;

                    match status {
                        FlateStatus::StreamEnd => {
                            if total_entry_out != expected_size {
                                return Err(WireBridgeError::Protocol(format!(
                                    "pack entry inflated size {total_entry_out} does not match declared size {expected_size}"
                                )));
                            }
                            self.objects_remaining -= 1;
                            self.state = if self.objects_remaining == 0 {
                                PackFramerState::Trailer {
                                    remaining: self.hash_len,
                                }
                            } else {
                                PackFramerState::EntryHeader {
                                    first_byte: true,
                                    obj_type: 0,
                                    declared_size: 0,
                                    shift: 0,
                                }
                            };
                        }
                        FlateStatus::Ok => {}
                        FlateStatus::BufError => {
                            if consumed_in == 0 && produced_out == 0 {
                                return Ok(PackFeedStatus::NeedMore);
                            }
                        }
                    }
                }
                PackFramerState::Trailer { remaining } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let take = (*remaining).min(input.len() - pos);
                    *remaining -= take;
                    pos += take;
                    let done_trailer = *remaining == 0;
                    self.account_pack_bytes(pos - prev_pos)?;
                    if done_trailer {
                        self.state = PackFramerState::Done;
                        return Ok(PackFeedStatus::Done { consumed: pos });
                    }
                }
            }
        }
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
    let mut hash_len = 20usize;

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
                                hash_len = 32;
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
        .with_header(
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
            .with_header(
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
                let mut framer = PackStreamFramer::new(hash_len);
                let mut buf = vec![0u8; READ_CHUNK_BYTES];
                loop {
                    let n = reader.read(&mut buf).await?;
                    if n == 0 {
                        return Err(WireBridgeError::Protocol(
                            "EOF before receive-pack packfile completed".to_owned(),
                        ));
                    }
                    match framer.feed(&buf[..n])? {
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
    .with_header(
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
    use prusik_git::{
        advertise_receive_pack, advertise_upload_pack_v2, empty_pack, write_pack_from_objects,
    };
    use prusik_ports::RefSnapshot;
    use prusik_types::{BranchName, ObjectFormat, ObjectKind};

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
    fn pack_stream_framer_handles_empty_sha1_sha256_and_byte_by_byte_packs() {
        for (format, hash_len) in [(ObjectFormat::Sha1, 20), (ObjectFormat::Sha256, 32)] {
            // Empty pack
            let empty = empty_pack(format);
            let mut framer = PackStreamFramer::new(hash_len);
            assert_eq!(
                framer.feed(&empty).unwrap(),
                PackFeedStatus::Done {
                    consumed: empty.len()
                }
            );

            // Multi-object pack with trailing extra bytes, fed 1 byte at a time
            let (pack, _) = write_pack_from_objects(
                format,
                &[
                    (ObjectKind::Blob, b"hello prusik ssh\n"),
                    (ObjectKind::Blob, b"second blob content with more bytes"),
                ],
            )
            .unwrap();
            let mut with_trailing = pack.to_vec();
            with_trailing.extend_from_slice(b"EXTRA_TRAILING");

            let mut framer = PackStreamFramer::new(hash_len);
            let mut total_consumed = 0usize;
            for byte in with_trailing.chunks(1) {
                match framer.feed(byte).unwrap() {
                    PackFeedStatus::NeedMore => total_consumed += 1,
                    PackFeedStatus::Done { consumed } => {
                        total_consumed += consumed;
                        break;
                    }
                }
            }
            assert_eq!(total_consumed, pack.len());
        }
    }

    #[test]
    fn pack_stream_framer_rejects_zlib_bomb_size_mismatch_varint_overflow_and_caps() {
        use std::io::Write as _;

        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use prusik_git::encode_entry_header;

        let make_pack_header = |count: u32| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"PACK");
            out.extend_from_slice(&2u32.to_be_bytes());
            out.extend_from_slice(&count.to_be_bytes());
            out
        };

        let zlib_bytes = |raw: &[u8]| -> Vec<u8> {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
            enc.write_all(raw).unwrap();
            enc.finish().unwrap()
        };

        // 1. Zlib bomb: header claims 64 bytes, compressed stream inflates to 1
        //    MiB.
        let mut bomb = make_pack_header(1);
        encode_entry_header(3, 64, &mut bomb);
        bomb.extend_from_slice(&zlib_bytes(&vec![0u8; 1024 * 1024]));
        let mut framer = PackStreamFramer::new(20);
        assert!(matches!(
            framer.feed(&bomb),
            Err(WireBridgeError::Protocol(_))
        ));

        // 2. Declared size exceeding `max_object_bytes` rejected immediately at
        //    header.
        let mut oversized_hdr = make_pack_header(1);
        encode_entry_header(3, 8192, &mut oversized_hdr);
        let tight = PackLimits {
            max_object_bytes: 4096,
            max_total_inflated_bytes: 8192,
            max_objects: 2,
            max_pack_bytes: 1024,
            max_delta_depth: 50,
        };
        let mut framer = PackStreamFramer::with_limits(20, tight);
        assert!(matches!(
            framer.feed(&oversized_hdr),
            Err(WireBridgeError::TooLarge)
        ));

        // 3. Under-inflated entry (declared 100 bytes, actual zlib stream 5
        //    bytes) rejected on StreamEnd.
        let mut under = make_pack_header(1);
        encode_entry_header(3, 100, &mut under);
        under.extend_from_slice(&zlib_bytes(b"hello"));
        let mut framer = PackStreamFramer::new(20);
        assert!(matches!(
            framer.feed(&under),
            Err(WireBridgeError::Protocol(_))
        ));

        // 4. EntryHeader size varint overflow (10 continuation bytes).
        let mut bad_size_varint = make_pack_header(1);
        bad_size_varint.push(0x80 | (3 << 4) | 0x0f);
        bad_size_varint.extend_from_slice(&[0xff; 10]);
        let mut framer = PackStreamFramer::new(20);
        assert!(matches!(
            framer.feed(&bad_size_varint),
            Err(WireBridgeError::Protocol(_))
        ));

        // 5. OFS_DELTA zero back-offset and varint overflow.
        let mut zero_ofs = make_pack_header(1);
        encode_entry_header(6, 4, &mut zero_ofs);
        zero_ofs.push(0x00);
        let mut framer = PackStreamFramer::new(20);
        assert!(matches!(
            framer.feed(&zero_ofs),
            Err(WireBridgeError::Protocol(_))
        ));

        let mut overflow_ofs = make_pack_header(1);
        encode_entry_header(6, 4, &mut overflow_ofs);
        overflow_ofs.extend_from_slice(&[0xff; 10]);
        let mut framer = PackStreamFramer::new(20);
        assert!(matches!(
            framer.feed(&overflow_ofs),
            Err(WireBridgeError::Protocol(_))
        ));

        let mut zero_cont_ofs = make_pack_header(1);
        encode_entry_header(6, 4, &mut zero_cont_ofs);
        zero_cont_ofs.extend_from_slice(&[0x80; 11]);
        let mut framer = PackStreamFramer::new(20);
        assert!(matches!(
            framer.feed(&zero_cont_ofs),
            Err(WireBridgeError::Protocol(_))
        ));

        // 6. Object count exceeding `max_objects` rejected at header.
        let too_many_objs = make_pack_header(3);
        let mut framer = PackStreamFramer::with_limits(20, tight);
        assert!(matches!(
            framer.feed(&too_many_objs),
            Err(WireBridgeError::TooLarge)
        ));

        // 7. Cumulative inflated bytes exceeding `max_total_inflated_bytes`.
        let (two_blob_pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, &[b'a'; 600]),
                (ObjectKind::Blob, &[b'b'; 600]),
            ],
        )
        .unwrap();
        let tight_inflated = PackLimits {
            max_object_bytes: 1000,
            max_total_inflated_bytes: 1000,
            max_objects: 10,
            max_pack_bytes: 100_000,
            max_delta_depth: 50,
        };
        let mut framer = PackStreamFramer::with_limits(20, tight_inflated);
        assert!(matches!(
            framer.feed(&two_blob_pack),
            Err(WireBridgeError::TooLarge)
        ));

        // 8. Total compressed pack bytes exceeding `max_pack_bytes`.
        let tight_pack = PackLimits {
            max_pack_bytes: 20,
            ..PackLimits::native_default()
        };
        let mut framer = PackStreamFramer::with_limits(20, tight_pack);
        assert!(matches!(
            framer.feed(&two_blob_pack),
            Err(WireBridgeError::TooLarge)
        ));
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
}
