//! Framework-agnostic HTTP request/response envelopes, global header policy,
//! and shared conditional GET / Range response builder.

use std::ops::Range;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use prusik_git::{FLUSH_PKT, MAX_SIDEBAND_DATA, SidebandChannel, push_hex_len};
use prusik_ports::{ArchiveComputeRequest, ByteStream};
use prusik_protocol::http_preconditions::{
    RangeError, etag_matches, if_range_allows, parse_single_byte_range,
};
use prusik_protocol::lfs::{BATCH_MEDIA_TYPE, LfsError, LfsErrorBody};
use prusik_types::{ObjectFormat, RepoDid, WireError};
use serde::{Deserialize, Serialize};

use crate::access::links::VerifiedLink;

pub type CoreResult<T> = Result<T, WireError>;

pub const CORS_ALLOW_METHODS: &str = "GET, POST, OPTIONS";
pub const CORS_ALLOW_HEADERS: &str = "Authorization, Content-Type";
pub const CORS_MAX_AGE: &str = "86400";
pub const GIT_WWW_AUTHENTICATE: &str = "Basic realm=\"knot\"";

/// Framework-agnostic inbound HTTP request passed into
/// [`crate::KnotService::handle_http`].
#[derive(Debug, Clone)]
pub struct CoreRequest {
    pub method: Method,
    /// Raw URL path starting with `/` (e.g. `/xrpc/org.tangled.git.getTree`).
    pub path: String,
    /// Optional raw query string without the leading `?`.
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl CoreRequest {
    /// Parses a full path-and-query URI string (e.g. `"/xrpc/foo?a=1&b=2"`).
    pub fn from_path_and_query(method: Method, path_and_query: &str, body: Bytes) -> Self {
        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
            None => (path_and_query.to_owned(), None),
        };
        Self {
            method,
            path,
            query,
            headers: HeaderMap::new(),
            body,
        }
    }

    pub fn has_authorization(&self) -> bool {
        self.headers.contains_key(header::AUTHORIZATION)
    }

    pub fn header_str(&self, name: &HeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Decodes all `key=value` pairs from the URL query string.
    pub fn query_pairs(&self) -> Vec<(String, String)> {
        let Some(raw) = self.query.as_deref() else {
            return Vec::new();
        };
        url::form_urlencoded::parse(raw.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    /// Returns `true` if the URL query string contains at least one parameter
    /// named `key`.
    pub fn has_query_param(&self, key: &str) -> bool {
        self.query
            .as_deref()
            .is_some_and(|raw| url::form_urlencoded::parse(raw.as_bytes()).any(|(k, _)| k == key))
    }

    /// Returns the first decoded query parameter matching `key`.
    pub fn query_param(&self, key: &str) -> Option<String> {
        let raw = self.query.as_deref()?;
        url::form_urlencoded::parse(raw.as_bytes())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    /// Decodes typed XRPC query parameters from this request's query string.
    pub fn parse_query<T: prusik_protocol::xrpc::DecodeQuery>(&self) -> CoreResult<T> {
        prusik_protocol::xrpc::decode_query_str(self.query.as_deref().unwrap_or(""))
    }
}

#[cfg(test)]
impl CoreRequest {
    pub(crate) fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    pub(crate) fn get(path: impl Into<String>) -> Self {
        Self::new(Method::GET, path)
    }

    pub(crate) fn head(path: impl Into<String>) -> Self {
        Self::new(Method::HEAD, path)
    }

    pub(crate) fn post(path: impl Into<String>, body: impl Into<Bytes>) -> Self {
        Self {
            body: body.into(),
            ..Self::new(Method::POST, path)
        }
    }

    pub(crate) fn put(path: impl Into<String>, body: impl Into<Bytes>) -> Self {
        Self {
            body: body.into(),
            ..Self::new(Method::PUT, path)
        }
    }

    pub(crate) fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    pub(crate) fn with_header(mut self, name: HeaderName, value: &str) -> Self {
        if let Ok(val) = HeaderValue::from_str(value) {
            self.headers.insert(name, val);
        }
        self
    }
}

/// Offloaded streaming compute specification returned via
/// [`CoreBody::ComputeStream`] so host runtimes can stream large-repo
/// `git-upload-pack` and archive responses directly from compute workers
/// without buffering inside WASM isolates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ComputeStreamSpec {
    UploadPack {
        repo_did: RepoDid,
        object_format: ObjectFormat,
        snapshot_key: String,
        request_body_b64: String,
    },
    Archive(ArchiveComputeRequest),
}

impl ComputeStreamSpec {
    pub fn snapshot_key(&self) -> &str {
        match self {
            Self::UploadPack { snapshot_key, .. } => snapshot_key,
            Self::Archive(req) => &req.snapshot_key,
        }
    }
}

/// Wire framing parameters used to stream a self-contained packfile directly
/// from object storage to a Git Smart HTTP client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum GitPackStreamFraming {
    V2Fetch { sideband_all: bool },
    V1 { sideband_64k: bool },
}

impl GitPackStreamFraming {
    /// Wire preamble emitted before sideband channel-1 packfile packets.
    pub const fn prefix_bytes(self) -> &'static [u8] {
        match self {
            Self::V2Fetch {
                sideband_all: false,
            } => b"000dpackfile\n",
            Self::V2Fetch { sideband_all: true } => b"000e\x01packfile\n",
            Self::V1 { .. } => b"0008NAK\n",
        }
    }

    /// Maximum raw packfile payload bytes carried per sideband pkt-line.
    pub const fn max_chunk_bytes(self) -> usize {
        match self {
            Self::V2Fetch { .. } | Self::V1 { sideband_64k: true } => MAX_SIDEBAND_DATA,
            Self::V1 {
                sideband_64k: false,
            } => 995,
        }
    }
}

/// Direct object-storage Git packfile stream specification returned via
/// [`CoreBody::GitPackStream`] when a full-clone `git-upload-pack` request can
/// stream a single clean packfile from object storage without waking compute or
/// staging a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitPackStreamSpec {
    pub key: String,
    pub framing: GitPackStreamFraming,
}

enum PackFrameState {
    Prefix { stream: ByteStream },
    Data { stream: ByteStream, pending: Bytes },
    Done,
}

fn encode_sideband_data_pkt(slice: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(slice.len() + 5);
    push_hex_len(&mut out, slice.len() + 5);
    out.push(SidebandChannel::Data.as_byte());
    out.extend_from_slice(slice);
    Bytes::from(out)
}

/// Wraps a raw packfile [`ByteStream`] in Git Smart HTTP sideband channel-1
/// (`0x01`) pkt-line framing: emits [`GitPackStreamFraming::prefix_bytes`],
/// slices every non-empty raw chunk into `<= max_chunk_bytes()` sideband
/// packets, and terminates with a `0000` flush packet on clean EOF (propagating
/// stream errors without emitting a trailing flush).
pub fn frame_git_pack_stream(raw_stream: ByteStream, framing: GitPackStreamFraming) -> ByteStream {
    let max_chunk = framing.max_chunk_bytes();
    let framed = futures::stream::unfold(
        PackFrameState::Prefix { stream: raw_stream },
        move |state| async move {
            match state {
                PackFrameState::Prefix { stream } => Some((
                    Ok(Bytes::from_static(framing.prefix_bytes())),
                    PackFrameState::Data {
                        stream,
                        pending: Bytes::new(),
                    },
                )),
                PackFrameState::Data {
                    mut stream,
                    mut pending,
                } => {
                    while pending.is_empty() {
                        match stream.next().await {
                            Some(Ok(chunk)) => {
                                if !chunk.is_empty() {
                                    pending = chunk;
                                }
                            }
                            Some(Err(err)) => return Some((Err(err), PackFrameState::Done)),
                            None => {
                                return Some((
                                    Ok(Bytes::from_static(FLUSH_PKT)),
                                    PackFrameState::Done,
                                ));
                            }
                        }
                    }

                    let take = pending.len().min(max_chunk);
                    let slice = pending.split_to(take);
                    Some((
                        Ok(encode_sideband_data_pkt(&slice)),
                        PackFrameState::Data { stream, pending },
                    ))
                }
                PackFrameState::Done => None,
            }
        },
    );

    Box::pin(framed)
}

/// Framework-agnostic outbound HTTP response body.
///
/// Allows `prusik-core` to return eager in-memory bytes, a zero-copy
/// object-storage read descriptor (`ObjectRange`) that native Axum streams from
/// [`prusik_ports::ObjectStore`] and Cloudflare Workers stream directly from
/// R2, a deferred compute-worker stream descriptor (`ComputeStream`), or a
/// direct object-storage Git packfile sideband stream (`GitPackStream`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreBody {
    /// Eagerly buffered response bytes.
    Bytes(Bytes),
    /// Direct object-storage read (full object when `offset` and `length` are
    /// `None`, or a bounded byte range when specified).
    ObjectRange {
        key: String,
        offset: Option<u64>,
        length: Option<u64>,
    },
    /// Deferred compute-worker stream for heavy `git-upload-pack` and archive
    /// responses (boxed so `CoreBody` and `CoreResponse` stay compact on WASM
    /// stacks and inside `Result<_, CoreResponse>`).
    ComputeStream(Box<ComputeStreamSpec>),
    /// Direct object-storage Git packfile stream framed into Git Smart HTTP
    /// sideband pkt-lines (boxed for compact `CoreBody` size).
    GitPackStream(Box<GitPackStreamSpec>),
}

impl CoreBody {
    pub fn empty() -> Self {
        Self::Bytes(Bytes::new())
    }

    pub fn compute_stream(spec: ComputeStreamSpec) -> Self {
        Self::ComputeStream(Box::new(spec))
    }

    pub fn git_pack_stream(spec: GitPackStreamSpec) -> Self {
        Self::GitPackStream(Box::new(spec))
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes.as_ref()),
            Self::ObjectRange { .. } | Self::ComputeStream(_) | Self::GitPackStream(_) => None,
        }
    }

    pub fn into_bytes(self) -> Option<Bytes> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            Self::ObjectRange { .. } | Self::ComputeStream(_) | Self::GitPackStream(_) => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Bytes(bytes) => bytes.is_empty(),
            Self::ObjectRange { length, .. } => *length == Some(0),
            Self::ComputeStream(_) | Self::GitPackStream(_) => false,
        }
    }
}

impl Default for CoreBody {
    fn default() -> Self {
        Self::empty()
    }
}

impl From<Bytes> for CoreBody {
    fn from(bytes: Bytes) -> Self {
        Self::Bytes(bytes)
    }
}

impl From<Vec<u8>> for CoreBody {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(Bytes::from(bytes))
    }
}

impl From<&'static [u8]> for CoreBody {
    fn from(bytes: &'static [u8]) -> Self {
        Self::Bytes(Bytes::from_static(bytes))
    }
}

/// Framework-agnostic outbound HTTP response returned by
/// [`crate::KnotService::handle_http`].
#[derive(Debug, Clone)]
pub struct CoreResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: CoreBody,
}

impl CoreResponse {
    pub fn empty(status: StatusCode) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: CoreBody::empty(),
        }
    }

    pub fn bytes(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        Self {
            status,
            headers,
            body: CoreBody::Bytes(body.into()),
        }
    }

    pub fn object_range(
        status: StatusCode,
        content_type: &str,
        key: String,
        offset: Option<u64>,
        length: Option<u64>,
    ) -> Self {
        let mut headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(content_type) {
            headers.insert(header::CONTENT_TYPE, val);
        }
        Self {
            status,
            headers,
            body: CoreBody::ObjectRange {
                key,
                offset,
                length,
            },
        }
    }

    pub fn text(status: StatusCode, body: impl Into<String>) -> Self {
        Self::bytes(
            status,
            "text/plain; charset=utf-8",
            body.into().into_bytes(),
        )
    }

    pub fn json<T: Serialize>(status: StatusCode, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(bytes) => Self::bytes(status, "application/json", bytes),
            Err(err) => Self::wire_error(&WireError::internal(format!(
                "failed to serialize response JSON: {err}"
            ))),
        }
    }

    pub fn ok_json<T: Serialize>(value: &T) -> Self {
        Self::json(StatusCode::OK, value)
    }

    pub fn wire_error(err: &WireError) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(secs) = err.retry_after_secs() {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        Self {
            status: err.status(),
            headers,
            body: CoreBody::Bytes(Bytes::from(err.to_json_bytes())),
        }
    }

    pub(crate) fn lfs_error(err: &LfsError) -> Self {
        Self::bytes(err.status(), err.content_type(), err.to_json_bytes())
    }

    pub fn git_unauthorized(message: &str) -> Self {
        let mut resp = Self::text(StatusCode::UNAUTHORIZED, message.to_owned());
        resp.headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(GIT_WWW_AUTHENTICATE),
        );
        resp
    }

    pub fn lfs_unauthorized(message: &str) -> Self {
        let mut resp = Self::bytes(
            StatusCode::UNAUTHORIZED,
            BATCH_MEDIA_TYPE,
            LfsErrorBody::new(message).to_json_bytes(),
        );
        resp.headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(GIT_WWW_AUTHENTICATE),
        );
        resp
    }

    pub fn cors_preflight() -> Self {
        let mut resp = Self::empty(StatusCode::NO_CONTENT);
        resp.headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        resp.headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(CORS_ALLOW_METHODS),
        );
        resp.headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(CORS_ALLOW_HEADERS),
        );
        resp.headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static(CORS_MAX_AGE),
        );
        resp
    }

    pub fn with_header(mut self, name: HeaderName, value: &str) -> Self {
        if let Ok(val) = HeaderValue::from_str(value) {
            self.headers.insert(name, val);
        }
        self
    }

    pub fn with_static_header(mut self, name: HeaderName, value: &'static str) -> Self {
        self.headers.insert(name, HeaderValue::from_static(value));
        self
    }

    /// Applies security headers required on every response served via a
    /// `mintLink` token when `link` is `Some` (`Cache-Control: no-store`,
    /// `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and
    /// optional RFC 5987 `Content-Disposition: attachment` on 2xx responses).
    pub(crate) fn with_verified_link(mut self, link: Option<&VerifiedLink>) -> Self {
        let Some(link) = link else {
            return self;
        };
        if self.status.is_success()
            && let Some(filename) = link.download.as_deref()
        {
            let disposition = format_attachment_content_disposition(filename);
            self = self.with_header(header::CONTENT_DISPOSITION, &disposition);
        }
        apply_link_token_security_headers(self)
    }

    pub fn header_str(&self, name: &HeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

const fn is_safe_ascii_filename_byte(b: u8) -> bool {
    matches!(b, 0x20..=0x7E) && b != b'"' && b != b'\\'
}

const fn is_rfc5987_attr_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Formats an RFC 6266 / RFC 5987 `Content-Disposition: attachment` header
/// value guaranteed to be pure printable ASCII (`HeaderValue`-safe) for every
/// UTF-8 filename.
pub fn format_attachment_content_disposition(filename: &str) -> String {
    if !filename.is_empty() && filename.bytes().all(is_safe_ascii_filename_byte) {
        return format!("attachment; filename=\"{filename}\"");
    }

    let mut fallback = String::with_capacity(filename.len());
    for ch in filename.chars() {
        if ch.is_ascii() && is_safe_ascii_filename_byte(ch as u8) {
            fallback.push(ch);
        } else {
            fallback.push('_');
        }
    }
    if fallback.is_empty() || fallback.bytes().all(|b| b == b'_') {
        fallback = "download".to_owned();
    }

    let mut encoded = String::with_capacity(filename.len().saturating_mul(3));
    for b in filename.bytes() {
        if is_rfc5987_attr_char(b) {
            encoded.push(b as char);
        } else {
            encoded.push('%');
            encoded.push(UPPER_HEX[(b >> 4) as usize] as char);
            encoded.push(UPPER_HEX[(b & 0x0F) as usize] as char);
        }
    }

    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

/// Applies the three security headers required on every response to a request
/// carrying a `?token=` read-link query parameter (`Cache-Control: no-store`,
/// `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`).
pub fn apply_link_token_security_headers(resp: CoreResponse) -> CoreResponse {
    resp.with_static_header(header::CACHE_CONTROL, "no-store")
        .with_static_header(header::REFERRER_POLICY, "no-referrer")
        .with_static_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
}

fn is_strong_etag(tag: &str) -> bool {
    tag.len() >= 2
        && tag.starts_with('"')
        && tag.ends_with('"')
        && !tag[1..tag.len() - 1].contains('"')
}

fn split_entity_tags(value: &str) -> Vec<&str> {
    let mut tags = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (idx, b) in value.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                let part = value[start..idx].trim();
                if !part.is_empty() {
                    tags.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = value[start..].trim();
    if !tail.is_empty() {
        tags.push(tail);
    }
    tags
}

/// Evaluates RFC 9110 §13.1.1 strong `If-Match` preconditions against
/// `current_etag`.
///
/// Returns `false` when no `If-Match` header is present, when `*` is listed,
/// or when `current_etag` is strong and byte-equal to any strong entity-tag in
/// `If-Match`. Otherwise returns `true` (`412 Precondition Failed`).
pub fn if_match_fails(headers: &HeaderMap, current_etag: &str) -> bool {
    let mut values = headers.get_all(header::IF_MATCH).iter().peekable();
    if values.peek().is_none() {
        return false;
    }
    let current_is_strong = is_strong_etag(current_etag);
    for val in values {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for candidate in split_entity_tags(raw) {
            if candidate == "*" {
                return false;
            }
            if current_is_strong && is_strong_etag(candidate) && candidate == current_etag {
                return false;
            }
        }
    }
    true
}

/// Parameters controlling conditional GET (`304`) and single byte-range
/// (`206` / `416`) responses shared between `getArchive` and Git LFS GET/HEAD.
#[derive(Clone, Copy)]
pub struct ConditionalRangeSpec<'a> {
    pub content_type: &'static str,
    pub etag: &'a str,
    pub cache_control: &'static str,
    pub total_size: u64,
    pub last_modified_secs: Option<i64>,
    pub emit_last_modified: bool,
    pub content_disposition: Option<&'a str>,
    pub link: Option<&'a str>,
    pub is_head: bool,
}

/// Builds a `412 Precondition Failed`, `304 Not Modified`, `206 Partial
/// Content`, `416 Range Not Satisfiable`, or `200 OK` response from `req`
/// headers and `spec`.
pub fn conditional_range_response(
    req: &CoreRequest,
    spec: ConditionalRangeSpec<'_>,
    make_body: impl FnOnce(Option<Range<u64>>) -> CoreBody,
) -> CoreResponse {
    if if_match_fails(&req.headers, spec.etag) {
        let mut resp = CoreResponse::empty(StatusCode::PRECONDITION_FAILED)
            .with_header(header::ETAG, spec.etag)
            .with_static_header(header::CACHE_CONTROL, spec.cache_control);
        if let Some(link) = spec.link {
            resp = resp.with_header(header::LINK, link);
        }
        return resp;
    }

    if etag_matches(&req.headers, spec.etag) {
        let mut resp = CoreResponse::empty(StatusCode::NOT_MODIFIED)
            .with_header(header::ETAG, spec.etag)
            .with_static_header(header::CACHE_CONTROL, spec.cache_control);
        if let Some(link) = spec.link {
            resp = resp.with_header(header::LINK, link);
        }
        return resp;
    }

    let last_modified = if spec.emit_last_modified {
        spec.last_modified_secs.map(|secs| {
            httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64))
        })
    } else {
        None
    };

    let finish_entity =
        |status: StatusCode, content_len: u64, content_range: Option<String>, body: CoreBody| {
            let mut resp = CoreResponse {
                status,
                headers: HeaderMap::new(),
                body,
            }
            .with_static_header(header::CONTENT_TYPE, spec.content_type)
            .with_static_header(header::ACCEPT_RANGES, "bytes")
            .with_header(header::ETAG, spec.etag)
            .with_static_header(header::CACHE_CONTROL, spec.cache_control);
            resp.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(content_len));
            if let Some(cr) = content_range {
                resp = resp.with_header(header::CONTENT_RANGE, &cr);
            }
            if let Some(disp) = spec.content_disposition {
                resp = resp.with_header(header::CONTENT_DISPOSITION, disp);
            }
            if let Some(link) = spec.link {
                resp = resp.with_header(header::LINK, link);
            }
            if let Some(ref lm) = last_modified {
                resp = resp.with_header(header::LAST_MODIFIED, lm);
            }
            resp
        };

    if let Some(range_val) = req.header_str(&header::RANGE)
        && if_range_allows(&req.headers, spec.etag, spec.last_modified_secs)
    {
        match parse_single_byte_range(range_val, spec.total_size) {
            Ok(Some(range)) => {
                let len = range.end - range.start;
                let content_range = format!(
                    "bytes {}-{}/{}",
                    range.start,
                    range.end - 1,
                    spec.total_size
                );
                let body = if spec.is_head {
                    CoreBody::empty()
                } else {
                    make_body(Some(range))
                };
                return finish_entity(StatusCode::PARTIAL_CONTENT, len, Some(content_range), body);
            }
            Ok(None) => {}
            Err(RangeError::Unsatisfiable { total_size }) => {
                return CoreResponse::empty(StatusCode::RANGE_NOT_SATISFIABLE)
                    .with_header(header::CONTENT_RANGE, &format!("bytes */{total_size}"))
                    .with_static_header(header::ACCEPT_RANGES, "bytes")
                    .with_header(header::ETAG, spec.etag)
                    .with_static_header(header::CACHE_CONTROL, spec.cache_control);
            }
        }
    }

    let body = if spec.is_head {
        CoreBody::empty()
    } else {
        make_body(None)
    };
    finish_entity(StatusCode::OK, spec.total_size, None, body)
}

/// Applies global Tangled 1.0 HTTP headers to every response:
/// - `Access-Control-Allow-Origin: *`
/// - `Cache-Control: no-store` whenever the incoming request carried
///   `Authorization`.
pub fn finalize_response(mut resp: CoreResponse, had_authorization: bool) -> CoreResponse {
    if !resp
        .headers
        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    {
        resp.headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    }
    if had_authorization {
        resp.headers
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// Inserts standard non-caching Git Smart HTTP headers (`Cache-Control`,
/// `Pragma`, `Expires`).
pub fn apply_git_no_cache_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::EXPIRES,
        HeaderValue::from_static("Fri, 01 Jan 1980 00:00:00 GMT"),
    );
}

/// Decodes a single percent-encoded URL path segment.
pub fn decode_path_segment(segment: &str) -> CoreResult<String> {
    percent_encoding::percent_decode_str(segment)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| WireError::invalid_request("invalid UTF-8 in URL path segment"))
}

/// Parses a JSON request body cleanly, returning `400 InvalidRequest` on
/// malformed JSON.
pub fn parse_json_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> CoreResult<T> {
    serde_json::from_slice(body)
        .map_err(|err| WireError::invalid_request(format!("invalid JSON body: {err}")))
}

/// Parses an optional JSON request body, returning `T::default()` when `body`
/// is empty or ASCII whitespace, or `400 InvalidRequest` on malformed JSON.
pub fn parse_optional_json_body<T: Default + serde::de::DeserializeOwned>(
    body: &[u8],
) -> CoreResult<T> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }

    parse_json_body(body)
}

/// Returns `true` if `url` uses `https://` or an explicit loopback `http://`
/// address (`localhost`, `127.0.0.0/8`, `::1`).
pub fn url_is_https_or_loopback(url: &url::Url) -> bool {
    if !url.has_host() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}
