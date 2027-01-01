//! Framework-agnostic HTTP request/response envelopes, global header policy,
//! and shared conditional GET / Range response builder.

use std::ops::Range;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use prusik_git::{FLUSH_PKT, MAX_SIDEBAND_DATA};
use prusik_ports::{ArchiveComputeRequest, ByteStream, ObjectStore};
use prusik_protocol::format_attachment_content_disposition;
use prusik_protocol::http_preconditions::{
    RangeError, etag_matches, if_match_fails, if_range_allows, parse_single_byte_range,
};
use prusik_protocol::lfs::{BATCH_MEDIA_TYPE, LfsError, LfsErrorBody};
use prusik_protocol::xrpc::parse_query_str;
use prusik_types::{ObjectFormat, RepoDid, WireError};
use serde::Serialize;

use crate::access::links::VerifiedLink;
use crate::transport::transfer::frame_git_pack_stream;

pub type CoreResult<T> = Result<T, WireError>;

pub const CORS_ALLOW_METHODS: &str = "GET, POST, OPTIONS";
pub const CORS_ALLOW_HEADERS: &str = "Authorization, Content-Type";
pub const CORS_MAX_AGE: &str = "86400";
pub const GIT_WWW_AUTHENTICATE: &str = "Basic realm=\"knot\"";
pub const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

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
        self.query
            .as_deref()
            .map(parse_query_str)
            .unwrap_or_default()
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
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    pub fn get(path: impl Into<String>) -> Self {
        Self::new(Method::GET, path)
    }

    pub fn post(path: impl Into<String>, body: impl Into<Bytes>) -> Self {
        Self {
            body: body.into(),
            ..Self::new(Method::POST, path)
        }
    }

    pub fn put(path: impl Into<String>, body: impl Into<Bytes>) -> Self {
        Self {
            body: body.into(),
            ..Self::new(Method::PUT, path)
        }
    }

    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    pub fn with_header(mut self, name: HeaderName, value: &str) -> Self {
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComputeStreamSpec {
    UploadPack {
        repo_did: RepoDid,
        object_format: ObjectFormat,
        snapshot_key: String,
        request_body: Bytes,
    },
    Archive(ArchiveComputeRequest),
}

/// Wire framing parameters used to stream a self-contained packfile directly
/// from object storage to a Git Smart HTTP client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

    /// Wire trailer emitted after the final sideband data packet on clean EOF.
    pub const fn trailer_bytes(self) -> &'static [u8] {
        FLUSH_PKT
    }
}

/// Direct object-storage Git packfile stream specification returned via
/// [`CoreBody::GitPackStream`] when a full-clone `git-upload-pack` request can
/// stream a single clean packfile from object storage without waking compute or
/// staging a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitPackStreamSpec {
    pub key: String,
    pub framing: GitPackStreamFraming,
}

impl GitPackStreamSpec {
    pub fn prefix_bytes(&self) -> &'static [u8] {
        self.framing.prefix_bytes()
    }

    pub fn max_chunk_bytes(&self) -> usize {
        self.framing.max_chunk_bytes()
    }

    pub fn trailer_bytes(&self) -> &'static [u8] {
        self.framing.trailer_bytes()
    }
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

    pub fn object_range(key: String, range: Option<Range<u64>>) -> Self {
        match range {
            Some(r) => Self::ObjectRange {
                key,
                offset: Some(r.start),
                length: Some(r.end - r.start),
            },
            None => Self::ObjectRange {
                key,
                offset: None,
                length: None,
            },
        }
    }

    pub fn compute_stream(spec: ComputeStreamSpec) -> Self {
        Self::ComputeStream(Box::new(spec))
    }

    pub fn git_pack_stream(spec: GitPackStreamSpec) -> Self {
        Self::GitPackStream(Box::new(spec))
    }

    pub fn into_bytes(self) -> Option<Bytes> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            Self::ObjectRange { .. } | Self::ComputeStream(_) | Self::GitPackStream(_) => None,
        }
    }
}

#[cfg(test)]
impl CoreBody {
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes.as_ref()),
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

/// Resolved HTTP response body produced by [`resolve_core_body`].
pub enum ResolvedCoreBody {
    Bytes(Bytes),
    Stream(ByteStream),
}

/// Materializes a [`CoreBody`] into eager bytes or a [`ByteStream`] backed by
/// `objects`, framing `GitPackStream` via [`frame_git_pack_stream`].
pub async fn resolve_core_body(
    body: CoreBody,
    objects: &dyn ObjectStore,
    compute_stream_error: &str,
) -> CoreResult<ResolvedCoreBody> {
    match body {
        CoreBody::Bytes(bytes) => Ok(ResolvedCoreBody::Bytes(bytes)),
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => {
            let start = offset.unwrap_or(0);
            let end = match length {
                Some(len) => Some(
                    start
                        .checked_add(len)
                        .ok_or_else(|| WireError::invalid_request("byte range overflow"))?,
                ),
                None => None,
            };

            let stream = objects
                .get_range_stream(&key, start, end)
                .await?
                .ok_or_else(|| WireError::not_found(format!("object {key} not found")))?;

            Ok(ResolvedCoreBody::Stream(stream))
        }
        CoreBody::GitPackStream(spec) => {
            let stream = objects
                .get_range_stream(&spec.key, 0, None)
                .await?
                .ok_or_else(|| WireError::not_found(format!("object {} not found", spec.key)))?;

            Ok(ResolvedCoreBody::Stream(frame_git_pack_stream(
                stream,
                spec.framing,
            )))
        }
        CoreBody::ComputeStream(_) => Err(WireError::internal(compute_stream_error)),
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
        let mut resp = Self::bytes(err.status(), "application/json", err.to_json_bytes());
        if let Some(secs) = err.retry_after_secs() {
            resp.headers
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }

        resp
    }

    pub(crate) fn lfs_error(err: &LfsError) -> Self {
        Self::bytes(err.status(), err.content_type(), err.to_json_bytes())
    }

    pub fn git_unauthorized(message: &str) -> Self {
        Self::text(StatusCode::UNAUTHORIZED, message.to_owned())
            .with_static_header(header::WWW_AUTHENTICATE, GIT_WWW_AUTHENTICATE)
    }

    pub fn lfs_unauthorized(message: &str) -> Self {
        Self::bytes(
            StatusCode::UNAUTHORIZED,
            BATCH_MEDIA_TYPE,
            LfsErrorBody::new(message).to_json_bytes(),
        )
        .with_static_header(header::WWW_AUTHENTICATE, GIT_WWW_AUTHENTICATE)
    }

    pub fn cors_preflight() -> Self {
        Self::empty(StatusCode::NO_CONTENT)
            .with_static_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .with_static_header(header::ACCESS_CONTROL_ALLOW_METHODS, CORS_ALLOW_METHODS)
            .with_static_header(header::ACCESS_CONTROL_ALLOW_HEADERS, CORS_ALLOW_HEADERS)
            .with_static_header(header::ACCESS_CONTROL_MAX_AGE, CORS_MAX_AGE)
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
}

#[cfg(test)]
impl CoreResponse {
    pub fn header_str(&self, name: &HeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

/// Evaluates HTTP `If-Match` (`412 Precondition Failed`) and `If-None-Match`
/// (`304 Not Modified`) headers against `etag`, attaching `ETag`,
/// `Cache-Control`, and optional `Link` headers on short-circuit responses.
pub fn check_etag_preconditions(
    headers: &HeaderMap,
    etag: &str,
    cache_control: &'static str,
    link: Option<&str>,
) -> Option<CoreResponse> {
    let status = if if_match_fails(headers, etag) {
        StatusCode::PRECONDITION_FAILED
    } else if etag_matches(headers, etag) {
        StatusCode::NOT_MODIFIED
    } else {
        return None;
    };

    let mut resp = CoreResponse::empty(status)
        .with_header(header::ETAG, etag)
        .with_static_header(header::CACHE_CONTROL, cache_control);
    if let Some(link) = link {
        resp = resp.with_header(header::LINK, link);
    }

    Some(resp)
}

/// Applies the three security headers required on every response to a request
/// carrying a `?token=` read-link query parameter (`Cache-Control: no-store`,
/// `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`).
pub fn apply_link_token_security_headers(resp: CoreResponse) -> CoreResponse {
    resp.with_static_header(header::CACHE_CONTROL, "no-store")
        .with_static_header(header::REFERRER_POLICY, "no-referrer")
        .with_static_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
}

/// Parameters controlling conditional GET (`304`) and single byte-range
/// (`206` / `416`) responses shared between `getArchive`, `sync.getBlob`, and
/// Git LFS GET/HEAD.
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
}

/// Builds a `412 Precondition Failed`, `304 Not Modified`, `206 Partial
/// Content`, `416 Range Not Satisfiable`, or `200 OK` response from `method`,
/// `headers`, and `spec`.
pub fn conditional_range_response(
    method: &Method,
    headers: &HeaderMap,
    spec: ConditionalRangeSpec<'_>,
    make_body: impl FnOnce(Option<Range<u64>>) -> CoreBody,
) -> CoreResponse {
    if let Some(resp) = check_etag_preconditions(headers, spec.etag, spec.cache_control, spec.link)
    {
        return resp;
    }

    let is_head = *method == Method::HEAD;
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

    if let Some(range_val) = headers.get(&header::RANGE).and_then(|v| v.to_str().ok())
        && if_range_allows(headers, spec.etag, spec.last_modified_secs)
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

                let body = if is_head {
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

    let body = if is_head {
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
