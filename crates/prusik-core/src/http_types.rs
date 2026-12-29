//! Framework-agnostic HTTP request/response envelopes and global header policy.

use std::fmt;
use std::ops::Deref;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use prusik_atproto::AtprotoError;
use prusik_atrepo::AtrepoError;
use prusik_git::GitError;
use prusik_lfs::LfsError;
use prusik_ports::PortError;
use prusik_reads::ReadsError;
use prusik_social::SocialError;
use prusik_types::{ParseError, WireError};
use serde::Serialize;

/// Compact heap-boxed wrapper around [`WireError`] keeping `Result<T,
/// CoreError>` small on the stack and inside async state machines while
/// converting seamlessly to and from [`WireError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError(Box<WireError>);

impl CoreError {
    pub fn new(error: WireError) -> Self {
        Self(Box::new(error))
    }

    pub fn into_wire(self) -> WireError {
        *self.0
    }
}

impl Deref for CoreError {
    type Target = WireError;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<WireError> for CoreError {
    fn as_ref(&self) -> &WireError {
        &self.0
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for CoreError {}

impl From<WireError> for CoreError {
    fn from(error: WireError) -> Self {
        Self::new(error)
    }
}

impl From<CoreError> for WireError {
    fn from(error: CoreError) -> Self {
        *error.0
    }
}

impl From<PortError> for CoreError {
    fn from(error: PortError) -> Self {
        Self::new(WireError::from(error))
    }
}

impl From<ParseError> for CoreError {
    fn from(error: ParseError) -> Self {
        Self::new(WireError::from(error))
    }
}

impl From<ReadsError> for CoreError {
    fn from(error: ReadsError) -> Self {
        Self::new(WireError::from(error))
    }
}

impl From<SocialError> for CoreError {
    fn from(error: SocialError) -> Self {
        Self::new(error.into_wire())
    }
}

impl From<GitError> for CoreError {
    fn from(error: GitError) -> Self {
        Self::new(WireError::from(error))
    }
}

impl From<AtprotoError> for CoreError {
    fn from(error: AtprotoError) -> Self {
        Self::new(WireError::from(error))
    }
}

impl From<AtrepoError> for CoreError {
    fn from(error: AtrepoError) -> Self {
        match error {
            AtrepoError::Sign(port) => Self::from(port),
            other => Self::new(WireError::internal(other.to_string())),
        }
    }
}

pub type CoreResult<T> = Result<T, CoreError>;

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

    /// Returns the first decoded query parameter matching `key`.
    pub fn query_param(&self, key: &str) -> Option<String> {
        let raw = self.query.as_deref()?;
        url::form_urlencoded::parse(raw.as_bytes())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    /// Returns all decoded query values matching `key` (supports repeated
    /// keys).
    pub fn query_params(&self, key: &str) -> Vec<String> {
        let Some(raw) = self.query.as_deref() else {
            return Vec::new();
        };
        url::form_urlencoded::parse(raw.as_bytes())
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
            .collect()
    }
}

/// Framework-agnostic outbound HTTP response body.
///
/// Allows `prusik-core` to return either eager in-memory bytes or a zero-copy
/// object-storage read descriptor (`ObjectRange`) that native Axum streams from
/// [`prusik_ports::ObjectStore`] and Cloudflare Workers stream directly from
/// R2.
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
}

impl CoreBody {
    pub fn empty() -> Self {
        Self::Bytes(Bytes::new())
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes.as_ref()),
            Self::ObjectRange { .. } => None,
        }
    }

    pub fn into_bytes(self) -> Option<Bytes> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            Self::ObjectRange { .. } => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Bytes(bytes) => bytes.is_empty(),
            Self::ObjectRange { length, .. } => *length == Some(0),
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

    pub fn bytes_with_content_type(
        status: StatusCode,
        content_type: &str,
        body: impl Into<Bytes>,
    ) -> Self {
        let mut headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(content_type) {
            headers.insert(header::CONTENT_TYPE, val);
        }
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

    pub fn html(status: StatusCode, body: impl Into<String>) -> Self {
        Self::bytes(status, "text/html; charset=utf-8", body.into().into_bytes())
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
        if let Some(secs) = err.retry_after_secs {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        Self {
            status: err.status,
            headers,
            body: CoreBody::Bytes(Bytes::from(err.to_json_bytes())),
        }
    }

    pub fn core_error(err: CoreError) -> Self {
        Self::wire_error(&err.into_wire())
    }

    pub fn lfs_error(err: &LfsError) -> Self {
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
            prusik_lfs::BATCH_MEDIA_TYPE,
            serde_json::to_vec(&serde_json::json!({ "message": message })).unwrap_or_default(),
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

    pub fn header_str(&self, name: &HeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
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
        .map_err(|_| {
            CoreError::new(WireError::invalid_request(
                "invalid UTF-8 in URL path segment",
            ))
        })
}

/// Parses a JSON request body cleanly, returning `400 InvalidRequest` on
/// malformed JSON.
pub fn parse_json_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> CoreResult<T> {
    serde_json::from_slice(body).map_err(|err| {
        CoreError::new(WireError::invalid_request(format!(
            "invalid JSON body: {err}"
        )))
    })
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
