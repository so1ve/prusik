//! Portable zero-IO XRPC HTTP client over [`prusik_ports::HttpClient`] and
//! knot-signed Service JWT minting.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use prusik_atproto::{AtprotoError, JwtError, ServiceJwtClaims, mint_service_jwt};
use prusik_ports::{Clock, Entropy, HttpClient, HttpRequest, HttpResponse, PortError, Signer};
use prusik_types::{KnotId, Nsid, lowercase_hex};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;

use super::{XrpcEndpoint, XrpcMethod, XrpcProcedure, XrpcQuery, encode_query_str};

/// Default lifetime in seconds for knot-signed outbound Service JWTs.
pub const KNOT_SERVICE_JWT_TTL_SECS: i64 = 60;

/// Mints a short-lived (60s) knot-signed `ES256K` ATProto Service JWT
/// (`iss = knot_id`, `aud = audience`, `lxm = lxm`, random 16-byte hex `jti`)
/// for outbound service-to-service XRPC calls such as private-space notify
/// webhooks.
pub fn sign_knot_service_jwt(
    signer: &dyn Signer,
    knot_id: &KnotId,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
    audience: &str,
    lxm: &str,
) -> Result<String, AtprotoError> {
    if audience.trim().is_empty() {
        return Err(AtprotoError::Jwt(JwtError::MalformedAudience(
            audience.to_owned(),
        )));
    }
    let lxm_nsid = Nsid::new(lxm)?;
    let now = clock.now_unix_seconds();
    let mut nonce = [0u8; 16];
    entropy.fill_bytes(&mut nonce)?;
    let jti = lowercase_hex(&nonce);
    let jwt = mint_service_jwt(
        signer,
        ServiceJwtClaims {
            iss: knot_id.as_str(),
            aud: audience,
            lxm: lxm_nsid.as_str(),
            jti: &jti,
            iat: now,
            exp: now.saturating_add(KNOT_SERVICE_JWT_TTL_SECS),
        },
    )?;

    Ok(jwt.as_str().to_owned())
}

/// Authentication strategy attached to an outbound XRPC request.
pub enum XrpcAuth<'a> {
    /// No `Authorization` header.
    None,
    /// `Authorization: Bearer <token>`.
    Bearer(&'a str),
    /// `Authorization: Basic base64("<username>:<password>")`.
    Basic {
        username: &'a str,
        password: &'a str,
    },
    /// Dynamically mints a 60s knot-signed `ES256K` Service JWT for the
    /// endpoint's `NSID` (`lxm`) and target `audience`.
    KnotServiceJwt {
        signer: &'a dyn Signer,
        knot_id: &'a KnotId,
        clock: &'a dyn Clock,
        entropy: &'a dyn Entropy,
        audience: &'a str,
    },
}

impl fmt::Debug for XrpcAuth<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("XrpcAuth::None"),
            Self::Bearer(_) => f
                .debug_tuple("XrpcAuth::Bearer")
                .field(&"<redacted>")
                .finish(),
            Self::Basic { username, .. } => f
                .debug_struct("XrpcAuth::Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::KnotServiceJwt {
                knot_id, audience, ..
            } => f
                .debug_struct("XrpcAuth::KnotServiceJwt")
                .field("knot_id", knot_id)
                .field("audience", audience)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Deserialize)]
struct XrpcErrorPayload {
    error: Option<String>,
    message: Option<String>,
}

fn format_http_error(
    status: StatusCode,
    error: Option<&str>,
    message: Option<&str>,
    body: &str,
) -> String {
    match (
        error.filter(|s| !s.is_empty()),
        message.filter(|s| !s.is_empty()),
    ) {
        (Some(err), Some(msg)) => format!("HTTP {status} {err}: {msg}"),
        (Some(err), None) => format!("HTTP {status} {err}"),
        (None, Some(msg)) => format!("HTTP {status}: {msg}"),
        (None, None) => {
            let trimmed = body.trim();
            if trimmed.is_empty() {
                format!("HTTP {status}")
            } else {
                format!("HTTP {status}: {trimmed}")
            }
        }
    }
}

/// Errors returned by [`XrpcClient`].
#[derive(Debug, thiserror::Error)]
pub enum XrpcError {
    #[error("invalid XRPC base URL: {0}")]
    InvalidUrl(String),
    #[error(transparent)]
    Transport(#[from] PortError),
    #[error("failed to encode XRPC request: {0}")]
    Serialize(String),
    #[error("failed to decode XRPC response: {0}")]
    Decode(String),
    #[error(
        "{}",
        format_http_error(*status, error.as_deref(), message.as_deref(), body)
    )]
    Http {
        status: StatusCode,
        error: Option<String>,
        message: Option<String>,
        body: String,
    },
}

fn decode_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, XrpcError> {
    let slice = if body.iter().all(u8::is_ascii_whitespace) {
        b"{}".as_slice()
    } else {
        body
    };
    serde_json::from_slice(slice).map_err(|err| XrpcError::Decode(err.to_string()))
}

/// Portable, zero-IO ATProto / Tangled XRPC HTTP client built over
/// [`HttpClient`].
pub struct XrpcClient<'a> {
    http: &'a dyn HttpClient,
    base_url: Url,
    user_agent: Option<String>,
}

impl<'a> XrpcClient<'a> {
    /// Creates a new XRPC client targeting `base_url`.
    ///
    /// Rejects non-HTTP(S) schemes, hostless URLs, query strings, and URL
    /// fragments.
    pub fn new(http: &'a dyn HttpClient, base_url: Url) -> Result<Self, XrpcError> {
        if !matches!(base_url.scheme(), "http" | "https") || !base_url.has_host() {
            return Err(XrpcError::InvalidUrl(format!(
                "base URL must use http:// or https:// with a host, got {base_url}"
            )));
        }
        if base_url.query().is_some() || base_url.fragment().is_some() {
            return Err(XrpcError::InvalidUrl(format!(
                "query strings and fragments are not allowed in base URL {base_url:?}"
            )));
        }

        Ok(Self {
            http,
            base_url,
            user_agent: None,
        })
    }

    /// Configures a `User-Agent` header sent on every outgoing request.
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Resolves the full `/xrpc/<NSID>` URL for endpoint `E`, preserving any
    /// base path prefix, attaching an optional pre-encoded query string, and
    /// stripping fragments.
    pub fn endpoint_url<E: XrpcEndpoint>(&self, query: Option<&str>) -> Url {
        let mut url = self.base_url.clone();
        let base_path = url.path().trim_end_matches('/');
        url.set_path(&format!("{base_path}/xrpc/{}", E::NSID));
        url.set_query(query.filter(|q| !q.is_empty()));
        url.set_fragment(None);

        url
    }

    /// Attaches authentication & configured headers, executes `req` over the
    /// underlying [`HttpClient`], and maps non-2xx responses into
    /// [`XrpcError::Http`].
    pub async fn execute_raw<E: XrpcEndpoint>(
        &self,
        mut req: HttpRequest,
        auth: XrpcAuth<'_>,
    ) -> Result<HttpResponse, XrpcError> {
        if let Some(ua) = self.user_agent.as_deref()
            && !req.headers.contains_key(header::USER_AGENT)
        {
            let value = HeaderValue::from_str(ua)
                .map_err(|err| XrpcError::Serialize(format!("invalid User-Agent header: {err}")))?;
            req.headers.insert(header::USER_AGENT, value);
        }

        let auth_header = match auth {
            XrpcAuth::None => None,
            XrpcAuth::Bearer(token) => Some(format!("Bearer {token}")),
            XrpcAuth::Basic { username, password } => {
                let encoded = STANDARD.encode(format!("{username}:{password}"));
                Some(format!("Basic {encoded}"))
            }
            XrpcAuth::KnotServiceJwt {
                signer,
                knot_id,
                clock,
                entropy,
                audience,
            } => {
                let jwt =
                    match sign_knot_service_jwt(signer, knot_id, clock, entropy, audience, E::NSID)
                    {
                        Ok(jwt) => jwt,
                        Err(AtprotoError::Port(port_err)) => {
                            return Err(XrpcError::Transport(port_err));
                        }
                        Err(other) => return Err(XrpcError::Serialize(other.to_string())),
                    };
                Some(format!("Bearer {jwt}"))
            }
        };

        if let Some(raw) = auth_header {
            let value = HeaderValue::from_str(&raw).map_err(|err| {
                XrpcError::Serialize(format!("invalid Authorization header: {err}"))
            })?;
            req.headers.insert(header::AUTHORIZATION, value);
        }

        let resp = self.http.execute(req).await?;
        if resp.status.is_success() {
            return Ok(resp);
        }

        let body = String::from_utf8_lossy(&resp.body).into_owned();
        let (error, message) = match serde_json::from_str::<XrpcErrorPayload>(&body) {
            Ok(parsed) => (
                parsed.error.filter(|s| !s.is_empty()),
                parsed.message.filter(|s| !s.is_empty()),
            ),
            Err(_) => (None, None),
        };
        Err(XrpcError::Http {
            status: resp.status,
            error,
            message,
            body,
        })
    }

    /// Sends a typed `GET` XRPC query and returns the raw successful
    /// [`HttpResponse`] (for binary responses such as CAR archives or raw
    /// JSON passthrough).
    pub async fn query_raw<Q: XrpcQuery>(
        &self,
        params: &Q::Params,
        auth: XrpcAuth<'_>,
    ) -> Result<HttpResponse, XrpcError> {
        const {
            assert!(matches!(Q::METHOD, XrpcMethod::Get));
        }
        let encoded = encode_query_str(params);
        let query = (!encoded.is_empty()).then_some(encoded.as_str());
        let url = self.endpoint_url::<Q>(query);

        self.execute_raw::<Q>(HttpRequest::get(url), auth).await
    }

    /// Sends a typed `GET` XRPC query and decodes its JSON response body.
    pub async fn query<Q: XrpcQuery>(
        &self,
        params: &Q::Params,
        auth: XrpcAuth<'_>,
    ) -> Result<Q::Output, XrpcError> {
        let resp = self.query_raw::<Q>(params, auth).await?;
        decode_json(&resp.body)
    }

    /// Sends a pre-serialized JSON body to a `POST` XRPC endpoint and returns
    /// the raw successful [`HttpResponse`].
    pub async fn post_json_raw<E: XrpcEndpoint>(
        &self,
        body_json: impl Into<Bytes>,
        auth: XrpcAuth<'_>,
    ) -> Result<HttpResponse, XrpcError> {
        const {
            assert!(matches!(E::METHOD, XrpcMethod::Post));
        }
        let url = self.endpoint_url::<E>(None);
        let mut req = HttpRequest::post(url, body_json.into());
        req.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );

        self.execute_raw::<E>(req, auth).await
    }

    /// Sends a typed `POST` XRPC procedure request and returns the raw
    /// successful [`HttpResponse`].
    pub async fn call_raw<P: XrpcProcedure>(
        &self,
        input: &P::Input,
        auth: XrpcAuth<'_>,
    ) -> Result<HttpResponse, XrpcError> {
        const {
            assert!(matches!(P::METHOD, XrpcMethod::Post));
        }
        let body =
            serde_json::to_vec(input).map_err(|err| XrpcError::Serialize(err.to_string()))?;
        self.post_json_raw::<P>(Bytes::from(body), auth).await
    }

    /// Sends a typed `POST` XRPC procedure request and decodes its JSON
    /// response body.
    pub async fn call<P: XrpcProcedure>(
        &self,
        input: &P::Input,
        auth: XrpcAuth<'_>,
    ) -> Result<P::Output, XrpcError> {
        let resp = self.call_raw::<P>(input, auth).await?;
        decode_json(&resp.body)
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
