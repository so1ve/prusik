//! Canonical Tangled 1.0 & ATProto XRPC endpoint registry, access policies,
//! shared wire DTOs, and portable HTTP client.

mod client;
mod endpoints;
pub mod types;

#[doc(hidden)]
pub mod __private {
    use std::fmt;
    use std::str::FromStr;

    pub use prusik_types::WireError;
    pub use url;

    pub fn first_param<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn first_non_empty_param<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
        first_param(pairs, key).filter(|v| !v.is_empty())
    }

    pub fn decode_required<T>(pairs: &[(String, String)], key: &str) -> Result<T, WireError>
    where
        T: FromStr,
        T::Err: fmt::Display,
    {
        let raw = first_non_empty_param(pairs, key)
            .ok_or_else(|| WireError::invalid_request(format!("missing {key} parameter")))?;
        raw.parse::<T>()
            .map_err(|err| WireError::invalid_request(format!("invalid {key} parameter: {err}")))
    }

    pub fn decode_optional<T>(pairs: &[(String, String)], key: &str) -> Result<Option<T>, WireError>
    where
        T: FromStr,
        T::Err: fmt::Display,
    {
        match first_non_empty_param(pairs, key) {
            None => Ok(None),
            Some(raw) => raw.parse::<T>().map(Some).map_err(|err| {
                WireError::invalid_request(format!("invalid {key} parameter: {err}"))
            }),
        }
    }

    pub fn decode_default<T>(pairs: &[(String, String)], key: &str) -> Result<T, WireError>
    where
        T: Default + FromStr,
        T::Err: fmt::Display,
    {
        match first_non_empty_param(pairs, key) {
            None => Ok(T::default()),
            Some(raw) => raw.parse::<T>().map_err(|err| {
                WireError::invalid_request(format!("invalid {key} parameter: {err}"))
            }),
        }
    }

    pub fn decode_default_bool(pairs: &[(String, String)], key: &str) -> bool {
        matches!(first_param(pairs, key), Some("true" | "1"))
    }

    pub fn decode_limit<T>(
        pairs: &[(String, String)],
        key: &str,
        default: T,
        max: T,
        strict: bool,
    ) -> Result<T, WireError>
    where
        T: FromStr + Ord + Copy + fmt::Display + From<u8>,
    {
        let Some(raw) = first_non_empty_param(pairs, key) else {
            return Ok(default);
        };
        let parsed = raw
            .parse::<T>()
            .map_err(|_| WireError::invalid_request(format!("{key} must be a positive integer")))?;
        let one = T::from(1u8);
        if strict {
            if parsed < one || parsed > max {
                return Err(WireError::invalid_request(format!(
                    "{key} must be between 1 and {max}"
                )));
            }
            Ok(parsed)
        } else {
            Ok(parsed.clamp(one, max))
        }
    }

    pub fn decode_opt_limit<T>(
        pairs: &[(String, String)],
        key: &str,
    ) -> Result<Option<T>, WireError>
    where
        T: FromStr,
    {
        match first_non_empty_param(pairs, key) {
            None => Ok(None),
            Some(raw) => raw
                .parse::<T>()
                .map(Some)
                .map_err(|_| WireError::invalid_request(format!("{key} must be an integer"))),
        }
    }

    pub fn decode_csv<T>(
        pairs: &[(String, String)],
        key: &str,
        non_empty: bool,
        max: Option<usize>,
    ) -> Result<Vec<T>, WireError>
    where
        T: FromStr,
    {
        let mut items = Vec::new();
        for (k, v) in pairs {
            if k != key {
                continue;
            }
            for part in v.split(',') {
                let seg = part.trim();
                if seg.is_empty() {
                    continue;
                }
                if let Some(limit) = max
                    && items.len() >= limit
                {
                    return Err(WireError::invalid_request(format!(
                        "requested {key} exceeds limit {limit}"
                    )));
                }
                let parsed = seg
                    .parse::<T>()
                    .map_err(|_| WireError::invalid_request(format!("invalid {key}: {seg}")))?;
                items.push(parsed);
            }
        }
        if non_empty && items.is_empty() {
            return Err(WireError::invalid_request(format!(
                "missing {key} parameter"
            )));
        }
        Ok(items)
    }

    pub fn append_query_param<T: fmt::Display>(
        ser: &mut url::form_urlencoded::Serializer<'_, String>,
        key: &str,
        value: &T,
    ) {
        ser.append_pair(key, &value.to_string());
    }
}

pub use client::{
    KNOT_SERVICE_JWT_TTL_SECS, XrpcAuth, XrpcClient, XrpcError, sign_knot_service_jwt,
};
pub use endpoints::{
    AckHandover, CancelHandover, ConfirmNotify, CreateInviteCode, CreateRecord, CreateRepo,
    DeleteBranch, DeletePullMirror, DeleteRecord, DeleteRepo, DescribeKnot, DescribeRepo,
    DescribeServer, FosterUploadBlob, GetImportStatus, GetPullMirror, GetRecord, GitGetArchive,
    GitGetBlame, GitGetBlob, GitGetBranch, GitGetDiff, GitGetEntry, GitGetTag, GitGetTree,
    GitListBranches, GitListCommits, GitListLanguages, GitListRefs, GitListTags, HandoverRepo,
    INBOUND_ENDPOINTS, KNOT_BLOCK_COLLECTION, KNOT_MEMBER_COLLECTION, ListRecordVersions,
    ListRecords, ListReflog, ListRepoOps, ListSpaces, MintLink, MintToken, NotifyEvent,
    NotifyLeaseChanged, NotifySpaceDeleted, NotifyWrite, PutRecord, REPO_DECLARATION_COLLECTION,
    ReMintShadow, ReceivePackProbe, RedeemInviteCode, RefreshLease, RegisterNotify, RepairHandover,
    RequestCrawl, ReserveKey, ResolveHandle, RestoreReflog, SeedRepo, SetDefaultBranch,
    SetPullMirror, SubmitPatch, SyncGetBlob, SyncGetBlocks, SyncGetLatestCommit, SyncGetRecord,
    SyncGetRepo, SyncGetRepoStatus, SyncListBlobs, SyncListRepos, SyncPullMirror, UploadBlob,
    UploadPackProbe, default_indexer_read_lxms, is_git_linkable, is_indexer_read,
    is_large_body_xrpc, is_spindle_read, is_xrpc_linkable, lookup_endpoint, lookup_inbound,
};
pub use prusik_macros::XrpcQuery;
use prusik_types::WireError;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// JTI replay retention semantics for an authenticated XRPC request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReplayMode {
    /// Mutating XRPC endpoints: `(iss, aud, jti)` is admitted at most once
    /// until `exp + 60s`.
    SingleUse,
    /// Authenticated XRPC reads, Git Smart HTTP, and Git LFS: reusable until
    /// token expiry.
    ReusableUntilExpiry,
}

/// HTTP method accepted by an XRPC endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XrpcMethod {
    Get,
    Post,
}

impl XrpcMethod {
    pub fn matches(self, method: &http::Method) -> bool {
        match self {
            Self::Get => *method == http::Method::GET || *method == http::Method::HEAD,
            Self::Post => *method == http::Method::POST,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Top-level external protocol authentication tier of an inbound XRPC
/// endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointAuth {
    /// Unauthenticated public discovery / sync endpoint.
    Public,
    /// Repository read allowing unauthenticated access on public repositories,
    /// or Bearer JWT / `?token=` signed read link on private repositories.
    OptionalReader,
    /// Authenticated ATProto Service JWT (`Authorization: Bearer <jwt>`).
    RequiredJwt,
    /// Knot administrator via HTTP Basic (`admin:<secret>`) or `SingleUse`
    /// Bearer Service JWT from a configured knot admin.
    AdminJwtOrBasic,
    /// Unauthenticated HTTP envelope whose JSON body carries its own
    /// cryptographic signature (`org.tangled.temp.server.ackHandover`).
    BodySigned,
}

/// Permitted ATProto Service JWT `aud` values for an inbound endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AudiencePolicy {
    None,
    KnotOnly,
    RepoOnly,
    KnotOrRepo,
}

/// Wire error shape used when masking missing or unreadable private
/// repositories or spaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotFoundStyle {
    /// `404 RepoNotFound`.
    Repo404,
    /// `400 RepoNotFound` (ATProto `com.atproto.*` sync/repo endpoints).
    AtprotoRepo400,
    /// `400 SpaceNotFound` (`org.tangled.space.listRepoOps`).
    Space400,
    /// No repository masking applies.
    None,
}

/// Bitflags encoding cross-cutting endpoint capability & authorization
/// memberships.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AccessFlags(u8);

impl AccessFlags {
    pub const NONE: Self = Self(0);
    pub const SPINDLE_READ: Self = Self(1 << 0);
    pub const XRPC_LINKABLE: Self = Self(1 << 1);
    pub const GIT_LINKABLE: Self = Self(1 << 2);
    pub const INDEXER_READ: Self = Self(1 << 3);
    pub const DEFAULT_INDEXER_READ: Self = Self(1 << 4);
    pub const LARGE_BODY: Self = Self(1 << 5);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// Health-check XRPC path exempt from auth and rate/concurrency limits.
pub const HEALTH_PATH: &str = "/xrpc/_health";

/// Public ATProto Firehose WebSocket path.
pub const SUBSCRIBE_REPOS_PATH: &str = "/xrpc/com.atproto.sync.subscribeRepos";

/// Canonical error message returned when a non-WebSocket HTTP request hits
/// [`SUBSCRIBE_REPOS_PATH`].
pub const SUBSCRIBE_REPOS_WS_REQUIRED_MSG: &str =
    "com.atproto.sync.subscribeRepos requires a WebSocket upgrade";

/// Logical dispatcher family of an inbound XRPC endpoint so routers dispatch
/// with an exhaustive `match` instead of string-prefix heuristics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointFamily {
    Sync,
    GitRead,
    Spaces,
    Server,
    Repo,
}

/// Declarative runtime & authorization policy contract for an inbound XRPC
/// endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndpointSpec {
    pub nsid: &'static str,
    pub family: EndpointFamily,
    pub method: XrpcMethod,
    pub auth: EndpointAuth,
    pub audience: AudiencePolicy,
    pub replay: ReplayMode,
    pub not_found: NotFoundStyle,
    pub repo_param: Option<&'static str>,
    pub flags: AccessFlags,
}

impl EndpointSpec {
    pub const fn public_get(nsid: &'static str) -> Self {
        Self {
            nsid,
            family: EndpointFamily::Server,
            method: XrpcMethod::Get,
            auth: EndpointAuth::Public,
            audience: AudiencePolicy::None,
            replay: ReplayMode::ReusableUntilExpiry,
            not_found: NotFoundStyle::None,
            repo_param: None,
            flags: AccessFlags::NONE,
        }
    }

    pub const fn optional_reader(
        nsid: &'static str,
        repo_param: Option<&'static str>,
        not_found: NotFoundStyle,
        flags: AccessFlags,
    ) -> Self {
        Self {
            nsid,
            family: EndpointFamily::Repo,
            method: XrpcMethod::Get,
            auth: EndpointAuth::OptionalReader,
            audience: AudiencePolicy::KnotOrRepo,
            replay: ReplayMode::ReusableUntilExpiry,
            not_found,
            repo_param,
            flags,
        }
    }

    pub const fn git_read(nsid: &'static str) -> Self {
        Self::optional_reader(
            nsid,
            Some("repo"),
            NotFoundStyle::Repo404,
            AccessFlags::SPINDLE_READ
                .union(AccessFlags::XRPC_LINKABLE)
                .union(AccessFlags::INDEXER_READ),
        )
        .with_family(EndpointFamily::GitRead)
    }

    pub const fn knot_jwt_get(nsid: &'static str, flags: AccessFlags) -> Self {
        Self {
            nsid,
            family: EndpointFamily::Repo,
            method: XrpcMethod::Get,
            auth: EndpointAuth::RequiredJwt,
            audience: AudiencePolicy::KnotOnly,
            replay: ReplayMode::ReusableUntilExpiry,
            not_found: NotFoundStyle::None,
            repo_param: None,
            flags,
        }
    }

    pub const fn knot_jwt_post(nsid: &'static str) -> Self {
        Self {
            nsid,
            family: EndpointFamily::Repo,
            method: XrpcMethod::Post,
            auth: EndpointAuth::RequiredJwt,
            audience: AudiencePolicy::KnotOnly,
            replay: ReplayMode::SingleUse,
            not_found: NotFoundStyle::None,
            repo_param: None,
            flags: AccessFlags::NONE,
        }
    }

    pub const fn repo_jwt_post(
        nsid: &'static str,
        audience: AudiencePolicy,
        not_found: NotFoundStyle,
    ) -> Self {
        Self {
            nsid,
            family: EndpointFamily::Repo,
            method: XrpcMethod::Post,
            auth: EndpointAuth::RequiredJwt,
            audience,
            replay: ReplayMode::SingleUse,
            not_found,
            repo_param: None,
            flags: AccessFlags::NONE,
        }
    }

    pub const fn admin_get(nsid: &'static str) -> Self {
        Self {
            nsid,
            family: EndpointFamily::Server,
            method: XrpcMethod::Get,
            auth: EndpointAuth::AdminJwtOrBasic,
            audience: AudiencePolicy::KnotOnly,
            replay: ReplayMode::ReusableUntilExpiry,
            not_found: NotFoundStyle::None,
            repo_param: None,
            flags: AccessFlags::NONE,
        }
    }

    pub const fn admin_post(nsid: &'static str) -> Self {
        Self {
            nsid,
            family: EndpointFamily::Server,
            method: XrpcMethod::Post,
            auth: EndpointAuth::AdminJwtOrBasic,
            audience: AudiencePolicy::KnotOnly,
            replay: ReplayMode::SingleUse,
            not_found: NotFoundStyle::None,
            repo_param: None,
            flags: AccessFlags::NONE,
        }
    }

    pub const fn body_signed_post(nsid: &'static str) -> Self {
        Self {
            nsid,
            family: EndpointFamily::Server,
            method: XrpcMethod::Post,
            auth: EndpointAuth::BodySigned,
            audience: AudiencePolicy::None,
            replay: ReplayMode::ReusableUntilExpiry,
            not_found: NotFoundStyle::None,
            repo_param: None,
            flags: AccessFlags::NONE,
        }
    }

    pub const fn with_family(mut self, family: EndpointFamily) -> Self {
        self.family = family;
        self
    }

    pub const fn with_not_found(mut self, not_found: NotFoundStyle) -> Self {
        self.not_found = not_found;
        self
    }

    pub const fn with_flags(mut self, flags: AccessFlags) -> Self {
        self.flags = flags;
        self
    }
}

/// Marker trait identifying an XRPC endpoint by its canonical NSID and HTTP
/// method.
pub trait XrpcEndpoint {
    const NSID: &'static str;
    const METHOD: XrpcMethod;
}

/// Marker trait for inbound XRPC endpoints hosted by a knot, attaching their
/// canonical [`EndpointSpec`].
pub trait InboundEndpoint: XrpcEndpoint {
    const SPEC: EndpointSpec;
}

/// Encodes typed XRPC query parameters into an
/// `application/x-www-form-urlencoded` query string.
pub trait EncodeQuery {
    fn encode_query(&self, ser: &mut url::form_urlencoded::Serializer<'_, String>);
}

impl EncodeQuery for () {
    fn encode_query(&self, _ser: &mut url::form_urlencoded::Serializer<'_, String>) {}
}

/// Decodes typed XRPC query parameters from decoded `(key, value)` pairs.
pub trait DecodeQuery: Sized {
    fn decode_query(pairs: &[(String, String)]) -> Result<Self, WireError>;
}

impl DecodeQuery for () {
    fn decode_query(_pairs: &[(String, String)]) -> Result<Self, WireError> {
        Ok(())
    }
}

/// Parses a raw URL query string (with or without a leading `?`) into decoded
/// `(key, value)` pairs.
pub fn parse_query_str(query: &str) -> Vec<(String, String)> {
    let raw = query.strip_prefix('?').unwrap_or(query);
    url::form_urlencoded::parse(raw.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Parses a raw URL query string and decodes it into `T`.
pub fn decode_query_str<T: DecodeQuery>(query: &str) -> Result<T, WireError> {
    let pairs = parse_query_str(query);
    T::decode_query(&pairs)
}

/// Encodes `params` into an `application/x-www-form-urlencoded` query string
/// (without a leading `?`).
pub fn encode_query_str<T: EncodeQuery>(params: &T) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    params.encode_query(&mut ser);
    ser.finish()
}

/// Typed `GET` XRPC query contract.
pub trait XrpcQuery: XrpcEndpoint {
    type Params: EncodeQuery;
    type Output: DeserializeOwned;
}

/// Typed `POST` XRPC procedure contract.
pub trait XrpcProcedure: XrpcEndpoint {
    type Input: Serialize;
    type Output: DeserializeOwned;
}

#[cfg(test)]
#[path = "query_tests.rs"]
mod query_tests;

#[cfg(test)]
mod tests {
    use http::Method;

    use super::XrpcMethod;

    #[test]
    fn xrpc_method_matches_get_head_and_post() {
        assert!(XrpcMethod::Get.matches(&Method::GET));
        assert!(XrpcMethod::Get.matches(&Method::HEAD));
        assert!(!XrpcMethod::Get.matches(&Method::POST));
        assert!(!XrpcMethod::Get.matches(&Method::PUT));
        assert!(!XrpcMethod::Get.matches(&Method::DELETE));

        assert!(XrpcMethod::Post.matches(&Method::POST));
        assert!(!XrpcMethod::Post.matches(&Method::GET));
        assert!(!XrpcMethod::Post.matches(&Method::HEAD));
        assert!(!XrpcMethod::Post.matches(&Method::PUT));
        assert!(!XrpcMethod::Post.matches(&Method::DELETE));
    }
}
