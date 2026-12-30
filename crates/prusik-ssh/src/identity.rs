//! SSH identity claims, PDS SSH public-key TTL cache, and SSRF-guarded ATProto
//! HTTP client for standalone gateway use.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::TryStreamExt;
use prusik_atproto::{
    AtprotoError, IdentityCache, ResolvedIdentity, SshPublicKey, fetch_pds_ssh_keys,
};
use prusik_ports::{BoxFuture, Clock, HttpClient, HttpRequest, HttpResponse, PortError};
use prusik_types::{AccountDid, Handle, constant_time_eq};
use url::{Host, Url};

/// Default TTL in seconds for cached PDS SSH public keys per account DID.
pub const DEFAULT_SSH_KEY_CACHE_TTL_SECS: i64 = 30;

const MAX_CACHED_ACCOUNTS: usize = 4096;

/// Parsed asserted identity from an SSH login username or `<owner>/<repo>` path
/// prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnerClaim {
    Did(AccountDid),
    Handle(Handle),
}

impl OwnerClaim {
    /// Parses `raw` as an [`AccountDid`] (when prefixed with `"did:"`) or an
    /// ATProto [`Handle`]. Returns `None` for non-identity usernames such as
    /// `"git"`.
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.starts_with("did:") {
            AccountDid::new(raw).ok().map(Self::Did)
        } else {
            Handle::new(raw).ok().map(Self::Handle)
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Did(did) => did.as_str(),
            Self::Handle(handle) => handle.as_str(),
        }
    }
}

/// Authenticated SSH session credential recorded after `publickey` auth
/// completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// Verified non-indexer ATProto account whose PDS publishes the key.
    Account(AccountDid),
    /// Verified indexer DID (`indexer_endpoint.is_some()`): treated as
    /// anonymous for reads and denied push.
    Indexer(AccountDid),
    /// Unasserted username (e.g. `git@`) with a syntactically valid verified
    /// OpenSSH wire public-key blob; private-repo and push authorization are
    /// resolved lazily at `exec` time.
    Offered(Vec<u8>),
}

/// Constant-time comparison of an offered SSH wire public-key blob against a
/// slice of PDS-published keys.
pub fn key_matches_any(wire_blob: &[u8], keys: &[SshPublicKey]) -> bool {
    keys.iter().fold(false, |matched, key| {
        matched | constant_time_eq(wire_blob, &key.wire_blob)
    })
}

#[derive(Clone)]
struct CachedSshKeys {
    keys: Vec<SshPublicKey>,
    expires_at_secs: i64,
}

/// Resolves ATProto identities (via [`IdentityCache`], including DoH
/// `_atproto.<handle>` TXT + `.well-known` fallback) and caches PDS SSH public
/// keys for 30 seconds per account DID.
pub struct IdentityKeyResolver {
    identities: Arc<IdentityCache>,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    key_ttl_secs: i64,
    key_cache: Mutex<HashMap<AccountDid, CachedSshKeys>>,
}

impl IdentityKeyResolver {
    pub fn new(
        identities: Arc<IdentityCache>,
        http: Arc<dyn HttpClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            identities,
            http,
            clock,
            key_ttl_secs: DEFAULT_SSH_KEY_CACHE_TTL_SECS,
            key_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_key_ttl_secs(mut self, ttl_secs: i64) -> Self {
        self.key_ttl_secs = ttl_secs.max(0);
        self
    }

    pub async fn resolve_identity(
        &self,
        claim: &OwnerClaim,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        match claim {
            OwnerClaim::Did(did) => self.identities.resolve(self.http.as_ref(), did).await,
            OwnerClaim::Handle(handle) => {
                self.identities
                    .resolve_handle(self.http.as_ref(), handle)
                    .await
            }
        }
    }

    pub async fn resolve_identity_by_did(
        &self,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        self.identities.resolve(self.http.as_ref(), did).await
    }

    /// Resolves `claim` and fetches its authentication-capable PDS SSH public
    /// keys using a 30-second per-DID TTL cache.
    pub async fn resolve_identity_and_keys(
        &self,
        claim: &OwnerClaim,
    ) -> Result<(ResolvedIdentity, Vec<SshPublicKey>), AtprotoError> {
        let identity = self.resolve_identity(claim).await?;
        let keys = self.keys_for_identity(&identity).await?;
        Ok((identity, keys))
    }

    async fn keys_for_identity(
        &self,
        identity: &ResolvedIdentity,
    ) -> Result<Vec<SshPublicKey>, AtprotoError> {
        let now = self.clock.now_unix_seconds();
        if self.key_ttl_secs > 0 {
            let guard = self.key_cache.lock().unwrap();
            if let Some(entry) = guard.get(&identity.did)
                && entry.expires_at_secs > now
            {
                return Ok(entry.keys.clone());
            }
        }

        let Some(pds) = identity.pds.as_ref() else {
            return Ok(Vec::new());
        };
        let keys = fetch_pds_ssh_keys(self.http.as_ref(), pds, &identity.did).await?;

        if self.key_ttl_secs > 0 {
            let mut guard = self.key_cache.lock().unwrap();
            if guard.len() >= MAX_CACHED_ACCOUNTS {
                guard.retain(|_, v| v.expires_at_secs > now);
                if guard.len() >= MAX_CACHED_ACCOUNTS {
                    guard.clear();
                }
            }
            guard.insert(
                identity.did.clone(),
                CachedSshKeys {
                    keys: keys.clone(),
                    expires_at_secs: now.saturating_add(self.key_ttl_secs),
                },
            );
        }

        Ok(keys)
    }
}

/// System wall-clock implementation of [`Clock`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_micros(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
}

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || seg[0..6] == [0, 0, 0, 0, 0, 0]
        || seg[0..6] == [0, 0, 0, 0, 0xffff, 0]
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
        || (seg[0] == 0x0100 && seg[1..4] == [0, 0, 0])
        || (seg[0] == 0x2001 && seg[1] == 0x0000)
        || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000)
        || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010)
        || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        || seg[0] == 0x2002
        || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000)
        || (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_v4(v4);
            }
            is_non_public_v6(v6)
        }
    }
}

#[derive(Debug)]
struct BlockedDnsError(String);

impl fmt::Display for BlockedDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host {} resolved to non-public address", self.0)
    }
}

impl Error for BlockedDnsError {}

struct GuardedResolver;

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let resolved: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if resolved.is_empty() {
                return Err(Box::<dyn Error + Send + Sync>::from(format!(
                    "{host} resolved to no addresses"
                )));
            }
            if resolved.iter().any(|addr| is_blocked_ip(addr.ip())) {
                return Err(Box::new(BlockedDnsError(host)));
            }
            Ok(Box::new(resolved.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// SSRF-guarded [`HttpClient`] for ATProto DID, DoH, handle `.well-known`, and
/// PDS `listRecords` lookups inside standalone `prusik ssh-gateway`.
#[derive(Clone, Debug)]
pub struct AtprotoHttpClient {
    client: reqwest::Client,
    max_response_bytes: u64,
}

impl AtprotoHttpClient {
    pub fn new() -> Result<Self, PortError> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(GuardedResolver))
            .build()
            .map_err(|err| {
                PortError::Internal(format!("failed to build ATProto HTTP client: {err}"))
            })?;
        Ok(Self {
            client,
            max_response_bytes: 16 * 1024 * 1024,
        })
    }
}

fn blocked_literal(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Ipv4(ip) if is_blocked_ip(IpAddr::V4(ip)) => Some(ip.to_string()),
        Host::Ipv6(ip) if is_blocked_ip(IpAddr::V6(ip)) => Some(ip.to_string()),
        _ => None,
    }
}

fn map_reqwest_err(err: &reqwest::Error) -> PortError {
    let mut source = err.source();
    while let Some(cur) = source {
        if let Some(blocked) = cur.downcast_ref::<BlockedDnsError>() {
            return PortError::BlockedHost(blocked.0.clone());
        }
        source = cur.source();
    }
    if err.is_timeout() {
        PortError::Timeout(err.to_string())
    } else {
        PortError::Unavailable(err.to_string())
    }
}

impl HttpClient for AtprotoHttpClient {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        let client = self.client.clone();
        let limit = req.max_response_bytes.unwrap_or(self.max_response_bytes);
        Box::pin(async move {
            if !matches!(req.url.scheme(), "http" | "https") {
                return Err(PortError::InvalidInput(format!(
                    "unsupported URL scheme {:?}",
                    req.url.scheme()
                )));
            }
            if let Some(host) = blocked_literal(&req.url) {
                return Err(PortError::BlockedHost(host));
            }
            let mut builder = client.request(req.method, req.url).headers(req.headers);
            if let Some(body) = req.body {
                builder = builder.body(body);
            }
            let resp = builder.send().await.map_err(|err| map_reqwest_err(&err))?;
            let status = resp.status();
            let headers = resp.headers().clone();
            if resp.content_length().is_some_and(|len| len > limit) {
                return Err(PortError::TooLarge { limit });
            }
            let body = resp
                .bytes_stream()
                .map_err(|err| map_reqwest_err(&err))
                .try_fold(Vec::new(), |mut acc, chunk| async move {
                    if (acc.len() as u64).saturating_add(chunk.len() as u64) > limit {
                        return Err(PortError::TooLarge { limit });
                    }
                    acc.extend_from_slice(&chunk);
                    Ok(acc)
                })
                .await?;
            Ok(HttpResponse {
                status,
                headers,
                body: Bytes::from(body),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use prusik_atproto::K256Signer;
    use prusik_ports::ManualClock;
    use prusik_testutil::{MockHttpClient, ok_json_response};
    use serde_json::json;

    use super::*;

    fn make_ed25519_authorized_key(seed: u8) -> String {
        let mut blob = Vec::new();
        blob.extend_from_slice(&(11u32).to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&(32u32).to_be_bytes());
        blob.extend_from_slice(&[seed; 32]);
        format!("ssh-ed25519 {} test@prusik", STANDARD.encode(blob))
    }

    #[test]
    fn owner_claim_distinguishes_dids_handles_and_git_username() {
        assert!(matches!(
            OwnerClaim::parse("did:plc:alice123"),
            Some(OwnerClaim::Did(_))
        ));
        assert!(matches!(
            OwnerClaim::parse("so1ve.dev"),
            Some(OwnerClaim::Handle(_))
        ));
        assert_eq!(OwnerClaim::parse("git"), None);
        assert_eq!(OwnerClaim::parse("did:invalid"), None);
    }

    #[tokio::test]
    async fn identity_key_resolver_caches_pds_keys_for_30_seconds() {
        let signer = K256Signer::from_slice(&[4u8; 32]).unwrap();
        let did = AccountDid::new("did:plc:alicekeycache123456").unwrap();
        let key_line = make_ed25519_authorized_key(0x55);

        let key_line_for_handler = key_line.clone();
        let multikey = signer.multikey();
        let http = Arc::new(MockHttpClient::with_handler(move |req| {
            if req.url.path().ends_with("com.atproto.repo.listRecords") {
                let query = req.url.query().unwrap_or("");
                let records = if query.contains("org.tangled.key.sshKey") {
                    json!({
                        "records": [{ "value": { "publicKey": key_line_for_handler } }]
                    })
                } else {
                    json!({ "records": [] })
                };
                return Ok(ok_json_response(&records));
            }
            Ok(ok_json_response(&json!({
                "id": "did:plc:alicekeycache123456",
                "alsoKnownAs": ["at://alice.example.com"],
                "verificationMethod": [{
                    "id": "did:plc:alicekeycache123456#atproto",
                    "type": "Multikey",
                    "publicKeyMultibase": multikey,
                }],
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://pds.example.com",
                }]
            })))
        }));

        let clock = Arc::new(ManualClock::new(1_700_000_000_000_000));
        let identities = Arc::new(IdentityCache::new(
            Url::parse("https://plc.directory").unwrap(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let resolver = IdentityKeyResolver::new(
            identities,
            Arc::clone(&http) as Arc<dyn HttpClient>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

        let claim = OwnerClaim::Did(did);
        let (id1, keys1) = resolver.resolve_identity_and_keys(&claim).await.unwrap();
        assert_eq!(id1.did.as_str(), "did:plc:alicekeycache123456");
        assert_eq!(keys1.len(), 1);
        let reqs_after_first = http.recorded_requests().len();

        // Within 30s TTL: zero additional HTTP requests
        clock.advance_secs(29);
        let (_id2, keys2) = resolver.resolve_identity_and_keys(&claim).await.unwrap();
        assert_eq!(keys2, keys1);
        assert_eq!(http.recorded_requests().len(), reqs_after_first);

        // Past 30s TTL: re-fetches PDS keys
        clock.advance_secs(2);
        let (_id3, keys3) = resolver.resolve_identity_and_keys(&claim).await.unwrap();
        assert_eq!(keys3, keys1);
        assert!(http.recorded_requests().len() > reqs_after_first);
    }
}
