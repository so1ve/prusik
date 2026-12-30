use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use http::{HeaderValue, header};
use prusik_ports::{Clock, HttpClient, HttpRequest};
use prusik_types::{AccountDid, Handle};
use serde::Deserialize;
use url::Url;

use crate::AtprotoError;
use crate::keys::{KeyCodec, KeyError, PublicKey, decode_multikey};
use crate::plc::{
    ATPROTO_METHOD, ATPROTO_PDS_SERVICE, KNOT_HOME_SERVICE, KNOT_HOME_TYPE, PDS_SERVICE_TYPE,
    TANGLED_INDEXER_SERVICE, TANGLED_INDEXER_TYPE,
};

/// Cloudflare DNS-over-HTTPS JSON endpoint used for `_atproto.<handle>` TXT
/// lookups across both native and `wasm32-unknown-unknown` runtimes.
pub const DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";

const DNS_RR_TYPE_TXT: u16 = 16;
const DNS_RCODE_NOERROR: u16 = 0;
const DNS_RCODE_SERVFAIL: u16 = 2;
const LEGACY_K256_KIND: &str = "EcdsaSecp256k1VerificationKey2019";
const LEGACY_P256_KIND: &str = "EcdsaSecp256r1VerificationKey2019";
const DEFAULT_POSITIVE_TTL_SECS: i64 = 300;
const DEFAULT_NEGATIVE_TTL_SECS: i64 = 30;
const DEFAULT_MAX_ENTRIES: usize = 4096;

/// Resolved ATProto account or service identity extracted from a W3C DID
/// document.
///
/// Service DIDs (such as Tangled Spindles and Indexers) publish `#atproto`
/// verification keys without `#atproto_pds`, so `pds` is optional and callers
/// that require a PDS endpoint should use [`Self::pds`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub did: AccountDid,
    pub handles: Vec<Handle>,
    pub signing_key: PublicKey,
    pub pds: Option<Url>,
    pub knot_endpoint: Option<Url>,
    pub indexer_endpoint: Option<Url>,
}

impl ResolvedIdentity {
    pub fn pds(&self) -> Result<&Url, AtprotoError> {
        self.pds.as_ref().ok_or(AtprotoError::MissingPds)
    }

    pub fn primary_handle(&self) -> Option<&Handle> {
        self.handles.first()
    }

    pub fn claims_handle(&self, handle: &Handle) -> bool {
        self.handles.iter().any(|h| h == handle)
    }
}

#[derive(Deserialize)]
struct DidDocWire {
    id: String,
    #[serde(rename = "alsoKnownAs", default)]
    also_known_as: Vec<String>,
    #[serde(rename = "verificationMethod", default)]
    verification_method: Vec<VerificationMethodWire>,
    #[serde(default)]
    service: Vec<ServiceWire>,
}

#[derive(Deserialize)]
struct VerificationMethodWire {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "publicKeyMultibase")]
    public_key_multibase: Option<String>,
}

#[derive(Deserialize)]
struct ServiceWire {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "serviceEndpoint")]
    service_endpoint: Option<serde_json::Value>,
}

/// Computes the HTTP(S) document URL for a `did:plc` or `did:web` identifier.
pub fn document_url(did: &AccountDid, plc_directory: &Url) -> Result<Url, AtprotoError> {
    let raw = did.as_str();
    if raw.starts_with("did:plc:") {
        let base = plc_directory.as_str().trim_end_matches('/');
        Url::parse(&format!("{base}/{raw}"))
            .map_err(|_| AtprotoError::UnresolvableDid(raw.to_owned()))
    } else if let Some(rest) = raw.strip_prefix("did:web:") {
        web_document_url(rest).ok_or_else(|| AtprotoError::UnresolvableDid(raw.to_owned()))
    } else {
        Err(AtprotoError::UnsupportedDidMethod(raw.to_owned()))
    }
}

fn web_document_url(rest: &str) -> Option<Url> {
    let mut segments = rest.split(':');
    let authority = segments.next().filter(|s| !s.is_empty())?;
    let host = authority.replace("%3A", ":").replace("%3a", ":");
    let path: Vec<&str> = segments.collect();
    let tail = if path.is_empty() {
        ".well-known/did.json".to_owned()
    } else if path.iter().any(|seg| seg.is_empty()) {
        return None;
    } else {
        format!("{}/did.json", path.join("/"))
    };
    Url::parse(&format!("https://{host}/{tail}")).ok()
}

/// Parses a W3C/ATProto DID document JSON payload and verifies its `id` matches
/// `expected_did`.
pub fn parse_did_document(
    expected_did: &AccountDid,
    body: &[u8],
) -> Result<ResolvedIdentity, AtprotoError> {
    let doc: DidDocWire =
        serde_json::from_slice(body).map_err(|e| AtprotoError::MalformedDocument(e.to_string()))?;
    if AccountDid::new(&doc.id).ok().as_ref() != Some(expected_did) {
        return Err(AtprotoError::DidMismatch {
            requested: expected_did.as_str().to_owned(),
            document: doc.id,
        });
    }

    let atproto_fragment = format!("#{ATPROTO_METHOD}");
    let signing_key = doc
        .verification_method
        .iter()
        .find(|vm| {
            vm.id.ends_with(&atproto_fragment)
                && matches!(
                    vm.kind.as_str(),
                    "Multikey" | LEGACY_K256_KIND | LEGACY_P256_KIND
                )
                && vm.public_key_multibase.is_some()
        })
        .ok_or(AtprotoError::MissingSigningKey)
        .and_then(extract_method_key)?;

    let pds_fragment = format!("#{ATPROTO_PDS_SERVICE}");
    let pds = doc
        .service
        .iter()
        .find(|s| s.id.ends_with(&pds_fragment) && s.kind == PDS_SERVICE_TYPE)
        .and_then(|s| s.service_endpoint.as_ref()?.as_str())
        .map(parse_http_url)
        .transpose()?;

    let knot_fragment = format!("#{KNOT_HOME_SERVICE}");
    let knot_endpoint = doc
        .service
        .iter()
        .find(|s| s.id.ends_with(&knot_fragment) && s.kind == KNOT_HOME_TYPE)
        .and_then(|s| s.service_endpoint.as_ref()?.as_str())
        .and_then(|s| parse_http_url(s).ok());

    let indexer_fragment = format!("#{TANGLED_INDEXER_SERVICE}");
    let indexer_endpoint = doc
        .service
        .iter()
        .find(|s| s.id.ends_with(&indexer_fragment) && s.kind == TANGLED_INDEXER_TYPE)
        .and_then(|s| s.service_endpoint.as_ref()?.as_str())
        .and_then(|s| parse_http_url(s).ok());

    let handles = doc
        .also_known_as
        .iter()
        .filter_map(|aka| {
            let prefix = aka.get(..5)?;
            prefix.eq_ignore_ascii_case("at://").then(|| &aka[5..])
        })
        .filter_map(|h| Handle::new(h).ok())
        .collect();

    Ok(ResolvedIdentity {
        did: expected_did.clone(),
        handles,
        signing_key,
        pds,
        knot_endpoint,
        indexer_endpoint,
    })
}

fn extract_method_key(vm: &VerificationMethodWire) -> Result<PublicKey, AtprotoError> {
    let multibase = vm
        .public_key_multibase
        .as_deref()
        .ok_or(AtprotoError::MissingSigningKey)?;
    match vm.kind.as_str() {
        "Multikey" => Ok(decode_multikey(multibase)?),
        LEGACY_K256_KIND => decode_legacy_key(KeyCodec::Secp256k1, multibase),
        LEGACY_P256_KIND => decode_legacy_key(KeyCodec::P256, multibase),
        _ => Err(AtprotoError::MissingSigningKey),
    }
}

fn decode_legacy_key(codec: KeyCodec, multibase: &str) -> Result<PublicKey, AtprotoError> {
    let encoded = multibase
        .strip_prefix('z')
        .ok_or(KeyError::MissingMultibasePrefix)?;
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|e| KeyError::InvalidBase58(e.to_string()))?;
    Ok(PublicKey { codec, bytes })
}

fn parse_http_url(raw: &str) -> Result<Url, AtprotoError> {
    let url = Url::parse(raw).map_err(|_| AtprotoError::BadEndpoint(raw.to_owned()))?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return Err(AtprotoError::BadEndpoint(raw.to_owned()));
    }
    Ok(url)
}

/// Resolves a `did:plc` or `did:web` directly over [`HttpClient`] without
/// caching.
pub async fn resolve_did(
    http: &dyn HttpClient,
    plc_directory: &Url,
    did: &AccountDid,
) -> Result<ResolvedIdentity, AtprotoError> {
    let url = document_url(did, plc_directory)?;
    let resp = http.execute(HttpRequest::get(url)).await?;
    if !resp.status.is_success() {
        let code = resp.status.as_u16();
        return if matches!(code, 404 | 410) {
            Err(AtprotoError::DidGone {
                did: did.clone(),
                status: code,
            })
        } else {
            Err(AtprotoError::HttpStatus { status: code })
        };
    }
    parse_did_document(did, &resp.body)
}

#[derive(Deserialize)]
struct DohResponse {
    #[serde(rename = "Status", default)]
    status: Option<u16>,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rr_type: u16,
    #[serde(default)]
    data: String,
}

/// Unquotes an RFC 1035 / DNS-JSON TXT `data` string (handling single quoted
/// strings, multi-chunk `"part1" "part2"` records, backslash escapes, and raw
/// unquoted values).
fn unquote_txt_record(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.starts_with('"') {
        return Some(trimmed.to_owned());
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch != '"' {
            return None;
        }
        chars.next();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    let escaped = chars.next()?;
                    out.push(escaped);
                }
                other => out.push(other),
            }
        }
        if !closed {
            return None;
        }
    }
    Some(out)
}

/// Resolves an ATProto handle to its claimed DID via DNS-over-HTTPS TXT lookup
/// of `_atproto.<handle>` (`application/dns-json`).
///
/// Returns `Ok(Some(did))` only when TXT answers contain a single unambiguous
/// valid `did=<AccountDid>` entry per the ATProto Handle Resolution spec, and
/// `Ok(None)` when no valid single `did=` TXT answer is present.
pub async fn resolve_handle_dns_txt(
    http: &dyn HttpClient,
    handle: &Handle,
) -> Result<Option<AccountDid>, AtprotoError> {
    let mut url =
        Url::parse(DOH_ENDPOINT).map_err(|_| AtprotoError::HandleUnresolvable(handle.clone()))?;
    url.query_pairs_mut()
        .append_pair("name", &format!("_atproto.{}", handle.as_str()))
        .append_pair("type", "TXT");

    let mut req = HttpRequest::get(url);
    req.headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("application/dns-json"),
    );

    let resp = http.execute(req).await?;
    if !resp.status.is_success() {
        let code = resp.status.as_u16();
        return if code == 429 || (500..600).contains(&code) {
            Err(AtprotoError::HttpStatus { status: code })
        } else {
            Ok(None)
        };
    }

    let Ok(parsed) = serde_json::from_slice::<DohResponse>(&resp.body) else {
        return Ok(None);
    };
    if let Some(rcode) = parsed.status
        && rcode != DNS_RCODE_NOERROR
    {
        return if rcode == DNS_RCODE_SERVFAIL {
            Err(AtprotoError::HttpStatus { status: 503 })
        } else {
            Ok(None)
        };
    }

    let mut distinct = BTreeSet::new();
    let mut first_did: Option<AccountDid> = None;
    for ans in parsed.answer {
        if ans.rr_type != DNS_RR_TYPE_TXT {
            continue;
        }
        let Some(txt) = unquote_txt_record(&ans.data) else {
            continue;
        };
        let Some(value) = txt.trim().strip_prefix("did=").map(str::trim) else {
            continue;
        };
        let Ok(did) = AccountDid::new(value) else {
            return Ok(None);
        };
        if distinct.insert(did.as_str().to_owned()) && first_did.is_none() {
            first_did = Some(did);
        }
    }

    if distinct.len() == 1 {
        Ok(first_did)
    } else {
        Ok(None)
    }
}

/// Resolves an ATProto handle to its claimed DID via `https://<handle>/.well-known/atproto-did`.
pub async fn resolve_handle_well_known(
    http: &dyn HttpClient,
    handle: &Handle,
) -> Result<AccountDid, AtprotoError> {
    let url = Url::parse(&format!(
        "https://{}/.well-known/atproto-did",
        handle.as_str()
    ))
    .map_err(|_| AtprotoError::HandleUnresolvable(handle.clone()))?;
    let resp = http.execute(HttpRequest::get(url)).await?;
    if !resp.status.is_success() {
        let code = resp.status.as_u16();
        return if code == 429 || (500..600).contains(&code) {
            Err(AtprotoError::HttpStatus { status: code })
        } else {
            Err(AtprotoError::HandleUnresolvable(handle.clone()))
        };
    }
    let text = std::str::from_utf8(&resp.body)
        .map_err(|_| AtprotoError::HandleUnresolvable(handle.clone()))?
        .trim();
    AccountDid::new(text).map_err(|_| AtprotoError::HandleUnresolvable(handle.clone()))
}

async fn resolve_handle_did(
    http: &dyn HttpClient,
    handle: &Handle,
) -> Result<AccountDid, AtprotoError> {
    match resolve_handle_dns_txt(http, handle).await {
        Ok(Some(did)) => Ok(did),
        Ok(None) => resolve_handle_well_known(http, handle).await,
        Err(dns_err) => match resolve_handle_well_known(http, handle).await {
            Ok(did) => Ok(did),
            Err(_) if dns_err.is_transient() => Err(dns_err),
            Err(wk_err) => Err(wk_err),
        },
    }
}

#[derive(Clone)]
enum CachedOutcome<T> {
    Found(T),
    Negative,
}

struct TtlEntry<V> {
    value: V,
    expires_at_secs: i64,
}

struct TtlMap<K, V> {
    entries: HashMap<K, TtlEntry<V>>,
    max_entries: usize,
}

impl<K: Eq + Hash, V: Clone> TtlMap<K, V> {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
        }
    }

    fn get(&self, key: &K, now_secs: i64) -> Option<V> {
        self.entries
            .get(key)
            .filter(|entry| entry.expires_at_secs > now_secs)
            .map(|entry| entry.value.clone())
    }

    fn insert(&mut self, key: K, value: V, expires_at_secs: i64, now_secs: i64) {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.entries
                .retain(|_, entry| entry.expires_at_secs > now_secs);
            if self.entries.len() >= self.max_entries {
                self.entries.clear();
            }
        }
        if self.max_entries > 0 {
            self.entries.insert(
                key,
                TtlEntry {
                    value,
                    expires_at_secs,
                },
            );
        }
    }
}

/// Portable, lock-light TTL cache for DID documents and handle resolutions.
///
/// Works identically on native multi-threaded runtimes and
/// `wasm32-unknown-unknown`.
pub struct IdentityCache {
    plc_directory: Url,
    clock: Arc<dyn Clock>,
    dids: Mutex<TtlMap<AccountDid, CachedOutcome<ResolvedIdentity>>>,
    handles: Mutex<TtlMap<Handle, CachedOutcome<AccountDid>>>,
}

impl IdentityCache {
    pub fn new(plc_directory: Url, clock: Arc<dyn Clock>) -> Self {
        Self {
            plc_directory,
            clock,
            dids: Mutex::new(TtlMap::new(DEFAULT_MAX_ENTRIES)),
            handles: Mutex::new(TtlMap::new(DEFAULT_MAX_ENTRIES)),
        }
    }

    pub fn now_unix_seconds(&self) -> i64 {
        self.clock.now_unix_seconds()
    }

    /// Resolves `did` using the TTL cache, fetching from PLC / `did:web` on
    /// miss or expiry.
    pub async fn resolve(
        &self,
        http: &dyn HttpClient,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        let now = self.clock.now_unix_seconds();
        if let Some(outcome) = self.dids.lock().unwrap().get(did, now) {
            return match outcome {
                CachedOutcome::Found(identity) => Ok(identity),
                CachedOutcome::Negative => {
                    Err(AtprotoError::NegativelyCached(did.as_str().to_owned()))
                }
            };
        }
        self.refresh(http, did).await
    }

    /// Bypasses the cache and fetches a fresh DID document (used on JWT
    /// verification failure to handle signing key rotation).
    pub async fn refresh(
        &self,
        http: &dyn HttpClient,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        match resolve_did(http, &self.plc_directory, did).await {
            Ok(identity) => {
                let now = self.clock.now_unix_seconds();
                self.dids.lock().unwrap().insert(
                    did.clone(),
                    CachedOutcome::Found(identity.clone()),
                    now.saturating_add(DEFAULT_POSITIVE_TTL_SECS),
                    now,
                );
                Ok(identity)
            }
            Err(err) => {
                if err.warrants_negative_cache() {
                    let now = self.clock.now_unix_seconds();
                    self.dids.lock().unwrap().insert(
                        did.clone(),
                        CachedOutcome::Negative,
                        now.saturating_add(DEFAULT_NEGATIVE_TTL_SECS),
                        now,
                    );
                }
                Err(err)
            }
        }
    }

    /// Resolves and bidirectionally verifies a handle, caching the handle ->
    /// DID mapping.
    pub async fn resolve_handle(
        &self,
        http: &dyn HttpClient,
        handle: &Handle,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        let now = self.clock.now_unix_seconds();
        let cached_did = self.handles.lock().unwrap().get(handle, now);
        let did = match cached_did {
            Some(CachedOutcome::Found(did)) => did,
            Some(CachedOutcome::Negative) => {
                return Err(AtprotoError::NegativelyCached(handle.as_str().to_owned()));
            }
            None => match resolve_handle_did(http, handle).await {
                Ok(did) => {
                    let now = self.clock.now_unix_seconds();
                    self.handles.lock().unwrap().insert(
                        handle.clone(),
                        CachedOutcome::Found(did.clone()),
                        now.saturating_add(DEFAULT_POSITIVE_TTL_SECS),
                        now,
                    );
                    did
                }
                Err(err) => {
                    if err.warrants_negative_cache() {
                        let now = self.clock.now_unix_seconds();
                        self.handles.lock().unwrap().insert(
                            handle.clone(),
                            CachedOutcome::Negative,
                            now.saturating_add(DEFAULT_NEGATIVE_TTL_SECS),
                            now,
                        );
                    }
                    return Err(err);
                }
            },
        };

        let identity = self.resolve(http, &did).await?;
        if !identity.claims_handle(handle) {
            return Err(AtprotoError::HandleMismatch {
                handle: handle.clone(),
                did,
            });
        }
        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use prusik_ports::{HttpResponse, PortError};
    use prusik_testutil::{ManualClock, MockHttpClient, ok_bytes_response, ok_json_response};
    use serde_json::json;

    use super::*;
    use crate::keys::K256Signer;

    fn status_response(status: http::StatusCode) -> HttpResponse {
        HttpResponse {
            status,
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
        }
    }

    fn new_cache(clock: &Arc<ManualClock>) -> IdentityCache {
        IdentityCache::new(
            Url::parse("https://plc.directory").unwrap(),
            Arc::clone(clock) as Arc<dyn Clock>,
        )
    }

    fn mock_doh_actor(
        did: &str,
        handle: &str,
        multikey: &str,
        well_known_did: Option<&'static str>,
        doh_reply: impl Fn(&HttpRequest) -> Result<HttpResponse, PortError> + Send + Sync + 'static,
    ) -> MockHttpClient {
        let http = MockHttpClient::new();
        http.register_did_actor(did, handle, multikey, Some("https://pds.example.com"), None);
        http.set_handler(move |req| {
            if req.url.host_str() == Some("cloudflare-dns.com") {
                return Some(doh_reply(req));
            }
            if req.url.path() == "/.well-known/atproto-did"
                && let Some(wk) = well_known_did
            {
                return Some(Ok(ok_bytes_response(wk.as_bytes().to_vec())));
            }
            None
        });
        http
    }

    #[test]
    fn document_url_handles_did_plc_and_did_web_variants() {
        let plc = Url::parse("https://plc.directory").unwrap();
        assert_eq!(
            document_url(&AccountDid::new("did:plc:squid").unwrap(), &plc)
                .unwrap()
                .as_str(),
            "https://plc.directory/did:plc:squid"
        );
        assert_eq!(
            document_url(&AccountDid::new("did:web:example.com").unwrap(), &plc)
                .unwrap()
                .as_str(),
            "https://example.com/.well-known/did.json"
        );
        assert_eq!(
            document_url(
                &AccountDid::new("did:web:example.com:users:alice").unwrap(),
                &plc
            )
            .unwrap()
            .as_str(),
            "https://example.com/users/alice/did.json"
        );
        assert_eq!(
            document_url(&AccountDid::new("did:web:localhost%3A3000").unwrap(), &plc)
                .unwrap()
                .as_str(),
            "https://localhost:3000/.well-known/did.json"
        );
    }

    #[test]
    fn identity_cache_serves_hits_expires_and_refreshes() {
        let signer = K256Signer::from_slice(&[2u8; 32]).unwrap();
        let did = AccountDid::new("did:plc:alice").unwrap();
        let http = MockHttpClient::new();
        http.register_did_actor(
            "did:plc:alice",
            "alice.example.com",
            &signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );

        let clock = Arc::new(ManualClock::new(1_000_000_000)); // 1000s
        let cache = new_cache(&clock);

        futures::executor::block_on(async {
            let id1 = cache.resolve(&http, &did).await.unwrap();
            assert_eq!(id1.handles, vec![Handle::new("alice.example.com").unwrap()]);
            assert_eq!(http.recorded_requests().len(), 1);

            // Second resolve hits cache
            let _ = cache.resolve(&http, &did).await.unwrap();
            assert_eq!(http.recorded_requests().len(), 1);

            // Refresh bypasses cache
            let _ = cache.refresh(&http, &did).await.unwrap();
            assert_eq!(http.recorded_requests().len(), 2);

            // Advance past TTL -> re-fetches
            clock.advance_secs(301);
            let _ = cache.resolve(&http, &did).await.unwrap();
            assert_eq!(http.recorded_requests().len(), 3);
        });
    }

    #[test]
    fn identity_cache_negative_caches_permanent_errors_not_transients_and_bounds_entries() {
        let signer = K256Signer::from_slice(&[10u8; 32]).unwrap();
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let cache = new_cache(&clock);

        let missing = AccountDid::new("did:plc:missing").unwrap();
        let malformed = AccountDid::new("did:plc:malformed").unwrap();
        let transient_503 = AccountDid::new("did:plc:flaky503").unwrap();
        let transient_429 = AccountDid::new("did:plc:flaky429").unwrap();

        let http = MockHttpClient::new();
        http.register_did_doc(malformed.as_str(), b"{not valid json".to_vec());
        http.set_handler(|req| match req.url.path() {
            "/did:plc:flaky503" => Some(Ok(status_response(http::StatusCode::SERVICE_UNAVAILABLE))),
            "/did:plc:flaky429" => Some(Ok(status_response(http::StatusCode::TOO_MANY_REQUESTS))),
            _ => None,
        });

        futures::executor::block_on(async {
            // 404 -> DidGone, then cached as NegativelyCached without another
            // HTTP call.
            let err1 = cache.resolve(&http, &missing).await.unwrap_err();
            assert!(matches!(err1, AtprotoError::DidGone { status: 404, .. }));
            assert_eq!(http.recorded_requests().len(), 1);
            let err2 = cache.resolve(&http, &missing).await.unwrap_err();
            assert!(matches!(err2, AtprotoError::NegativelyCached(_)));
            assert_eq!(http.recorded_requests().len(), 1);

            // Malformed DID doc -> MalformedDocument, then NegativelyCached.
            let bad1 = cache.resolve(&http, &malformed).await.unwrap_err();
            assert!(matches!(bad1, AtprotoError::MalformedDocument(_)));
            let reqs_after_bad = http.recorded_requests().len();
            let bad2 = cache.resolve(&http, &malformed).await.unwrap_err();
            assert!(matches!(bad2, AtprotoError::NegativelyCached(_)));
            assert_eq!(http.recorded_requests().len(), reqs_after_bad);

            // Transient 503 and 429 are NEVER negatively cached.
            http.clear_recorded();
            assert!(matches!(
                cache.resolve(&http, &transient_503).await.unwrap_err(),
                AtprotoError::HttpStatus { status: 503 }
            ));
            assert!(matches!(
                cache.resolve(&http, &transient_503).await.unwrap_err(),
                AtprotoError::HttpStatus { status: 503 }
            ));
            assert!(matches!(
                cache.resolve(&http, &transient_429).await.unwrap_err(),
                AtprotoError::HttpStatus { status: 429 }
            ));
            assert!(matches!(
                cache.resolve(&http, &transient_429).await.unwrap_err(),
                AtprotoError::HttpStatus { status: 429 }
            ));
            assert_eq!(http.recorded_requests().len(), 4);

            // Negative TTL expiry (30s): after 31s, re-fetches and sees newly
            // registered doc.
            http.register_did_actor(
                missing.as_str(),
                "missing.example.com",
                &signer.multikey(),
                Some("https://pds.example.com"),
                None,
            );
            clock.advance_secs(DEFAULT_NEGATIVE_TTL_SECS as u64 + 1);
            let recovered = cache.resolve(&http, &missing).await.unwrap();
            assert_eq!(recovered.did, missing);

            // max_entries bound applies to negative entries (both dids and
            // handles).
            let bounded_clock = Arc::new(ManualClock::new(2_000_000_000));
            let bounded = new_cache(&bounded_clock);
            bounded.dids.lock().unwrap().max_entries = 2;
            bounded.handles.lock().unwrap().max_entries = 2;
            let not_found_http = MockHttpClient::new();

            for i in 0..4 {
                let did = AccountDid::new(format!("did:plc:absent{i}")).unwrap();
                let _ = bounded.resolve(&not_found_http, &did).await.unwrap_err();
                assert!(bounded.dids.lock().unwrap().entries.len() <= 2);

                let handle = Handle::new(format!("absent{i}.example.com")).unwrap();
                let _ = bounded
                    .resolve_handle(&not_found_http, &handle)
                    .await
                    .unwrap_err();
                assert!(bounded.handles.lock().unwrap().entries.len() <= 2);
            }
            // The latest negative handle is still cached and returns
            // NegativelyCached.
            let latest_handle = Handle::new("absent3.example.com").unwrap();
            let reqs_before = not_found_http.recorded_requests().len();
            assert!(matches!(
                bounded
                    .resolve_handle(&not_found_http, &latest_handle)
                    .await
                    .unwrap_err(),
                AtprotoError::NegativelyCached(_)
            ));
            assert_eq!(not_found_http.recorded_requests().len(), reqs_before);
        });
    }

    #[test]
    fn resolve_handle_enforces_bidirectional_also_known_as() {
        let signer = K256Signer::from_slice(&[3u8; 32]).unwrap();
        let http = mock_doh_actor(
            "did:plc:bob",
            "bob.example.com",
            &signer.multikey(),
            Some("did:plc:bob\n"),
            |_req| Ok(status_response(http::StatusCode::NOT_FOUND)),
        );
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let cache = new_cache(&clock);

        futures::executor::block_on(async {
            let ok = cache
                .resolve_handle(&http, &Handle::new("bob.example.com").unwrap())
                .await
                .unwrap();
            assert_eq!(ok.did.as_str(), "did:plc:bob");

            let err = cache
                .resolve_handle(&http, &Handle::new("impostor.example.com").unwrap())
                .await
                .unwrap_err();
            assert!(matches!(err, AtprotoError::HandleMismatch { .. }));
        });
    }

    #[test]
    fn resolve_handle_uses_doh_txt_first_and_verifies_case_insensitive_also_known_as() {
        let signer = K256Signer::from_slice(&[4u8; 32]).unwrap();
        let http = MockHttpClient::new();
        http.register_did_doc(
            "did:plc:so1ve",
            serde_json::to_vec(&json!({
                "id": "did:plc:so1ve",
                "alsoKnownAs": ["AT://So1ve.DEV"],
                "verificationMethod": [{
                    "id": "did:plc:so1ve#atproto",
                    "type": "Multikey",
                    "controller": "did:plc:so1ve",
                    "publicKeyMultibase": signer.multikey()
                }],
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://pds.example.com"
                }]
            }))
            .unwrap(),
        );
        http.set_handler(|req| {
            if req.url.host_str() == Some("cloudflare-dns.com") {
                assert_eq!(req.url.path(), "/dns-query");
                assert_eq!(
                    req.headers
                        .get(header::ACCEPT)
                        .and_then(|v| v.to_str().ok()),
                    Some("application/dns-json")
                );
                let query = req.url.query().unwrap_or("");
                assert!(query.contains("name=_atproto.so1ve.dev"));
                assert!(query.contains("type=TXT"));
                return Some(Ok(ok_json_response(&json!({
                    "Status": 0,
                    "Answer": [
                        { "name": "_atproto.so1ve.dev", "type": 5, "data": "target.example.com." },
                        { "name": "_atproto.so1ve.dev", "type": 16, "data": "\"v=spf1 -all\"" },
                        { "name": "_atproto.so1ve.dev", "type": 16, "data": "\"did=did:plc:\" \"so1ve\"" }
                    ]
                }))));
            }
            if req.url.path() == "/.well-known/atproto-did" {
                panic!("well-known must not be called when DoH TXT succeeds");
            }
            None
        });

        let clock = Arc::new(ManualClock::new(2_000_000_000));
        let cache = new_cache(&clock);

        futures::executor::block_on(async {
            let cached1 = cache
                .resolve_handle(&http, &Handle::new("SO1VE.DEV").unwrap())
                .await
                .unwrap();
            assert_eq!(cached1.did.as_str(), "did:plc:so1ve");
            assert_eq!(cached1.handles, vec![Handle::new("so1ve.dev").unwrap()]);
            let count_after_first = http.recorded_requests().len();
            assert_eq!(count_after_first, 2); // DoH + PLC

            let cached2 = cache
                .resolve_handle(&http, &Handle::new("so1ve.dev").unwrap())
                .await
                .unwrap();
            assert_eq!(cached2.did.as_str(), "did:plc:so1ve");
            assert_eq!(http.recorded_requests().len(), count_after_first);
        });
    }

    #[test]
    fn resolve_handle_falls_back_to_well_known_on_doh_failure_non_200_or_ambiguous_txt() {
        let signer = K256Signer::from_slice(&[5u8; 32]).unwrap();
        let mk = signer.multikey();
        let clock = Arc::new(ManualClock::new(2_000_000_000));
        let handle = Handle::new("carol.example.com").unwrap();

        // 1. DoH returns HTTP 500 -> falls back to .well-known/atproto-did
        let http_500 = mock_doh_actor(
            "did:plc:carol",
            "carol.example.com",
            &mk,
            Some("did:plc:carol"),
            |_| Ok(status_response(http::StatusCode::INTERNAL_SERVER_ERROR)),
        );
        let id = futures::executor::block_on(new_cache(&clock).resolve_handle(&http_500, &handle))
            .unwrap();
        assert_eq!(id.did.as_str(), "did:plc:carol");

        // 2. DoH network error -> falls back to .well-known/atproto-did
        let http_err = mock_doh_actor(
            "did:plc:carol",
            "carol.example.com",
            &mk,
            Some("did:plc:carol"),
            |_| Err(PortError::Unavailable("dns offline".into())),
        );
        let id = futures::executor::block_on(new_cache(&clock).resolve_handle(&http_err, &handle))
            .unwrap();
        assert_eq!(id.did.as_str(), "did:plc:carol");

        // 3. Ambiguous DoH TXT (two distinct did= entries) -> rejected by
        // resolve_handle_dns_txt and fails when .well-known is 404.
        let http_ambiguous =
            mock_doh_actor("did:plc:carol", "carol.example.com", &mk, None, |_| {
                Ok(ok_json_response(&json!({
                    "Status": 0,
                    "Answer": [
                        { "type": 16, "data": "\"did=did:plc:carol\"" },
                        { "type": 16, "data": "\"did=did:plc:other\"" }
                    ]
                })))
            });
        futures::executor::block_on(async {
            assert_eq!(
                resolve_handle_dns_txt(&http_ambiguous, &handle)
                    .await
                    .unwrap(),
                None
            );
            let err = new_cache(&clock)
                .resolve_handle(&http_ambiguous, &handle)
                .await
                .unwrap_err();
            assert!(matches!(err, AtprotoError::HandleUnresolvable(_)));
        });

        // 4. Malformed did= TXT entry alongside a valid one -> rejected by DNS.
        let http_bad_did = mock_doh_actor("did:plc:carol", "carol.example.com", &mk, None, |_| {
            Ok(ok_json_response(&json!({
                "Status": 0,
                "Answer": [
                    { "type": 16, "data": "\"did=did:plc:carol\"" },
                    { "type": 16, "data": "\"did=not-a-valid-did\"" }
                ]
            })))
        });
        assert_eq!(
            futures::executor::block_on(resolve_handle_dns_txt(&http_bad_did, &handle)).unwrap(),
            None
        );
    }

    #[test]
    fn parse_did_document_allows_service_dids_without_pds_and_extracts_indexer_endpoint() {
        let p256_key = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
        let p256_mk = crate::keys::encode_multikey(
            KeyCodec::P256,
            p256_key.verifying_key().to_sec1_point(true).as_bytes(),
        );
        let spindle_did = AccountDid::new("did:web:spindle.tangled.network").unwrap();
        let spindle_doc = serde_json::to_vec(&json!({
            "id": "did:web:spindle.tangled.network",
            "verificationMethod": [{
                "id": "did:web:spindle.tangled.network#atproto",
                "type": "Multikey",
                "controller": "did:web:spindle.tangled.network",
                "publicKeyMultibase": p256_mk,
            }],
            "service": [{
                "id": "#tangled_spindle",
                "type": "TangledSpindle",
                "serviceEndpoint": "https://spindle.tangled.network",
            }]
        }))
        .unwrap();

        let spindle_id = parse_did_document(&spindle_did, &spindle_doc).unwrap();
        assert_eq!(spindle_id.signing_key.codec, KeyCodec::P256);
        assert_eq!(spindle_id.pds, None);
        assert!(matches!(spindle_id.pds(), Err(AtprotoError::MissingPds)));
        assert_eq!(spindle_id.indexer_endpoint, None);

        let k256_signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
        let mirror_did = AccountDid::new("did:web:mirror.tangled.network").unwrap();
        let mirror_doc = serde_json::to_vec(&json!({
            "id": "did:web:mirror.tangled.network",
            "verificationMethod": [{
                "id": "did:web:mirror.tangled.network#atproto",
                "type": "Multikey",
                "controller": "did:web:mirror.tangled.network",
                "publicKeyMultibase": k256_signer.multikey(),
            }],
            "service": [{
                "id": "#tangled_indexer",
                "type": "TangledIndexer",
                "serviceEndpoint": "https://mirror.tangled.network",
            }]
        }))
        .unwrap();

        let mirror_id = parse_did_document(&mirror_did, &mirror_doc).unwrap();
        assert_eq!(mirror_id.signing_key.codec, KeyCodec::Secp256k1);
        assert_eq!(mirror_id.pds, None);
        assert!(matches!(mirror_id.pds(), Err(AtprotoError::MissingPds)));
        assert_eq!(
            mirror_id.indexer_endpoint.as_ref().map(Url::as_str),
            Some("https://mirror.tangled.network/")
        );

        // Present but malformed #atproto_pds still fails with BadEndpoint.
        let bad_pds_doc = serde_json::to_vec(&json!({
            "id": "did:web:mirror.tangled.network",
            "verificationMethod": [{
                "id": "did:web:mirror.tangled.network#atproto",
                "type": "Multikey",
                "publicKeyMultibase": k256_signer.multikey(),
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "ftp://invalid.example.com",
            }]
        }))
        .unwrap();
        assert!(matches!(
            parse_did_document(&mirror_did, &bad_pds_doc),
            Err(AtprotoError::BadEndpoint(_))
        ));
    }
}
