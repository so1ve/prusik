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
    TANGLED_INDEXER_SERVICE, TANGLED_INDEXER_TYPE, TANGLED_SPINDLE_SERVICE, TANGLED_SPINDLE_TYPE,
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
    pub spindle_endpoint: Option<Url>,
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
#[serde(rename_all = "camelCase")]
struct DidDocWire {
    id: String,
    #[serde(default)]
    also_known_as: Vec<String>,
    #[serde(default)]
    verification_method: Vec<VerificationMethodWire>,
    #[serde(default)]
    service: Vec<ServiceWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationMethodWire {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    public_key_multibase: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceWire {
    id: String,
    #[serde(rename = "type")]
    kind: String,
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

fn is_invalid_web_path_segment(seg: &str) -> bool {
    if seg.is_empty()
        || seg
            .as_bytes()
            .windows(3)
            .any(|w| w.eq_ignore_ascii_case(b"%2f"))
    {
        return true;
    }
    let normalized = seg.replace("%2e", ".").replace("%2E", ".");
    matches!(normalized.as_str(), "." | "..")
}

fn web_document_url(rest: &str) -> Option<Url> {
    let mut segments = rest.split(':');
    let authority = segments.next().filter(|s| !s.is_empty())?;
    let host = authority.replace("%3A", ":").replace("%3a", ":");
    let path: Vec<&str> = segments.collect();
    let tail = if path.is_empty() {
        ".well-known/did.json".to_owned()
    } else if path.iter().any(|seg| is_invalid_web_path_segment(seg)) {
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

    let spindle_fragment = format!("#{TANGLED_SPINDLE_SERVICE}");
    let spindle_endpoint = doc
        .service
        .iter()
        .filter(|s| s.id.ends_with(&spindle_fragment) && s.kind == TANGLED_SPINDLE_TYPE)
        .find_map(extract_http_service_endpoint)
        .or_else(|| {
            doc.service
                .iter()
                .filter(|s| s.id.ends_with(&spindle_fragment))
                .find_map(extract_http_service_endpoint)
        });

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
        spindle_endpoint,
    })
}

fn extract_http_service_endpoint(service: &ServiceWire) -> Option<Url> {
    service
        .service_endpoint
        .as_ref()?
        .as_str()
        .and_then(|raw| parse_http_url(raw).ok())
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

    async fn resolve_with_cache_status(
        &self,
        http: &dyn HttpClient,
        did: &AccountDid,
    ) -> Result<(ResolvedIdentity, bool), AtprotoError> {
        let now = self.clock.now_unix_seconds();
        if let Some(outcome) = self.dids.lock().unwrap().get(did, now) {
            return match outcome {
                CachedOutcome::Found(identity) => Ok((identity, true)),
                CachedOutcome::Negative => {
                    Err(AtprotoError::NegativelyCached(did.as_str().to_owned()))
                }
            };
        }

        self.refresh(http, did).await.map(|id| (id, false))
    }

    /// Resolves `did` using the TTL cache, fetching from PLC / `did:web` on
    /// miss or expiry.
    pub async fn resolve(
        &self,
        http: &dyn HttpClient,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, AtprotoError> {
        self.resolve_with_cache_status(http, did)
            .await
            .map(|(identity, _)| identity)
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
        let (did, handle_was_cached) = match cached_did {
            Some(CachedOutcome::Found(did)) => (did, true),
            Some(CachedOutcome::Negative) => {
                return Err(AtprotoError::NegativelyCached(handle.as_str().to_owned()));
            }
            None => match resolve_handle_did(http, handle).await {
                Ok(did) => (did, false),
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

        let (mut identity, did_from_cache) = self.resolve_with_cache_status(http, &did).await?;
        if !identity.claims_handle(handle) && did_from_cache {
            identity = self.refresh(http, &did).await?;
        }
        if !identity.claims_handle(handle) {
            let err = AtprotoError::HandleMismatch {
                handle: handle.clone(),
                did,
            };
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

        if !handle_was_cached {
            let now = self.clock.now_unix_seconds();
            self.handles.lock().unwrap().insert(
                handle.clone(),
                CachedOutcome::Found(did),
                now.saturating_add(DEFAULT_POSITIVE_TTL_SECS),
                now,
            );
        }

        Ok(identity)
    }
}

#[cfg(test)]
#[path = "resolve_tests.rs"]
mod tests;
