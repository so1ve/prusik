use std::collections::HashMap;
use std::sync::{Arc, Mutex};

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
        .filter_map(|aka| aka.strip_prefix("at://"))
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

/// Resolves a handle and bidirectionally verifies that the resolved DID
/// document claims `at://<handle>`.
pub async fn resolve_handle(
    http: &dyn HttpClient,
    plc_directory: &Url,
    handle: &Handle,
) -> Result<ResolvedIdentity, AtprotoError> {
    let did = resolve_handle_well_known(http, handle).await?;
    let identity = resolve_did(http, plc_directory, &did).await?;
    if !identity.claims_handle(handle) {
        return Err(AtprotoError::HandleMismatch {
            handle: handle.clone(),
            did,
        });
    }
    Ok(identity)
}

#[derive(Clone)]
enum CachedOutcome<T> {
    Found(T),
    Negative,
}

#[derive(Clone)]
struct CacheEntry<T> {
    outcome: CachedOutcome<T>,
    expires_at_secs: i64,
}

/// Portable, lock-light TTL cache for DID documents and handle resolutions.
///
/// Works identically on native multi-threaded runtimes and
/// `wasm32-unknown-unknown`.
pub struct IdentityCache {
    plc_directory: Url,
    clock: Arc<dyn Clock>,
    positive_ttl_secs: i64,
    negative_ttl_secs: i64,
    max_entries: usize,
    dids: Mutex<HashMap<AccountDid, CacheEntry<ResolvedIdentity>>>,
    handles: Mutex<HashMap<Handle, CacheEntry<AccountDid>>>,
}

impl IdentityCache {
    pub fn new(plc_directory: Url, clock: Arc<dyn Clock>) -> Self {
        Self {
            plc_directory,
            clock,
            positive_ttl_secs: DEFAULT_POSITIVE_TTL_SECS,
            negative_ttl_secs: DEFAULT_NEGATIVE_TTL_SECS,
            max_entries: DEFAULT_MAX_ENTRIES,
            dids: Mutex::new(HashMap::new()),
            handles: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_ttls(mut self, positive_ttl_secs: i64, negative_ttl_secs: i64) -> Self {
        self.positive_ttl_secs = positive_ttl_secs;
        self.negative_ttl_secs = negative_ttl_secs;
        self
    }

    pub fn plc_directory(&self) -> &Url {
        &self.plc_directory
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
        {
            let guard = self.dids.lock().unwrap();
            if let Some(entry) = guard.get(did)
                && entry.expires_at_secs > now
            {
                return match &entry.outcome {
                    CachedOutcome::Found(identity) => Ok(identity.clone()),
                    CachedOutcome::Negative => {
                        Err(AtprotoError::NegativelyCached(did.as_str().to_owned()))
                    }
                };
            }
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
        let now = self.clock.now_unix_seconds();
        match resolve_did(http, &self.plc_directory, did).await {
            Ok(identity) => {
                let mut guard = self.dids.lock().unwrap();
                if guard.len() >= self.max_entries {
                    guard.retain(|_, v| v.expires_at_secs > now);
                    if guard.len() >= self.max_entries {
                        guard.clear();
                    }
                }
                guard.insert(
                    did.clone(),
                    CacheEntry {
                        outcome: CachedOutcome::Found(identity.clone()),
                        expires_at_secs: now.saturating_add(self.positive_ttl_secs),
                    },
                );
                Ok(identity)
            }
            Err(err) => {
                if err.warrants_negative_cache() {
                    let mut guard = self.dids.lock().unwrap();
                    guard.insert(
                        did.clone(),
                        CacheEntry {
                            outcome: CachedOutcome::Negative,
                            expires_at_secs: now.saturating_add(self.negative_ttl_secs),
                        },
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
        let cached_did = {
            let guard = self.handles.lock().unwrap();
            guard
                .get(handle)
                .filter(|entry| entry.expires_at_secs > now)
                .map(|entry| entry.outcome.clone())
        };

        let did = match cached_did {
            Some(CachedOutcome::Found(did)) => did,
            Some(CachedOutcome::Negative) => {
                return Err(AtprotoError::NegativelyCached(handle.as_str().to_owned()));
            }
            None => match resolve_handle_well_known(http, handle).await {
                Ok(did) => {
                    let mut guard = self.handles.lock().unwrap();
                    if guard.len() >= self.max_entries {
                        guard.retain(|_, v| v.expires_at_secs > now);
                        if guard.len() >= self.max_entries {
                            guard.clear();
                        }
                    }
                    guard.insert(
                        handle.clone(),
                        CacheEntry {
                            outcome: CachedOutcome::Found(did.clone()),
                            expires_at_secs: now.saturating_add(self.positive_ttl_secs),
                        },
                    );
                    did
                }
                Err(err) => {
                    if err.warrants_negative_cache() {
                        let mut guard = self.handles.lock().unwrap();
                        guard.insert(
                            handle.clone(),
                            CacheEntry {
                                outcome: CachedOutcome::Negative,
                                expires_at_secs: now.saturating_add(self.negative_ttl_secs),
                            },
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
    use prusik_ports::ManualClock;
    use prusik_testutil::{MockHttpClient, ok_bytes_response};
    use serde_json::json;

    use super::*;
    use crate::keys::K256Signer;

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
        let doc = serde_json::to_vec(&json!({
            "id": "did:plc:alice",
            "alsoKnownAs": ["at://alice.example.com"],
            "verificationMethod": [{
                "id": "did:plc:alice#atproto",
                "type": "Multikey",
                "controller": "did:plc:alice",
                "publicKeyMultibase": signer.multikey()
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.example.com"
            }]
        }))
        .unwrap();

        let http = MockHttpClient::with_handler(move |_req| Ok(ok_bytes_response(doc.clone())));

        let clock = Arc::new(ManualClock::new(1_000_000_000)); // 1000s
        let cache = IdentityCache::new(
            Url::parse("https://plc.directory").unwrap(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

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
    fn resolve_handle_enforces_bidirectional_also_known_as() {
        let signer = K256Signer::from_slice(&[3u8; 32]).unwrap();
        let doc = serde_json::to_vec(&json!({
            "id": "did:plc:bob",
            "alsoKnownAs": ["at://bob.example.com"],
            "verificationMethod": [{
                "id": "did:plc:bob#atproto",
                "type": "Multikey",
                "publicKeyMultibase": signer.multikey()
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.example.com"
            }]
        }))
        .unwrap();

        let http = MockHttpClient::with_handler(move |req| {
            let body = if req.url.path() == "/.well-known/atproto-did" {
                b"did:plc:bob\n".to_vec()
            } else {
                doc.clone()
            };
            Ok(ok_bytes_response(body))
        });

        let plc = Url::parse("https://plc.directory").unwrap();
        futures::executor::block_on(async {
            let ok = resolve_handle(&http, &plc, &Handle::new("bob.example.com").unwrap())
                .await
                .unwrap();
            assert_eq!(ok.did.as_str(), "did:plc:bob");

            let err = resolve_handle(&http, &plc, &Handle::new("impostor.example.com").unwrap())
                .await
                .unwrap_err();
            assert!(matches!(err, AtprotoError::HandleMismatch { .. }));
        });
    }

    #[test]
    fn parse_did_document_allows_service_dids_without_pds_and_extracts_indexer_endpoint() {
        let p256_key = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
        let p256_mk = crate::keys::encode_multikey(
            KeyCodec::P256,
            p256_key.verifying_key().to_encoded_point(true).as_bytes(),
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
