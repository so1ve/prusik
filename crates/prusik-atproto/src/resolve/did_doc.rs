use prusik_ports::{HttpClient, HttpRequest};
use prusik_types::{AccountDid, Handle};
use serde::Deserialize;
use url::Url;

use crate::AtprotoError;
use crate::keys::{KeyCodec, PublicKey, decode_base58_multibase, decode_multikey};
use crate::plc::{
    ATPROTO_METHOD, ATPROTO_PDS_SERVICE, KNOT_HOME_SERVICE, KNOT_HOME_TYPE, PDS_SERVICE_TYPE,
    TANGLED_INDEXER_SERVICE, TANGLED_INDEXER_TYPE, TANGLED_SPINDLE_SERVICE, TANGLED_SPINDLE_TYPE,
};

const LEGACY_K256_KIND: &str = "EcdsaSecp256k1VerificationKey2019";
const LEGACY_P256_KIND: &str = "EcdsaSecp256r1VerificationKey2019";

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
        self.pds.as_ref().ok_or_else(|| {
            AtprotoError::Resolution("DID document missing #atproto_pds service endpoint".into())
        })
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

fn has_fragment(id: &str, fragment: &str) -> bool {
    id.rsplit_once('#')
        .is_some_and(|(_, frag)| frag == fragment)
}

/// Computes the HTTP(S) document URL for a `did:plc` or `did:web` identifier.
pub fn document_url(did: &AccountDid, plc_directory: &Url) -> Result<Url, AtprotoError> {
    let raw = did.as_str();

    if raw.starts_with("did:plc:") {
        let base = plc_directory.as_str().trim_end_matches('/');
        Url::parse(&format!("{base}/{raw}")).map_err(|_| {
            AtprotoError::InvalidDid(format!("DID {raw} cannot be mapped to a document URL"))
        })
    } else if let Some(rest) = raw.strip_prefix("did:web:") {
        web_document_url(rest).ok_or_else(|| {
            AtprotoError::InvalidDid(format!("DID {raw} cannot be mapped to a document URL"))
        })
    } else {
        Err(AtprotoError::InvalidDid(format!(
            "unsupported DID method: {raw}"
        )))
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
    let doc: DidDocWire = serde_json::from_slice(body)
        .map_err(|e| AtprotoError::Resolution(format!("malformed DID document: {e}")))?;
    if AccountDid::new(&doc.id).ok().as_ref() != Some(expected_did) {
        return Err(AtprotoError::Resolution(format!(
            "DID document id {:?} does not match requested {:?}",
            doc.id,
            expected_did.as_str()
        )));
    }

    let signing_key = doc
        .verification_method
        .iter()
        .find(|vm| {
            has_fragment(&vm.id, ATPROTO_METHOD)
                && matches!(
                    vm.kind.as_str(),
                    "Multikey" | LEGACY_K256_KIND | LEGACY_P256_KIND
                )
                && vm.public_key_multibase.is_some()
        })
        .ok_or_else(|| AtprotoError::Resolution("DID document missing #atproto signing key".into()))
        .and_then(extract_method_key)?;

    let pds = doc
        .service
        .iter()
        .find(|s| has_fragment(&s.id, ATPROTO_PDS_SERVICE) && s.kind == PDS_SERVICE_TYPE)
        .and_then(|s| s.service_endpoint.as_ref()?.as_str())
        .map(parse_http_url)
        .transpose()?;

    let knot_endpoint =
        find_service_endpoint(&doc.service, KNOT_HOME_SERVICE, Some(KNOT_HOME_TYPE));
    let indexer_endpoint = find_service_endpoint(
        &doc.service,
        TANGLED_INDEXER_SERVICE,
        Some(TANGLED_INDEXER_TYPE),
    );
    let spindle_endpoint = find_service_endpoint(
        &doc.service,
        TANGLED_SPINDLE_SERVICE,
        Some(TANGLED_SPINDLE_TYPE),
    )
    .or_else(|| find_service_endpoint(&doc.service, TANGLED_SPINDLE_SERVICE, None));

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

fn find_service_endpoint(
    services: &[ServiceWire],
    fragment: &str,
    required_type: Option<&str>,
) -> Option<Url> {
    services
        .iter()
        .filter(|s| has_fragment(&s.id, fragment) && required_type.is_none_or(|ty| s.kind == ty))
        .find_map(extract_http_service_endpoint)
}

fn extract_http_service_endpoint(service: &ServiceWire) -> Option<Url> {
    service
        .service_endpoint
        .as_ref()?
        .as_str()
        .and_then(|raw| parse_http_url(raw).ok())
}

fn extract_method_key(vm: &VerificationMethodWire) -> Result<PublicKey, AtprotoError> {
    let multibase = vm.public_key_multibase.as_deref().ok_or_else(|| {
        AtprotoError::Resolution("DID document missing #atproto signing key".into())
    })?;

    match vm.kind.as_str() {
        "Multikey" => Ok(decode_multikey(multibase)?),
        LEGACY_K256_KIND => Ok(PublicKey {
            codec: KeyCodec::Secp256k1,
            bytes: decode_base58_multibase(multibase)?,
        }),
        LEGACY_P256_KIND => Ok(PublicKey {
            codec: KeyCodec::P256,
            bytes: decode_base58_multibase(multibase)?,
        }),
        _ => Err(AtprotoError::Resolution(
            "DID document missing #atproto signing key".into(),
        )),
    }
}

fn parse_http_url(raw: &str) -> Result<Url, AtprotoError> {
    let url = Url::parse(raw)
        .map_err(|_| AtprotoError::Resolution(format!("invalid service endpoint URL: {raw}")))?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return Err(AtprotoError::Resolution(format!(
            "invalid service endpoint URL: {raw}"
        )));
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
            Err(AtprotoError::Resolution(format!(
                "DID {did} not found (HTTP {code})"
            )))
        } else {
            Err(AtprotoError::HttpStatus { status: code })
        };
    }

    parse_did_document(did, &resp.body)
}
