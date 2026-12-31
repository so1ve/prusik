#![forbid(unsafe_code)]
//! ATProto identity, PLC genesis/operations, DID & handle resolution with TTL
//! cache, Service JWT verification (`ES256K` & `ES256`), PDS SSH public key
//! fetching, and repository primitives (DAG-CBOR, MST, CAR v1, signed commits,
//! and binary `subscribeRepos` firehose frames).
//!
//! This crate is 100% `wasm32-unknown-unknown` compatible.

pub mod jwt;
pub mod keys;
pub mod plc;
pub mod pubkeys;
pub mod repo;
pub mod resolve;

pub use jwt::{
    CLOCK_SKEW_SECS, JwtAlg, JwtClaims, JwtError, MAX_JTI_BYTES, MAX_TOKEN_LIFETIME_SECS,
    ParsedServiceJwt, ServiceJwt, ServiceJwtClaims, VerifiedServiceJwt, extract_auth_jwt,
    mint_service_jwt, parse_basic_auth, parse_service_jwt, sign_es256k_jwt,
};
pub use keys::{
    K256Signer, KeyCodec, KeyError, PublicKey, decode_multikey, did_key_secp256k1, encode_multikey,
    multikey_secp256k1, verify_p256, verify_secp256k1,
};
pub use plc::{
    ATPROTO_METHOD, ATPROTO_PDS_SERVICE, DEFAULT_PLC_DIRECTORY, KNOT_HOME_SERVICE, KNOT_HOME_TYPE,
    PDS_SERVICE_TYPE, PreparedRepoDid, TANGLED_INDEXER_SERVICE, TANGLED_INDEXER_TYPE,
    TANGLED_SPINDLE_SERVICE, TANGLED_SPINDLE_TYPE, did_document, prepare_repo_did,
    submit_plc_operation,
};
use prusik_ports::PortError;
use prusik_types::{AccountDid, Handle, ParseError, RepoDid, WireError};
pub use pubkeys::{
    GPG_KEY_COLLECTIONS, KeyParseError, SSH_KEY_COLLECTIONS, SshKeyUsage, SshPublicKey,
    fetch_pds_gpg_keys, fetch_pds_signing_ssh_keys, fetch_pds_ssh_keys, parse_authorized_key,
    validate_ssh_wire_blob,
};
pub use resolve::{
    DOH_ENDPOINT, IdentityCache, ResolvedIdentity, document_url, parse_did_document, resolve_did,
    resolve_handle_dns_txt, resolve_handle_well_known,
};

#[derive(Debug, thiserror::Error)]
pub enum AtprotoError {
    #[error(transparent)]
    Jwt(#[from] JwtError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Port(#[from] PortError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error("encoding error: {0}")]
    Encode(String),
    #[error("dag-cbor decode failed: {0}")]
    Decode(String),
    #[error("invalid record data: {0}")]
    Record(String),
    #[error("CAR error: {0}")]
    Car(String),
    #[error("PLC operation error: {0}")]
    PlcOperation(String),
    #[error("PLC submission for {did} returned HTTP {status}")]
    PlcSubmit { did: RepoDid, status: u16 },
    #[error("unsupported DID method: {0}")]
    UnsupportedDidMethod(String),
    #[error("DID {0} cannot be mapped to a document URL")]
    UnresolvableDid(String),
    #[error("DID {did} not found (HTTP {status})")]
    DidGone { did: AccountDid, status: u16 },
    #[error("DID resolution returned HTTP {status}")]
    HttpStatus { status: u16 },
    #[error("malformed DID document: {0}")]
    MalformedDocument(String),
    #[error("DID document id {document:?} does not match requested {requested:?}")]
    DidMismatch { requested: String, document: String },
    #[error("DID document missing #atproto signing key")]
    MissingSigningKey,
    #[error("DID document missing #atproto_pds service endpoint")]
    MissingPds,
    #[error("invalid service endpoint URL: {0}")]
    BadEndpoint(String),
    #[error("handle {0} could not be resolved")]
    HandleUnresolvable(Handle),
    #[error("handle {handle} resolved to {did} which does not claim it")]
    HandleMismatch { handle: Handle, did: AccountDid },
    #[error("identity {0} recently failed resolution and is negatively cached")]
    NegativelyCached(String),
    #[error("PDS listRecords for {did} returned HTTP {status}")]
    PdsStatus { did: AccountDid, status: u16 },
}

impl AtprotoError {
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Port(e) => e.is_transient(),
            Self::HttpStatus { status }
            | Self::PlcSubmit { status, .. }
            | Self::PdsStatus { status, .. } => *status == 429 || (500..600).contains(status),
            _ => false,
        }
    }

    pub fn warrants_negative_cache(&self) -> bool {
        match self {
            Self::DidGone { .. }
            | Self::MalformedDocument(_)
            | Self::DidMismatch { .. }
            | Self::MissingSigningKey
            | Self::MissingPds
            | Self::BadEndpoint(_)
            | Self::Key(_)
            | Self::HandleUnresolvable(_)
            | Self::HandleMismatch { .. } => true,
            Self::HttpStatus { status } => (400..500).contains(status) && *status != 429,
            _ => false,
        }
    }

    /// Maps an error from [`ParsedServiceJwt::verify`] to the appropriate HTTP
    /// auth wire error: `503 UpstreamUnavailable` for transient DID/network
    /// outages, and `401 AuthenticationRequired` for all permanent token or
    /// issuer DID failures (never `500 InternalError`).
    pub fn into_auth_wire_error(self) -> WireError {
        if self.is_transient() {
            WireError::upstream_unavailable(self.to_string())
        } else {
            WireError::auth_required(self.to_string())
        }
    }
}

impl From<AtprotoError> for WireError {
    fn from(err: AtprotoError) -> Self {
        if err.is_transient() {
            return Self::upstream_unavailable(err.to_string());
        }
        match err {
            AtprotoError::Jwt(e) => Self::auth_required(e.to_string()),
            AtprotoError::Port(e) => e.into(),
            AtprotoError::PlcSubmit { .. } | AtprotoError::PdsStatus { .. } => {
                Self::bad_gateway(err.to_string())
            }
            AtprotoError::Parse(_)
            | AtprotoError::Key(_)
            | AtprotoError::UnsupportedDidMethod(_)
            | AtprotoError::UnresolvableDid(_)
            | AtprotoError::DidGone { .. }
            | AtprotoError::HttpStatus { .. }
            | AtprotoError::MalformedDocument(_)
            | AtprotoError::DidMismatch { .. }
            | AtprotoError::MissingSigningKey
            | AtprotoError::MissingPds
            | AtprotoError::BadEndpoint(_)
            | AtprotoError::HandleUnresolvable(_)
            | AtprotoError::HandleMismatch { .. }
            | AtprotoError::NegativelyCached(_) => Self::invalid_request(err.to_string()),
            AtprotoError::Encode(_)
            | AtprotoError::Decode(_)
            | AtprotoError::Record(_)
            | AtprotoError::Car(_)
            | AtprotoError::PlcOperation(_) => Self::internal(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;

    use super::*;

    #[test]
    fn resolution_errors_never_leak_as_500_and_auth_maps_to_401_or_503() {
        let did = AccountDid::new("did:plc:missing").unwrap();
        let permanent = [
            AtprotoError::DidGone {
                did: did.clone(),
                status: 404,
            },
            AtprotoError::MalformedDocument("bad json".into()),
            AtprotoError::DidMismatch {
                requested: did.as_str().into(),
                document: "did:plc:other".into(),
            },
            AtprotoError::MissingSigningKey,
            AtprotoError::MissingPds,
            AtprotoError::BadEndpoint("ftp://x".into()),
            AtprotoError::Key(KeyError::MissingMultibasePrefix),
            AtprotoError::NegativelyCached(did.as_str().into()),
            AtprotoError::HttpStatus { status: 403 },
        ];
        for err in permanent {
            let wire = WireError::from(err);
            assert_eq!(wire.status(), StatusCode::BAD_REQUEST);
        }

        let auth_perm = AtprotoError::DidGone { did, status: 404 }.into_auth_wire_error();
        assert_eq!(auth_perm.status(), StatusCode::UNAUTHORIZED);

        let auth_transient = AtprotoError::HttpStatus { status: 503 }.into_auth_wire_error();
        assert_eq!(auth_transient.status(), StatusCode::SERVICE_UNAVAILABLE);

        let internal = WireError::from(AtprotoError::Encode("boom".into()));
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let car_err = WireError::from(AtprotoError::Car("truncated".into()));
        assert_eq!(car_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(car_err.code(), "InternalError");

        let transient_port = WireError::from(AtprotoError::Port(PortError::Unavailable(
            "kms down".into(),
        )));
        assert_eq!(transient_port.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(transient_port.code(), "UpstreamUnavailable");
    }
}
