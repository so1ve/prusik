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
    ParsedServiceJwt, ServiceJwtClaims, VerifiedServiceJwt, extract_auth_jwt, mint_service_jwt,
    parse_basic_auth, parse_service_jwt, sign_es256k_jwt, verify_es256k_jwt,
};
pub use keys::{
    K256Signer, KeyCodec, KeyError, PublicKey, decode_multikey, did_key_secp256k1, encode_multikey,
    multikey_secp256k1, verify_secp256k1,
};
pub use plc::{
    ATPROTO_METHOD, ATPROTO_PDS_SERVICE, DEFAULT_PLC_DIRECTORY, KNOT_HOME_SERVICE, KNOT_HOME_TYPE,
    PDS_SERVICE_TYPE, PreparedRepoDid, TANGLED_INDEXER_SERVICE, TANGLED_INDEXER_TYPE,
    TANGLED_SPINDLE_SERVICE, TANGLED_SPINDLE_TYPE, did_document, prepare_repo_did,
    submit_plc_operation,
};
use prusik_ports::PortError;
use prusik_types::{ParseError, WireError};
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
    #[error("{0}")]
    Internal(String),
    #[error("{0}")]
    InvalidDid(String),
    #[error("{0}")]
    Resolution(String),
    #[error("identity {0} recently failed resolution and is negatively cached")]
    NegativelyCached(String),
    #[error("DID resolution returned HTTP {status}")]
    HttpStatus { status: u16 },
    #[error("{context} returned HTTP {status}")]
    UpstreamStatus { context: String, status: u16 },
}

impl AtprotoError {
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Port(e) => e.is_transient(),
            Self::HttpStatus { status } | Self::UpstreamStatus { status, .. } => {
                *status == 429 || (500..600).contains(status)
            }
            _ => false,
        }
    }

    pub fn warrants_negative_cache(&self) -> bool {
        match self {
            Self::Resolution(_) | Self::Key(_) => true,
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
            AtprotoError::UpstreamStatus { .. } => Self::bad_gateway(err.to_string()),
            AtprotoError::Parse(_)
            | AtprotoError::Key(_)
            | AtprotoError::InvalidDid(_)
            | AtprotoError::Resolution(_)
            | AtprotoError::HttpStatus { .. }
            | AtprotoError::NegativelyCached(_) => Self::invalid_request(err.to_string()),
            AtprotoError::Internal(_) => Self::internal(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;

    use super::*;

    #[test]
    fn resolution_and_auth_error_wire_mapping() {
        for err in [
            AtprotoError::Resolution("missing".into()),
            AtprotoError::InvalidDid("bad".into()),
            AtprotoError::Key(KeyError::MissingMultibasePrefix),
            AtprotoError::NegativelyCached("did:plc:missing".into()),
            AtprotoError::HttpStatus { status: 403 },
        ] {
            assert_eq!(WireError::from(err).status(), StatusCode::BAD_REQUEST);
        }

        assert_eq!(
            AtprotoError::Resolution("not found".into())
                .into_auth_wire_error()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            AtprotoError::HttpStatus { status: 503 }
                .into_auth_wire_error()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let internal = WireError::from(AtprotoError::Internal("boom".into()));
        assert_eq!(
            (internal.status(), internal.code()),
            (StatusCode::INTERNAL_SERVER_ERROR, "InternalError")
        );

        let port = WireError::from(AtprotoError::Port(PortError::Unavailable(
            "kms down".into(),
        )));
        assert_eq!(
            (port.status(), port.code()),
            (StatusCode::SERVICE_UNAVAILABLE, "UpstreamUnavailable")
        );
    }
}
