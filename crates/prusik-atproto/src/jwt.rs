use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use prusik_ports::{HttpClient, Signer};
use prusik_types::{AccountDid, Nsid, RepoDid};
use serde::{Deserialize, Serialize};

use crate::AtprotoError;
use crate::keys::{KeyCodec, PublicKey, verify_p256, verify_secp256k1};
use crate::resolve::IdentityCache;

/// Allowed clock skew in seconds when validating `iat` and `exp`.
pub const CLOCK_SKEW_SECS: i64 = 60;
/// Maximum allowed token lifetime (`exp - iat`) in seconds.
pub const MAX_TOKEN_LIFETIME_SECS: i64 = 300;
/// Maximum byte length of the `jti` replay nonce claim.
pub const MAX_JTI_BYTES: usize = 256;

/// Supported ATProto Service JWT signing algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JwtAlg {
    Es256k,
    Es256,
}

impl JwtAlg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256k => "ES256K",
            Self::Es256 => "ES256",
        }
    }
}

/// Raw three-segment JWT string with redacted `Debug` formatting.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ServiceJwt(String);

impl ServiceJwt {
    pub fn new(value: impl Into<String>) -> Result<Self, JwtError> {
        let value = value.into();
        let parts: Vec<&str> = value.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| !p.is_empty()) {
            Ok(Self(value))
        } else {
            Err(JwtError::NotAJwt)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ServiceJwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ServiceJwt").finish_non_exhaustive()
    }
}

impl std::fmt::Display for ServiceJwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error("token is not three non-empty dot-separated JWT segments")]
    NotAJwt,
    #[error("invalid JWT base64url encoding: {0}")]
    InvalidEncoding(String),
    #[error("invalid JWT JSON: {0}")]
    InvalidJson(String),
    #[error("unexpected JWT typ {0:?} (expected JWT)")]
    UnexpectedType(String),
    #[error("unsupported JWT algorithm {0:?} (expected ES256K or ES256)")]
    UnsupportedAlg(String),
    #[error("malformed issuer DID {0:?}")]
    MalformedIssuer(String),
    #[error("malformed audience DID {0:?}")]
    MalformedAudience(String),
    #[error("malformed lxm NSID {0:?}")]
    MalformedMethod(String),
    #[error("audience mismatch: got {actual}, expected one of {expected:?}")]
    AudienceMismatch {
        expected: Vec<String>,
        actual: String,
    },
    #[error("method mismatch: got {actual:?}, expected one of {expected:?}")]
    MethodMismatch {
        expected: Vec<String>,
        actual: Option<String>,
    },
    #[error("token expired at {exp} (now {now})")]
    Expired { exp: i64, now: i64 },
    #[error("token issued in the future: iat {iat} (now {now})")]
    IssuedInFuture { iat: i64, now: i64 },
    #[error("token expires ({exp}) before it was issued ({iat})")]
    ExpiresBeforeIssued { exp: i64, iat: i64 },
    #[error("token lifetime {lifetime}s exceeds {MAX_TOKEN_LIFETIME_SECS}s limit")]
    LifetimeTooLong { lifetime: i64 },
    #[error("missing or empty jti claim")]
    MissingJti,
    #[error("jti length {0} exceeds {MAX_JTI_BYTES} byte limit")]
    OversizedJti(usize),
    #[error("unsupported or mismatched key algorithm for {alg:?}")]
    KeyAlgMismatch { alg: JwtAlg },
    #[error("invalid JWT signature")]
    InvalidSignature,
}

#[derive(Deserialize)]
struct RawHeader {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
}

#[derive(Deserialize)]
struct RawClaims {
    iss: String,
    aud: String,
    #[serde(default)]
    lxm: Option<String>,
    iat: i64,
    exp: i64,
    #[serde(default)]
    jti: Option<String>,
}

/// Validated claims extracted from an ATProto Service JWT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtClaims {
    pub iss: AccountDid,
    pub aud_raw: String,
    /// Canonical audience DID with any `#fragment` stripped.
    pub aud_did: String,
    pub aud_fragment: Option<String>,
    pub lxm: Option<Nsid>,
    pub iat: i64,
    pub exp: i64,
    pub jti: Option<String>,
}

/// Parsed (but not yet signature-verified) ATProto Service JWT.
#[derive(Debug, Clone)]
pub struct ParsedServiceJwt {
    pub alg: JwtAlg,
    pub claims: JwtClaims,
    signing_input: String,
    signature: Vec<u8>,
}

/// Fully validated and cryptographically verified Service JWT result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServiceJwt {
    pub issuer: AccountDid,
    pub aud_did: String,
    pub lxm: Nsid,
    pub jti: String,
    pub exp: i64,
}

/// Parses and structurally validates an ATProto Service JWT string.
pub fn parse_service_jwt(token: &str) -> Result<ParsedServiceJwt, JwtError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(JwtError::NotAJwt);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| JwtError::InvalidEncoding(e.to_string()))?;
    let header: RawHeader =
        serde_json::from_slice(&header_bytes).map_err(|e| JwtError::InvalidJson(e.to_string()))?;

    let typ = header.typ.as_deref().unwrap_or("");
    if !typ.eq_ignore_ascii_case("JWT") {
        return Err(JwtError::UnexpectedType(typ.to_owned()));
    }

    let alg = match header.alg.as_str() {
        "ES256K" => JwtAlg::Es256k,
        "ES256" => JwtAlg::Es256,
        other => return Err(JwtError::UnsupportedAlg(other.to_owned())),
    };

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| JwtError::InvalidEncoding(e.to_string()))?;
    let raw_claims: RawClaims =
        serde_json::from_slice(&payload_bytes).map_err(|e| JwtError::InvalidJson(e.to_string()))?;

    let iss = AccountDid::new(&raw_claims.iss)
        .map_err(|_| JwtError::MalformedIssuer(raw_claims.iss.clone()))?;

    let (aud_did_raw, aud_fragment) = match raw_claims.aud.split_once('#') {
        Some((did_part, frag)) => (did_part, Some(frag.to_owned())),
        None => (raw_claims.aud.as_str(), None),
    };
    let canonical_aud = AccountDid::new(aud_did_raw)
        .map_err(|_| JwtError::MalformedAudience(raw_claims.aud.clone()))?;

    let lxm = raw_claims
        .lxm
        .as_deref()
        .map(|m| Nsid::new(m).map_err(|_| JwtError::MalformedMethod(m.to_owned())))
        .transpose()?;

    let signature = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| JwtError::InvalidEncoding(e.to_string()))?;
    if signature.len() != 64 {
        return Err(JwtError::InvalidSignature);
    }

    Ok(ParsedServiceJwt {
        alg,
        claims: JwtClaims {
            iss,
            aud_raw: raw_claims.aud,
            aud_did: canonical_aud.into_string(),
            aud_fragment,
            lxm,
            iat: raw_claims.iat,
            exp: raw_claims.exp,
            jti: raw_claims.jti,
        },
        signing_input: format!("{}.{}", parts[0], parts[1]),
        signature,
    })
}

impl ParsedServiceJwt {
    /// Extracts the audience DID (with any `#fragment` stripped) as a
    /// [`RepoDid`].
    pub fn audience_repo(&self) -> Result<RepoDid, JwtError> {
        RepoDid::new(&self.claims.aud_did)
            .map_err(|_| JwtError::MalformedAudience(self.claims.aud_raw.clone()))
    }

    /// Validates audience, time bounds (`skew=60s`, `exp-iat <= 300s`), `lxm`,
    /// and `jti` (`1..=256` bytes), returning the validated `(jti, lxm)` pair.
    pub fn check_claims(
        &self,
        expected_audiences: &[&str],
        allowed_methods: &[&str],
        now_secs: i64,
    ) -> Result<(String, Nsid), JwtError> {
        let aud_ok = expected_audiences.iter().any(|expected| {
            let expected_did = expected
                .split_once('#')
                .map(|(d, _)| d)
                .unwrap_or(*expected);
            AccountDid::new(expected_did).is_ok_and(|canon| canon.as_str() == self.claims.aud_did)
        });
        if !aud_ok {
            return Err(JwtError::AudienceMismatch {
                expected: expected_audiences.iter().map(|s| (*s).to_owned()).collect(),
                actual: self.claims.aud_raw.clone(),
            });
        }

        let iat = self.claims.iat;
        let exp = self.claims.exp;
        if exp < iat {
            return Err(JwtError::ExpiresBeforeIssued { exp, iat });
        }
        let lifetime = exp.saturating_sub(iat);
        if lifetime > MAX_TOKEN_LIFETIME_SECS {
            return Err(JwtError::LifetimeTooLong { lifetime });
        }
        if exp.saturating_add(CLOCK_SKEW_SECS) <= now_secs {
            return Err(JwtError::Expired { exp, now: now_secs });
        }
        if iat.saturating_sub(CLOCK_SKEW_SECS) > now_secs {
            return Err(JwtError::IssuedInFuture { iat, now: now_secs });
        }

        let lxm = match self.claims.lxm.as_ref() {
            Some(nsid) if allowed_methods.contains(&nsid.as_str()) => nsid.clone(),
            other => {
                return Err(JwtError::MethodMismatch {
                    expected: allowed_methods.iter().map(|s| (*s).to_owned()).collect(),
                    actual: other.map(|m| m.as_str().to_owned()),
                });
            }
        };

        let jti = self
            .claims
            .jti
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(JwtError::MissingJti)?;
        if jti.len() > MAX_JTI_BYTES {
            return Err(JwtError::OversizedJti(jti.len()));
        }

        Ok((jti.to_owned(), lxm))
    }

    /// Cryptographically verifies the JWT signature against `key`.
    /// Rejects Ed25519 keys and algorithm/key-codec mismatches.
    pub fn verify_signature(&self, key: &PublicKey) -> Result<(), JwtError> {
        match (self.alg, key.codec) {
            (JwtAlg::Es256k, KeyCodec::Secp256k1) => {
                verify_secp256k1(&key.bytes, self.signing_input.as_bytes(), &self.signature)
                    .map_err(|_| JwtError::InvalidSignature)
            }
            (JwtAlg::Es256, KeyCodec::P256) => {
                verify_p256(&key.bytes, self.signing_input.as_bytes(), &self.signature)
                    .map_err(|_| JwtError::InvalidSignature)
            }
            _ => Err(JwtError::KeyAlgMismatch { alg: self.alg }),
        }
    }
}

/// Full verification flow using [`IdentityCache`]: parses, checks claims,
/// verifies signature, and refreshes the cached DID document once on signature
/// failure (to handle key rotation).
pub async fn verify_service_jwt(
    http: &dyn HttpClient,
    cache: &IdentityCache,
    token: &str,
    expected_audiences: &[&str],
    allowed_methods: &[&str],
) -> Result<VerifiedServiceJwt, AtprotoError> {
    let parsed = parse_service_jwt(token)?;
    let now = cache.now_unix_seconds();
    let (jti, lxm) = parsed.check_claims(expected_audiences, allowed_methods, now)?;

    let identity = cache.resolve(http, &parsed.claims.iss).await?;
    if parsed.verify_signature(&identity.signing_key).is_err() {
        let refreshed = cache.refresh(http, &parsed.claims.iss).await?;
        parsed.verify_signature(&refreshed.signing_key)?;
    }

    Ok(VerifiedServiceJwt {
        issuer: parsed.claims.iss,
        aud_did: parsed.claims.aud_did,
        lxm,
        jti,
        exp: parsed.claims.exp,
    })
}

/// Signs an `ES256K` JWT with the given `typ` header and JSON claims payload.
pub fn sign_es256k_jwt<T: Serialize>(
    signer: &dyn Signer,
    typ: &str,
    claims: &T,
) -> Result<String, AtprotoError> {
    let header_json = serde_json::json!({ "alg": "ES256K", "typ": typ });
    let header_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header_json).map_err(|e| AtprotoError::Encode(e.to_string()))?);
    let payload_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(claims).map_err(|e| AtprotoError::Encode(e.to_string()))?);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = signer.sign_secp256k1(signing_input.as_bytes())?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Mints an `ES256K`-signed ATProto Service JWT using `signer`.
pub fn mint_service_jwt(
    signer: &dyn Signer,
    iss: &str,
    aud: &str,
    lxm: &str,
    jti: &str,
    iat: i64,
    exp: i64,
) -> Result<ServiceJwt, AtprotoError> {
    let payload_json = serde_json::json!({
        "iss": iss,
        "aud": aud,
        "lxm": lxm,
        "jti": jti,
        "iat": iat,
        "exp": exp,
    });
    sign_es256k_jwt(signer, "JWT", &payload_json).map(ServiceJwt)
}

/// Decodes an HTTP `Authorization: Basic <base64(user:pass)>` header into its
/// `(username, password)` pair.
pub fn parse_basic_auth(auth_header: &str) -> Option<(String, String)> {
    let (scheme, value) = auth_header.trim().split_once(' ')?;
    let value = value.trim();
    if !scheme.eq_ignore_ascii_case("basic") || value.is_empty() {
        return None;
    }
    let decoded = STANDARD.decode(value).ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    let (user, password) = creds.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

/// Extracts a JWT string from an HTTP `Authorization` header.
///
/// Always accepts `Bearer <jwt>`. When `allow_basic` is `true` (Git Smart HTTP
/// / Git LFS), also accepts `Basic base64("<user>:<jwt>")` using the password
/// portion as the JWT.
pub fn extract_auth_jwt(auth_header: &str, allow_basic: bool) -> Option<String> {
    let (scheme, value) = auth_header.trim().split_once(' ')?;
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(value.to_owned());
    }
    if allow_basic
        && let Some((_, password)) = parse_basic_auth(auth_header)
        && !password.is_empty()
    {
        return Some(password);
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use p256::ecdsa::signature::Signer as _;
    use prusik_ports::ManualClock;
    use serde_json::json;
    use url::Url;

    use super::*;
    use crate::keys::{K256Signer, encode_multikey};

    const ISS: &str = "did:plc:alice";
    const KNOT: &str = "did:web:knot.example.com";
    const METHOD: &str = "org.tangled.repo.createRepo";

    fn mint_p256_jwt(key: &p256::ecdsa::SigningKey, payload: &serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({ "alg": "ES256", "typ": "jwt" })).unwrap());
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let input = format!("{header}.{claims}");
        let sig: p256::ecdsa::Signature = key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    #[test]
    fn es256k_and_es256_tokens_verify_and_reject_ed25519() {
        let k256_signer = K256Signer::from_slice(&[11u8; 32]).unwrap();
        let jwt =
            mint_service_jwt(&k256_signer, ISS, KNOT, METHOD, "nonce-1", 1_000, 1_060).unwrap();
        let parsed = parse_service_jwt(jwt.as_str()).unwrap();
        let (jti, lxm) = parsed.check_claims(&[KNOT], &[METHOD], 1_030).unwrap();
        assert_eq!(jti, "nonce-1");
        assert_eq!(lxm.as_str(), METHOD);

        let k256_pub = PublicKey {
            codec: KeyCodec::Secp256k1,
            bytes: k256_signer.public_key_compressed().to_vec(),
        };
        parsed.verify_signature(&k256_pub).unwrap();

        // Wrong key rejected
        let stranger = K256Signer::from_slice(&[12u8; 32]).unwrap();
        let stranger_pub = PublicKey {
            codec: KeyCodec::Secp256k1,
            bytes: stranger.public_key_compressed().to_vec(),
        };
        assert_eq!(
            parsed.verify_signature(&stranger_pub),
            Err(JwtError::InvalidSignature)
        );

        // Ed25519 key rejected
        let ed_pub = PublicKey {
            codec: KeyCodec::Ed25519,
            bytes: vec![0u8; 32],
        };
        assert!(matches!(
            parsed.verify_signature(&ed_pub),
            Err(JwtError::KeyAlgMismatch { .. })
        ));

        // ES256 (P-256) token with lowercase "jwt" typ verifies cleanly
        let p256_signer = p256::ecdsa::SigningKey::from_slice(&[13u8; 32]).unwrap();
        let p256_token = mint_p256_jwt(
            &p256_signer,
            &json!({
                "iss": ISS,
                "aud": format!("{KNOT}#tangled_knot"),
                "lxm": METHOD,
                "jti": "p256-nonce",
                "iat": 1_000,
                "exp": 1_060,
            }),
        );
        let parsed_p256 = parse_service_jwt(&p256_token).unwrap();
        assert_eq!(parsed_p256.alg, JwtAlg::Es256);
        assert_eq!(parsed_p256.claims.aud_did, KNOT);
        assert_eq!(
            parsed_p256.claims.aud_fragment.as_deref(),
            Some("tangled_knot")
        );
        parsed_p256.check_claims(&[KNOT], &[METHOD], 1_030).unwrap();
        let p256_pub = PublicKey {
            codec: KeyCodec::P256,
            bytes: p256_signer
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        };
        parsed_p256.verify_signature(&p256_pub).unwrap();
        // Mismatched algorithm vs key codec rejected
        assert!(matches!(
            parsed_p256.verify_signature(&k256_pub),
            Err(JwtError::KeyAlgMismatch { .. })
        ));
    }

    #[test]
    fn jwt_rejects_expiry_skew_lifetime_audience_method_jti_and_eddsa() {
        let signer = K256Signer::from_slice(&[14u8; 32]).unwrap();

        // EdDSA header rejected at parse
        let bad_alg_hdr = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({ "alg": "EdDSA", "typ": "JWT" })).unwrap());
        let claims_b64 = URL_SAFE_NO_PAD.encode(b"{}");
        let sig_b64 = URL_SAFE_NO_PAD.encode([0u8; 64]);
        assert!(matches!(
            parse_service_jwt(&format!("{bad_alg_hdr}.{claims_b64}.{sig_b64}")),
            Err(JwtError::UnsupportedAlg(_))
        ));

        // Exact skew boundary: exp + 60 <= now -> expired; exp + 59 -> ok
        let token = mint_service_jwt(&signer, ISS, KNOT, METHOD, "j1", 1_000, 1_060).unwrap();
        let parsed = parse_service_jwt(token.as_str()).unwrap();
        assert!(parsed.check_claims(&[KNOT], &[METHOD], 1_119).is_ok());
        assert!(matches!(
            parsed.check_claims(&[KNOT], &[METHOD], 1_120),
            Err(JwtError::Expired { .. })
        ));

        // Future iat: iat - 60 > now -> future; iat - 60 == now -> ok
        assert!(parsed.check_claims(&[KNOT], &[METHOD], 940).is_ok());
        assert!(matches!(
            parsed.check_claims(&[KNOT], &[METHOD], 939),
            Err(JwtError::IssuedInFuture { .. })
        ));

        // exp < iat rejected
        let back = mint_service_jwt(&signer, ISS, KNOT, METHOD, "j2", 1_050, 1_040).unwrap();
        assert!(matches!(
            parse_service_jwt(back.as_str())
                .unwrap()
                .check_claims(&[KNOT], &[METHOD], 1_045),
            Err(JwtError::ExpiresBeforeIssued { .. })
        ));

        // exp - iat > 300 rejected
        let long = mint_service_jwt(&signer, ISS, KNOT, METHOD, "j3", 1_000, 1_301).unwrap();
        assert!(matches!(
            parse_service_jwt(long.as_str())
                .unwrap()
                .check_claims(&[KNOT], &[METHOD], 1_050),
            Err(JwtError::LifetimeTooLong { .. })
        ));

        // Missing or oversized jti rejected
        let empty_jti = mint_service_jwt(&signer, ISS, KNOT, METHOD, "", 1_000, 1_060).unwrap();
        assert!(matches!(
            parse_service_jwt(empty_jti.as_str())
                .unwrap()
                .check_claims(&[KNOT], &[METHOD], 1_030),
            Err(JwtError::MissingJti)
        ));
        let huge_jti =
            mint_service_jwt(&signer, ISS, KNOT, METHOD, &"a".repeat(257), 1_000, 1_060).unwrap();
        assert!(matches!(
            parse_service_jwt(huge_jti.as_str())
                .unwrap()
                .check_claims(&[KNOT], &[METHOD], 1_030),
            Err(JwtError::OversizedJti(257))
        ));

        // Audience mismatch & did:web case normalization + fragment stripping
        let upper_aud = mint_service_jwt(
            &signer,
            ISS,
            "did:web:KNOT.EXAMPLE.COM#tangled_knot",
            METHOD,
            "j4",
            1_000,
            1_060,
        )
        .unwrap();
        assert!(
            parse_service_jwt(upper_aud.as_str())
                .unwrap()
                .check_claims(&[KNOT], &[METHOD], 1_030)
                .is_ok()
        );
        assert!(matches!(
            parse_service_jwt(token.as_str()).unwrap().check_claims(
                &["did:web:other.example"],
                &[METHOD],
                1_030
            ),
            Err(JwtError::AudienceMismatch { .. })
        ));
        assert!(matches!(
            parse_service_jwt(token.as_str()).unwrap().check_claims(
                &[KNOT],
                &["org.tangled.repo.deleteRepo"],
                1_030
            ),
            Err(JwtError::MethodMismatch { .. })
        ));
    }

    #[test]
    fn verify_service_jwt_refreshes_cache_once_on_key_rotation() {
        let old_key = K256Signer::from_slice(&[20u8; 32]).unwrap();
        let new_key = K256Signer::from_slice(&[21u8; 32]).unwrap();
        let active_key = Arc::new(Mutex::new(old_key.clone()));
        let active_clone = Arc::clone(&active_key);

        let http = prusik_testutil::MockHttpClient::with_handler(move |_req| {
            let mk = encode_multikey(
                KeyCodec::Secp256k1,
                &active_clone.lock().unwrap().public_key_compressed(),
            );
            Ok(prusik_testutil::ok_json_response(&json!({
                "id": ISS,
                "verificationMethod": [{
                    "id": format!("{ISS}#atproto"),
                    "type": "Multikey",
                    "publicKeyMultibase": mk
                }],
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://pds.example.com"
                }]
            })))
        });
        let clock = Arc::new(ManualClock::new(1_030_000_000));
        let cache = IdentityCache::new(Url::parse("https://plc.directory").unwrap(), clock);

        futures::executor::block_on(async {
            // Prime cache with old key
            let old_jwt =
                mint_service_jwt(&old_key, ISS, KNOT, METHOD, "old-1", 1_000, 1_060).unwrap();
            verify_service_jwt(&http, &cache, old_jwt.as_str(), &[KNOT], &[METHOD])
                .await
                .unwrap();

            // Rotate key at PLC directory; verify with new key should trigger
            // refresh & succeed
            *active_key.lock().unwrap() = new_key.clone();
            let new_jwt =
                mint_service_jwt(&new_key, ISS, KNOT, METHOD, "new-1", 1_000, 1_060).unwrap();
            let verified = verify_service_jwt(&http, &cache, new_jwt.as_str(), &[KNOT], &[METHOD])
                .await
                .unwrap();
            assert_eq!(verified.issuer.as_str(), ISS);
            assert_eq!(verified.jti, "new-1");
        });
    }

    #[test]
    fn verify_service_jwt_accepts_service_dids_without_atproto_pds() {
        let p256_key = p256::ecdsa::SigningKey::from_slice(&[22u8; 32]).unwrap();
        let p256_mk = encode_multikey(
            KeyCodec::P256,
            p256_key.verifying_key().to_encoded_point(true).as_bytes(),
        );
        let k256_key = K256Signer::from_slice(&[23u8; 32]).unwrap();
        let k256_mk = k256_key.multikey();

        let spindle_did = "did:web:spindle.tangled.network";
        let mirror_did = "did:web:mirror.tangled.network";

        let http = prusik_testutil::MockHttpClient::with_handler(move |req| {
            let host = req.url.host_str().unwrap_or_default();
            let doc = if host == "spindle.tangled.network" {
                json!({
                    "id": spindle_did,
                    "verificationMethod": [{
                        "id": format!("{spindle_did}#atproto"),
                        "type": "Multikey",
                        "controller": spindle_did,
                        "publicKeyMultibase": p256_mk,
                    }],
                    "service": [{
                        "id": "#tangled_spindle",
                        "type": "TangledSpindle",
                        "serviceEndpoint": "https://spindle.tangled.network",
                    }]
                })
            } else {
                json!({
                    "id": mirror_did,
                    "verificationMethod": [{
                        "id": format!("{mirror_did}#atproto"),
                        "type": "Multikey",
                        "controller": mirror_did,
                        "publicKeyMultibase": k256_mk,
                    }],
                    "service": [{
                        "id": "#tangled_indexer",
                        "type": "TangledIndexer",
                        "serviceEndpoint": "https://mirror.tangled.network",
                    }]
                })
            };
            Ok(prusik_testutil::ok_json_response(&doc))
        });

        let clock = Arc::new(ManualClock::new(1_030_000_000));
        let cache = IdentityCache::new(Url::parse("https://plc.directory").unwrap(), clock);

        futures::executor::block_on(async {
            let spindle_jwt = mint_p256_jwt(
                &p256_key,
                &json!({
                    "iss": spindle_did,
                    "aud": KNOT,
                    "lxm": "com.atproto.repo.getRecord",
                    "jti": "spindle-no-pds-1",
                    "iat": 1_000,
                    "exp": 1_060,
                }),
            );
            let verified_spindle = verify_service_jwt(
                &http,
                &cache,
                &spindle_jwt,
                &[KNOT],
                &["com.atproto.repo.getRecord"],
            )
            .await
            .unwrap();
            assert_eq!(verified_spindle.issuer.as_str(), spindle_did);

            let mirror_jwt = mint_service_jwt(
                &k256_key,
                mirror_did,
                KNOT,
                "org.tangled.space.listSpaces",
                "mirror-no-pds-1",
                1_000,
                1_060,
            )
            .unwrap();
            let verified_mirror = verify_service_jwt(
                &http,
                &cache,
                mirror_jwt.as_str(),
                &[KNOT],
                &["org.tangled.space.listSpaces"],
            )
            .await
            .unwrap();
            assert_eq!(verified_mirror.issuer.as_str(), mirror_did);
        });
    }

    #[test]
    fn extract_auth_jwt_supports_bearer_and_optional_basic() {
        assert_eq!(
            extract_auth_jwt("Bearer a.b.c", false).as_deref(),
            Some("a.b.c")
        );
        let basic = format!("Basic {}", STANDARD.encode("git:a.b.c"));
        assert_eq!(extract_auth_jwt(&basic, false), None);
        assert_eq!(extract_auth_jwt(&basic, true).as_deref(), Some("a.b.c"));
    }
}
