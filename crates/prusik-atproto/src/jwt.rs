use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use prusik_ports::{HttpClient, Signer};
use prusik_types::{AccountDid, Nsid, RepoDid};
use serde::de::DeserializeOwned;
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

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error("{0}")]
    Invalid(String),
    #[error("unsupported or mismatched key algorithm for {alg:?}")]
    KeyAlgMismatch { alg: JwtAlg },
    #[error("invalid JWT signature")]
    InvalidSignature,
}

fn jwt_invalid(msg: impl Into<String>) -> JwtError {
    JwtError::Invalid(msg.into())
}

fn split_jwt_parts(token: &str) -> Result<(&str, &str, &str), JwtError> {
    let mut parts = token.split('.');

    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) if !h.is_empty() && !p.is_empty() && !s.is_empty() => {
            Ok((h, p, s))
        }
        _ => Err(jwt_invalid(
            "token is not three non-empty dot-separated JWT segments",
        )),
    }
}

fn decode_b64_json<T: DeserializeOwned>(segment: &str) -> Result<T, JwtError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|e| jwt_invalid(format!("invalid JWT base64url encoding: {e}")))?;

    serde_json::from_slice(&bytes).map_err(|e| jwt_invalid(format!("invalid JWT JSON: {e}")))
}

fn strip_did_fragment(did: &str) -> &str {
    did.split_once('#').map(|(base, _)| base).unwrap_or(did)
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
    let (header_b64, payload_b64, signature_b64) = split_jwt_parts(token)?;
    let header: RawHeader = decode_b64_json(header_b64)?;

    let typ = header.typ.as_deref().unwrap_or("");
    if !typ.eq_ignore_ascii_case("JWT") {
        return Err(jwt_invalid(format!(
            "unexpected JWT typ {typ:?} (expected JWT)"
        )));
    }

    let alg = match header.alg.as_str() {
        "ES256K" => JwtAlg::Es256k,
        "ES256" => JwtAlg::Es256,
        other => {
            return Err(jwt_invalid(format!(
                "unsupported JWT algorithm {other:?} (expected ES256K or ES256)"
            )));
        }
    };

    let raw_claims: RawClaims = decode_b64_json(payload_b64)?;
    let iss = AccountDid::new(&raw_claims.iss)
        .map_err(|_| jwt_invalid(format!("malformed issuer DID {:?}", raw_claims.iss)))?;
    let canonical_aud = AccountDid::new(strip_did_fragment(&raw_claims.aud))
        .map_err(|_| jwt_invalid(format!("malformed audience DID {:?}", raw_claims.aud)))?;
    let lxm = raw_claims
        .lxm
        .as_deref()
        .map(|m| Nsid::new(m).map_err(|_| jwt_invalid(format!("malformed lxm NSID {m:?}"))))
        .transpose()?;

    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|e| jwt_invalid(format!("invalid JWT base64url encoding: {e}")))?;
    if signature.len() != 64 {
        return Err(JwtError::InvalidSignature);
    }

    Ok(ParsedServiceJwt {
        alg,
        claims: JwtClaims {
            iss,
            aud_raw: raw_claims.aud,
            aud_did: canonical_aud.into_string(),
            lxm,
            iat: raw_claims.iat,
            exp: raw_claims.exp,
            jti: raw_claims.jti,
        },
        signing_input: format!("{header_b64}.{payload_b64}"),
        signature,
    })
}

impl ParsedServiceJwt {
    /// Extracts the audience DID (with any `#fragment` stripped) as a
    /// [`RepoDid`].
    pub fn audience_repo(&self) -> Result<RepoDid, JwtError> {
        RepoDid::new(&self.claims.aud_did)
            .map_err(|_| jwt_invalid(format!("malformed audience DID {:?}", self.claims.aud_raw)))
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
            AccountDid::new(strip_did_fragment(expected))
                .is_ok_and(|canon| canon.as_str() == self.claims.aud_did)
        });

        if !aud_ok {
            return Err(jwt_invalid(format!(
                "audience mismatch: got {}, expected one of {expected_audiences:?}",
                self.claims.aud_raw
            )));
        }

        let (iat, exp) = (self.claims.iat, self.claims.exp);
        if exp < iat {
            return Err(jwt_invalid(format!(
                "token expires ({exp}) before it was issued ({iat})"
            )));
        }

        let lifetime = exp.saturating_sub(iat);
        if lifetime > MAX_TOKEN_LIFETIME_SECS {
            return Err(jwt_invalid(format!(
                "token lifetime {lifetime}s exceeds {MAX_TOKEN_LIFETIME_SECS}s limit"
            )));
        }

        if exp.saturating_add(CLOCK_SKEW_SECS) <= now_secs {
            return Err(jwt_invalid(format!(
                "token expired at {exp} (now {now_secs})"
            )));
        }

        if iat.saturating_sub(CLOCK_SKEW_SECS) > now_secs {
            return Err(jwt_invalid(format!(
                "token issued in the future: iat {iat} (now {now_secs})"
            )));
        }

        let lxm = match self.claims.lxm.as_ref() {
            Some(nsid) if allowed_methods.contains(&nsid.as_str()) => nsid.clone(),
            other => {
                return Err(jwt_invalid(format!(
                    "method mismatch: got {:?}, expected one of {allowed_methods:?}",
                    other.map(Nsid::as_str)
                )));
            }
        };

        let jti = self
            .claims
            .jti
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| jwt_invalid("missing or empty jti claim"))?;

        if jti.len() > MAX_JTI_BYTES {
            return Err(jwt_invalid(format!(
                "jti length {} exceeds {MAX_JTI_BYTES} byte limit",
                jti.len()
            )));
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

    /// Validates claims, resolves the issuer DID document via `cache`,
    /// verifies the signature, and refreshes the cached DID document once on
    /// signature failure (to handle key rotation).
    pub async fn verify(
        &self,
        http: &dyn HttpClient,
        cache: &IdentityCache,
        expected_audiences: &[&str],
        allowed_methods: &[&str],
    ) -> Result<VerifiedServiceJwt, AtprotoError> {
        let now = cache.now_unix_seconds();
        let (jti, lxm) = self.check_claims(expected_audiences, allowed_methods, now)?;

        let identity = cache.resolve(http, &self.claims.iss).await?;
        if self.verify_signature(&identity.signing_key).is_err() {
            let refreshed = cache.refresh(http, &self.claims.iss).await?;
            self.verify_signature(&refreshed.signing_key)?;
        }

        Ok(VerifiedServiceJwt {
            issuer: self.claims.iss.clone(),
            aud_did: self.claims.aud_did.clone(),
            lxm,
            jti,
            exp: self.claims.exp,
        })
    }
}

/// Signs an `ES256K` JWT with the given `typ` header and JSON claims payload.
pub fn sign_es256k_jwt<T: Serialize>(
    signer: &dyn Signer,
    typ: &str,
    claims: &T,
) -> Result<String, AtprotoError> {
    let header_json = serde_json::json!({ "alg": "ES256K", "typ": typ });
    let header_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&header_json).map_err(|e| AtprotoError::Internal(e.to_string()))?,
    );
    let payload_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(claims).map_err(|e| AtprotoError::Internal(e.to_string()))?);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = signer.sign_secp256k1(signing_input.as_bytes())?;

    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Parses, checks `alg == "ES256K"` & `typ == expected_typ` (case-insensitive),
/// verifies the secp256k1 signature against `public_key_sec1`, and decodes the
/// JSON claims payload `T`.
pub fn verify_es256k_jwt<T: DeserializeOwned>(
    public_key_sec1: &[u8],
    expected_typ: &str,
    token: &str,
) -> Result<T, JwtError> {
    let (h_b64, p_b64, s_b64) = split_jwt_parts(token)?;
    let header: RawHeader = decode_b64_json(h_b64)?;
    let typ = header.typ.as_deref().unwrap_or("");
    if header.alg != "ES256K" || !typ.eq_ignore_ascii_case(expected_typ) {
        return Err(jwt_invalid("unexpected JWT alg or typ"));
    }

    let sig = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|e| jwt_invalid(format!("invalid JWT base64url encoding: {e}")))?;
    if sig.len() != 64 {
        return Err(JwtError::InvalidSignature);
    }

    let signing_input = format!("{h_b64}.{p_b64}");
    verify_secp256k1(public_key_sec1, signing_input.as_bytes(), &sig)
        .map_err(|_| JwtError::InvalidSignature)?;

    decode_b64_json(p_b64)
}

/// Claims payload for minting an outbound ATProto Service JWT via
/// [`mint_service_jwt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ServiceJwtClaims<'a> {
    pub iss: &'a str,
    pub aud: &'a str,
    pub lxm: &'a str,
    pub jti: &'a str,
    pub iat: i64,
    pub exp: i64,
}

/// Mints an `ES256K`-signed ATProto Service JWT using `signer`.
pub fn mint_service_jwt(
    signer: &dyn Signer,
    claims: ServiceJwtClaims<'_>,
) -> Result<String, AtprotoError> {
    sign_es256k_jwt(signer, "JWT", &claims)
}

fn decode_basic_credentials(value: &str) -> Option<(String, String)> {
    let creds = String::from_utf8(STANDARD.decode(value).ok()?).ok()?;
    let (user, password) = creds.split_once(':')?;

    Some((user.to_owned(), password.to_owned()))
}

/// Decodes an HTTP `Authorization: Basic <base64(user:pass)>` header into its
/// `(username, password)` pair.
pub fn parse_basic_auth(auth_header: &str) -> Option<(String, String)> {
    let (scheme, value) = auth_header.trim().split_once(' ')?;
    let value = value.trim();
    if !scheme.eq_ignore_ascii_case("basic") || value.is_empty() {
        return None;
    }

    decode_basic_credentials(value)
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
        && scheme.eq_ignore_ascii_case("basic")
        && let Some((_, password)) = decode_basic_credentials(value)
        && !password.is_empty()
    {
        return Some(password);
    }

    None
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use p256::ecdsa::signature::Signer as _;
    use prusik_testutil::{ManualClock, MockHttpClient};
    use serde_json::json;
    use url::Url;

    use super::*;
    use crate::keys::{K256Signer, encode_multikey};

    const ISS: &str = "did:plc:alice";
    const KNOT: &str = "did:web:knot.example.com";
    const METHOD: &str = "org.tangled.repo.createRepo";

    fn mint_p256_jwt(key: &p256::ecdsa::SigningKey, payload: &serde_json::Value) -> String {
        let h = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({ "alg": "ES256", "typ": "jwt" })).unwrap());
        let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let inp = format!("{h}.{c}");
        let sig: p256::ecdsa::Signature = key.sign(inp.as_bytes());

        format!("{inp}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    fn claims<'a>(aud: &'a str, jti: &'a str, iat: i64, exp: i64) -> ServiceJwtClaims<'a> {
        ServiceJwtClaims {
            iss: ISS,
            aud,
            lxm: METHOD,
            jti,
            iat,
            exp,
        }
    }

    #[test]
    fn es256k_es256_claims_and_auth_extraction() {
        let k256_s = K256Signer::from_slice(&[11u8; 32]).unwrap();
        let jwt = mint_service_jwt(&k256_s, claims(KNOT, "nonce-1", 1_000, 1_060)).unwrap();
        let parsed = parse_service_jwt(&jwt).unwrap();
        assert_eq!(
            parsed.check_claims(&[KNOT], &[METHOD], 1_030).unwrap().0,
            "nonce-1"
        );

        let k256_pub = PublicKey {
            codec: KeyCodec::Secp256k1,
            bytes: k256_s.public_key_compressed().to_vec(),
        };
        parsed.verify_signature(&k256_pub).unwrap();

        let stranger = K256Signer::from_slice(&[12u8; 32]).unwrap();
        let str_pub = PublicKey {
            codec: KeyCodec::Secp256k1,
            bytes: stranger.public_key_compressed().to_vec(),
        };
        assert_eq!(
            parsed.verify_signature(&str_pub),
            Err(JwtError::InvalidSignature)
        );

        let ed_pub = PublicKey {
            codec: KeyCodec::Ed25519,
            bytes: vec![0; 32],
        };
        assert!(matches!(
            parsed.verify_signature(&ed_pub),
            Err(JwtError::KeyAlgMismatch { .. })
        ));

        let p256_s = p256::ecdsa::SigningKey::from_slice(&[13u8; 32]).unwrap();
        let p256_pl = json!({ "iss": ISS, "aud": format!("{KNOT}#tangled_knot"), "lxm": METHOD, "jti": "p256", "iat": 1_000, "exp": 1_060 });
        let parsed_p = parse_service_jwt(&mint_p256_jwt(&p256_s, &p256_pl)).unwrap();
        assert_eq!(
            (parsed_p.alg, parsed_p.claims.aud_did.as_str()),
            (JwtAlg::Es256, KNOT)
        );

        parsed_p.check_claims(&[KNOT], &[METHOD], 1_030).unwrap();
        let p256_pub = PublicKey {
            codec: KeyCodec::P256,
            bytes: p256_s
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
        };
        parsed_p.verify_signature(&p256_pub).unwrap();
        assert!(matches!(
            parsed_p.verify_signature(&k256_pub),
            Err(JwtError::KeyAlgMismatch { .. })
        ));

        let bad_alg = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(b"{}"),
            URL_SAFE_NO_PAD.encode([0u8; 64])
        );
        assert!(
            parse_service_jwt(&bad_alg)
                .unwrap_err()
                .to_string()
                .contains("unsupported JWT algorithm")
        );

        assert!(parsed.check_claims(&[KNOT], &[METHOD], 1_119).is_ok());
        assert!(parsed.check_claims(&[KNOT], &[METHOD], 940).is_ok());

        let huge = "a".repeat(257);
        for (jti, iat, exp, now, aud, lxm, needle) in [
            ("j", 1_000, 1_060, 1_120, KNOT, METHOD, "expired"),
            ("j", 1_000, 1_060, 939, KNOT, METHOD, "future"),
            ("j", 1_050, 1_040, 1_045, KNOT, METHOD, "before"),
            ("j", 1_000, 1_301, 1_050, KNOT, METHOD, "lifetime"),
            ("", 1_000, 1_060, 1_030, KNOT, METHOD, "jti"),
            (
                huge.as_str(),
                1_000,
                1_060,
                1_030,
                KNOT,
                METHOD,
                "jti length",
            ),
            (
                "j",
                1_000,
                1_060,
                1_030,
                "did:web:other.example",
                METHOD,
                "audience",
            ),
            (
                "j",
                1_000,
                1_060,
                1_030,
                KNOT,
                "org.tangled.repo.deleteRepo",
                "method",
            ),
        ] {
            let t = mint_service_jwt(&k256_s, claims(KNOT, jti, iat, exp)).unwrap();
            let msg = parse_service_jwt(&t)
                .unwrap()
                .check_claims(&[aud], &[lxm], now)
                .unwrap_err()
                .to_string();
            assert!(msg.contains(needle), "expected {needle:?} in {msg:?}");
        }

        let up_aud = mint_service_jwt(
            &k256_s,
            claims("did:web:KNOT.EXAMPLE.COM#tangled_knot", "j4", 1_000, 1_060),
        )
        .unwrap();
        assert!(
            parse_service_jwt(&up_aud)
                .unwrap()
                .check_claims(&[KNOT], &[METHOD], 1_030)
                .is_ok()
        );

        assert_eq!(
            extract_auth_jwt("Bearer a.b.c", false).as_deref(),
            Some("a.b.c")
        );

        let basic = format!("Basic {}", STANDARD.encode("git:a.b.c"));
        assert_eq!(
            (
                extract_auth_jwt(&basic, false),
                extract_auth_jwt(&basic, true).as_deref()
            ),
            (None, Some("a.b.c"))
        );
    }

    #[test]
    fn verify_refreshes_on_key_rotation_and_accepts_pdsless_service_dids() {
        let old_k = K256Signer::from_slice(&[20u8; 32]).unwrap();
        let new_k = K256Signer::from_slice(&[21u8; 32]).unwrap();
        let p256_k = p256::ecdsa::SigningKey::from_slice(&[22u8; 32]).unwrap();
        let p256_mk = encode_multikey(
            KeyCodec::P256,
            p256_k.verifying_key().to_sec1_point(true).as_bytes(),
        );
        let sp_did = "did:web:spindle.tangled.network";

        let http = MockHttpClient::new();
        http.register_did_actor(
            ISS,
            "alice.example.com",
            &old_k.multikey(),
            Some("https://pds.example.com"),
            None,
        );
        http.register_did_actor(sp_did, "spindle.tangled.network", &p256_mk, None, None);

        let cache = IdentityCache::new(
            Url::parse("https://plc.directory").unwrap(),
            Arc::new(ManualClock::new(1_030_000_000)),
        );

        futures::executor::block_on(async {
            let old_jwt = mint_service_jwt(&old_k, claims(KNOT, "old-1", 1_000, 1_060)).unwrap();
            parse_service_jwt(&old_jwt)
                .unwrap()
                .verify(&http, &cache, &[KNOT], &[METHOD])
                .await
                .unwrap();

            http.register_did_actor(
                ISS,
                "alice.example.com",
                &new_k.multikey(),
                Some("https://pds.example.com"),
                None,
            );

            let new_jwt = mint_service_jwt(&new_k, claims(KNOT, "new-1", 1_000, 1_060)).unwrap();
            let v = parse_service_jwt(&new_jwt)
                .unwrap()
                .verify(&http, &cache, &[KNOT], &[METHOD])
                .await
                .unwrap();
            assert_eq!((v.issuer.as_str(), v.jti.as_str()), (ISS, "new-1"));

            let sp_pl = json!({ "iss": sp_did, "aud": KNOT, "lxm": "com.atproto.repo.getRecord", "jti": "sp-1", "iat": 1_000, "exp": 1_060 });
            let sp = parse_service_jwt(&mint_p256_jwt(&p256_k, &sp_pl))
                .unwrap()
                .verify(&http, &cache, &[KNOT], &["com.atproto.repo.getRecord"])
                .await
                .unwrap();

            assert_eq!(sp.issuer.as_str(), sp_did);
        });
    }
}
