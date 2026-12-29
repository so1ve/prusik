use k256::ecdsa::signature::{Signer as _, Verifier as _};
use prusik_ports::{Entropy, PortError, Signer};

const SECP256K1_MULTICODEC: u64 = 0xe7;
const P256_MULTICODEC: u64 = 0x1200;
const ED25519_MULTICODEC: u64 = 0xed;
const MAX_SCALAR_ATTEMPTS: usize = 64;

/// Supported cryptographic key algorithms in ATProto DID documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyCodec {
    Secp256k1,
    P256,
    Ed25519,
}

/// Decoded public key carrying its curve/algorithm codec and raw key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub codec: KeyCodec,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("multikey must start with base58btc prefix 'z'")]
    MissingMultibasePrefix,
    #[error("invalid base58btc encoding: {0}")]
    InvalidBase58(String),
    #[error("invalid multicodec varint")]
    InvalidVarint,
    #[error("unsupported multicodec 0x{0:x}")]
    UnsupportedCodec(u64),
    #[error("invalid signing key scalar")]
    InvalidSigningKey,
    #[error("invalid public key bytes: {0}")]
    InvalidPublicKey(String),
    #[error("invalid signature bytes")]
    InvalidSignatureEncoding,
    #[error("signature verification failed")]
    VerificationFailed,
}

fn encode_uvarint(code: u64) -> Vec<u8> {
    let mut buf = unsigned_varint::encode::u64_buffer();
    unsigned_varint::encode::u64(code, &mut buf).to_vec()
}

fn decode_uvarint(bytes: &[u8]) -> Result<(u64, &[u8]), KeyError> {
    unsigned_varint::decode::u64(bytes).map_err(|_| KeyError::InvalidVarint)
}

/// Encodes a public key into a base58btc Multikey string (`z...`).
pub fn encode_multikey(codec: KeyCodec, raw_bytes: &[u8]) -> String {
    let code = match codec {
        KeyCodec::Secp256k1 => SECP256K1_MULTICODEC,
        KeyCodec::P256 => P256_MULTICODEC,
        KeyCodec::Ed25519 => ED25519_MULTICODEC,
    };
    let mut prefixed = encode_uvarint(code);
    prefixed.extend_from_slice(raw_bytes);
    format!("z{}", bs58::encode(prefixed).into_string())
}

/// Decodes a base58btc Multikey string (`z...`) into its [`PublicKey`].
pub fn decode_multikey(multibase: &str) -> Result<PublicKey, KeyError> {
    let encoded = multibase
        .strip_prefix('z')
        .ok_or(KeyError::MissingMultibasePrefix)?;
    let raw = bs58::decode(encoded)
        .into_vec()
        .map_err(|e| KeyError::InvalidBase58(e.to_string()))?;
    let (code, key_bytes) = decode_uvarint(&raw)?;
    let codec = match code {
        SECP256K1_MULTICODEC => KeyCodec::Secp256k1,
        P256_MULTICODEC => KeyCodec::P256,
        ED25519_MULTICODEC => KeyCodec::Ed25519,
        other => return Err(KeyError::UnsupportedCodec(other)),
    };
    Ok(PublicKey {
        codec,
        bytes: key_bytes.to_vec(),
    })
}

/// Encodes a 33-byte compressed SEC1 secp256k1 public key as a Multikey
/// (`zQ3sh...`).
pub fn multikey_secp256k1(compressed: &[u8; 33]) -> String {
    encode_multikey(KeyCodec::Secp256k1, compressed)
}

/// Encodes a 33-byte compressed SEC1 secp256k1 public key as a
/// `did:key:zQ3sh...` string.
pub fn did_key_secp256k1(compressed: &[u8; 33]) -> String {
    format!("did:key:{}", multikey_secp256k1(compressed))
}

/// Verifies a 64-byte compact `R || S` ECDSA signature using secp256k1
/// (`ES256K`).
pub fn verify_secp256k1(
    public_key_sec1: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), KeyError> {
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key_sec1)
        .map_err(|e| KeyError::InvalidPublicKey(e.to_string()))?;
    let sig = k256::ecdsa::Signature::from_slice(signature)
        .map_err(|_| KeyError::InvalidSignatureEncoding)?;
    // Normalize S so valid ECDSA signatures verify even if produced without
    // low-S normalization, while invalid signatures are still rejected.
    let normalized = sig.normalize_s().unwrap_or(sig);
    vk.verify(message, &normalized)
        .map_err(|_| KeyError::VerificationFailed)
}

/// Verifies a 64-byte compact `R || S` ECDSA signature using P-256 (`ES256`).
pub fn verify_p256(
    public_key_sec1: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), KeyError> {
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key_sec1)
        .map_err(|e| KeyError::InvalidPublicKey(e.to_string()))?;
    let sig = p256::ecdsa::Signature::from_slice(signature)
        .map_err(|_| KeyError::InvalidSignatureEncoding)?;
    let normalized = sig.normalize_s().unwrap_or(sig);
    vk.verify(message, &normalized)
        .map_err(|_| KeyError::VerificationFailed)
}

/// Pure-Rust secp256k1 signer implementing [`prusik_ports::Signer`] with
/// canonical low-S output.
#[derive(Clone)]
pub struct K256Signer {
    key: k256::ecdsa::SigningKey,
}

impl std::fmt::Debug for K256Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("K256Signer")
            .field(
                "public_key",
                &multikey_secp256k1(&self.public_key_compressed()),
            )
            .finish_non_exhaustive()
    }
}

impl K256Signer {
    pub fn from_slice(secret: &[u8]) -> Result<Self, KeyError> {
        let key =
            k256::ecdsa::SigningKey::from_slice(secret).map_err(|_| KeyError::InvalidSigningKey)?;
        Ok(Self { key })
    }

    /// Parses a 64-character hexadecimal (optional `0x` prefix) secp256k1
    /// private scalar into a [`K256Signer`].
    pub fn from_hex(hex: &str) -> Result<Self, KeyError> {
        let trimmed = hex.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let bytes = prusik_types::decode_hex(stripped).ok_or(KeyError::InvalidSigningKey)?;
        if bytes.len() != 32 {
            return Err(KeyError::InvalidSigningKey);
        }
        Self::from_slice(&bytes)
    }

    pub fn generate(entropy: &dyn Entropy) -> Result<Self, PortError> {
        for _ in 0..MAX_SCALAR_ATTEMPTS {
            let mut bytes = [0u8; 32];
            entropy.fill_bytes(&mut bytes)?;
            if let Ok(key) = k256::ecdsa::SigningKey::from_slice(&bytes) {
                return Ok(Self { key });
            }
        }
        Err(PortError::Internal(
            "entropy failed to yield valid secp256k1 scalar".into(),
        ))
    }

    pub fn multikey(&self) -> String {
        multikey_secp256k1(&self.public_key_compressed())
    }

    pub fn did_key(&self) -> String {
        did_key_secp256k1(&self.public_key_compressed())
    }
}

impl Signer for K256Signer {
    fn sign_secp256k1(&self, message: &[u8]) -> Result<[u8; 64], PortError> {
        let sig: k256::ecdsa::Signature = self.key.sign(message);
        let low_s = sig.normalize_s().unwrap_or(sig);
        Ok(low_s.to_bytes().into())
    }

    fn public_key_compressed(&self) -> [u8; 33] {
        self.key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use prusik_ports::SeededEntropy;

    use super::*;

    #[test]
    fn multikey_round_trips_secp256k1_p256_and_ed25519() {
        let signer = K256Signer::generate(&SeededEntropy::new(1)).unwrap();
        let compressed = signer.public_key_compressed();
        let mk = multikey_secp256k1(&compressed);
        assert!(mk.starts_with("zQ3sh"));
        let decoded = decode_multikey(&mk).unwrap();
        assert_eq!(decoded.codec, KeyCodec::Secp256k1);
        assert_eq!(decoded.bytes, compressed);

        let p256_key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let p256_pub = p256_key.verifying_key().to_encoded_point(true);
        let p256_mk = encode_multikey(KeyCodec::P256, p256_pub.as_bytes());
        assert!(p256_mk.starts_with("zDn"));
        let decoded_p256 = decode_multikey(&p256_mk).unwrap();
        assert_eq!(decoded_p256.codec, KeyCodec::P256);
        assert_eq!(decoded_p256.bytes, p256_pub.as_bytes());

        let ed_mk = encode_multikey(KeyCodec::Ed25519, &[9u8; 32]);
        assert!(ed_mk.starts_with("z6Mk"));
        let decoded_ed = decode_multikey(&ed_mk).unwrap();
        assert_eq!(decoded_ed.codec, KeyCodec::Ed25519);
    }

    #[test]
    fn decode_multikey_rejects_non_canonical_overlong_varints() {
        // Non-canonical zero varint (`0x80 0x00`) followed by 33 key bytes.
        let mut overlong_zero = vec![0x80u8, 0x00];
        overlong_zero.extend_from_slice(&[1u8; 33]);
        let mk_zero = format!("z{}", bs58::encode(overlong_zero).into_string());
        assert_eq!(decode_multikey(&mk_zero), Err(KeyError::InvalidVarint));

        // Non-canonical overlong secp256k1 multicodec (`0xe7 0x81 0x00` instead
        // of `0xe7 0x01`).
        let mut overlong_k256 = vec![0xe7u8, 0x81, 0x00];
        overlong_k256.extend_from_slice(&[2u8; 33]);
        let mk_k256 = format!("z{}", bs58::encode(overlong_k256).into_string());
        assert_eq!(decode_multikey(&mk_k256), Err(KeyError::InvalidVarint));
    }

    #[test]
    fn k256_signer_produces_verifiable_low_s_signatures() {
        let signer = K256Signer::from_slice(&[3u8; 32]).unwrap();
        let sig = signer.sign_secp256k1(b"prusik").unwrap();
        let parsed = k256::ecdsa::Signature::from_slice(&sig).unwrap();
        assert!(parsed.normalize_s().is_none(), "must be low-S");
        verify_secp256k1(&signer.public_key_compressed(), b"prusik", &sig).unwrap();
        assert!(verify_secp256k1(&signer.public_key_compressed(), b"other", &sig).is_err());

        let hex = prusik_types::lowercase_hex(&[3u8; 32]);
        assert_eq!(
            K256Signer::from_hex(&hex).unwrap().public_key_compressed(),
            signer.public_key_compressed()
        );
        assert_eq!(
            K256Signer::from_hex(&format!("  0x{hex}\n"))
                .unwrap()
                .public_key_compressed(),
            signer.public_key_compressed()
        );
        assert!(K256Signer::from_hex("abcd").is_err());
        assert!(K256Signer::from_hex("zz").is_err());
    }
}
