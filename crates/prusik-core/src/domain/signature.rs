//! Pure-Rust SSH (`SSHSIG`) and OpenPGP/GPG (`PGP SIGNATURE`) cryptographic
//! verification for Git commits and annotated tags, backed by ATProto PDS
//! public keys with bounded TTL caching.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use prusik_atproto::{IdentityCache, fetch_pds_gpg_keys, fetch_pds_signing_ssh_keys};
use prusik_ports::{
    Clock, HostedRepo, HttpClient, ListRecordsQuery, RepoMetaStore, portable_async_trait,
};
use prusik_reads::{
    SignatureFormat, SignatureVerificationOut, SignatureVerifier, SignatureVerifyInput,
    VerificationStatus,
};
use prusik_types::{AccountDid, RepoDid, lowercase_hex};
use rsa::Pkcs1v15Sign;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use ssh_key::{HashAlg as SshHashAlg, PublicKey as SshPublicKey, SshSig};

use crate::social::collaborator_collection;

const SSH_SIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const PGP_SIG_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const SIGNING_KEY_CACHE_TTL_SECS: i64 = 300;
const SIGNING_KEY_CACHE_MAX_ENTRIES: usize = 256;
const MAX_COLLABORATORS_FOR_VERIFY: u32 = 32;

const OID_NIST_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_NIST_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_ED25519_LEGACY: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];

#[derive(Debug, Clone)]
enum PgpPublicKeyMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256(Vec<u8>),
    P384(Vec<u8>),
    Ed25519([u8; 32]),
}

#[derive(Debug, Clone)]
pub struct ParsedPgpKey {
    fingerprint: [u8; 20],
    material: PgpPublicKeyMaterial,
}

impl ParsedPgpKey {
    fn key_id(&self) -> &[u8] {
        &self.fingerprint[12..20]
    }

    fn fingerprint_hex(&self) -> String {
        lowercase_hex(&self.fingerprint).to_ascii_uppercase()
    }
}

#[derive(Debug, Clone)]
struct CachedKeys {
    ssh_wire_blobs: Option<Vec<Vec<u8>>>,
    gpg_keys: Option<Vec<ParsedPgpKey>>,
    expires_at_secs: i64,
}

/// Bounded in-memory TTL cache of PDS SSH & GPG signing keys per ATProto
/// account DID.
#[derive(Default)]
pub struct SigningKeyCache {
    entries: Mutex<HashMap<AccountDid, CachedKeys>>,
}

impl SigningKeyCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn get_ssh(&self, did: &AccountDid, now_secs: i64) -> Option<Vec<Vec<u8>>> {
        let map = self.entries.lock().ok()?;
        let entry = map.get(did)?;
        if entry.expires_at_secs > now_secs {
            entry.ssh_wire_blobs.clone()
        } else {
            None
        }
    }

    fn get_gpg(&self, did: &AccountDid, now_secs: i64) -> Option<Vec<ParsedPgpKey>> {
        let map = self.entries.lock().ok()?;
        let entry = map.get(did)?;
        if entry.expires_at_secs > now_secs {
            entry.gpg_keys.clone()
        } else {
            None
        }
    }

    fn put_ssh(&self, did: AccountDid, blobs: Vec<Vec<u8>>, now_secs: i64) {
        let Ok(mut map) = self.entries.lock() else {
            return;
        };
        Self::evict_if_full(&mut map, now_secs);
        let expires = now_secs.saturating_add(SIGNING_KEY_CACHE_TTL_SECS);
        map.entry(did)
            .and_modify(|e| {
                e.ssh_wire_blobs = Some(blobs.clone());
                e.expires_at_secs = expires;
            })
            .or_insert(CachedKeys {
                ssh_wire_blobs: Some(blobs),
                gpg_keys: None,
                expires_at_secs: expires,
            });
    }

    fn put_gpg(&self, did: AccountDid, keys: Vec<ParsedPgpKey>, now_secs: i64) {
        let Ok(mut map) = self.entries.lock() else {
            return;
        };
        Self::evict_if_full(&mut map, now_secs);
        let expires = now_secs.saturating_add(SIGNING_KEY_CACHE_TTL_SECS);
        map.entry(did)
            .and_modify(|e| {
                e.gpg_keys = Some(keys.clone());
                e.expires_at_secs = expires;
            })
            .or_insert(CachedKeys {
                ssh_wire_blobs: None,
                gpg_keys: Some(keys),
                expires_at_secs: expires,
            });
    }

    fn evict_if_full(map: &mut HashMap<AccountDid, CachedKeys>, now_secs: i64) {
        if map.len() < SIGNING_KEY_CACHE_MAX_ENTRIES {
            return;
        }
        map.retain(|_, v| v.expires_at_secs > now_secs);
        if map.len() >= SIGNING_KEY_CACHE_MAX_ENTRIES
            && let Some(key) = map.keys().next().cloned()
        {
            map.remove(&key);
        }
    }
}

/// [`SignatureVerifier`] implementation wired into
/// [`crate::KnotService::read_engine`].
pub struct KnotSignatureVerifier {
    repo_did: RepoDid,
    repo_owner: AccountDid,
    meta: Arc<dyn RepoMetaStore>,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    identities: Arc<IdentityCache>,
    cache: Arc<SigningKeyCache>,
}

impl KnotSignatureVerifier {
    pub fn new(
        repo: &HostedRepo,
        meta: Arc<dyn RepoMetaStore>,
        http: Arc<dyn HttpClient>,
        clock: Arc<dyn Clock>,
        identities: Arc<IdentityCache>,
        cache: Arc<SigningKeyCache>,
    ) -> Self {
        Self {
            repo_did: repo.did.clone(),
            repo_owner: repo.owner.clone(),
            meta,
            http,
            clock,
            identities,
            cache,
        }
    }

    async fn collect_candidate_dids(&self, inputs: &[SignatureVerifyInput]) -> Vec<AccountDid> {
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::new();
        let mut push_did = |did: AccountDid| {
            if seen.insert(did.clone()) {
                ordered.push(did);
            }
        };

        push_did(self.repo_owner.clone());

        if let Ok(records) = self
            .meta
            .list_records(
                &self.repo_did,
                ListRecordsQuery {
                    collection: collaborator_collection(),
                    limit: MAX_COLLABORATORS_FOR_VERIFY,
                    cursor: None,
                    reverse: false,
                },
            )
            .await
        {
            for rec in records {
                if let Ok(did) = AccountDid::new(rec.rkey.as_str()) {
                    push_did(did);
                }
            }
        }

        for input in inputs {
            for candidate in [
                input.author_email.trim(),
                input.author_name.trim(),
                input.committer_email.trim(),
                input.committer_name.trim(),
            ] {
                if candidate.starts_with("did:")
                    && let Ok(did) = AccountDid::new(candidate)
                {
                    push_did(did);
                }
            }
        }

        ordered
    }

    async fn load_ssh_keys_for(&self, did: &AccountDid) -> Vec<Vec<u8>> {
        let now = self.clock.now_unix_seconds();
        if let Some(cached) = self.cache.get_ssh(did, now) {
            return cached;
        }
        let Ok(identity) = self.identities.resolve(self.http.as_ref(), did).await else {
            return Vec::new();
        };
        let Some(pds) = identity.pds.as_ref() else {
            return Vec::new();
        };
        match fetch_pds_signing_ssh_keys(self.http.as_ref(), pds, did).await {
            Ok(keys) => {
                let blobs: Vec<Vec<u8>> = keys.into_iter().map(|k| k.wire_blob).collect();
                self.cache.put_ssh(did.clone(), blobs.clone(), now);
                blobs
            }
            Err(err) => {
                tracing::debug!(did = %did, error = %err, "failed to fetch PDS signing SSH keys");
                Vec::new()
            }
        }
    }

    async fn load_gpg_keys_for(&self, did: &AccountDid) -> Vec<ParsedPgpKey> {
        let now = self.clock.now_unix_seconds();
        if let Some(cached) = self.cache.get_gpg(did, now) {
            return cached;
        }
        let Ok(identity) = self.identities.resolve(self.http.as_ref(), did).await else {
            return Vec::new();
        };
        let Some(pds) = identity.pds.as_ref() else {
            return Vec::new();
        };
        match fetch_pds_gpg_keys(self.http.as_ref(), pds, did).await {
            Ok(armored_blocks) => {
                let mut parsed = Vec::new();
                for block in &armored_blocks {
                    if let Ok(keys) = parse_pgp_public_keys(block) {
                        parsed.extend(keys);
                    }
                }
                self.cache.put_gpg(did.clone(), parsed.clone(), now);
                parsed
            }
            Err(err) => {
                tracing::debug!(did = %did, error = %err, "failed to fetch PDS GPG keys");
                Vec::new()
            }
        }
    }
}

#[portable_async_trait]
impl SignatureVerifier for KnotSignatureVerifier {
    async fn verify_signatures(
        &self,
        inputs: Vec<SignatureVerifyInput>,
    ) -> Vec<Option<SignatureVerificationOut>> {
        if inputs.is_empty() {
            return Vec::new();
        }

        let need_ssh = inputs.iter().any(|i| i.armor.contains(SSH_SIG_BEGIN));
        let need_gpg = inputs.iter().any(|i| i.armor.contains(PGP_SIG_BEGIN));
        let candidates = if need_ssh || need_gpg {
            self.collect_candidate_dids(&inputs).await
        } else {
            Vec::new()
        };

        let mut ssh_keyring: Vec<(AccountDid, Vec<Vec<u8>>)> = Vec::new();
        if need_ssh {
            for did in &candidates {
                let blobs = self.load_ssh_keys_for(did).await;
                if !blobs.is_empty() {
                    ssh_keyring.push((did.clone(), blobs));
                }
            }
        }

        let mut gpg_keyring: Vec<(AccountDid, Vec<ParsedPgpKey>)> = Vec::new();
        if need_gpg {
            for did in &candidates {
                let keys = self.load_gpg_keys_for(did).await;
                if !keys.is_empty() {
                    gpg_keyring.push((did.clone(), keys));
                }
            }
        }

        inputs
            .iter()
            .map(|input| {
                if input.armor.contains(SSH_SIG_BEGIN) {
                    Some(verify_ssh_signature(
                        &input.armor,
                        &input.signed_payload,
                        &ssh_keyring,
                    ))
                } else if input.armor.contains(PGP_SIG_BEGIN) {
                    Some(verify_pgp_signature(
                        &input.armor,
                        &input.signed_payload,
                        &gpg_keyring,
                    ))
                } else {
                    None
                }
            })
            .collect()
    }
}

// ── OpenSSH SSHSIG verification ──────────────────────────────────────────────

pub fn verify_ssh_signature(
    armor: &str,
    signed_payload: &[u8],
    keyring: &[(AccountDid, Vec<Vec<u8>>)],
) -> SignatureVerificationOut {
    let sig = match SshSig::from_pem(armor.trim()) {
        Ok(sig) => sig,
        Err(err) => {
            return SignatureVerificationOut {
                status: VerificationStatus::Invalid,
                format: SignatureFormat::Ssh,
                signer_did: None,
                key_fingerprint: None,
                reason: Some(format!("malformed SSH signature: {err}")),
            };
        }
    };

    let pubkey = SshPublicKey::new(sig.public_key().clone(), "");
    let fingerprint = pubkey.fingerprint(SshHashAlg::Sha256).to_string();

    if sig.namespace() != "git" {
        return SignatureVerificationOut {
            status: VerificationStatus::Invalid,
            format: SignatureFormat::Ssh,
            signer_did: None,
            key_fingerprint: Some(fingerprint),
            reason: Some(format!(
                "invalid SSH signature namespace {:?}",
                sig.namespace()
            )),
        };
    }

    if let Err(err) = pubkey.verify("git", signed_payload, &sig) {
        return SignatureVerificationOut {
            status: VerificationStatus::Invalid,
            format: SignatureFormat::Ssh,
            signer_did: None,
            key_fingerprint: Some(fingerprint),
            reason: Some(format!("SSH signature verification failed: {err}")),
        };
    }

    let Ok(wire_blob) = pubkey.to_bytes() else {
        return SignatureVerificationOut {
            status: VerificationStatus::Invalid,
            format: SignatureFormat::Ssh,
            signer_did: None,
            key_fingerprint: Some(fingerprint),
            reason: Some("failed to encode SSH public key wire blob".to_owned()),
        };
    };

    for (did, blobs) in keyring {
        if blobs.iter().any(|b| b == &wire_blob) {
            return SignatureVerificationOut {
                status: VerificationStatus::Verified,
                format: SignatureFormat::Ssh,
                signer_did: Some(did.as_str().to_owned()),
                key_fingerprint: Some(fingerprint),
                reason: None,
            };
        }
    }

    SignatureVerificationOut {
        status: VerificationStatus::Unverified,
        format: SignatureFormat::Ssh,
        signer_did: None,
        key_fingerprint: Some(fingerprint),
        reason: Some("signing key is not registered on signer's PDS".to_owned()),
    }
}

// ── OpenPGP / GPG RFC 4880 verification ──────────────────────────────────────

fn crc24(data: &[u8]) -> u32 {
    const INIT: u32 = 0x00b7_04ce;
    const POLY: u32 = 0x0186_4cfb;

    let mut crc = INIT;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= POLY;
            }
        }
    }
    crc & 0x00ff_ffff
}

fn parse_pgp_armor(armor: &str, expected_label: &str) -> Result<Vec<u8>, &'static str> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");

    let mut lines = armor.lines();
    let mut found_begin = false;
    for line in lines.by_ref() {
        if line.trim() == begin {
            found_begin = true;
            break;
        }
    }
    if !found_begin {
        return Err("missing OpenPGP armor header");
    }

    // Skip armor header fields until the mandatory blank line.
    let mut saw_blank = false;
    for line in lines.by_ref() {
        if line.trim().is_empty() {
            saw_blank = true;
            break;
        }
    }
    if !saw_blank {
        return Err("missing blank line after OpenPGP armor headers");
    }

    let mut b64 = String::new();
    let mut expected_crc: Option<u32> = None;
    let mut found_end = false;
    for raw_line in lines {
        let line = raw_line.trim();
        if line == end {
            found_end = true;
            break;
        }
        if let Some(crc_b64) = line.strip_prefix('=') {
            let decoded = BASE64_STANDARD
                .decode(crc_b64)
                .map_err(|_| "invalid OpenPGP CRC24 base64")?;
            if decoded.len() != 3 {
                return Err("invalid OpenPGP CRC24 length");
            }
            expected_crc = Some(
                (u32::from(decoded[0]) << 16)
                    | (u32::from(decoded[1]) << 8)
                    | u32::from(decoded[2]),
            );
            continue;
        }
        if !line.is_empty() {
            b64.push_str(line);
        }
    }
    if !found_end {
        return Err("missing OpenPGP armor footer");
    }

    let decoded = BASE64_STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| "invalid OpenPGP armor base64 payload")?;
    if let Some(expected) = expected_crc
        && crc24(&decoded) != expected
    {
        return Err("OpenPGP armor CRC24 checksum mismatch");
    }
    Ok(decoded)
}

fn parse_openpgp_packets(mut data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, &'static str> {
    let mut packets = Vec::new();
    while !data.is_empty() {
        let first = data[0];
        if (first & 0x80) == 0 {
            return Err("invalid OpenPGP packet tag byte");
        }
        data = &data[1..];
        let (tag, body) = if (first & 0x40) != 0 {
            // New-format packet header (RFC 4880 §4.2.2).
            let tag = first & 0x3f;
            let mut body = Vec::new();
            loop {
                let Some(&b0) = data.first() else {
                    return Err("truncated new-format OpenPGP length");
                };
                data = &data[1..];
                if b0 < 192 {
                    let len = usize::from(b0);
                    let Some((chunk, rest)) = data.split_at_checked(len) else {
                        return Err("truncated OpenPGP packet body");
                    };
                    body.extend_from_slice(chunk);
                    data = rest;
                    break;
                } else if b0 < 224 {
                    let Some(&b1) = data.first() else {
                        return Err("truncated 2-octet OpenPGP length");
                    };
                    data = &data[1..];
                    let len = ((usize::from(b0) - 192) << 8) + usize::from(b1) + 192;
                    let Some((chunk, rest)) = data.split_at_checked(len) else {
                        return Err("truncated OpenPGP packet body");
                    };
                    body.extend_from_slice(chunk);
                    data = rest;
                    break;
                } else if b0 == 255 {
                    let Some((len_bytes, rest)) = data.split_at_checked(4) else {
                        return Err("truncated 5-octet OpenPGP length");
                    };
                    let len = usize::try_from(u32::from_be_bytes([
                        len_bytes[0],
                        len_bytes[1],
                        len_bytes[2],
                        len_bytes[3],
                    ]))
                    .map_err(|_| "OpenPGP packet length overflow")?;
                    let Some((chunk, tail)) = rest.split_at_checked(len) else {
                        return Err("truncated OpenPGP packet body");
                    };
                    body.extend_from_slice(chunk);
                    data = tail;
                    break;
                } else {
                    // Partial body length: 1 << (b0 & 0x1f).
                    let len = 1usize << (b0 & 0x1f);
                    let Some((chunk, rest)) = data.split_at_checked(len) else {
                        return Err("truncated partial OpenPGP packet body");
                    };
                    body.extend_from_slice(chunk);
                    data = rest;
                }
            }
            (tag, body)
        } else {
            // Old-format packet header (RFC 4880 §4.2.1).
            let tag = (first >> 2) & 0x0f;
            let len_type = first & 0x03;
            let len = match len_type {
                0 => {
                    let Some(&b) = data.first() else {
                        return Err("truncated old-format 1-byte length");
                    };
                    data = &data[1..];
                    usize::from(b)
                }
                1 => {
                    let Some((b, rest)) = data.split_at_checked(2) else {
                        return Err("truncated old-format 2-byte length");
                    };
                    data = rest;
                    usize::from(u16::from_be_bytes([b[0], b[1]]))
                }
                2 => {
                    let Some((b, rest)) = data.split_at_checked(4) else {
                        return Err("truncated old-format 4-byte length");
                    };
                    data = rest;
                    usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                        .map_err(|_| "OpenPGP packet length overflow")?
                }
                _ => data.len(),
            };
            let Some((chunk, rest)) = data.split_at_checked(len) else {
                return Err("truncated old-format OpenPGP packet body");
            };
            data = rest;
            (tag, chunk.to_vec())
        };
        packets.push((tag, body));
    }
    Ok(packets)
}

fn read_mpi<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], &'static str> {
    let Some((hdr, rest)) = input.split_at_checked(2) else {
        return Err("truncated OpenPGP MPI length");
    };
    let bit_len = usize::from(u16::from_be_bytes([hdr[0], hdr[1]]));
    let byte_len = bit_len.div_ceil(8);
    let Some((val, tail)) = rest.split_at_checked(byte_len) else {
        return Err("truncated OpenPGP MPI body");
    };
    *input = tail;
    Ok(val)
}

fn left_pad_fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], &'static str> {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[],
    };
    if trimmed.len() > N {
        return Err("OpenPGP MPI exceeds fixed field size");
    }
    let mut out = [0u8; N];
    out[N - trimmed.len()..].copy_from_slice(trimmed);
    Ok(out)
}

fn left_pad_vec(bytes: &[u8], target_len: usize) -> Result<Vec<u8>, &'static str> {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[],
    };
    if trimmed.len() > target_len {
        return Err("OpenPGP signature MPI exceeds modulus size");
    }
    let mut out = vec![0u8; target_len];
    out[target_len - trimmed.len()..].copy_from_slice(trimmed);
    Ok(out)
}

/// Parses all v4 primary (tag 6) and subkey (tag 14) OpenPGP public key
/// packets inside an armored `-----BEGIN PGP PUBLIC KEY BLOCK-----`.
pub fn parse_pgp_public_keys(armored: &str) -> Result<Vec<ParsedPgpKey>, &'static str> {
    let raw = parse_pgp_armor(armored, "PGP PUBLIC KEY BLOCK")?;
    let packets = parse_openpgp_packets(&raw)?;
    let mut out = Vec::new();
    for (tag, body) in packets {
        if tag != 6 && tag != 14 {
            continue;
        }
        if let Ok(key) = parse_pgp_v4_key_packet(&body) {
            out.push(key);
        }
    }
    Ok(out)
}

fn parse_pgp_v4_key_packet(body: &[u8]) -> Result<ParsedPgpKey, &'static str> {
    if body.len() < 6 || body[0] != 4 {
        return Err("only OpenPGP v4 public key packets are supported");
    }
    let pubkey_alg = body[5];
    let mut cur = &body[6..];
    let material = match pubkey_alg {
        1..=3 => {
            let n = read_mpi(&mut cur)?.to_vec();
            let e = read_mpi(&mut cur)?.to_vec();
            PgpPublicKeyMaterial::Rsa { n, e }
        }
        19 => {
            let Some(&oid_len) = cur.first() else {
                return Err("truncated ECDSA OID length");
            };
            cur = &cur[1..];
            let Some((oid, rest)) = cur.split_at_checked(usize::from(oid_len)) else {
                return Err("truncated ECDSA OID");
            };
            cur = rest;
            let point = read_mpi(&mut cur)?.to_vec();
            if oid == OID_NIST_P256 {
                PgpPublicKeyMaterial::P256(point)
            } else if oid == OID_NIST_P384 {
                PgpPublicKeyMaterial::P384(point)
            } else {
                return Err("unsupported OpenPGP ECDSA curve OID");
            }
        }
        22 => {
            let Some(&oid_len) = cur.first() else {
                return Err("truncated EdDSA OID length");
            };
            cur = &cur[1..];
            let Some((oid, rest)) = cur.split_at_checked(usize::from(oid_len)) else {
                return Err("truncated EdDSA OID");
            };
            cur = rest;
            if oid != OID_ED25519_LEGACY {
                return Err("unsupported OpenPGP EdDSA curve OID");
            }
            let q = read_mpi(&mut cur)?;
            if q.len() != 33 || q[0] != 0x40 {
                return Err("malformed OpenPGP Ed25519 point encoding");
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&q[1..33]);
            PgpPublicKeyMaterial::Ed25519(pk)
        }
        27 => {
            let Some((pk_bytes, _)) = cur.split_at_checked(32) else {
                return Err("truncated RFC 9580 Ed25519 public key");
            };
            let mut pk = [0u8; 32];
            pk.copy_from_slice(pk_bytes);
            PgpPublicKeyMaterial::Ed25519(pk)
        }
        _ => return Err("unsupported OpenPGP public key algorithm"),
    };

    // RFC 4880 §12.2 v4 fingerprint: SHA-1(0x99 || len_be16 || body).
    let body_len = u16::try_from(body.len()).map_err(|_| "OpenPGP key packet exceeds 64 KiB")?;
    let mut hasher = Sha1::new();
    hasher.update([0x99]);
    hasher.update(body_len.to_be_bytes());
    hasher.update(body);
    let digest = hasher.finalize();
    let mut fingerprint = [0u8; 20];
    fingerprint.copy_from_slice(&digest);

    Ok(ParsedPgpKey {
        fingerprint,
        material,
    })
}

struct ParsedPgpSignature {
    sig_type: u8,
    pubkey_alg: u8,
    hash_alg: u8,
    hashed_subpackets: Vec<u8>,
    issuer_fingerprint: Option<Vec<u8>>,
    issuer_key_id: Option<[u8; 8]>,
    hash_left16: [u8; 2],
    sig_data: Vec<u8>,
}

impl ParsedPgpSignature {
    fn display_key_id(&self) -> Option<String> {
        if let Some(fp) = &self.issuer_fingerprint {
            Some(lowercase_hex(fp).to_ascii_uppercase())
        } else {
            self.issuer_key_id
                .map(|id| lowercase_hex(&id).to_ascii_uppercase())
        }
    }

    fn matches_key(&self, key: &ParsedPgpKey) -> bool {
        if let Some(fp) = &self.issuer_fingerprint {
            return fp.as_slice() == key.fingerprint.as_slice();
        }
        if let Some(id) = self.issuer_key_id {
            return id.as_slice() == key.key_id();
        }
        true
    }
}

fn scan_pgp_subpackets(
    mut buf: &[u8],
    issuer_fp: &mut Option<Vec<u8>>,
    issuer_id: &mut Option<[u8; 8]>,
) -> Result<(), &'static str> {
    while !buf.is_empty() {
        let b0 = buf[0];
        buf = &buf[1..];
        let sub_len = if b0 < 192 {
            usize::from(b0)
        } else if b0 < 255 {
            let Some(&b1) = buf.first() else {
                return Err("truncated 2-octet subpacket length");
            };
            buf = &buf[1..];
            ((usize::from(b0) - 192) << 8) + usize::from(b1) + 192
        } else {
            let Some((len_bytes, rest)) = buf.split_at_checked(4) else {
                return Err("truncated 5-octet subpacket length");
            };
            buf = rest;
            usize::try_from(u32::from_be_bytes([
                len_bytes[0],
                len_bytes[1],
                len_bytes[2],
                len_bytes[3],
            ]))
            .map_err(|_| "subpacket length overflow")?
        };
        if sub_len == 0 {
            return Err("empty OpenPGP subpacket");
        }
        let Some((sub, rest)) = buf.split_at_checked(sub_len) else {
            return Err("truncated OpenPGP subpacket body");
        };
        buf = rest;

        let sub_type = sub[0] & 0x7f;
        let val = &sub[1..];
        match sub_type {
            16 if val.len() == 8 && issuer_id.is_none() => {
                let mut id = [0u8; 8];
                id.copy_from_slice(val);
                *issuer_id = Some(id);
            }
            33 if val.len() >= 21 && val[0] == 4 && issuer_fp.is_none() => {
                *issuer_fp = Some(val[1..21].to_vec());
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_pgp_signature_packet(body: &[u8]) -> Result<ParsedPgpSignature, &'static str> {
    if body.len() < 6 || body[0] != 4 {
        return Err("only OpenPGP v4 signatures are supported");
    }
    let sig_type = body[1];
    let pubkey_alg = body[2];
    let hash_alg = body[3];
    let hashed_len = usize::from(u16::from_be_bytes([body[4], body[5]]));
    let rest = &body[6..];
    let Some((hashed, rest)) = rest.split_at_checked(hashed_len) else {
        return Err("truncated hashed subpackets");
    };
    let Some((unhashed_len_bytes, rest)) = rest.split_at_checked(2) else {
        return Err("truncated unhashed subpacket length");
    };
    let unhashed_len = usize::from(u16::from_be_bytes([
        unhashed_len_bytes[0],
        unhashed_len_bytes[1],
    ]));
    let Some((unhashed, rest)) = rest.split_at_checked(unhashed_len) else {
        return Err("truncated unhashed subpackets");
    };
    let Some((left16, sig_data)) = rest.split_at_checked(2) else {
        return Err("truncated OpenPGP signature hash prefix");
    };

    let mut issuer_fingerprint = None;
    let mut issuer_key_id = None;
    scan_pgp_subpackets(hashed, &mut issuer_fingerprint, &mut issuer_key_id)?;
    scan_pgp_subpackets(unhashed, &mut issuer_fingerprint, &mut issuer_key_id)?;

    Ok(ParsedPgpSignature {
        sig_type,
        pubkey_alg,
        hash_alg,
        hashed_subpackets: hashed.to_vec(),
        issuer_fingerprint,
        issuer_key_id,
        hash_left16: [left16[0], left16[1]],
        sig_data: sig_data.to_vec(),
    })
}

fn update_canonical_text<D: sha2::Digest>(hasher: &mut D, payload: &[u8]) {
    let mut start = 0usize;
    while start < payload.len() {
        let (raw_line, next, has_nl) = match payload[start..].iter().position(|&b| b == b'\n') {
            Some(rel) => (&payload[start..start + rel], start + rel + 1, true),
            None => (&payload[start..], payload.len(), false),
        };
        let line = if has_nl {
            raw_line.strip_suffix(b"\r").unwrap_or(raw_line)
        } else {
            raw_line
        };
        hasher.update(line);
        if has_nl {
            hasher.update(b"\r\n");
        }
        start = next;
    }
}

fn compute_pgp_v4_digest(
    sig: &ParsedPgpSignature,
    payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let hashed_len = u16::try_from(sig.hashed_subpackets.len())
        .map_err(|_| "hashed subpackets exceed 64 KiB")?;
    let header_len = u32::from(hashed_len).saturating_add(6);

    macro_rules! hash_with {
        ($hasher_ty:ty) => {{
            let mut h = <$hasher_ty>::new();
            if sig.sig_type == 0x01 {
                update_canonical_text(&mut h, payload);
            } else {
                h.update(payload);
            }
            h.update([4, sig.sig_type, sig.pubkey_alg, sig.hash_alg]);
            h.update(hashed_len.to_be_bytes());
            h.update(&sig.hashed_subpackets);
            h.update([4, 0xff]);
            h.update(header_len.to_be_bytes());
            h.finalize().to_vec()
        }};
    }

    match sig.hash_alg {
        2 => Ok(hash_with!(Sha1)),
        8 => Ok(hash_with!(Sha256)),
        9 => Ok(hash_with!(Sha384)),
        10 => Ok(hash_with!(Sha512)),
        _ => Err("unsupported OpenPGP hash algorithm"),
    }
}

fn verify_pgp_v4_with_key(
    sig: &ParsedPgpSignature,
    payload: &[u8],
    key: &ParsedPgpKey,
) -> Result<(), &'static str> {
    let digest = compute_pgp_v4_digest(sig, payload)?;
    if digest.len() < 2 || digest[0] != sig.hash_left16[0] || digest[1] != sig.hash_left16[1] {
        return Err("OpenPGP signature hash prefix mismatch");
    }

    let mut cur = sig.sig_data.as_slice();
    match (&key.material, sig.pubkey_alg) {
        (PgpPublicKeyMaterial::Rsa { n, e }, 1..=3) => {
            let sig_mpi = read_mpi(&mut cur)?;
            let n_int = rsa::BoxedUint::from_be_slice_vartime(n);
            let e_int = rsa::BoxedUint::from_be_slice_vartime(e);
            let rsa_pub =
                rsa::PublicKey::new(n_int, e_int).map_err(|_| "invalid RSA public key")?;
            let n_trimmed = match n.iter().position(|&b| b != 0) {
                Some(idx) => &n[idx..],
                None => &[],
            };
            let padded_sig = left_pad_vec(sig_mpi, n_trimmed.len())?;
            let res = match sig.hash_alg {
                2 => rsa_pub.verify(Pkcs1v15Sign::new::<Sha1>(), &digest, &padded_sig),
                8 => rsa_pub.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &padded_sig),
                9 => rsa_pub.verify(Pkcs1v15Sign::new::<Sha384>(), &digest, &padded_sig),
                10 => rsa_pub.verify(Pkcs1v15Sign::new::<Sha512>(), &digest, &padded_sig),
                _ => return Err("unsupported RSA hash algorithm"),
            };
            res.map_err(|_| "RSA PKCS#1 v1.5 signature verification failed")
        }
        (PgpPublicKeyMaterial::Ed25519(pk_bytes), 22) => {
            let r = left_pad_fixed::<32>(read_mpi(&mut cur)?)?;
            let s = left_pad_fixed::<32>(read_mpi(&mut cur)?)?;
            let mut raw_sig = [0u8; 64];
            raw_sig[..32].copy_from_slice(&r);
            raw_sig[32..].copy_from_slice(&s);
            let vk = ed25519_dalek::VerifyingKey::from_bytes(pk_bytes)
                .map_err(|_| "invalid Ed25519 public key")?;
            let ed_sig = ed25519_dalek::Signature::from_bytes(&raw_sig);
            vk.verify_strict(&digest, &ed_sig)
                .map_err(|_| "Ed25519 signature verification failed")
        }
        (PgpPublicKeyMaterial::Ed25519(pk_bytes), 27) => {
            if cur.len() < 64 {
                return Err("truncated RFC 9580 Ed25519 signature");
            }
            let mut raw_sig = [0u8; 64];
            raw_sig.copy_from_slice(&cur[..64]);
            let vk = ed25519_dalek::VerifyingKey::from_bytes(pk_bytes)
                .map_err(|_| "invalid Ed25519 public key")?;
            let ed_sig = ed25519_dalek::Signature::from_bytes(&raw_sig);
            vk.verify_strict(&digest, &ed_sig)
                .map_err(|_| "Ed25519 signature verification failed")
        }
        (PgpPublicKeyMaterial::P256(point), 19) => {
            let r = left_pad_fixed::<32>(read_mpi(&mut cur)?)?;
            let s = left_pad_fixed::<32>(read_mpi(&mut cur)?)?;
            let mut raw_sig = [0u8; 64];
            raw_sig[..32].copy_from_slice(&r);
            raw_sig[32..].copy_from_slice(&s);
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| "invalid P-256 public key")?;
            let sig = p256::ecdsa::Signature::from_slice(&raw_sig)
                .map_err(|_| "invalid P-256 signature")?;
            vk.verify_prehash(&digest, &sig)
                .map_err(|_| "ECDSA P-256 signature verification failed")
        }
        (PgpPublicKeyMaterial::P384(point), 19) => {
            let r = left_pad_fixed::<48>(read_mpi(&mut cur)?)?;
            let s = left_pad_fixed::<48>(read_mpi(&mut cur)?)?;
            let mut raw_sig = [0u8; 96];
            raw_sig[..48].copy_from_slice(&r);
            raw_sig[48..].copy_from_slice(&s);
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| "invalid P-384 public key")?;
            let sig = p384::ecdsa::Signature::from_slice(&raw_sig)
                .map_err(|_| "invalid P-384 signature")?;
            vk.verify_prehash(&digest, &sig)
                .map_err(|_| "ECDSA P-384 signature verification failed")
        }
        _ => Err("OpenPGP key algorithm does not match signature algorithm"),
    }
}

pub fn verify_pgp_signature(
    armor: &str,
    signed_payload: &[u8],
    keyring: &[(AccountDid, Vec<ParsedPgpKey>)],
) -> SignatureVerificationOut {
    let raw = match parse_pgp_armor(armor, "PGP SIGNATURE") {
        Ok(raw) => raw,
        Err(reason) => {
            return SignatureVerificationOut {
                status: VerificationStatus::Invalid,
                format: SignatureFormat::Gpg,
                signer_did: None,
                key_fingerprint: None,
                reason: Some(reason.to_owned()),
            };
        }
    };
    let packets = match parse_openpgp_packets(&raw) {
        Ok(packets) => packets,
        Err(reason) => {
            return SignatureVerificationOut {
                status: VerificationStatus::Invalid,
                format: SignatureFormat::Gpg,
                signer_did: None,
                key_fingerprint: None,
                reason: Some(reason.to_owned()),
            };
        }
    };
    let Some((_, sig_body)) = packets.into_iter().find(|(tag, _)| *tag == 2) else {
        return SignatureVerificationOut {
            status: VerificationStatus::Invalid,
            format: SignatureFormat::Gpg,
            signer_did: None,
            key_fingerprint: None,
            reason: Some("OpenPGP armor did not contain a signature packet".to_owned()),
        };
    };
    let parsed = match parse_pgp_signature_packet(&sig_body) {
        Ok(parsed) => parsed,
        Err(reason) => {
            return SignatureVerificationOut {
                status: VerificationStatus::Invalid,
                format: SignatureFormat::Gpg,
                signer_did: None,
                key_fingerprint: None,
                reason: Some(reason.to_owned()),
            };
        }
    };

    let display_fp = parsed.display_key_id();
    let has_issuer_filter = parsed.issuer_fingerprint.is_some() || parsed.issuer_key_id.is_some();
    let mut matched_key_failed = false;

    for (did, keys) in keyring {
        for key in keys {
            if !parsed.matches_key(key) {
                continue;
            }
            match verify_pgp_v4_with_key(&parsed, signed_payload, key) {
                Ok(()) => {
                    return SignatureVerificationOut {
                        status: VerificationStatus::Verified,
                        format: SignatureFormat::Gpg,
                        signer_did: Some(did.as_str().to_owned()),
                        key_fingerprint: Some(key.fingerprint_hex()),
                        reason: None,
                    };
                }
                Err(_) if has_issuer_filter => {
                    matched_key_failed = true;
                }
                Err(_) => {}
            }
        }
    }

    if matched_key_failed {
        return SignatureVerificationOut {
            status: VerificationStatus::Invalid,
            format: SignatureFormat::Gpg,
            signer_did: None,
            key_fingerprint: display_fp,
            reason: Some("GPG signature verification failed".to_owned()),
        };
    }

    SignatureVerificationOut {
        status: VerificationStatus::Unverified,
        format: SignatureFormat::Gpg,
        signer_did: None,
        key_fingerprint: display_fp,
        reason: Some("signing key is not registered on signer's PDS".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use ssh_key::private::{Ed25519Keypair, KeypairData};
    use ssh_key::{LineEnding, PrivateKey};

    use super::*;

    fn encode_mpi(bytes: &[u8]) -> Vec<u8> {
        let trimmed = match bytes.iter().position(|&b| b != 0) {
            Some(i) => &bytes[i..],
            None => &[],
        };
        if trimmed.is_empty() {
            return vec![0, 0];
        }
        let bits = (trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize);
        let mut out = Vec::with_capacity(2 + trimmed.len());
        out.extend_from_slice(&(bits as u16).to_be_bytes());
        out.extend_from_slice(trimmed);
        out
    }

    fn encode_pgp_packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + body.len());
        out.push(0xc0 | (tag & 0x3f));
        if body.len() < 192 {
            out.push(body.len() as u8);
        } else {
            out.push(255);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn encode_pgp_armor(label: &str, data: &[u8]) -> String {
        let crc = crc24(data);
        let crc_bytes = [(crc >> 16) as u8, (crc >> 8) as u8, crc as u8];
        let b64 = BASE64_STANDARD.encode(data);
        let crc_b64 = BASE64_STANDARD.encode(crc_bytes);
        format!("-----BEGIN {label}-----\n\n{b64}\n={crc_b64}\n-----END {label}-----\n")
    }

    #[test]
    fn ssh_signature_verifies_valid_rejects_tampered_and_marks_unknown_unverified() {
        let keypair = Ed25519Keypair::from_seed(&[0x42; 32]);
        let priv_key = PrivateKey::new(KeypairData::Ed25519(keypair), "test").unwrap();
        let pub_wire = priv_key.public_key().to_bytes().unwrap();
        let payload = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice <a@example.com> 1700000000 +0000\ncommitter Alice <a@example.com> 1700000000 +0000\n\nsigned commit\n";
        let sig = priv_key.sign("git", SshHashAlg::Sha512, payload).unwrap();
        let pem = sig.to_pem(LineEnding::LF).unwrap();

        let alice = AccountDid::new("did:plc:alice0000000000000000001").unwrap();
        let keyring = vec![(alice.clone(), vec![pub_wire])];

        let ok = verify_ssh_signature(&pem, payload, &keyring);
        assert_eq!(ok.status, VerificationStatus::Verified);
        assert_eq!(ok.format, SignatureFormat::Ssh);
        assert_eq!(ok.signer_did.as_deref(), Some(alice.as_str()));
        assert!(
            ok.key_fingerprint
                .as_deref()
                .unwrap()
                .starts_with("SHA256:")
        );

        // Unknown key -> Unverified (math valid, key absent from keyring).
        let unverified = verify_ssh_signature(&pem, payload, &[]);
        assert_eq!(unverified.status, VerificationStatus::Unverified);
        assert!(unverified.signer_did.is_none());

        // Tampered payload -> Invalid.
        let bad = verify_ssh_signature(&pem, b"tampered payload", &keyring);
        assert_eq!(bad.status, VerificationStatus::Invalid);

        // Wrong namespace -> Invalid.
        let wrong_ns = priv_key
            .sign("email", SshHashAlg::Sha512, payload)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap();
        assert_eq!(
            verify_ssh_signature(&wrong_ns, payload, &keyring).status,
            VerificationStatus::Invalid
        );
    }

    #[test]
    fn pgp_ed25519_signature_verifies_valid_rejects_tampered_and_handles_unverified() {
        let sk = EdSigningKey::from_bytes(&[0x77; 32]);
        let vk_bytes = sk.verifying_key().to_bytes();

        // Build RFC 4880 v4 EdDSA (alg 22) public key packet.
        let mut key_body = vec![4, 0x65, 0x00, 0x00, 0x00, 22];
        key_body.push(OID_ED25519_LEGACY.len() as u8);
        key_body.extend_from_slice(OID_ED25519_LEGACY);
        let mut q = Vec::with_capacity(33);
        q.push(0x40);
        q.extend_from_slice(&vk_bytes);
        key_body.extend_from_slice(&encode_mpi(&q));

        let key_armored =
            encode_pgp_armor("PGP PUBLIC KEY BLOCK", &encode_pgp_packet(6, &key_body));
        let parsed_keys = parse_pgp_public_keys(&key_armored).unwrap();
        assert_eq!(parsed_keys.len(), 1);
        let fp = parsed_keys[0].fingerprint;

        // Build hashed subpackets containing Issuer Fingerprint (subpacket 33).
        let mut hashed = Vec::new();
        hashed.push(22); // length: 1 (type) + 1 (v4) + 20 (fp)
        hashed.push(33);
        hashed.push(4);
        hashed.extend_from_slice(&fp);

        let payload =
            b"object 0000000000000000000000000000000000000000\ntype commit\ntag v1.0\n\nrelease\n";
        let hashed_len = hashed.len() as u16;
        let mut h = Sha256::new();
        h.update(payload);
        h.update([4, 0x00, 22, 8]);
        h.update(hashed_len.to_be_bytes());
        h.update(&hashed);
        h.update([4, 0xff]);
        h.update((u32::from(hashed_len) + 6).to_be_bytes());
        let digest = h.finalize();

        let ed_sig = sk.sign(&digest).to_bytes();
        let mut sig_body = vec![4, 0x00, 22, 8];
        sig_body.extend_from_slice(&hashed_len.to_be_bytes());
        sig_body.extend_from_slice(&hashed);
        sig_body.extend_from_slice(&0u16.to_be_bytes()); // unhashed len
        sig_body.extend_from_slice(&digest[..2]);
        sig_body.extend_from_slice(&encode_mpi(&ed_sig[..32]));
        sig_body.extend_from_slice(&encode_mpi(&ed_sig[32..]));

        let sig_armored = encode_pgp_armor("PGP SIGNATURE", &encode_pgp_packet(2, &sig_body));
        let alice = AccountDid::new("did:plc:alicepgp00000000000001").unwrap();
        let keyring = vec![(alice.clone(), parsed_keys)];

        let ok = verify_pgp_signature(&sig_armored, payload, &keyring);
        assert_eq!(ok.status, VerificationStatus::Verified);
        assert_eq!(ok.format, SignatureFormat::Gpg);
        assert_eq!(ok.signer_did.as_deref(), Some(alice.as_str()));
        assert_eq!(
            ok.key_fingerprint.as_deref(),
            Some(lowercase_hex(&fp).to_ascii_uppercase().as_str())
        );

        // Missing key on PDS -> Unverified with fingerprint preserved.
        let unverified = verify_pgp_signature(&sig_armored, payload, &[]);
        assert_eq!(unverified.status, VerificationStatus::Unverified);
        assert_eq!(unverified.key_fingerprint, ok.key_fingerprint);

        // Tampered payload -> Invalid.
        let bad = verify_pgp_signature(&sig_armored, b"tampered", &keyring);
        assert_eq!(bad.status, VerificationStatus::Invalid);

        // Corrupt CRC24 -> Invalid.
        let bad_crc = sig_armored.replace("-----END PGP SIGNATURE-----", "");
        assert_eq!(
            verify_pgp_signature(&bad_crc, payload, &keyring).status,
            VerificationStatus::Invalid
        );
    }
}
