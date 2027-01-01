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
use url::Url;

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

#[derive(Debug, Clone, Default)]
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
    fn get<T: Clone>(
        &self,
        did: &AccountDid,
        now_secs: i64,
        project: impl FnOnce(&CachedKeys) -> Option<&T>,
    ) -> Option<T> {
        let map = self.entries.lock().ok()?;
        let entry = map.get(did)?;

        (entry.expires_at_secs > now_secs)
            .then(|| project(entry).cloned())
            .flatten()
    }

    fn put(&self, did: AccountDid, now_secs: i64, update: impl FnOnce(&mut CachedKeys)) {
        let Ok(mut map) = self.entries.lock() else {
            return;
        };
        if map.len() >= SIGNING_KEY_CACHE_MAX_ENTRIES {
            map.retain(|_, v| v.expires_at_secs > now_secs);
            if map.len() >= SIGNING_KEY_CACHE_MAX_ENTRIES
                && let Some(key) = map.keys().next().cloned()
            {
                map.remove(&key);
            }
        }

        let entry = map.entry(did).or_default();
        update(entry);
        entry.expires_at_secs = now_secs.saturating_add(SIGNING_KEY_CACHE_TTL_SECS);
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

    async fn resolve_pds(&self, did: &AccountDid) -> Option<Url> {
        self.identities
            .resolve(self.http.as_ref(), did)
            .await
            .ok()?
            .pds
    }

    async fn load_ssh_keys_for(&self, did: &AccountDid) -> Vec<Vec<u8>> {
        let now = self.clock.now_unix_seconds();
        if let Some(cached) = self.cache.get(did, now, |e| e.ssh_wire_blobs.as_ref()) {
            return cached;
        }

        let Some(pds) = self.resolve_pds(did).await else {
            return Vec::new();
        };

        match fetch_pds_signing_ssh_keys(self.http.as_ref(), &pds, did).await {
            Ok(keys) => {
                let blobs: Vec<Vec<u8>> = keys.into_iter().map(|k| k.wire_blob).collect();
                self.cache
                    .put(did.clone(), now, |e| e.ssh_wire_blobs = Some(blobs.clone()));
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
        if let Some(cached) = self.cache.get(did, now, |e| e.gpg_keys.as_ref()) {
            return cached;
        }

        let Some(pds) = self.resolve_pds(did).await else {
            return Vec::new();
        };

        match fetch_pds_gpg_keys(self.http.as_ref(), &pds, did).await {
            Ok(armored_blocks) => {
                let parsed: Vec<ParsedPgpKey> = armored_blocks
                    .iter()
                    .filter_map(|block| parse_pgp_public_keys(block).ok())
                    .flatten()
                    .collect();
                self.cache
                    .put(did.clone(), now, |e| e.gpg_keys = Some(parsed.clone()));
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

        let mut ssh_keyring = Vec::new();
        if need_ssh {
            for did in &candidates {
                let blobs = self.load_ssh_keys_for(did).await;
                if !blobs.is_empty() {
                    ssh_keyring.push((did.clone(), blobs));
                }
            }
        }

        let mut gpg_keyring = Vec::new();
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

fn sig_out(
    status: VerificationStatus,
    format: SignatureFormat,
    signer_did: Option<String>,
    key_fingerprint: Option<String>,
    reason: Option<String>,
) -> SignatureVerificationOut {
    SignatureVerificationOut {
        status,
        format,
        signer_did,
        key_fingerprint,
        reason,
    }
}

// ── OpenSSH SSHSIG verification ──────────────────────────────────────────────

pub fn verify_ssh_signature(
    armor: &str,
    signed_payload: &[u8],
    keyring: &[(AccountDid, Vec<Vec<u8>>)],
) -> SignatureVerificationOut {
    let invalid = |fp: Option<String>, reason: String| {
        sig_out(
            VerificationStatus::Invalid,
            SignatureFormat::Ssh,
            None,
            fp,
            Some(reason),
        )
    };
    let sig = match SshSig::from_pem(armor.trim()) {
        Ok(sig) => sig,
        Err(err) => return invalid(None, format!("malformed SSH signature: {err}")),
    };

    let pubkey = SshPublicKey::new(sig.public_key().clone(), "");
    let fp = pubkey.fingerprint(SshHashAlg::Sha256).to_string();

    if sig.namespace() != "git" {
        return invalid(
            Some(fp),
            format!("invalid SSH signature namespace {:?}", sig.namespace()),
        );
    }

    if let Err(err) = pubkey.verify("git", signed_payload, &sig) {
        return invalid(
            Some(fp),
            format!("SSH signature verification failed: {err}"),
        );
    }

    let Ok(wire_blob) = pubkey.to_bytes() else {
        return invalid(
            Some(fp),
            "failed to encode SSH public key wire blob".to_owned(),
        );
    };

    if let Some((did, _)) = keyring
        .iter()
        .find(|(_, blobs)| blobs.iter().any(|b| b == &wire_blob))
    {
        return sig_out(
            VerificationStatus::Verified,
            SignatureFormat::Ssh,
            Some(did.as_str().to_owned()),
            Some(fp),
            None,
        );
    }

    sig_out(
        VerificationStatus::Unverified,
        SignatureFormat::Ssh,
        None,
        Some(fp),
        Some("signing key is not registered on signer's PDS".to_owned()),
    )
}

// ── OpenPGP / GPG RFC 4880 verification ──────────────────────────────────────

fn take_bytes<'a>(
    input: &mut &'a [u8],
    n: usize,
    err: &'static str,
) -> Result<&'a [u8], &'static str> {
    let (head, tail) = input.split_at_checked(n).ok_or(err)?;
    *input = tail;

    Ok(head)
}

fn take_u8(input: &mut &[u8], err: &'static str) -> Result<u8, &'static str> {
    Ok(take_bytes(input, 1, err)?[0])
}

fn take_u16_be(input: &mut &[u8], err: &'static str) -> Result<u16, &'static str> {
    let b = take_bytes(input, 2, err)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn take_u32_be(input: &mut &[u8], err: &'static str) -> Result<u32, &'static str> {
    let b = take_bytes(input, 4, err)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Decodes RFC 4880 1/2/5-octet (and optional partial) lengths.
fn read_pgp_length(buf: &mut &[u8], allow_partial: bool) -> Result<(usize, bool), &'static str> {
    let b0 = take_u8(buf, "truncated OpenPGP length")?;

    if b0 < 192 {
        Ok((usize::from(b0), false))
    } else if b0 < 224 || (!allow_partial && b0 < 255) {
        let b1 = take_u8(buf, "truncated 2-octet OpenPGP length")?;
        Ok((
            ((usize::from(b0) - 192) << 8) + usize::from(b1) + 192,
            false,
        ))
    } else if b0 == 255 {
        let len = usize::try_from(take_u32_be(buf, "truncated 5-octet OpenPGP length")?)
            .map_err(|_| "OpenPGP length overflow")?;
        Ok((len, false))
    } else {
        Ok((1usize << (b0 & 0x1f), true))
    }
}

fn crc24(data: &[u8]) -> u32 {
    let mut crc = 0x00b7_04ceu32;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4cfb;
            }
        }
    }

    crc & 0x00ff_ffff
}

fn parse_pgp_armor(armor: &str, expected_label: &str) -> Result<Vec<u8>, &'static str> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let mut lines = armor.lines();
    if !lines.by_ref().any(|l| l.trim() == begin) {
        return Err("missing OpenPGP armor header");
    }

    if !lines.by_ref().any(|l| l.trim().is_empty()) {
        return Err("missing blank line after OpenPGP armor headers");
    }

    let mut b64 = String::new();
    let mut expected_crc = None;
    let mut found_end = false;

    for raw_line in lines {
        let line = raw_line.trim();
        if line == end {
            found_end = true;
            break;
        }

        if let Some(crc_b64) = line.strip_prefix('=') {
            let d = BASE64_STANDARD
                .decode(crc_b64)
                .map_err(|_| "invalid OpenPGP CRC24 base64")?;
            if d.len() != 3 {
                return Err("invalid OpenPGP CRC24 length");
            }
            expected_crc = Some((u32::from(d[0]) << 16) | (u32::from(d[1]) << 8) | u32::from(d[2]));
        } else if !line.is_empty() {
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
        let first = take_u8(&mut data, "truncated OpenPGP packet")?;
        if (first & 0x80) == 0 {
            return Err("invalid OpenPGP packet tag byte");
        }

        let (tag, body) = if (first & 0x40) != 0 {
            let mut body = Vec::new();
            loop {
                let (len, partial) = read_pgp_length(&mut data, true)?;
                body.extend_from_slice(take_bytes(
                    &mut data,
                    len,
                    "truncated OpenPGP packet body",
                )?);
                if !partial {
                    break;
                }
            }

            (first & 0x3f, body)
        } else {
            let len = match first & 0x03 {
                0 => usize::from(take_u8(&mut data, "truncated old-format 1-byte length")?),
                1 => usize::from(take_u16_be(
                    &mut data,
                    "truncated old-format 2-byte length",
                )?),
                2 => usize::try_from(take_u32_be(
                    &mut data,
                    "truncated old-format 4-byte length",
                )?)
                .map_err(|_| "OpenPGP packet length overflow")?,
                _ => data.len(),
            };
            let chunk = take_bytes(&mut data, len, "truncated old-format OpenPGP packet body")?;
            ((first >> 2) & 0x0f, chunk.to_vec())
        };
        packets.push((tag, body));
    }

    Ok(packets)
}

fn read_mpi<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], &'static str> {
    let bit_len = usize::from(take_u16_be(input, "truncated OpenPGP MPI length")?);
    take_bytes(input, bit_len.div_ceil(8), "truncated OpenPGP MPI body")
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .position(|&b| b != 0)
        .map(|idx| &bytes[idx..])
        .unwrap_or(&[])
}

fn left_pad_into(bytes: &[u8], out: &mut [u8], err: &'static str) -> Result<(), &'static str> {
    let trimmed = trim_leading_zeros(bytes);
    if trimmed.len() > out.len() {
        return Err(err);
    }

    let start = out.len() - trimmed.len();
    out[start..].copy_from_slice(trimmed);

    Ok(())
}

fn read_ecc_rs<const HALF: usize, const FULL: usize>(
    cur: &mut &[u8],
) -> Result<[u8; FULL], &'static str> {
    let mut out = [0u8; FULL];
    left_pad_into(
        read_mpi(cur)?,
        &mut out[..HALF],
        "OpenPGP MPI exceeds fixed field size",
    )?;
    left_pad_into(
        read_mpi(cur)?,
        &mut out[HALF..],
        "OpenPGP MPI exceeds fixed field size",
    )?;

    Ok(out)
}

/// Parses all v4 primary (tag 6) and subkey (tag 14) OpenPGP public key
/// packets inside an armored `-----BEGIN PGP PUBLIC KEY BLOCK-----`.
pub fn parse_pgp_public_keys(armored: &str) -> Result<Vec<ParsedPgpKey>, &'static str> {
    let raw = parse_pgp_armor(armored, "PGP PUBLIC KEY BLOCK")?;

    Ok(parse_openpgp_packets(&raw)?
        .into_iter()
        .filter(|(tag, _)| *tag == 6 || *tag == 14)
        .filter_map(|(_, body)| parse_pgp_v4_key_packet(&body).ok())
        .collect())
}

fn parse_pgp_v4_key_packet(body: &[u8]) -> Result<ParsedPgpKey, &'static str> {
    if body.len() < 6 || body[0] != 4 {
        return Err("only OpenPGP v4 public key packets are supported");
    }

    let mut cur = &body[6..];
    let material = match body[5] {
        1..=3 => PgpPublicKeyMaterial::Rsa {
            n: read_mpi(&mut cur)?.to_vec(),
            e: read_mpi(&mut cur)?.to_vec(),
        },
        19 => {
            let oid_len = usize::from(take_u8(&mut cur, "truncated ECDSA OID length")?);
            let oid = take_bytes(&mut cur, oid_len, "truncated ECDSA OID")?;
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
            let oid_len = usize::from(take_u8(&mut cur, "truncated EdDSA OID length")?);
            let oid = take_bytes(&mut cur, oid_len, "truncated EdDSA OID")?;
            if oid != OID_ED25519_LEGACY {
                return Err("unsupported OpenPGP EdDSA curve OID");
            }

            let q = read_mpi(&mut cur)?;
            if q.len() != 33 || q[0] != 0x40 {
                return Err("malformed OpenPGP Ed25519 point encoding");
            }

            PgpPublicKeyMaterial::Ed25519(q[1..33].try_into().unwrap())
        }
        27 => PgpPublicKeyMaterial::Ed25519(
            take_bytes(&mut cur, 32, "truncated RFC 9580 Ed25519 public key")?
                .try_into()
                .unwrap(),
        ),
        _ => return Err("unsupported OpenPGP public key algorithm"),
    };

    // RFC 4880 §12.2 v4 fingerprint: SHA-1(0x99 || len_be16 || body).
    let body_len = u16::try_from(body.len()).map_err(|_| "OpenPGP key packet exceeds 64 KiB")?;
    let mut hasher = Sha1::new();
    hasher.update([0x99]);
    hasher.update(body_len.to_be_bytes());
    hasher.update(body);
    let fingerprint: [u8; 20] = hasher.finalize().into();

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
        self.issuer_fingerprint
            .as_deref()
            .or_else(|| self.issuer_key_id.as_ref().map(<[u8; 8]>::as_slice))
            .map(|b| lowercase_hex(b).to_ascii_uppercase())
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
        let (sub_len, _) = read_pgp_length(&mut buf, false)?;
        if sub_len == 0 {
            return Err("empty OpenPGP subpacket");
        }

        let sub = take_bytes(&mut buf, sub_len, "truncated OpenPGP subpacket body")?;
        let (sub_type, val) = (sub[0] & 0x7f, &sub[1..]);

        match sub_type {
            16 if val.len() == 8 && issuer_id.is_none() => {
                *issuer_id = Some(val.try_into().unwrap());
            }
            33 if val.len() >= 21 && val[0] == 4 && issuer_fp.is_none() => {
                *issuer_fp = Some(val[1..21].to_vec());
            }
            _ => {}
        }
    }

    Ok(())
}

fn parse_detached_pgp_sig(armor: &str) -> Result<ParsedPgpSignature, &'static str> {
    let raw = parse_pgp_armor(armor, "PGP SIGNATURE")?;
    let (_, body) = parse_openpgp_packets(&raw)?
        .into_iter()
        .find(|(tag, _)| *tag == 2)
        .ok_or("OpenPGP armor did not contain a signature packet")?;

    if body.len() < 6 || body[0] != 4 {
        return Err("only OpenPGP v4 signatures are supported");
    }

    let (sig_type, pubkey_alg, hash_alg) = (body[1], body[2], body[3]);
    let mut cur = &body[4..];
    let hashed_len = usize::from(take_u16_be(&mut cur, "truncated hashed subpacket length")?);
    let hashed = take_bytes(&mut cur, hashed_len, "truncated hashed subpackets")?;
    let unhashed_len = usize::from(take_u16_be(
        &mut cur,
        "truncated unhashed subpacket length",
    )?);
    let unhashed = take_bytes(&mut cur, unhashed_len, "truncated unhashed subpackets")?;
    let left16 = take_bytes(&mut cur, 2, "truncated OpenPGP signature hash prefix")?;

    let (mut issuer_fingerprint, mut issuer_key_id) = (None, None);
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
        sig_data: cur.to_vec(),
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
    if digest.len() < 2 || digest[..2] != sig.hash_left16 {
        return Err("OpenPGP signature hash prefix mismatch");
    }

    let mut cur = sig.sig_data.as_slice();

    match (&key.material, sig.pubkey_alg) {
        (PgpPublicKeyMaterial::Rsa { n, e }, 1..=3) => {
            let sig_mpi = read_mpi(&mut cur)?;
            let rsa_pub = rsa::PublicKey::new(
                rsa::BoxedUint::from_be_slice_vartime(n),
                rsa::BoxedUint::from_be_slice_vartime(e),
            )
            .map_err(|_| "invalid RSA public key")?;
            let mut padded_sig = vec![0u8; trim_leading_zeros(n).len()];
            left_pad_into(
                sig_mpi,
                &mut padded_sig,
                "OpenPGP signature MPI exceeds modulus size",
            )?;

            let scheme = match sig.hash_alg {
                2 => Pkcs1v15Sign::new::<Sha1>(),
                8 => Pkcs1v15Sign::new::<Sha256>(),
                9 => Pkcs1v15Sign::new::<Sha384>(),
                10 => Pkcs1v15Sign::new::<Sha512>(),
                _ => return Err("unsupported RSA hash algorithm"),
            };

            rsa_pub
                .verify(scheme, &digest, &padded_sig)
                .map_err(|_| "RSA PKCS#1 v1.5 signature verification failed")
        }
        (PgpPublicKeyMaterial::Ed25519(pk_bytes), alg @ (22 | 27)) => {
            let raw_sig: [u8; 64] = if alg == 22 {
                read_ecc_rs::<32, 64>(&mut cur)?
            } else {
                take_bytes(&mut cur, 64, "truncated RFC 9580 Ed25519 signature")?
                    .try_into()
                    .unwrap()
            };

            let vk = ed25519_dalek::VerifyingKey::from_bytes(pk_bytes)
                .map_err(|_| "invalid Ed25519 public key")?;
            vk.verify_strict(&digest, &ed25519_dalek::Signature::from_bytes(&raw_sig))
                .map_err(|_| "Ed25519 signature verification failed")
        }
        (PgpPublicKeyMaterial::P256(point), 19) => {
            let raw_sig = read_ecc_rs::<32, 64>(&mut cur)?;
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| "invalid P-256 public key")?;
            let sig = p256::ecdsa::Signature::from_slice(&raw_sig)
                .map_err(|_| "invalid P-256 signature")?;

            vk.verify_prehash(&digest, &sig)
                .map_err(|_| "ECDSA P-256 signature verification failed")
        }
        (PgpPublicKeyMaterial::P384(point), 19) => {
            let raw_sig = read_ecc_rs::<48, 96>(&mut cur)?;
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
    let parsed = match parse_detached_pgp_sig(armor) {
        Ok(p) => p,
        Err(reason) => {
            return sig_out(
                VerificationStatus::Invalid,
                SignatureFormat::Gpg,
                None,
                None,
                Some(reason.to_owned()),
            );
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
            if verify_pgp_v4_with_key(&parsed, signed_payload, key).is_ok() {
                return sig_out(
                    VerificationStatus::Verified,
                    SignatureFormat::Gpg,
                    Some(did.as_str().to_owned()),
                    Some(key.fingerprint_hex()),
                    None,
                );
            }
            if has_issuer_filter {
                matched_key_failed = true;
            }
        }
    }

    if matched_key_failed {
        sig_out(
            VerificationStatus::Invalid,
            SignatureFormat::Gpg,
            None,
            display_fp,
            Some("GPG signature verification failed".to_owned()),
        )
    } else {
        sig_out(
            VerificationStatus::Unverified,
            SignatureFormat::Gpg,
            None,
            display_fp,
            Some("signing key is not registered on signer's PDS".to_owned()),
        )
    }
}

#[cfg(test)]
pub mod test_helpers {
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};

    use super::*;

    pub fn encode_mpi(bytes: &[u8]) -> Vec<u8> {
        let trimmed = trim_leading_zeros(bytes);
        if trimmed.is_empty() {
            return vec![0, 0];
        }

        let bits = (trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize);
        let mut out = Vec::with_capacity(2 + trimmed.len());
        out.extend_from_slice(&(bits as u16).to_be_bytes());
        out.extend_from_slice(trimmed);

        out
    }

    pub fn encode_pgp_packet(tag: u8, body: &[u8]) -> Vec<u8> {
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

    pub fn encode_pgp_armor(label: &str, data: &[u8]) -> String {
        let crc = crc24(data);
        let crc_b64 = BASE64_STANDARD.encode([(crc >> 16) as u8, (crc >> 8) as u8, crc as u8]);

        format!(
            "-----BEGIN {label}-----\n\n{}\n={crc_b64}\n-----END {label}-----\n",
            BASE64_STANDARD.encode(data)
        )
    }

    /// Generates an armored v4 Ed25519 PGP public key and signs `payload` with
    /// an issuer-fingerprint subpacket, returning `(key_armor, sig_armor, fp)`.
    pub fn build_test_pgp_ed25519_key_and_sig(
        seed: [u8; 32],
        payload: &[u8],
    ) -> (String, String, [u8; 20]) {
        let sk = EdSigningKey::from_bytes(&seed);
        let mut key_body = vec![
            4,
            0x65,
            0x00,
            0x00,
            0x00,
            22,
            OID_ED25519_LEGACY.len() as u8,
        ];
        key_body.extend_from_slice(OID_ED25519_LEGACY);
        let mut q = vec![0x40];
        q.extend_from_slice(&sk.verifying_key().to_bytes());
        key_body.extend_from_slice(&encode_mpi(&q));

        let key_armored =
            encode_pgp_armor("PGP PUBLIC KEY BLOCK", &encode_pgp_packet(6, &key_body));
        let fp = parse_pgp_public_keys(&key_armored).unwrap()[0].fingerprint;

        let mut hashed = vec![22, 33, 4];
        hashed.extend_from_slice(&fp);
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
        sig_body.extend_from_slice(&0u16.to_be_bytes());
        sig_body.extend_from_slice(&digest[..2]);
        sig_body.extend_from_slice(&encode_mpi(&ed_sig[..32]));
        sig_body.extend_from_slice(&encode_mpi(&ed_sig[32..]));
        let sig_armored = encode_pgp_armor("PGP SIGNATURE", &encode_pgp_packet(2, &sig_body));

        (key_armored, sig_armored, fp)
    }
}

#[cfg(test)]
mod tests {
    use ssh_key::private::{Ed25519Keypair, KeypairData};
    use ssh_key::{LineEnding, PrivateKey};

    use super::test_helpers::build_test_pgp_ed25519_key_and_sig;
    use super::*;

    #[test]
    fn ssh_and_pgp_ed25519_signatures_verify_reject_tamper_and_mark_unknown_unverified() {
        let priv_key = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0x42; 32])),
            "test",
        )
        .unwrap();
        let payload = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice <a@example.com> 1700000000 +0000\ncommitter Alice <a@example.com> 1700000000 +0000\n\nsigned commit\n";
        let pem = priv_key
            .sign("git", SshHashAlg::Sha512, payload)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap();
        let alice = AccountDid::new("did:plc:alice0000000000000000001").unwrap();
        let ssh_ring = vec![(
            alice.clone(),
            vec![priv_key.public_key().to_bytes().unwrap()],
        )];

        let ok = verify_ssh_signature(&pem, payload, &ssh_ring);
        assert_eq!(
            (ok.status, ok.format, ok.signer_did.as_deref()),
            (
                VerificationStatus::Verified,
                SignatureFormat::Ssh,
                Some(alice.as_str())
            )
        );
        assert!(
            ok.key_fingerprint
                .as_deref()
                .unwrap()
                .starts_with("SHA256:")
        );
        assert_eq!(
            verify_ssh_signature(&pem, payload, &[]).status,
            VerificationStatus::Unverified
        );
        assert_eq!(
            verify_ssh_signature(&pem, b"tampered", &ssh_ring).status,
            VerificationStatus::Invalid
        );

        let wrong_ns = priv_key
            .sign("email", SshHashAlg::Sha512, payload)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap();
        assert_eq!(
            verify_ssh_signature(&wrong_ns, payload, &ssh_ring).status,
            VerificationStatus::Invalid
        );

        let tag_payload =
            b"object 0000000000000000000000000000000000000000\ntype commit\ntag v1.0\n\nrelease\n";
        let (key_armored, sig_armored, fp) =
            build_test_pgp_ed25519_key_and_sig([0x77; 32], tag_payload);
        let parsed_keys = parse_pgp_public_keys(&key_armored).unwrap();
        let pgp_ring = vec![(alice.clone(), parsed_keys)];
        let ok = verify_pgp_signature(&sig_armored, tag_payload, &pgp_ring);
        assert_eq!(
            (ok.status, ok.format, ok.signer_did.as_deref()),
            (
                VerificationStatus::Verified,
                SignatureFormat::Gpg,
                Some(alice.as_str())
            )
        );
        assert_eq!(
            ok.key_fingerprint.as_deref(),
            Some(lowercase_hex(&fp).to_ascii_uppercase().as_str())
        );

        let unv = verify_pgp_signature(&sig_armored, tag_payload, &[]);
        assert_eq!(
            (unv.status, unv.key_fingerprint),
            (VerificationStatus::Unverified, ok.key_fingerprint)
        );
        assert_eq!(
            verify_pgp_signature(&sig_armored, b"tampered", &pgp_ring).status,
            VerificationStatus::Invalid
        );
        assert_eq!(
            verify_pgp_signature(
                &sig_armored.replace("-----END PGP SIGNATURE-----", ""),
                tag_payload,
                &pgp_ring
            )
            .status,
            VerificationStatus::Invalid
        );
    }
}
