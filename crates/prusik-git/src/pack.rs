use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};

use bytes::Bytes;
use flate2::read::GzDecoder;
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use gix_object::tree::EntryKind;
use prusik_ports::{CommitRow, GitMetaReader, PackLocation};
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimitExceeded, PackLimits, RepoDid};

use crate::delta::apply_delta;
use crate::error::GitError;
use crate::hash::{PackHasher, try_compute_object_oid};
use crate::reader::PackObjectReader;

pub const PACK_MAGIC: &[u8; 4] = b"PACK";
pub const PACK_VERSION: u32 = 2;

const INFLATE_CHUNK_BYTES: usize = 16 * 1024;
const INITIAL_ALLOC_CAP: usize = 64 * 1024;

/// Decoded packfile v2 entry type header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawEntryKind {
    Base(ObjectKind),
    OfsDelta { back_offset: u64 },
    RefDelta { base_oid: Oid },
}

/// A single fully unpacked object from a self-contained packfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackedObject {
    pub oid: Oid,
    pub kind: ObjectKind,
    pub data: Bytes,
    pub pack_offset: u64,
    pub compressed_len: u64,
    pub delta_base: Option<Oid>,
}

/// Output of ingesting a packfile (including optional thin-pack repair and
/// commit-graph extraction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestedPack {
    /// Self-contained valid Git PACK v2 bytes with verified trailing checksum.
    pub pack_bytes: Bytes,
    /// Trailing SHA-1 or SHA-256 checksum of `pack_bytes`.
    pub pack_checksum: Oid,
    /// Total object count encoded in the PACK header.
    pub object_count: u64,
    /// Exact byte locations for every object present in `pack_bytes`.
    pub objects: Vec<PackLocation>,
    /// Extracted commit-graph metadata rows for all commits in the incoming
    /// pack.
    pub commits: Vec<CommitRow>,
    /// Whether external base objects were fetched and appended (`fix_thin`).
    pub was_thin: bool,
    /// OIDs of external base objects appended during thin-pack completion.
    pub appended_bases: Vec<Oid>,
}

/// Returns a valid empty 0-object PACK v2 for `format`.
pub fn empty_pack(format: ObjectFormat) -> Bytes {
    let mut out = Vec::with_capacity(12 + format.hash_len());
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    let mut hasher = PackHasher::new(format);
    hasher.update(&out);
    let checksum = hasher.try_finalize().unwrap();
    out.extend_from_slice(checksum.as_bytes());
    Bytes::from(out)
}

/// Encodes a Git PACK v2 variable-length entry header (`type_code` in `1..=4 |
/// 6 | 7`).
pub fn encode_entry_header(type_code: u8, mut size: u64, out: &mut Vec<u8>) {
    let mut first = ((type_code & 0x07) << 4) | ((size & 0x0f) as u8);
    size >>= 4;
    if size != 0 {
        first |= 0x80;
    }
    out.push(first);
    while size != 0 {
        let mut next = (size & 0x7f) as u8;
        size >>= 7;
        if size != 0 {
            next |= 0x80;
        }
        out.push(next);
    }
}

/// Encodes an `OFS_DELTA` backward byte distance into `out`.
pub fn encode_ofs_delta_offset(mut back_offset: u64, out: &mut Vec<u8>) {
    let mut encoded = Vec::with_capacity(10);
    encoded.push((back_offset & 0x7f) as u8);
    back_offset >>= 7;
    while back_offset > 0 {
        back_offset -= 1;
        encoded.push(0x80 | ((back_offset & 0x7f) as u8));
        back_offset >>= 7;
    }
    encoded.reverse();
    out.extend_from_slice(&encoded);
}

/// Decodes a single PACK v2 entry header (type + declared size + optional delta
/// base header).
///
/// Returns `(entry_kind, declared_inflated_size, header_bytes_consumed)`.
pub fn decode_entry_header(
    input: &[u8],
    format: ObjectFormat,
) -> Result<(RawEntryKind, u64, usize), GitError> {
    let mut pos = 0usize;
    let mut byte = *input
        .get(pos)
        .ok_or_else(|| GitError::Pack("truncated pack entry header".into()))?;
    pos += 1;

    let type_code = (byte >> 4) & 0x07;
    let mut size = u64::from(byte & 0x0f);
    let mut shift = 4u32;
    while byte & 0x80 != 0 {
        byte = *input
            .get(pos)
            .ok_or_else(|| GitError::Pack("truncated pack entry size varint".into()))?;
        pos += 1;
        if shift >= 64 {
            return Err(GitError::Pack("pack entry size varint overflow".into()));
        }
        let shifted = u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or_else(|| GitError::Pack("pack entry size varint overflow".into()))?;
        size |= shifted;
        shift += 7;
    }

    let kind = match type_code {
        1 => RawEntryKind::Base(ObjectKind::Commit),
        2 => RawEntryKind::Base(ObjectKind::Tree),
        3 => RawEntryKind::Base(ObjectKind::Blob),
        4 => RawEntryKind::Base(ObjectKind::Tag),
        6 => {
            let mut b = *input
                .get(pos)
                .ok_or_else(|| GitError::Pack("truncated OFS_DELTA offset".into()))?;
            pos += 1;
            let mut back_offset = u64::from(b & 0x7f);
            while b & 0x80 != 0 {
                b = *input
                    .get(pos)
                    .ok_or_else(|| GitError::Pack("truncated OFS_DELTA offset".into()))?;
                pos += 1;
                back_offset = back_offset
                    .checked_add(1)
                    .and_then(|v| v.checked_shl(7))
                    .map(|v| v | u64::from(b & 0x7f))
                    .ok_or_else(|| GitError::Pack("OFS_DELTA offset overflow".into()))?;
            }
            if back_offset == 0 {
                return Err(GitError::Pack("OFS_DELTA offset cannot be zero".into()));
            }
            RawEntryKind::OfsDelta { back_offset }
        }
        7 => {
            let hash_len = format.hash_len();
            let base_bytes = input
                .get(pos..pos + hash_len)
                .ok_or_else(|| GitError::Pack("truncated REF_DELTA base OID".into()))?;
            pos += hash_len;
            let base_oid = Oid::from_bytes(base_bytes)
                .map_err(|e| GitError::Pack(format!("invalid REF_DELTA base OID: {e}")))?;
            RawEntryKind::RefDelta { base_oid }
        }
        other => {
            return Err(GitError::Pack(format!(
                "invalid pack entry type code {other}"
            )));
        }
    };

    Ok((kind, size, pos))
}

/// Stream-inflates a single zlib entry using `flate2` (`zlib-rs`), enforcing
/// `limits` on every chunk BEFORE allocating or retaining memory beyond the
/// configured ceilings.
///
/// Returns `(inflated_bytes, compressed_bytes_consumed)`.
pub fn inflate_bounded(
    compressed: &[u8],
    expected_size: u64,
    limits: PackLimits,
    total_inflated: &mut u64,
) -> Result<(Vec<u8>, usize), GitError> {
    limits.check_object_bytes(expected_size)?;
    let projected_total = total_inflated
        .checked_add(expected_size)
        .unwrap_or(u64::MAX);
    limits.check_total_inflated_bytes(projected_total)?;

    let expected_usize = usize::try_from(expected_size)
        .map_err(|_| GitError::Pack("declared object size exceeds platform usize".into()))?;

    let mut out = Vec::with_capacity(expected_usize.min(INITIAL_ALLOC_CAP));
    let mut decompress = Decompress::new(true);
    let mut scratch = [0u8; INFLATE_CHUNK_BYTES];
    let mut in_pos = 0usize;

    loop {
        let before_in = decompress.total_in();
        let before_out = decompress.total_out();
        let status = decompress
            .decompress(&compressed[in_pos..], &mut scratch, FlushDecompress::None)
            .map_err(|e| GitError::Pack(format!("zlib inflate error: {e}")))?;
        let consumed = (decompress.total_in() - before_in) as usize;
        let produced = (decompress.total_out() - before_out) as usize;
        in_pos += consumed;

        if produced > 0 {
            let new_obj_len = (out.len() as u64).saturating_add(produced as u64);
            let new_total = total_inflated.saturating_add(produced as u64);
            // Enforce decompression bomb limits BEFORE extending the output
            // buffer.
            limits.check_object_bytes(new_obj_len)?;
            limits.check_total_inflated_bytes(new_total)?;
            if new_obj_len > expected_size {
                return Err(GitError::Pack(format!(
                    "inflated entry exceeded declared header size {expected_size}"
                )));
            }
            *total_inflated = new_total;
            out.extend_from_slice(&scratch[..produced]);
        }

        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                if consumed == 0 && produced == 0 {
                    return Err(GitError::Pack("truncated zlib stream in packfile".into()));
                }
            }
        }
    }

    if out.len() as u64 != expected_size {
        return Err(GitError::Pack(format!(
            "inflated size mismatch: header declared {expected_size}, got {}",
            out.len()
        )));
    }

    Ok((out, in_pos))
}

/// Stream-decompresses a gzip payload enforcing an exact `max_bytes` ceiling
/// before buffering to defend against decompression bombs.
///
/// Returns [`GitError::LimitExceeded`] (`PackBytes`) when decompressed output
/// exceeds `max_bytes` and [`GitError::Protocol`] on malformed gzip input.
pub fn gunzip_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, GitError> {
    let mut decoder = GzDecoder::new(input);
    let mut out = Vec::new();
    let mut buf = [0u8; INFLATE_CHUNK_BYTES];
    loop {
        let n = decoder
            .read(&mut buf)
            .map_err(|err| GitError::Protocol(format!("invalid gzip body: {err}")))?;
        if n == 0 {
            break;
        }
        let next_len = out.len().saturating_add(n);
        if next_len > max_bytes {
            return Err(GitError::LimitExceeded(PackLimitExceeded::PackBytes {
                actual: next_len as u64,
                limit: max_bytes as u64,
            }));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Writes a standalone non-delta PACK v2 entry (header + zlib compressed data)
/// into `out`.
pub fn compress_entry(kind: ObjectKind, data: &[u8], out: &mut Vec<u8>) -> Result<(), GitError> {
    encode_entry_header(kind.as_u8(), data.len() as u64, out);
    let mut encoder = ZlibEncoder::new(out, Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| GitError::Pack(format!("zlib deflate error: {e}")))?;
    encoder
        .finish()
        .map_err(|e| GitError::Pack(format!("zlib deflate finish error: {e}")))?;
    Ok(())
}

/// Extracts [`CommitRow`] metadata from raw Git commit object bytes.
pub fn extract_commit_row(
    oid: Oid,
    data: &[u8],
    format: ObjectFormat,
) -> Result<CommitRow, GitError> {
    let commit = gix_object::CommitRef::from_bytes(data, format.kind()).map_err(|e| {
        GitError::CorruptObject {
            oid: Some(oid),
            message: format!("invalid commit object: {e}"),
        }
    })?;
    let tree_oid = Oid::from(commit.tree());
    let parents: Vec<Oid> = commit.parents().map(Oid::from).collect();
    let author_sig = commit.author().map_err(|e| GitError::CorruptObject {
        oid: Some(oid),
        message: format!("invalid commit author: {e}"),
    })?;
    let committer_sig = commit.committer().map_err(|e| GitError::CorruptObject {
        oid: Some(oid),
        message: format!("invalid commit committer: {e}"),
    })?;
    let author_time = author_sig
        .time()
        .map_err(|e| GitError::CorruptObject {
            oid: Some(oid),
            message: format!("invalid commit author timestamp: {e}"),
        })?
        .seconds;
    let committer_time = committer_sig
        .time()
        .map_err(|e| GitError::CorruptObject {
            oid: Some(oid),
            message: format!("invalid commit committer timestamp: {e}"),
        })?
        .seconds;
    let author_line = String::from_utf8_lossy(commit.author.as_ref())
        .trim()
        .to_string();
    let summary = String::from_utf8_lossy(commit.message().summary().as_ref()).into_owned();

    Ok(CommitRow {
        oid,
        tree_oid,
        parents,
        author_time,
        committer_time,
        author_line,
        summary,
    })
}

struct ParsedEntry {
    offset: u64,
    compressed_len: u64,
    kind: RawEntryKind,
    payload: Vec<u8>,
}

struct ResolvedEntry {
    oid: Oid,
    kind: ObjectKind,
    data: Bytes,
    depth: usize,
    delta_base: Option<Oid>,
}

struct ParsedPack {
    checksum: Oid,
    payload_end: usize,
    entries: Vec<ParsedEntry>,
    total_inflated: u64,
}

fn parse_raw_pack(
    pack: &[u8],
    format: ObjectFormat,
    limits: PackLimits,
) -> Result<ParsedPack, GitError> {
    limits.check_pack_bytes(pack.len() as u64)?;
    let hash_len = format.hash_len();
    if pack.len() < 12 + hash_len {
        return Err(GitError::Pack(
            "packfile shorter than header + checksum".into(),
        ));
    }
    if &pack[..4] != PACK_MAGIC {
        return Err(GitError::Pack("missing PACK magic header".into()));
    }
    let version = u32::from_be_bytes(pack[4..8].try_into().unwrap());
    if version != PACK_VERSION {
        return Err(GitError::Pack(format!(
            "unsupported packfile version {version} (expected {PACK_VERSION})"
        )));
    }
    let count = u32::from_be_bytes(pack[8..12].try_into().unwrap()) as usize;
    limits.check_objects(count)?;

    let payload_end = pack.len() - hash_len;
    let expected_checksum = Oid::from_bytes(&pack[payload_end..])
        .map_err(|e| GitError::Pack(format!("invalid trailing checksum: {e}")))?;
    let mut hasher = PackHasher::new(format);
    hasher.update(&pack[..payload_end]);
    let actual_checksum = hasher.try_finalize()?;
    if actual_checksum != expected_checksum {
        return Err(GitError::ChecksumMismatch {
            expected: expected_checksum,
            actual: actual_checksum,
        });
    }

    let mut pos = 12usize;
    let mut total_inflated = 0u64;
    let mut entries = Vec::with_capacity(count.min(4096));

    for _ in 0..count {
        let entry_offset = pos as u64;
        let (kind, declared_size, hdr_len) = decode_entry_header(&pack[pos..payload_end], format)?;
        pos += hdr_len;
        let (payload, consumed) = inflate_bounded(
            &pack[pos..payload_end],
            declared_size,
            limits,
            &mut total_inflated,
        )?;
        pos += consumed;
        let compressed_len = (pos as u64) - entry_offset;
        entries.push(ParsedEntry {
            offset: entry_offset,
            compressed_len,
            kind,
            payload,
        });
    }

    if pos != payload_end {
        return Err(GitError::Pack(format!(
            "unexpected trailing bytes between last entry ({pos}) and checksum ({payload_end})"
        )));
    }

    Ok(ParsedPack {
        checksum: actual_checksum,
        payload_end,
        entries,
        total_inflated,
    })
}

/// Synchronously unpacks a self-contained Git PACK v2, verifying checksums,
/// delta chains, and enforcing [`PackLimits`] against decompression and
/// delta-expansion bombs.
pub fn unpack_pack(
    pack: &[u8],
    format: ObjectFormat,
    limits: PackLimits,
) -> Result<Vec<UnpackedObject>, GitError> {
    let mut parsed = parse_raw_pack(pack, format, limits)?;
    let (resolved, unresolved) = resolve_entries(
        &mut parsed.entries,
        format,
        limits,
        &mut parsed.total_inflated,
        &HashMap::new(),
    )?;
    if let Some(missing) = unresolved.into_iter().next() {
        return Err(GitError::MissingDeltaBase(missing));
    }

    let mut out = Vec::with_capacity(parsed.entries.len());
    for (entry, res) in parsed.entries.into_iter().zip(resolved) {
        let res = res.ok_or_else(|| {
            GitError::Pack("unresolvable delta cycle or missing base in packfile".into())
        })?;
        out.push(UnpackedObject {
            oid: res.oid,
            kind: res.kind,
            data: res.data,
            pack_offset: entry.offset,
            compressed_len: entry.compressed_len,
            delta_base: res.delta_base,
        });
    }
    Ok(out)
}

/// Asynchronously ingests a Git PACK v2:
/// 1. Validates header, checksum, and streaming decompression limits
///    ([`PackLimits`]).
/// 2. Performs thin-pack completion (`fix_thin`): fetches missing `REF_DELTA`
///    base objects from `reader` and appends them to emit a self-contained
///    valid PACK v2 with an updated object count, verified trailing checksum,
///    and exact [`PackLocation`] offsets.
/// 3. Extracts [`CommitRow`] metadata for every commit object.
/// 4. When `required_targets` is non-empty, verifies full object
///    connectivity/completeness against the incoming objects and repository
///    metadata store.
pub async fn ingest_pack(
    pack: &[u8],
    pack_id: &str,
    format: ObjectFormat,
    limits: PackLimits,
    reader: Option<&PackObjectReader>,
    required_targets: &[Oid],
) -> Result<IngestedPack, GitError> {
    let mut parsed = parse_raw_pack(pack, format, limits)?;
    let mut external_bases: HashMap<Oid, (ObjectKind, Bytes)> = HashMap::new();
    let mut appended_order: Vec<Oid> = Vec::new();

    let (mut resolved, mut missing) = resolve_entries(
        &mut parsed.entries,
        format,
        limits,
        &mut parsed.total_inflated,
        &external_bases,
    )?;

    // Resolve thin-pack external REF_DELTA bases asynchronously (supporting
    // multi-hop chains).
    while !missing.is_empty() {
        let Some(reader) = reader else {
            return Err(GitError::MissingDeltaBase(missing[0]));
        };
        let to_fetch: Vec<Oid> = missing
            .into_iter()
            .filter(|oid| !external_bases.contains_key(oid))
            .collect();
        if to_fetch.is_empty() {
            return Err(GitError::Pack(
                "unresolvable delta cycle in thin packfile".into(),
            ));
        }

        let fetched = reader.read_batch(&to_fetch).await?;
        for oid in &to_fetch {
            let Some((kind, bytes)) = fetched.get(oid) else {
                return Err(GitError::MissingDeltaBase(*oid));
            };
            limits.check_object_bytes(bytes.len() as u64)?;
            parsed.total_inflated = parsed.total_inflated.saturating_add(bytes.len() as u64);
            limits.check_total_inflated_bytes(parsed.total_inflated)?;
            external_bases.insert(*oid, (*kind, bytes.clone()));
            appended_order.push(*oid);
        }

        let (next_resolved, next_missing) = resolve_entries_continue(
            &mut parsed.entries,
            resolved,
            format,
            limits,
            &mut parsed.total_inflated,
            &external_bases,
        )?;
        resolved = next_resolved;
        missing = next_missing;
    }

    let mut incoming_objects: HashMap<Oid, (ObjectKind, Bytes)> =
        HashMap::with_capacity(parsed.entries.len());
    let mut commits = Vec::new();
    let mut seen_commits = HashSet::new();
    let mut locations = Vec::with_capacity(parsed.entries.len() + appended_order.len());
    let mut seen_location_oids =
        HashSet::with_capacity(parsed.entries.len() + appended_order.len());

    for (entry, res) in parsed.entries.iter().zip(resolved) {
        let res = res.ok_or_else(|| {
            GitError::Pack("unresolvable delta cycle or missing base in packfile".into())
        })?;
        if res.kind == ObjectKind::Commit && seen_commits.insert(res.oid) {
            commits.push(extract_commit_row(res.oid, &res.data, format)?);
        }
        incoming_objects.insert(res.oid, (res.kind, res.data.clone()));
        if seen_location_oids.insert(res.oid) {
            locations.push(PackLocation {
                oid: res.oid,
                kind: res.kind,
                pack_id: pack_id.to_string(),
                pack_offset: entry.offset,
                compressed_len: entry.compressed_len,
                uncompressed_len: res.data.len() as u64,
                delta_base: res.delta_base,
            });
        }
    }

    // Verify connectivity before finalizing if pushed targets were supplied.
    if !required_targets.is_empty() {
        if let Some(reader) = reader {
            verify_connectivity(
                required_targets,
                &incoming_objects,
                reader.meta().as_ref(),
                reader.repo(),
                format,
            )
            .await?;
        } else {
            verify_connectivity_local(required_targets, &incoming_objects, format)?;
        }
    }

    let was_thin = !appended_order.is_empty();
    let (pack_bytes, pack_checksum, object_count) = if !was_thin {
        (
            Bytes::copy_from_slice(pack),
            parsed.checksum,
            parsed.entries.len() as u64,
        )
    } else {
        let new_count = parsed.entries.len() + appended_order.len();
        limits.check_objects(new_count)?;
        let count_u32 = u32::try_from(new_count)
            .map_err(|_| GitError::Pack("repaired pack object count overflows u32".into()))?;

        let mut out = Vec::with_capacity(pack.len() + appended_order.len() * 128);
        out.extend_from_slice(PACK_MAGIC);
        out.extend_from_slice(&PACK_VERSION.to_be_bytes());
        out.extend_from_slice(&count_u32.to_be_bytes());
        // Copy all original entries at identical offsets so every OFS_DELTA
        // stays valid.
        out.extend_from_slice(&pack[12..parsed.payload_end]);

        for &base_oid in &appended_order {
            let (base_kind, base_bytes) = external_bases
                .get(&base_oid)
                .ok_or(GitError::MissingObject(base_oid))?;
            let offset = out.len() as u64;
            compress_entry(*base_kind, base_bytes, &mut out)?;
            let compressed_len = (out.len() as u64) - offset;
            limits.check_pack_bytes((out.len() + format.hash_len()) as u64)?;

            if seen_location_oids.insert(base_oid) {
                locations.push(PackLocation {
                    oid: base_oid,
                    kind: *base_kind,
                    pack_id: pack_id.to_string(),
                    pack_offset: offset,
                    compressed_len,
                    uncompressed_len: base_bytes.len() as u64,
                    delta_base: None,
                });
            }
        }

        let mut hasher = PackHasher::new(format);
        hasher.update(&out);
        let checksum = hasher.try_finalize()?;
        out.extend_from_slice(checksum.as_bytes());
        limits.check_pack_bytes(out.len() as u64)?;
        (Bytes::from(out), checksum, new_count as u64)
    };

    Ok(IngestedPack {
        pack_bytes,
        pack_checksum,
        object_count,
        objects: locations,
        commits,
        was_thin,
        appended_bases: appended_order,
    })
}

/// Verifies that every OID in `targets` exists and every object reachable
/// within `incoming` has all referenced parents, trees, tag targets, and blobs
/// present in either `incoming` or `meta` (ignoring submodule gitlink entries
/// with mode `160000`).
pub async fn verify_connectivity(
    targets: &[Oid],
    incoming: &HashMap<Oid, (ObjectKind, Bytes)>,
    meta: &dyn GitMetaReader,
    repo: &RepoDid,
    format: ObjectFormat,
) -> Result<(), GitError> {
    let mut visited_incoming: HashSet<Oid> = HashSet::new();
    let mut queue: VecDeque<(Oid, Option<ObjectKind>)> = VecDeque::new();
    let mut external_demands: HashMap<Oid, Vec<ObjectKind>> = HashMap::new();
    let mut external_order: Vec<Oid> = Vec::new();

    for &target in targets {
        if !target.is_null() {
            queue.push_back((target, None));
        }
    }

    while let Some((oid, expected_kind)) = queue.pop_front() {
        let Some((kind, data)) = incoming.get(&oid) else {
            match external_demands.entry(oid) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    external_order.push(oid);
                    let mut kinds = Vec::new();
                    if let Some(k) = expected_kind {
                        kinds.push(k);
                    }
                    e.insert(kinds);
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    if let Some(k) = expected_kind
                        && !e.get().contains(&k)
                    {
                        e.get_mut().push(k);
                    }
                }
            }
            continue;
        };
        if let Some(expected) = expected_kind
            && *kind != expected
        {
            return Err(GitError::ObjectTypeMismatch {
                oid,
                expected,
                actual: *kind,
            });
        }
        if visited_incoming.insert(oid) {
            collect_object_refs(oid, *kind, data, format, &mut queue)?;
        }
    }

    if !external_order.is_empty() {
        let locations = meta.lookup_objects(repo, &external_order).await?;
        if locations.len() != external_order.len() {
            return Err(GitError::Pack(
                "meta store lookup_objects returned mismatched length".into(),
            ));
        }
        for (oid, loc) in external_order.into_iter().zip(locations) {
            let Some(loc) = loc else {
                return Err(GitError::MissingObject(oid));
            };
            if let Some(expected_kinds) = external_demands.get(&oid) {
                for &expected in expected_kinds {
                    if loc.kind != expected {
                        return Err(GitError::ObjectTypeMismatch {
                            oid,
                            expected,
                            actual: loc.kind,
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

fn verify_connectivity_local(
    targets: &[Oid],
    incoming: &HashMap<Oid, (ObjectKind, Bytes)>,
    format: ObjectFormat,
) -> Result<(), GitError> {
    let mut visited_incoming: HashSet<Oid> = HashSet::new();
    let mut queue: VecDeque<(Oid, Option<ObjectKind>)> = VecDeque::new();

    for &target in targets {
        if !target.is_null() {
            queue.push_back((target, None));
        }
    }

    while let Some((oid, expected_kind)) = queue.pop_front() {
        let Some((kind, data)) = incoming.get(&oid) else {
            return Err(GitError::MissingObject(oid));
        };
        if let Some(expected) = expected_kind
            && *kind != expected
        {
            return Err(GitError::ObjectTypeMismatch {
                oid,
                expected,
                actual: *kind,
            });
        }
        if visited_incoming.insert(oid) {
            collect_object_refs(oid, *kind, data, format, &mut queue)?;
        }
    }
    Ok(())
}

fn collect_object_refs(
    oid: Oid,
    kind: ObjectKind,
    data: &[u8],
    format: ObjectFormat,
    queue: &mut VecDeque<(Oid, Option<ObjectKind>)>,
) -> Result<(), GitError> {
    match kind {
        ObjectKind::Blob => Ok(()),
        ObjectKind::Commit => {
            let commit = gix_object::CommitRef::from_bytes(data, format.kind()).map_err(|e| {
                GitError::CorruptObject {
                    oid: Some(oid),
                    message: format!("invalid commit: {e}"),
                }
            })?;
            let tree = Oid::from(commit.tree());
            queue.push_back((tree, Some(ObjectKind::Tree)));
            for parent in commit.parents() {
                let parent_oid = Oid::from(parent);
                queue.push_back((parent_oid, Some(ObjectKind::Commit)));
            }
            Ok(())
        }
        ObjectKind::Tree => {
            for entry in gix_object::TreeRefIter::from_bytes(data, format.kind()) {
                let entry = entry.map_err(|e| GitError::CorruptObject {
                    oid: Some(oid),
                    message: format!("invalid tree entry: {e}"),
                })?;
                let expected = match entry.mode.kind() {
                    EntryKind::Commit => continue, // Submodule gitlink (160000) lives in
                    // another repo
                    EntryKind::Tree => ObjectKind::Tree,
                    EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                        ObjectKind::Blob
                    }
                };
                let child = Oid::from(entry.oid.to_owned());
                queue.push_back((child, Some(expected)));
            }
            Ok(())
        }
        ObjectKind::Tag => {
            let tag = gix_object::TagRef::from_bytes(data, format.kind()).map_err(|e| {
                GitError::CorruptObject {
                    oid: Some(oid),
                    message: format!("invalid tag: {e}"),
                }
            })?;
            let target = Oid::from(tag.target());
            let expected = crate::hash::kind_from_gix(tag.target_kind);
            queue.push_back((target, Some(expected)));
            Ok(())
        }
    }
}

fn resolve_entries(
    entries: &mut [ParsedEntry],
    format: ObjectFormat,
    limits: PackLimits,
    total_inflated: &mut u64,
    external_bases: &HashMap<Oid, (ObjectKind, Bytes)>,
) -> Result<(Vec<Option<ResolvedEntry>>, Vec<Oid>), GitError> {
    let resolved = (0..entries.len()).map(|_| None).collect();
    resolve_entries_continue(
        entries,
        resolved,
        format,
        limits,
        total_inflated,
        external_bases,
    )
}

fn resolve_entries_continue(
    entries: &mut [ParsedEntry],
    mut resolved: Vec<Option<ResolvedEntry>>,
    format: ObjectFormat,
    limits: PackLimits,
    total_inflated: &mut u64,
    external_bases: &HashMap<Oid, (ObjectKind, Bytes)>,
) -> Result<(Vec<Option<ResolvedEntry>>, Vec<Oid>), GitError> {
    let by_offset: HashMap<u64, usize> = entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.offset, idx))
        .collect();

    let mut by_oid: HashMap<Oid, usize> = HashMap::new();
    for (idx, item) in resolved.iter().enumerate() {
        if let Some(res) = item {
            by_oid.insert(res.oid, idx);
        }
    }

    let mut progressed = true;
    while progressed {
        progressed = false;
        for idx in 0..entries.len() {
            if resolved[idx].is_some() {
                continue;
            }
            match entries[idx].kind {
                RawEntryKind::Base(kind) => {
                    let data = std::mem::take(&mut entries[idx].payload);
                    let oid = try_compute_object_oid(format, kind, &data)?;
                    by_oid.insert(oid, idx);
                    resolved[idx] = Some(ResolvedEntry {
                        oid,
                        kind,
                        data: Bytes::from(data),
                        depth: 0,
                        delta_base: None,
                    });
                    progressed = true;
                }
                RawEntryKind::OfsDelta { back_offset } => {
                    let base_offset =
                        entries[idx]
                            .offset
                            .checked_sub(back_offset)
                            .ok_or_else(|| {
                                GitError::Pack("OFS_DELTA offset points before pack start".into())
                            })?;
                    let Some(&base_idx) = by_offset.get(&base_offset) else {
                        return Err(GitError::Pack(format!(
                            "OFS_DELTA base offset {base_offset} does not match any pack entry"
                        )));
                    };
                    if let Some(base) = &resolved[base_idx] {
                        let depth = base.depth + 1;
                        limits.check_delta_depth(depth)?;
                        let base_kind = base.kind;
                        let base_oid = base.oid;
                        let reconstructed = apply_delta(&base.data, &entries[idx].payload, limits)?;
                        *total_inflated = total_inflated.saturating_add(reconstructed.len() as u64);
                        limits.check_total_inflated_bytes(*total_inflated)?;
                        entries[idx].payload.clear();
                        let oid = try_compute_object_oid(format, base_kind, &reconstructed)?;
                        by_oid.insert(oid, idx);
                        resolved[idx] = Some(ResolvedEntry {
                            oid,
                            kind: base_kind,
                            data: Bytes::from(reconstructed),
                            depth,
                            delta_base: Some(base_oid),
                        });
                        progressed = true;
                    }
                }
                RawEntryKind::RefDelta { base_oid } => {
                    let base_info = if let Some(&base_idx) = by_oid.get(&base_oid) {
                        resolved[base_idx]
                            .as_ref()
                            .map(|b| (b.kind, b.data.clone(), b.depth))
                    } else {
                        external_bases
                            .get(&base_oid)
                            .map(|(k, d)| (*k, d.clone(), 0usize))
                    };
                    if let Some((base_kind, base_data, base_depth)) = base_info {
                        let depth = base_depth + 1;
                        limits.check_delta_depth(depth)?;
                        let reconstructed = apply_delta(&base_data, &entries[idx].payload, limits)?;
                        *total_inflated = total_inflated.saturating_add(reconstructed.len() as u64);
                        limits.check_total_inflated_bytes(*total_inflated)?;
                        entries[idx].payload.clear();
                        let oid = try_compute_object_oid(format, base_kind, &reconstructed)?;
                        by_oid.insert(oid, idx);
                        resolved[idx] = Some(ResolvedEntry {
                            oid,
                            kind: base_kind,
                            data: Bytes::from(reconstructed),
                            depth,
                            delta_base: Some(base_oid),
                        });
                        progressed = true;
                    }
                }
            }
        }
    }

    let mut missing = Vec::new();
    let mut missing_seen = HashSet::new();
    for (idx, item) in resolved.iter().enumerate() {
        if item.is_none()
            && let RawEntryKind::RefDelta { base_oid } = entries[idx].kind
            && !by_oid.contains_key(&base_oid)
            && !external_bases.contains_key(&base_oid)
            && missing_seen.insert(base_oid)
        {
            missing.push(base_oid);
        }
    }

    Ok((resolved, missing))
}
