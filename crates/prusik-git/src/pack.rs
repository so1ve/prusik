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

/// Output of ingesting a packfile (including optional thin-pack repair and
/// commit-graph extraction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestedPack {
    /// Self-contained valid Git PACK v2 bytes with verified trailing checksum.
    pub pack_bytes: Bytes,
    /// Total object count encoded in the PACK header.
    pub object_count: u64,
    /// Exact byte locations for every object present in `pack_bytes`.
    pub objects: Vec<PackLocation>,
    /// Extracted commit-graph metadata rows for all commits in the incoming
    /// pack.
    pub commits: Vec<CommitRow>,
}

/// Allocates a PACK v2 output buffer initialized with the 12-byte header.
pub(crate) fn begin_pack(count: u32, estimated_capacity: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(estimated_capacity);
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out
}

/// Estimates initial output buffer capacity for emitting `locs` into a PACK v2.
pub(crate) fn estimate_pack_capacity<'a>(
    locs: impl Iterator<Item = &'a PackLocation>,
    format: ObjectFormat,
) -> usize {
    locs.map(|loc| usize::try_from(loc.compressed_len).unwrap_or(0))
        .fold(12 + format.hash_len(), usize::saturating_add)
        .min(4 * 1024 * 1024)
}

/// Appends the trailing SHA-1 / SHA-256 pack checksum to `out`, returning
/// `(pack_bytes, checksum)`.
pub(crate) fn finish_pack(
    format: ObjectFormat,
    mut out: Vec<u8>,
) -> Result<(Bytes, Oid), GitError> {
    let mut hasher = PackHasher::new(format);
    hasher.update(&out);
    let checksum = hasher.try_finalize()?;
    out.extend_from_slice(checksum.as_bytes());
    Ok((Bytes::from(out), checksum))
}

/// Returns a valid empty 0-object PACK v2 and its trailing checksum for
/// `format`.
pub fn empty_pack(format: ObjectFormat) -> (Bytes, Oid) {
    let out = begin_pack(0, 12 + format.hash_len());
    finish_pack(format, out).expect("empty PACK v2 header cannot trigger hash collision")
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
        let bits = u64::from(byte & 0x7f);
        if shift >= 64 || (shift > 57 && (bits >> (64 - shift)) != 0) {
            return Err(GitError::Pack("pack entry size varint overflow".into()));
        }
        size |= bits << shift;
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
                    .and_then(|v| v.checked_mul(128))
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
    let mut out = Vec::new();
    GzDecoder::new(input)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|err| GitError::Protocol(format!("invalid gzip body: {err}")))?;
    if out.len() > max_bytes {
        return Err(GitError::LimitExceeded(PackLimitExceeded::PackBytes {
            actual: out.len() as u64,
            limit: max_bytes as u64,
        }));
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

/// Parses the target OID from a raw Git annotated tag object, returning `None`
/// if the tag is malformed or its target OID format does not match `format`.
pub fn parse_tag_target(bytes: &[u8], format: ObjectFormat) -> Option<Oid> {
    let tag = gix_object::TagRef::from_bytes(bytes, format.kind()).ok()?;
    let oid = Oid::from(tag.target());
    (oid.format() == format).then_some(oid)
}

/// A single entry decoded from a raw Git tree object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTreeEntry<'a> {
    pub name: &'a [u8],
    pub oid: Oid,
    pub is_tree: bool,
    pub is_blob: bool,
}

/// Parses all entries from a raw Git tree object using
/// `gix_object::TreeRefIter`.
pub fn parse_tree_entries<'a>(
    bytes: &'a [u8],
    format: ObjectFormat,
) -> Result<Vec<ParsedTreeEntry<'a>>, GitError> {
    let mut out = Vec::new();
    for entry in gix_object::TreeRefIter::from_bytes(bytes, format.kind()) {
        let entry = entry.map_err(|e| GitError::CorruptObject {
            oid: None,
            message: format!("invalid tree entry: {e}"),
        })?;
        let kind = entry.mode.kind();
        let is_tree = matches!(kind, EntryKind::Tree);
        let is_blob = matches!(
            kind,
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link
        );
        let oid = Oid::from(entry.oid.to_owned());
        out.push(ParsedTreeEntry {
            name: entry.filename.as_ref(),
            oid,
            is_tree,
            is_blob,
        });
    }
    Ok(out)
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
    uncompressed_len: u64,
    data: Option<Bytes>,
    depth: usize,
    delta_base: Option<Oid>,
    remaining_deps: usize,
}

struct ParsedPack {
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
        payload_end,
        entries,
        total_inflated,
    })
}

/// Asynchronously ingests a Git PACK v2:
/// 1. Validates header, checksum, and streaming decompression limits
///    ([`PackLimits`]).
/// 2. Performs thin-pack completion (`fix_thin`): fetches missing `REF_DELTA`
///    base objects from `reader` and appends them to emit a self-contained
///    valid PACK v2 with an updated object count, verified trailing checksum,
///    and exact [`PackLocation`] offsets (returning `pack` zero-copy when no
///    external bases are appended).
/// 3. Extracts [`CommitRow`] metadata for every commit object.
/// 4. When `required_targets` is non-empty, verifies full object
///    connectivity/completeness against the incoming objects and repository
///    metadata store without retaining inflated blob plaintext.
pub async fn ingest_pack(
    pack: Bytes,
    pack_id: &str,
    format: ObjectFormat,
    limits: PackLimits,
    reader: Option<&PackObjectReader>,
    required_targets: &[Oid],
) -> Result<IngestedPack, GitError> {
    let parsed = parse_raw_pack(&pack, format, limits)?;
    let entry_count = parsed.entries.len();
    let payload_end = parsed.payload_end;
    let retain_structured = !required_targets.is_empty();

    let mut resolver = PackResolver::new(
        parsed.entries,
        format,
        limits,
        parsed.total_inflated,
        retain_structured,
    )?;
    let mut external_bases: HashMap<Oid, (ObjectKind, Bytes)> = HashMap::new();
    let mut appended_order: Vec<Oid> = Vec::new();

    resolver.drain_ready(&external_bases)?;
    let mut missing = resolver.missing_ref_bases();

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
        let mut added_any = false;
        for oid in &to_fetch {
            let Some((kind, bytes)) = fetched.get(oid) else {
                continue;
            };
            limits.check_object_bytes(bytes.len() as u64)?;
            resolver.add_inflated_bytes(bytes.len() as u64)?;
            external_bases.insert(*oid, (*kind, bytes.clone()));
            appended_order.push(*oid);
            resolver.unlock_external_base(*oid);
            added_any = true;
        }
        if !added_any {
            return Err(GitError::MissingDeltaBase(to_fetch[0]));
        }

        resolver.drain_ready(&external_bases)?;
        missing = resolver.missing_ref_bases();
    }

    let ResolvedPack {
        commits,
        mut locations,
        mut seen_location_oids,
        incoming_objects,
        incoming_blobs,
    } = resolver.into_resolved(pack_id, appended_order.len())?;

    // Verify connectivity before finalizing if pushed targets were supplied.
    if !required_targets.is_empty() {
        verify_connectivity_with_blobs(
            required_targets,
            &incoming_objects,
            &incoming_blobs,
            reader.map(|r| (r.meta().as_ref(), r.repo())),
            format,
        )
        .await?;
    }
    drop(incoming_objects);
    drop(incoming_blobs);

    let (pack_bytes, object_count) = if appended_order.is_empty() {
        (pack, entry_count as u64)
    } else {
        let new_count = entry_count + appended_order.len();
        limits.check_objects(new_count)?;
        let count_u32 = u32::try_from(new_count)
            .map_err(|_| GitError::Pack("repaired pack object count overflows u32".into()))?;

        let mut out = begin_pack(count_u32, pack.len() + appended_order.len() * 128);
        // Copy all original entries at identical offsets so every OFS_DELTA
        // stays valid.
        out.extend_from_slice(&pack[12..payload_end]);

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

        let (bytes, _) = finish_pack(format, out)?;
        limits.check_pack_bytes(bytes.len() as u64)?;
        (bytes, new_count as u64)
    };

    Ok(IngestedPack {
        pack_bytes,
        object_count,
        objects: locations,
        commits,
    })
}

/// Verifies that every OID in `targets` exists and every object reachable
/// within `incoming` has all referenced parents, trees, tag targets, and blobs
/// present in either `incoming` or `meta` (ignoring submodule gitlink entries
/// with mode `160000`).
pub async fn verify_connectivity(
    targets: &[Oid],
    incoming: &HashMap<Oid, (ObjectKind, Bytes)>,
    meta: Option<(&dyn GitMetaReader, &RepoDid)>,
    format: ObjectFormat,
) -> Result<(), GitError> {
    let empty_blobs = HashSet::new();
    verify_connectivity_with_blobs(targets, incoming, &empty_blobs, meta, format).await
}

async fn verify_connectivity_with_blobs(
    targets: &[Oid],
    incoming: &HashMap<Oid, (ObjectKind, Bytes)>,
    incoming_blobs: &HashSet<Oid>,
    meta: Option<(&dyn GitMetaReader, &RepoDid)>,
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
        let (kind, data) = if let Some((kind, data)) = incoming.get(&oid) {
            (*kind, Some(data.as_ref()))
        } else if incoming_blobs.contains(&oid) {
            (ObjectKind::Blob, None)
        } else {
            if meta.is_none() {
                return Err(GitError::MissingObject(oid));
            }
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
            && kind != expected
        {
            return Err(GitError::ObjectTypeMismatch {
                oid,
                expected,
                actual: kind,
            });
        }
        if visited_incoming.insert(oid)
            && let Some(data) = data
        {
            collect_object_refs(oid, kind, data, format, &mut queue)?;
        }
    }

    if let Some((meta, repo)) = meta
        && !external_order.is_empty()
    {
        let locations = meta.lookup_objects(repo, &external_order, 0).await?;
        let found_by_oid: HashMap<Oid, PackLocation> =
            locations.into_iter().map(|loc| (loc.oid, loc)).collect();
        for oid in external_order {
            let Some(loc) = found_by_oid.get(&oid) else {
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

enum ReadyItem {
    Base { idx: usize, kind: ObjectKind },
    DeltaFromEntry { idx: usize, base_idx: usize },
    DeltaFromExternal { idx: usize, base_oid: Oid },
}

struct ResolvedPack {
    commits: Vec<CommitRow>,
    locations: Vec<PackLocation>,
    seen_location_oids: HashSet<Oid>,
    incoming_objects: HashMap<Oid, (ObjectKind, Bytes)>,
    incoming_blobs: HashSet<Oid>,
}

/// Dependency-indexed $O(N)$ packfile delta resolver.
///
/// Pre-indexes every `OFS_DELTA` and `REF_DELTA` dependency once, processes
/// ready entries in DFS order so delta children consume and release their base
/// blob immediately, and drops inflated blob plaintext as soon as no unresolved
/// dependent still references it.
struct PackResolver {
    entries: Vec<ParsedEntry>,
    resolved: Vec<Option<ResolvedEntry>>,
    ofs_waiting: Vec<Vec<usize>>,
    ref_waiting: HashMap<Oid, Vec<usize>>,
    ready: Vec<ReadyItem>,
    commits: Vec<(usize, CommitRow)>,
    seen_commits: HashSet<Oid>,
    format: ObjectFormat,
    limits: PackLimits,
    total_inflated: u64,
    retain_structured: bool,
}

impl PackResolver {
    fn new(
        entries: Vec<ParsedEntry>,
        format: ObjectFormat,
        limits: PackLimits,
        total_inflated: u64,
        retain_structured: bool,
    ) -> Result<Self, GitError> {
        let len = entries.len();
        let by_offset: HashMap<u64, usize> = entries
            .iter()
            .enumerate()
            .map(|(idx, e)| (e.offset, idx))
            .collect();

        let mut ofs_waiting: Vec<Vec<usize>> = (0..len).map(|_| Vec::new()).collect();
        let mut ref_waiting: HashMap<Oid, Vec<usize>> = HashMap::new();
        let mut ready = Vec::new();

        for (idx, entry) in entries.iter().enumerate() {
            match entry.kind {
                RawEntryKind::Base(kind) => {
                    ready.push(ReadyItem::Base { idx, kind });
                }
                RawEntryKind::OfsDelta { back_offset } => {
                    let base_offset = entry.offset.checked_sub(back_offset).ok_or_else(|| {
                        GitError::Pack("OFS_DELTA offset points before pack start".into())
                    })?;
                    let Some(&base_idx) = by_offset.get(&base_offset) else {
                        return Err(GitError::Pack(format!(
                            "OFS_DELTA base offset {base_offset} does not match any pack entry"
                        )));
                    };
                    ofs_waiting[base_idx].push(idx);
                }
                RawEntryKind::RefDelta { base_oid } => {
                    ref_waiting.entry(base_oid).or_default().push(idx);
                }
            }
        }

        // Reverse initial bases so DFS pops in original pack order while still
        // draining each base's dependent delta subtree immediately.
        ready.reverse();

        Ok(Self {
            entries,
            resolved: (0..len).map(|_| None).collect(),
            ofs_waiting,
            ref_waiting,
            ready,
            commits: Vec::new(),
            seen_commits: HashSet::new(),
            format,
            limits,
            total_inflated,
            retain_structured,
        })
    }

    fn should_keep_bytes(&self, kind: ObjectKind) -> bool {
        self.retain_structured && kind != ObjectKind::Blob
    }

    fn add_inflated_bytes(&mut self, bytes: u64) -> Result<(), GitError> {
        self.total_inflated = self.total_inflated.saturating_add(bytes);
        self.limits
            .check_total_inflated_bytes(self.total_inflated)?;
        Ok(())
    }

    fn unlock_external_base(&mut self, base_oid: Oid) {
        if let Some(children) = self.ref_waiting.remove(&base_oid) {
            for idx in children.into_iter().rev() {
                self.ready
                    .push(ReadyItem::DeltaFromExternal { idx, base_oid });
            }
        }
    }

    fn missing_ref_bases(&self) -> Vec<Oid> {
        let mut waiting: Vec<(usize, Oid)> = self
            .ref_waiting
            .iter()
            .filter_map(|(&oid, children)| {
                children.first().copied().map(|first_idx| (first_idx, oid))
            })
            .collect();
        waiting.sort_unstable_by_key(|(first_idx, _)| *first_idx);
        waiting.into_iter().map(|(_, oid)| oid).collect()
    }

    fn drain_ready(
        &mut self,
        external_bases: &HashMap<Oid, (ObjectKind, Bytes)>,
    ) -> Result<(), GitError> {
        while let Some(item) = self.ready.pop() {
            match item {
                ReadyItem::Base { idx, kind } => {
                    let data = std::mem::take(&mut self.entries[idx].payload);
                    let oid = try_compute_object_oid(self.format, kind, &data)?;
                    self.finish_entry(idx, oid, kind, Bytes::from(data), 0, None)?;
                }
                ReadyItem::DeltaFromEntry { idx, base_idx } => {
                    let (base_oid, base_kind, depth, reconstructed) = {
                        let base = self.resolved[base_idx]
                            .as_ref()
                            .expect("queued delta base must be resolved");
                        let depth = base.depth + 1;
                        self.limits.check_delta_depth(depth)?;
                        let base_bytes = base
                            .data
                            .as_ref()
                            .expect("base bytes retained while dependents remain");
                        let delta_payload = std::mem::take(&mut self.entries[idx].payload);
                        let reconstructed = apply_delta(base_bytes, &delta_payload, self.limits)?;
                        (base.oid, base.kind, depth, reconstructed)
                    };

                    let should_keep_base = self.should_keep_bytes(base_kind);
                    if let Some(base) = self.resolved[base_idx].as_mut() {
                        base.remaining_deps = base.remaining_deps.saturating_sub(1);
                        if base.remaining_deps == 0 && !should_keep_base {
                            base.data = None;
                        }
                    }

                    self.add_inflated_bytes(reconstructed.len() as u64)?;
                    let oid = try_compute_object_oid(self.format, base_kind, &reconstructed)?;
                    self.finish_entry(
                        idx,
                        oid,
                        base_kind,
                        Bytes::from(reconstructed),
                        depth,
                        Some(base_oid),
                    )?;
                }
                ReadyItem::DeltaFromExternal { idx, base_oid } => {
                    let (base_kind, base_bytes) = external_bases
                        .get(&base_oid)
                        .ok_or(GitError::MissingDeltaBase(base_oid))?;
                    let depth = 1usize;
                    self.limits.check_delta_depth(depth)?;
                    let delta_payload = std::mem::take(&mut self.entries[idx].payload);
                    let reconstructed = apply_delta(base_bytes, &delta_payload, self.limits)?;
                    self.add_inflated_bytes(reconstructed.len() as u64)?;
                    let oid = try_compute_object_oid(self.format, *base_kind, &reconstructed)?;
                    self.finish_entry(
                        idx,
                        oid,
                        *base_kind,
                        Bytes::from(reconstructed),
                        depth,
                        Some(base_oid),
                    )?;
                }
            }
        }

        Ok(())
    }

    fn finish_entry(
        &mut self,
        idx: usize,
        oid: Oid,
        kind: ObjectKind,
        data: Bytes,
        depth: usize,
        delta_base: Option<Oid>,
    ) -> Result<(), GitError> {
        let uncompressed_len = data.len() as u64;
        if kind == ObjectKind::Commit && self.seen_commits.insert(oid) {
            let row = extract_commit_row(oid, &data, self.format)?;
            self.commits.push((idx, row));
        }

        let ofs_children = std::mem::take(&mut self.ofs_waiting[idx]);
        let ref_children = self.ref_waiting.remove(&oid).unwrap_or_default();
        let remaining_deps = ofs_children.len() + ref_children.len();
        let stored_data = if remaining_deps > 0 || self.should_keep_bytes(kind) {
            Some(data)
        } else {
            None
        };

        self.resolved[idx] = Some(ResolvedEntry {
            oid,
            kind,
            uncompressed_len,
            data: stored_data,
            depth,
            delta_base,
            remaining_deps,
        });

        for child_idx in ofs_children.into_iter().chain(ref_children).rev() {
            self.ready.push(ReadyItem::DeltaFromEntry {
                idx: child_idx,
                base_idx: idx,
            });
        }

        Ok(())
    }

    fn into_resolved(
        mut self,
        pack_id: &str,
        appended_len: usize,
    ) -> Result<ResolvedPack, GitError> {
        let total_capacity = self.entries.len() + appended_len;
        let mut locations = Vec::with_capacity(total_capacity);
        let mut seen_location_oids = HashSet::with_capacity(total_capacity);
        let mut incoming_objects: HashMap<Oid, (ObjectKind, Bytes)> = HashMap::new();
        let mut incoming_blobs: HashSet<Oid> = HashSet::new();

        for (entry, res) in self.entries.iter().zip(self.resolved) {
            let res = res.ok_or_else(|| {
                GitError::Pack("unresolvable delta cycle or missing base in packfile".into())
            })?;
            if self.retain_structured {
                if res.kind == ObjectKind::Blob {
                    incoming_blobs.insert(res.oid);
                } else if let Some(data) = res.data {
                    incoming_objects.insert(res.oid, (res.kind, data));
                }
            }
            if seen_location_oids.insert(res.oid) {
                locations.push(PackLocation {
                    oid: res.oid,
                    kind: res.kind,
                    pack_id: pack_id.to_string(),
                    pack_offset: entry.offset,
                    compressed_len: entry.compressed_len,
                    uncompressed_len: res.uncompressed_len,
                    delta_base: res.delta_base,
                });
            }
        }

        self.commits.sort_unstable_by_key(|(idx, _)| *idx);
        let commits = self.commits.into_iter().map(|(_, row)| row).collect();

        Ok(ResolvedPack {
            commits,
            locations,
            seen_location_oids,
            incoming_objects,
            incoming_blobs,
        })
    }
}
