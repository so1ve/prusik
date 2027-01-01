use std::collections::HashMap;
use std::io::Write;

use bytes::Bytes;
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use prusik_ports::PackLocation;
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimitExceeded, PackLimits};

use crate::delta::apply_delta_bounded;
use crate::error::GitError;
use crate::hash::try_hash_bytes;

pub const PACK_MAGIC: &[u8; 4] = b"PACK";
pub const PACK_VERSION: u32 = 2;
pub const PACK_HEADER_LEN: usize = 12;

const INFLATE_CHUNK_BYTES: usize = 16 * 1024;
const INITIAL_ALLOC_CAP: usize = 64 * 1024;

/// Decoded packfile v2 entry type header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawEntryKind {
    Base(ObjectKind),
    OfsDelta { back_offset: u64 },
    RefDelta { base_oid: Oid },
}

/// Validates a 12-byte Git PACK v2 header against `limits` and returns the
/// declared entry count.
pub fn parse_pack_header(hdr: &[u8; PACK_HEADER_LEN], limits: PackLimits) -> Result<u32, GitError> {
    if &hdr[..4] != PACK_MAGIC {
        return Err(GitError::Pack("missing PACK magic header".into()));
    }

    let version = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if version != PACK_VERSION {
        return Err(GitError::Pack(format!(
            "unsupported packfile version {version} (expected {PACK_VERSION})"
        )));
    }

    let count = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    limits.check_objects(count as usize)?;

    Ok(count)
}

/// Incremental byte-by-byte decoder for the PACK v2 entry type + size varint
/// prefix. Shared by both slice-based [`decode_entry_header`] and streaming
/// [`crate::PackStreamFramer`].
#[derive(Debug, Clone, Copy)]
pub struct EntryHeaderDecoder {
    first_byte: bool,
    type_code: u8,
    size: u64,
    shift: u32,
}

impl EntryHeaderDecoder {
    pub const fn new() -> Self {
        Self {
            first_byte: true,
            type_code: 0,
            size: 0,
            shift: 0,
        }
    }

    /// Feeds one byte, returning `Ok(Some((type_code, declared_size)))` once
    /// the varint terminates.
    pub fn push_byte(&mut self, byte: u8) -> Result<Option<(u8, u64)>, GitError> {
        if self.first_byte {
            let type_code = (byte >> 4) & 0x07;
            if !matches!(type_code, 1..=4 | 6 | 7) {
                return Err(GitError::Pack(format!(
                    "invalid pack entry type code {type_code}"
                )));
            }

            self.type_code = type_code;
            self.size = u64::from(byte & 0x0f);
            self.shift = 4;
            self.first_byte = false;
        } else {
            let bits = u64::from(byte & 0x7f);
            if self.shift >= 64 || (self.shift > 57 && (bits >> (64 - self.shift)) != 0) {
                return Err(GitError::Pack("pack entry size varint overflow".into()));
            }

            self.size |= bits << self.shift;
            self.shift += 7;
        }

        if byte & 0x80 != 0 {
            Ok(None)
        } else {
            Ok(Some((self.type_code, self.size)))
        }
    }
}

/// Incremental byte-by-byte decoder for the PACK v2 `OFS_DELTA` negative
/// offset varint.
#[derive(Debug, Clone, Copy)]
pub struct OfsDeltaDecoder {
    first_byte: bool,
    back_offset: u64,
}

impl OfsDeltaDecoder {
    pub const fn new() -> Self {
        Self {
            first_byte: true,
            back_offset: 0,
        }
    }

    /// Feeds one byte, returning `Ok(Some(back_offset))` once the offset
    /// varint terminates (rejecting zero offsets and arithmetic overflow).
    pub fn push_byte(&mut self, byte: u8) -> Result<Option<u64>, GitError> {
        if self.first_byte {
            self.back_offset = u64::from(byte & 0x7f);
            self.first_byte = false;
        } else {
            self.back_offset = self
                .back_offset
                .checked_add(1)
                .and_then(|v| v.checked_mul(128))
                .map(|v| v | u64::from(byte & 0x7f))
                .ok_or_else(|| GitError::Pack("OFS_DELTA offset overflow".into()))?;
        }

        if byte & 0x80 != 0 {
            return Ok(None);
        }

        if self.back_offset == 0 {
            return Err(GitError::Pack("OFS_DELTA offset cannot be zero".into()));
        }

        Ok(Some(self.back_offset))
    }
}

/// Allocates a PACK v2 output buffer initialized with the 12-byte header.
pub fn begin_pack(count: u32, estimated_capacity: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(estimated_capacity);

    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());

    out
}

/// Estimates initial output buffer capacity for emitting `locs` into a PACK v2.
pub fn estimate_pack_capacity<'a>(
    locs: impl Iterator<Item = &'a PackLocation>,
    format: ObjectFormat,
) -> usize {
    locs.map(|loc| usize::try_from(loc.compressed_len).unwrap_or(0))
        .fold(PACK_HEADER_LEN + format.hash_len(), usize::saturating_add)
        .min(4 * 1024 * 1024)
}

/// Appends the trailing SHA-1 / SHA-256 pack checksum to `out`, returning
/// `(pack_bytes, checksum)`.
pub fn finish_pack(format: ObjectFormat, mut out: Vec<u8>) -> Result<(Bytes, Oid), GitError> {
    let checksum = try_hash_bytes(format, &out)?;
    out.extend_from_slice(checksum.as_bytes());

    Ok((Bytes::from(out), checksum))
}

/// Returns a valid empty 0-object PACK v2 and its trailing checksum for
/// `format`.
pub fn empty_pack(format: ObjectFormat) -> (Bytes, Oid) {
    let out = begin_pack(0, PACK_HEADER_LEN + format.hash_len());
    finish_pack(format, out).unwrap()
}

/// Encodes a Git PACK v2 `OFS_DELTA` negative back-offset varint (strictly
/// positive `back_offset`).
pub fn encode_ofs_delta_offset(mut back_offset: u64, out: &mut Vec<u8>) {
    debug_assert!(back_offset > 0, "OFS_DELTA back_offset must be positive");

    let mut bytes = [0u8; 10];
    let mut idx = bytes.len() - 1;
    bytes[idx] = (back_offset & 0x7f) as u8;

    while {
        back_offset >>= 7;
        back_offset > 0
    } {
        back_offset -= 1;
        idx -= 1;
        bytes[idx] = 0x80 | ((back_offset & 0x7f) as u8);
    }

    out.extend_from_slice(&bytes[idx..]);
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
    let mut header = EntryHeaderDecoder::new();

    let (type_code, size) = loop {
        let &byte = input.get(pos).ok_or_else(|| {
            GitError::Pack(if pos == 0 {
                "truncated pack entry header".into()
            } else {
                "truncated pack entry size varint".into()
            })
        })?;

        pos += 1;
        if let Some(done) = header.push_byte(byte)? {
            break done;
        }
    };

    let kind = match type_code {
        1..=4 => RawEntryKind::Base(ObjectKind::from_u8(type_code).unwrap()),
        6 => {
            let mut ofs = OfsDeltaDecoder::new();
            let back_offset = loop {
                let &byte = input
                    .get(pos)
                    .ok_or_else(|| GitError::Pack("truncated OFS_DELTA offset".into()))?;
                pos += 1;
                if let Some(offset) = ofs.push_byte(byte)? {
                    break offset;
                }
            };

            RawEntryKind::OfsDelta { back_offset }
        }

        7 => {
            let hash_len = format.hash_len();
            let base_bytes = pos
                .checked_add(hash_len)
                .and_then(|end| input.get(pos..end))
                .ok_or_else(|| GitError::Pack("truncated REF_DELTA base OID".into()))?;
            pos += hash_len;
            let base_oid = Oid::from_bytes(base_bytes)
                .map_err(|e| GitError::Pack(format!("invalid REF_DELTA base OID: {e}")))?;

            RawEntryKind::RefDelta { base_oid }
        }

        other => unreachable!("EntryHeaderDecoder validated type code {other}"),
    };

    Ok((kind, size, pos))
}

/// Validates that an on-disk delta entry (`OfsDelta` or `RefDelta`) agrees with
/// its indexed [`PackLocation`] metadata and returns the resolved base OID.
pub fn validate_delta_base(loc: &PackLocation, entry_kind: RawEntryKind) -> Result<Oid, GitError> {
    let base_oid = loc.delta_base.ok_or_else(|| GitError::CorruptObject {
        oid: Some(loc.oid),
        message: "on-disk delta entry contradicts metadata delta_base=None".into(),
    })?;

    match entry_kind {
        RawEntryKind::OfsDelta { back_offset } => {
            loc.pack_offset
                .checked_sub(back_offset)
                .ok_or_else(|| GitError::Pack("OFS_DELTA base offset underflow".into()))?;
        }
        RawEntryKind::RefDelta { base_oid: raw_base } if raw_base != base_oid => {
            return Err(GitError::CorruptObject {
                oid: Some(loc.oid),
                message: format!(
                    "on-disk REF_DELTA base {raw_base} contradicts metadata {base_oid}"
                ),
            });
        }
        RawEntryKind::RefDelta { .. } | RawEntryKind::Base(_) => {}
    }

    Ok(base_oid)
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

/// Backward-unwinding raw PACK v2 delta-chain resolver shared by
/// [`crate::reader::PackObjectReader`] and
/// [`crate::emit::emit_pack_from_locations`].
///
/// Unwinds metadata headers onto a lightweight stack and inflates/applies one
/// delta buffer at a time during forward reconstruction, enforcing
/// [`PackLimits`] and caching resolved intermediate bases in memory.
pub struct RawDeltaResolver<'a> {
    locations: &'a HashMap<Oid, PackLocation>,
    raw_slices: &'a HashMap<Oid, Bytes>,
    resolved: HashMap<Oid, (ObjectKind, Bytes)>,
    format: ObjectFormat,
    limits: PackLimits,
    max_hops: usize,
    total_inflated: u64,
}

impl<'a> RawDeltaResolver<'a> {
    pub fn new(
        locations: &'a HashMap<Oid, PackLocation>,
        raw_slices: &'a HashMap<Oid, Bytes>,
        seeded: HashMap<Oid, (ObjectKind, Bytes)>,
        format: ObjectFormat,
        limits: PackLimits,
        max_hops: usize,
    ) -> Self {
        Self {
            locations,
            raw_slices,
            resolved: seeded,
            format,
            limits,
            max_hops,
            total_inflated: 0,
        }
    }

    pub fn resolve(
        &mut self,
        target: Oid,
        extra_known: Option<&HashMap<Oid, (ObjectKind, Bytes)>>,
    ) -> Result<(ObjectKind, Bytes), GitError> {
        let mut delta_stack: Vec<(Oid, usize, u64)> = Vec::new();
        let mut cur = target;

        let mut current = loop {
            if let Some(obj) = extra_known
                .and_then(|m| m.get(&cur))
                .or_else(|| self.resolved.get(&cur))
            {
                break obj.clone();
            }

            let raw = self.raw_slices.get(&cur).ok_or_else(|| {
                if cur == target {
                    GitError::MissingObject(cur)
                } else {
                    GitError::MissingDeltaBase(cur)
                }
            })?;

            let (entry_kind, declared_size, hdr_len) = decode_entry_header(raw, self.format)?;
            if let RawEntryKind::Base(kind) = entry_kind {
                let (data, _) = inflate_bounded(
                    &raw[hdr_len..],
                    declared_size,
                    self.limits,
                    &mut self.total_inflated,
                )?;

                let obj = (kind, Bytes::from(data));
                self.resolved.insert(cur, obj.clone());
                break obj;
            }

            let loc = self
                .locations
                .get(&cur)
                .ok_or(GitError::MissingObject(cur))?;
            let base_oid = validate_delta_base(loc, entry_kind)?;
            if !self.locations.contains_key(&base_oid)
                && !self.resolved.contains_key(&base_oid)
                && !extra_known.is_some_and(|m| m.contains_key(&base_oid))
            {
                return Err(GitError::MissingDeltaBase(base_oid));
            }

            delta_stack.push((cur, hdr_len, declared_size));
            if delta_stack.len() > self.max_hops {
                return Err(GitError::LimitExceeded(PackLimitExceeded::DeltaDepth {
                    actual: delta_stack.len(),
                    limit: self.limits.max_delta_depth,
                }));
            }

            if delta_stack.iter().any(|&(o, ..)| o == base_oid) {
                return Err(GitError::Pack(format!(
                    "failed to resolve delta chain for object {target}"
                )));
            }

            cur = base_oid;
        };

        while let Some((oid, hdr_len, declared_size)) = delta_stack.pop() {
            let raw = &self.raw_slices[&oid];
            let (delta, _) = inflate_bounded(
                &raw[hdr_len..],
                declared_size,
                self.limits,
                &mut self.total_inflated,
            )?;

            let data =
                apply_delta_bounded(&current.1, &delta, self.limits, &mut self.total_inflated)?;
            current = (current.0, Bytes::from(data));
            self.resolved.insert(oid, current.clone());
        }

        Ok(current)
    }
}
