use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;

use bytes::Bytes;
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimits};

const PACK_MAGIC: &[u8; 4] = b"PACK";
const PACK_VERSION: u32 = 2;
const INFLATE_CHUNK_BYTES: usize = 16 * 1024;
const INITIAL_ALLOC_CAP: usize = 64 * 1024;

const fn kind_to_gix(kind: ObjectKind) -> gix_object::Kind {
    match kind {
        ObjectKind::Commit => gix_object::Kind::Commit,
        ObjectKind::Tree => gix_object::Kind::Tree,
        ObjectKind::Blob => gix_object::Kind::Blob,
        ObjectKind::Tag => gix_object::Kind::Tag,
    }
}

/// A single fully unpacked object from a self-contained Git PACK v2 archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackedObject {
    pub oid: Oid,
    pub kind: ObjectKind,
    pub data: Bytes,
    pub pack_offset: u64,
    pub compressed_len: u64,
    pub delta_base: Option<Oid>,
}

/// Computes the canonical Git object OID for `(format, kind, data)`.
pub fn compute_object_oid(format: ObjectFormat, kind: ObjectKind, data: &[u8]) -> Oid {
    let hash = gix_object::compute_hash(format.kind(), kind_to_gix(kind), data)
        .expect("test hash computation succeeds");
    Oid::from(hash)
}

/// Encodes a canonical Git tree object payload sorted in Git tree order
/// (directories compare as if followed by `/`).
pub fn make_tree(entries: &[(&str, &str, Oid)]) -> Vec<u8> {
    let mut sorted: Vec<(&str, &str, Oid)> = entries.to_vec();
    sorted.sort_by(|(mode_a, name_a, _), (mode_b, name_b, _)| {
        let is_dir_a = *mode_a == "40000" || *mode_a == "040000";
        let is_dir_b = *mode_b == "40000" || *mode_b == "040000";
        let ab = name_a.as_bytes();
        let bb = name_b.as_bytes();
        let common = ab.len().min(bb.len());
        ab[..common].cmp(&bb[..common]).then_with(|| {
            let na = ab.get(common).copied().or_else(|| is_dir_a.then_some(b'/'));
            let nb = bb.get(common).copied().or_else(|| is_dir_b.then_some(b'/'));
            na.cmp(&nb)
        })
    });
    let mut out = Vec::new();
    for (mode, name, oid) in sorted {
        out.extend_from_slice(mode.as_bytes());
        out.push(b' ');
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(oid.as_bytes());
    }
    out
}

/// Encodes a Git commit object payload with default test author Alice.
pub fn make_commit(tree: Oid, parents: &[Oid], timestamp: i64, message: &str) -> Vec<u8> {
    make_commit_with_author(
        tree,
        parents,
        "Alice",
        "alice@example.com",
        timestamp,
        "+0000",
        message,
    )
}

/// Encodes a Git commit object payload with explicit author/committer identity
/// and timezone.
pub fn make_commit_with_author(
    tree: Oid,
    parents: &[Oid],
    author_name: &str,
    author_email: &str,
    timestamp: i64,
    tz: &str,
    message: &str,
) -> Vec<u8> {
    let mut out = format!("tree {tree}\n");
    for parent in parents {
        let _ = writeln!(out, "parent {parent}");
    }
    let _ = writeln!(
        out,
        "author {author_name} <{author_email}> {timestamp} {tz}"
    );
    let _ = writeln!(
        out,
        "committer {author_name} <{author_email}> {timestamp} {tz}"
    );
    out.push('\n');
    out.push_str(message);
    out.into_bytes()
}

/// Encodes an annotated Git tag object payload.
pub fn make_tag(
    target: Oid,
    target_kind: ObjectKind,
    name: &str,
    tagger: Option<(&str, &str, i64, &str)>,
    message: &str,
) -> Vec<u8> {
    let mut out = format!(
        "object {target}\ntype {}\ntag {name}\n",
        target_kind.as_str()
    );
    if let Some((t_name, t_email, secs, tz)) = tagger {
        let _ = writeln!(out, "tagger {t_name} <{t_email}> {secs} {tz}");
    }
    out.push('\n');
    out.push_str(message);
    out.into_bytes()
}

/// Zlib-compresses `data` at default compression level.
pub fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Encodes a Git packfile entry type+size varint header.
pub fn encode_pack_entry_header(kind_code: u8, mut size: u64, out: &mut Vec<u8>) {
    let mut first = ((kind_code & 0x07) << 4) | ((size & 0x0f) as u8);
    size >>= 4;
    if size != 0 {
        first |= 0x80;
    }
    out.push(first);
    while size != 0 {
        let mut byte = (size & 0x7f) as u8;
        size >>= 7;
        if size != 0 {
            byte |= 0x80;
        }
        out.push(byte);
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

/// Encodes a Git delta varint into `out`.
pub fn encode_varint(value: u64, out: &mut Vec<u8>) {
    let mut buf = unsigned_varint::encode::u64_buffer();
    out.extend_from_slice(unsigned_varint::encode::u64(value, &mut buf));
}

/// Encodes a valid Git binary delta that copies
/// `base[copy_offset..copy_offset + copy_len]` and appends `insert_suffix`.
pub fn encode_copy_insert_delta(
    base_len: usize,
    copy_offset: usize,
    copy_len: usize,
    insert_suffix: &[u8],
) -> Vec<u8> {
    let result_len = copy_len + insert_suffix.len();
    let mut delta = Vec::new();
    encode_varint(base_len as u64, &mut delta);
    encode_varint(result_len as u64, &mut delta);

    if copy_len > 0 {
        let mut remaining = copy_len;
        let mut cur_off = copy_offset;
        while remaining > 0 {
            let chunk = remaining.min(0x1_0000);
            let mut op = 0x80u8;
            let mut params = Vec::with_capacity(7);
            for bit in 0..4 {
                let b = ((cur_off >> (8 * bit)) & 0xff) as u8;
                if b != 0 {
                    op |= 1 << bit;
                    params.push(b);
                }
            }
            if chunk != 0x1_0000 {
                for bit in 0..3 {
                    let b = ((chunk >> (8 * bit)) & 0xff) as u8;
                    if b != 0 {
                        op |= 1 << (4 + bit);
                        params.push(b);
                    }
                }
            }
            delta.push(op);
            delta.extend_from_slice(&params);
            cur_off += chunk;
            remaining -= chunk;
        }
    }

    for chunk in insert_suffix.chunks(0x7f) {
        delta.push(chunk.len() as u8);
        delta.extend_from_slice(chunk);
    }
    delta
}

fn finalize_pack_with_checksum(
    format: ObjectFormat,
    count: u32,
    entries_body: &[u8],
) -> (Bytes, Oid) {
    let mut out = Vec::with_capacity(12 + entries_body.len() + format.hash_len());
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(entries_body);
    let mut hasher = gix_hash::hasher(format.kind());
    hasher.update(&out);
    let checksum = Oid::from(hasher.try_finalize().expect("pack checksum succeeds"));
    out.extend_from_slice(checksum.as_bytes());
    (Bytes::from(out), checksum)
}

/// Wraps pre-encoded pack entries with a PACK v2 header and trailing hash
/// checksum.
pub fn finalize_pack(format: ObjectFormat, count: u32, entries_body: &[u8]) -> Bytes {
    finalize_pack_with_checksum(format, count, entries_body).0
}

/// Builds a self-contained PACK v2 archive containing the given base objects,
/// returning `(pack_bytes, trailing_checksum)`.
pub fn write_pack_from_objects(
    format: ObjectFormat,
    objects: &[(ObjectKind, &[u8])],
) -> (Bytes, Oid) {
    let count = u32::try_from(objects.len()).expect("test pack object count fits u32");
    let mut entries = Vec::new();
    for &(kind, data) in objects {
        encode_pack_entry_header(kind.as_u8(), data.len() as u64, &mut entries);
        entries.extend_from_slice(&zlib_compress(data));
    }
    finalize_pack_with_checksum(format, count, &entries)
}

/// Builds a thin PACK v2 archive with `REF_DELTA` entries followed by base
/// objects.
pub fn build_thin_ref_delta_pack(
    format: ObjectFormat,
    ref_deltas: &[(Oid, &[u8])],
    base_objects: &[(ObjectKind, &[u8])],
) -> Bytes {
    let mut entries = Vec::new();
    for &(base_oid, delta) in ref_deltas {
        encode_pack_entry_header(7, delta.len() as u64, &mut entries);
        entries.extend_from_slice(base_oid.as_bytes());
        entries.extend_from_slice(&zlib_compress(delta));
    }
    for &(kind, data) in base_objects {
        encode_pack_entry_header(kind.as_u8(), data.len() as u64, &mut entries);
        entries.extend_from_slice(&zlib_compress(data));
    }
    let count = (ref_deltas.len() + base_objects.len()) as u32;
    finalize_pack(format, count, &entries)
}

/// Builds a canonical two-commit pack (`README.md`, then updated `README.md` +
/// `lib.rs`) returning `(commit1_oid, commit2_oid, pack_bytes)`.
pub fn build_two_commit_pack(format: ObjectFormat) -> (Oid, Oid, Bytes) {
    let readme1 = b"# prusik\nhello\n";
    let readme1_oid = compute_object_oid(format, ObjectKind::Blob, readme1);
    let t1 = make_tree(&[("100644", "README.md", readme1_oid)]);
    let t1_oid = compute_object_oid(format, ObjectKind::Tree, &t1);
    let c1 = make_commit_with_author(
        t1_oid,
        &[],
        "alice",
        "alice@example.com",
        1_780_309_800,
        "+0000",
        "initial commit\n",
    );
    let c1_oid = compute_object_oid(format, ObjectKind::Commit, &c1);

    let readme2 = b"# prusik\nhello tangled\n";
    let readme2_oid = compute_object_oid(format, ObjectKind::Blob, readme2);
    let lib_rs = b"pub fn answer() -> u32 { 42 }\n";
    let lib_rs_oid = compute_object_oid(format, ObjectKind::Blob, lib_rs);
    let t2 = make_tree(&[
        ("100644", "README.md", readme2_oid),
        ("100644", "lib.rs", lib_rs_oid),
    ]);
    let t2_oid = compute_object_oid(format, ObjectKind::Tree, &t2);
    let c2 = make_commit_with_author(
        t2_oid,
        &[c1_oid],
        "alice",
        "alice@example.com",
        1_780_309_860,
        "+0000",
        "add lib.rs\n",
    );
    let c2_oid = compute_object_oid(format, ObjectKind::Commit, &c2);

    let (pack, _) = write_pack_from_objects(
        format,
        &[
            (ObjectKind::Blob, readme1.as_slice()),
            (ObjectKind::Tree, &t1),
            (ObjectKind::Commit, &c1),
            (ObjectKind::Blob, readme2.as_slice()),
            (ObjectKind::Blob, lib_rs.as_slice()),
            (ObjectKind::Tree, &t2),
            (ObjectKind::Commit, &c2),
        ],
    );
    (c1_oid, c2_oid, pack)
}

/// Encodes a single Git pkt-line frame (`4-hex-len || payload`).
pub fn pkt_line(payload: &[u8]) -> Vec<u8> {
    let total = payload.len() + 4;
    let mut out = Vec::with_capacity(total);
    let _ = write!(&mut out, "{total:04x}");
    out.extend_from_slice(payload);
    out
}

/// Builds a single-ref `git-receive-pack` HTTP request body with capabilities
/// and trailing pack bytes.
pub fn build_receive_pack_body(
    old_oid: Oid,
    new_oid: Oid,
    ref_name: &str,
    caps: &str,
    pack_bytes: &[u8],
) -> Vec<u8> {
    let line = if caps.is_empty() {
        format!("{old_oid} {new_oid} {ref_name}\n")
    } else {
        format!("{old_oid} {new_oid} {ref_name}\0{caps}\n")
    };
    let mut body = pkt_line(line.as_bytes());
    body.extend_from_slice(b"0000");
    body.extend_from_slice(pack_bytes);
    body
}

#[derive(Clone, Copy)]
enum RawPackEntryKind {
    Base(ObjectKind),
    OfsDelta { back_offset: u64 },
    RefDelta { base_oid: Oid },
}

struct ParsedPackEntry {
    offset: u64,
    compressed_len: u64,
    kind: RawPackEntryKind,
    payload: Vec<u8>,
}

struct ResolvedPackEntry {
    oid: Oid,
    kind: ObjectKind,
    data: Bytes,
    depth: usize,
    delta_base: Option<Oid>,
}

fn decode_pack_entry_header(
    input: &[u8],
    format: ObjectFormat,
) -> Result<(RawPackEntryKind, u64, usize), String> {
    let mut pos = 0usize;
    let mut byte = *input.get(pos).ok_or("truncated pack entry header")?;
    pos += 1;

    let type_code = (byte >> 4) & 0x07;
    let mut size = u64::from(byte & 0x0f);
    let mut shift = 4u32;
    while byte & 0x80 != 0 {
        byte = *input.get(pos).ok_or("truncated pack entry size varint")?;
        pos += 1;
        if shift >= 64 {
            return Err("pack entry size varint overflow".into());
        }
        let shifted = u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or("pack entry size varint overflow")?;
        size |= shifted;
        shift += 7;
    }

    let kind = match type_code {
        1..=4 => RawPackEntryKind::Base(
            ObjectKind::from_u8(type_code).expect("type_code in 1..=4 is valid"),
        ),
        6 => {
            let mut b = *input.get(pos).ok_or("truncated OFS_DELTA offset")?;
            pos += 1;
            let mut back_offset = u64::from(b & 0x7f);
            while b & 0x80 != 0 {
                b = *input.get(pos).ok_or("truncated OFS_DELTA offset")?;
                pos += 1;
                back_offset = back_offset
                    .checked_add(1)
                    .and_then(|v| v.checked_shl(7))
                    .map(|v| v | u64::from(b & 0x7f))
                    .ok_or("OFS_DELTA offset overflow")?;
            }
            if back_offset == 0 {
                return Err("OFS_DELTA offset cannot be zero".into());
            }
            RawPackEntryKind::OfsDelta { back_offset }
        }
        7 => {
            let hash_len = format.hash_len();
            let base_bytes = input
                .get(pos..pos + hash_len)
                .ok_or("truncated REF_DELTA base OID")?;
            pos += hash_len;
            let base_oid = Oid::from_bytes(base_bytes)
                .map_err(|e| format!("invalid REF_DELTA base OID: {e}"))?;
            RawPackEntryKind::RefDelta { base_oid }
        }
        other => return Err(format!("invalid pack entry type code {other}")),
    };

    Ok((kind, size, pos))
}

fn inflate_pack_entry(
    compressed: &[u8],
    expected_size: u64,
    limits: PackLimits,
    total_inflated: &mut u64,
) -> Result<(Vec<u8>, usize), String> {
    limits
        .check_object_bytes(expected_size)
        .map_err(|e| e.to_string())?;
    let projected_total = total_inflated
        .checked_add(expected_size)
        .unwrap_or(u64::MAX);
    limits
        .check_total_inflated_bytes(projected_total)
        .map_err(|e| e.to_string())?;

    let expected_usize = usize::try_from(expected_size)
        .map_err(|_| "declared object size exceeds platform usize".to_owned())?;
    let mut out = Vec::with_capacity(expected_usize.min(INITIAL_ALLOC_CAP));
    let mut decompress = Decompress::new(true);
    let mut scratch = [0u8; INFLATE_CHUNK_BYTES];
    let mut in_pos = 0usize;

    loop {
        let before_in = decompress.total_in();
        let before_out = decompress.total_out();
        let status = decompress
            .decompress(&compressed[in_pos..], &mut scratch, FlushDecompress::None)
            .map_err(|e| format!("zlib inflate error: {e}"))?;
        let consumed = (decompress.total_in() - before_in) as usize;
        let produced = (decompress.total_out() - before_out) as usize;
        in_pos += consumed;

        if produced > 0 {
            let new_obj_len = (out.len() as u64).saturating_add(produced as u64);
            let new_total = total_inflated.saturating_add(produced as u64);
            limits
                .check_object_bytes(new_obj_len)
                .map_err(|e| e.to_string())?;
            limits
                .check_total_inflated_bytes(new_total)
                .map_err(|e| e.to_string())?;
            if new_obj_len > expected_size {
                return Err(format!(
                    "inflated entry exceeded declared header size {expected_size}"
                ));
            }
            *total_inflated = new_total;
            out.extend_from_slice(&scratch[..produced]);
        }

        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                if consumed == 0 && produced == 0 {
                    return Err("truncated zlib stream in packfile".into());
                }
            }
        }
    }

    if out.len() as u64 != expected_size {
        return Err(format!(
            "inflated size mismatch: header declared {expected_size}, got {}",
            out.len()
        ));
    }

    Ok((out, in_pos))
}

fn read_delta_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let slice = bytes.get(*pos..).ok_or("truncated delta size header")?;
    let (value, rest) = unsigned_varint::decode::u64(slice)
        .map_err(|err| format!("invalid delta varint: {err}"))?;
    *pos = bytes.len() - rest.len();
    Ok(value)
}

fn apply_delta_bytes(base: &[u8], delta: &[u8], limits: PackLimits) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let base_len = read_delta_varint(delta, &mut pos)?;
    let result_len = read_delta_varint(delta, &mut pos)?;

    if base_len != base.len() as u64 {
        return Err(format!(
            "delta base length mismatch: delta expects {base_len}, got {}",
            base.len()
        ));
    }
    limits
        .check_object_bytes(result_len)
        .map_err(|e| e.to_string())?;
    let target_len = usize::try_from(result_len)
        .map_err(|_| "delta result length exceeds platform usize".to_owned())?;

    let mut out = Vec::with_capacity(target_len.min(INITIAL_ALLOC_CAP));
    while pos < delta.len() {
        let op = delta[pos];
        pos += 1;
        if op & 0x80 != 0 {
            let mut copy_offset = 0usize;
            let mut copy_size = 0usize;
            for bit in 0..4 {
                if op & (1 << bit) != 0 {
                    let b = *delta.get(pos).ok_or("truncated delta copy offset")?;
                    pos += 1;
                    copy_offset |= (b as usize) << (8 * bit);
                }
            }
            for bit in 0..3 {
                if op & (1 << (4 + bit)) != 0 {
                    let b = *delta.get(pos).ok_or("truncated delta copy size")?;
                    pos += 1;
                    copy_size |= (b as usize) << (8 * bit);
                }
            }
            if copy_size == 0 {
                copy_size = 0x1_0000;
            }
            let copy_end = copy_offset
                .checked_add(copy_size)
                .ok_or("delta copy range overflow")?;
            let slice = base
                .get(copy_offset..copy_end)
                .ok_or("delta copy range out of bounds")?;
            if out.len().saturating_add(slice.len()) > target_len {
                return Err("delta copy exceeds declared result size".into());
            }
            out.extend_from_slice(slice);
        } else if op != 0 {
            let insert_len = op as usize;
            let insert_end = pos.checked_add(insert_len).ok_or("delta insert overflow")?;
            let slice = delta
                .get(pos..insert_end)
                .ok_or("truncated delta insert payload")?;
            pos = insert_end;
            if out.len().saturating_add(slice.len()) > target_len {
                return Err("delta insert exceeds declared result size".into());
            }
            out.extend_from_slice(slice);
        } else {
            return Err("reserved delta opcode 0x00".into());
        }
    }

    if out.len() != target_len {
        return Err(format!(
            "delta result size mismatch: expected {target_len}, got {}",
            out.len()
        ));
    }
    Ok(out)
}

/// Synchronously unpacks a self-contained Git PACK v2 archive for test
/// assertions, verifying checksums, delta chains, and [`PackLimits`].
pub fn unpack_pack(
    pack: &[u8],
    format: ObjectFormat,
    limits: PackLimits,
) -> Result<Vec<UnpackedObject>, String> {
    limits
        .check_pack_bytes(pack.len() as u64)
        .map_err(|e| e.to_string())?;
    let hash_len = format.hash_len();
    if pack.len() < 12 + hash_len {
        return Err("packfile shorter than header + checksum".into());
    }
    if &pack[..4] != PACK_MAGIC {
        return Err("missing PACK magic header".into());
    }
    let version = u32::from_be_bytes(pack[4..8].try_into().unwrap());
    if version != PACK_VERSION {
        return Err(format!(
            "unsupported packfile version {version} (expected {PACK_VERSION})"
        ));
    }
    let count = u32::from_be_bytes(pack[8..12].try_into().unwrap()) as usize;
    limits.check_objects(count).map_err(|e| e.to_string())?;

    let payload_end = pack.len() - hash_len;
    let expected_checksum = Oid::from_bytes(&pack[payload_end..])
        .map_err(|e| format!("invalid trailing checksum: {e}"))?;
    let mut hasher = gix_hash::hasher(format.kind());
    hasher.update(&pack[..payload_end]);
    let actual_checksum = Oid::from(
        hasher
            .try_finalize()
            .map_err(|e| format!("pack checksum error: {e}"))?,
    );
    if actual_checksum != expected_checksum {
        return Err(format!(
            "pack checksum mismatch: expected {expected_checksum}, got {actual_checksum}"
        ));
    }

    let mut pos = 12usize;
    let mut total_inflated = 0u64;
    let mut entries = Vec::with_capacity(count.min(4096));

    for _ in 0..count {
        let entry_offset = pos as u64;
        let (kind, declared_size, hdr_len) =
            decode_pack_entry_header(&pack[pos..payload_end], format)?;
        pos += hdr_len;
        let (payload, consumed) = inflate_pack_entry(
            &pack[pos..payload_end],
            declared_size,
            limits,
            &mut total_inflated,
        )?;
        pos += consumed;
        let compressed_len = (pos as u64) - entry_offset;
        entries.push(ParsedPackEntry {
            offset: entry_offset,
            compressed_len,
            kind,
            payload,
        });
    }

    if pos != payload_end {
        return Err(format!(
            "unexpected trailing bytes between last entry ({pos}) and checksum ({payload_end})"
        ));
    }

    let by_offset: HashMap<u64, usize> = entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.offset, idx))
        .collect();
    let mut by_oid: HashMap<Oid, usize> = HashMap::new();
    let mut resolved: Vec<Option<ResolvedPackEntry>> = (0..entries.len()).map(|_| None).collect();

    let mut progressed = true;
    while progressed {
        progressed = false;
        for idx in 0..entries.len() {
            if resolved[idx].is_some() {
                continue;
            }
            match entries[idx].kind {
                RawPackEntryKind::Base(kind) => {
                    let data = std::mem::take(&mut entries[idx].payload);
                    let oid = compute_object_oid(format, kind, &data);
                    by_oid.insert(oid, idx);
                    resolved[idx] = Some(ResolvedPackEntry {
                        oid,
                        kind,
                        data: Bytes::from(data),
                        depth: 0,
                        delta_base: None,
                    });
                    progressed = true;
                }
                RawPackEntryKind::OfsDelta { back_offset } => {
                    let base_offset = entries[idx]
                        .offset
                        .checked_sub(back_offset)
                        .ok_or("OFS_DELTA offset points before pack start")?;
                    let Some(&base_idx) = by_offset.get(&base_offset) else {
                        return Err(format!(
                            "OFS_DELTA base offset {base_offset} does not match any pack entry"
                        ));
                    };
                    if let Some(base) = &resolved[base_idx] {
                        let depth = base.depth + 1;
                        limits.check_delta_depth(depth).map_err(|e| e.to_string())?;
                        let base_kind = base.kind;
                        let base_oid = base.oid;
                        let reconstructed =
                            apply_delta_bytes(&base.data, &entries[idx].payload, limits)?;
                        total_inflated = total_inflated.saturating_add(reconstructed.len() as u64);
                        limits
                            .check_total_inflated_bytes(total_inflated)
                            .map_err(|e| e.to_string())?;
                        entries[idx].payload.clear();
                        let oid = compute_object_oid(format, base_kind, &reconstructed);
                        by_oid.insert(oid, idx);
                        resolved[idx] = Some(ResolvedPackEntry {
                            oid,
                            kind: base_kind,
                            data: Bytes::from(reconstructed),
                            depth,
                            delta_base: Some(base_oid),
                        });
                        progressed = true;
                    }
                }
                RawPackEntryKind::RefDelta { base_oid } => {
                    if let Some(&base_idx) = by_oid.get(&base_oid)
                        && let Some(base) = &resolved[base_idx]
                    {
                        let depth = base.depth + 1;
                        limits.check_delta_depth(depth).map_err(|e| e.to_string())?;
                        let base_kind = base.kind;
                        let reconstructed =
                            apply_delta_bytes(&base.data, &entries[idx].payload, limits)?;
                        total_inflated = total_inflated.saturating_add(reconstructed.len() as u64);
                        limits
                            .check_total_inflated_bytes(total_inflated)
                            .map_err(|e| e.to_string())?;
                        entries[idx].payload.clear();
                        let oid = compute_object_oid(format, base_kind, &reconstructed);
                        by_oid.insert(oid, idx);
                        resolved[idx] = Some(ResolvedPackEntry {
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

    let mut out = Vec::with_capacity(entries.len());
    for (entry, res) in entries.into_iter().zip(resolved) {
        let Some(res) = res else {
            return Err("unresolvable delta cycle or missing base in packfile".into());
        };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_and_unpack_base_ofs_and_ref_deltas_in_sha1_and_sha256() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let base = b"base payload for pack roundtrip\n";
            let base_oid = compute_object_oid(format, ObjectKind::Blob, base);

            let ofs_delta = encode_copy_insert_delta(base.len(), 0, base.len(), b"ofs\n");
            let ref_delta = encode_copy_insert_delta(base.len(), 0, base.len(), b"ref\n");

            let mut entries = Vec::new();
            let base_off = 12 + entries.len() as u64;
            encode_pack_entry_header(ObjectKind::Blob.as_u8(), base.len() as u64, &mut entries);
            entries.extend_from_slice(&zlib_compress(base));

            let ofs_off = 12 + entries.len() as u64;
            encode_pack_entry_header(6, ofs_delta.len() as u64, &mut entries);
            encode_ofs_delta_offset(ofs_off - base_off, &mut entries);
            entries.extend_from_slice(&zlib_compress(&ofs_delta));

            encode_pack_entry_header(7, ref_delta.len() as u64, &mut entries);
            entries.extend_from_slice(base_oid.as_bytes());
            entries.extend_from_slice(&zlib_compress(&ref_delta));

            let pack = finalize_pack(format, 3, &entries);
            let unpacked = unpack_pack(&pack, format, PackLimits::native_default()).unwrap();
            assert_eq!(unpacked.len(), 3);
            assert_eq!(unpacked[0].oid, base_oid);
            assert_eq!(unpacked[0].delta_base, None);
            assert_eq!(
                unpacked[1].data.as_ref(),
                [base.as_slice(), b"ofs\n"].concat()
            );
            assert_eq!(unpacked[1].delta_base, Some(base_oid));
            assert_eq!(
                unpacked[2].data.as_ref(),
                [base.as_slice(), b"ref\n"].concat()
            );
            assert_eq!(unpacked[2].delta_base, Some(base_oid));

            let (c1, c2, two_pack) = build_two_commit_pack(format);
            let two_unpacked =
                unpack_pack(&two_pack, format, PackLimits::native_default()).unwrap();
            assert_eq!(two_unpacked.len(), 7);
            assert!(two_unpacked.iter().any(|o| o.oid == c1));
            assert!(two_unpacked.iter().any(|o| o.oid == c2));
        }
    }
}
