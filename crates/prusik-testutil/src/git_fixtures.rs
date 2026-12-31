use std::fmt::Write as _;
use std::io::Write as _;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use prusik_types::{ObjectFormat, ObjectKind, Oid};

const PACK_MAGIC: &[u8; 4] = b"PACK";
const PACK_VERSION: u32 = 2;

const fn kind_to_gix(kind: ObjectKind) -> gix_object::Kind {
    match kind {
        ObjectKind::Commit => gix_object::Kind::Commit,
        ObjectKind::Tree => gix_object::Kind::Tree,
        ObjectKind::Blob => gix_object::Kind::Blob,
        ObjectKind::Tag => gix_object::Kind::Tag,
    }
}

/// Computes the canonical Git object OID for `(format, kind, data)`.
pub fn compute_object_oid(format: ObjectFormat, kind: ObjectKind, data: &[u8]) -> Oid {
    let hash = gix_object::compute_hash(format.kind(), kind_to_gix(kind), data).unwrap();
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
fn encode_pack_entry_header(kind_code: u8, mut size: u64, out: &mut Vec<u8>) {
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
    let checksum = Oid::from(hasher.try_finalize().unwrap());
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
    let count = u32::try_from(objects.len()).unwrap();
    let mut entries = Vec::new();
    for &(kind, data) in objects {
        encode_pack_entry_header(kind.as_u8(), data.len() as u64, &mut entries);
        entries.extend_from_slice(&zlib_compress(data));
    }
    finalize_pack_with_checksum(format, count, &entries)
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
