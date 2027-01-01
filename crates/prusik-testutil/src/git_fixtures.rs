use std::fmt::Write as _;
use std::io::Write as _;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use gix_object::WriteTo;
use prusik_types::{ObjectFormat, ObjectKind, Oid};

const PACK_MAGIC: &[u8; 4] = b"PACK";
const PACK_VERSION: u32 = 2;
const MAX_PKT_DATA_LEN: usize = 65_516;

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

/// Encodes a canonical Git tree object payload sorted in Git tree order.
pub fn make_tree(entries: &[(&str, &str, Oid)]) -> Vec<u8> {
    let mut gix_entries: Vec<gix_object::tree::Entry> = entries
        .iter()
        .map(|&(mode, name, oid)| {
            let kind = match mode {
                "40000" | "040000" => gix_object::tree::EntryKind::Tree,
                "100644" => gix_object::tree::EntryKind::Blob,
                "100755" => gix_object::tree::EntryKind::BlobExecutable,
                "120000" => gix_object::tree::EntryKind::Link,
                "160000" => gix_object::tree::EntryKind::Commit,
                other => panic!("unsupported git tree mode: {other}"),
            };

            gix_object::tree::Entry {
                mode: kind.into(),
                filename: name.into(),
                oid: oid.into(),
            }
        })
        .collect();
    gix_entries.sort();

    let mut out = Vec::new();
    gix_object::Tree {
        entries: gix_entries,
    }
    .write_to(&mut out)
    .unwrap();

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

/// Encodes a Git commit object payload with explicit author/committer identity.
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
    let mut delta = Vec::new();
    encode_varint(base_len as u64, &mut delta);
    encode_varint((copy_len + insert_suffix.len()) as u64, &mut delta);

    let (mut remaining, mut cur_off) = (copy_len, copy_offset);
    while remaining > 0 {
        let chunk = remaining.min(0x1_0000);
        let (mut op, mut params) = (0x80u8, Vec::with_capacity(7));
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

    for chunk in insert_suffix.chunks(0x7f) {
        delta.push(chunk.len() as u8);
        delta.extend_from_slice(chunk);
    }

    delta
}

fn finalize_pack_with_checksum(format: ObjectFormat, count: u32, body: &[u8]) -> (Bytes, Oid) {
    let mut out = Vec::with_capacity(12 + body.len() + format.hash_len());
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(body);

    let mut hasher = gix_hash::hasher(format.kind());
    hasher.update(&out);
    let checksum = Oid::from(hasher.try_finalize().unwrap());

    out.extend_from_slice(checksum.as_bytes());

    (Bytes::from(out), checksum)
}

/// Wraps pre-encoded pack entries with a PACK v2 header and trailing checksum.
pub fn finalize_pack(format: ObjectFormat, count: u32, entries_body: &[u8]) -> Bytes {
    finalize_pack_with_checksum(format, count, entries_body).0
}

/// Builds a self-contained PACK v2 archive containing the given base objects.
pub fn write_pack_from_objects(
    format: ObjectFormat,
    objects: &[(ObjectKind, &[u8])],
) -> (Bytes, Oid) {
    let mut entries = Vec::new();
    for &(kind, data) in objects {
        encode_pack_entry_header(kind.as_u8(), data.len() as u64, &mut entries);
        entries.extend_from_slice(&zlib_compress(data));
    }

    finalize_pack_with_checksum(format, u32::try_from(objects.len()).unwrap(), &entries)
}

/// Builds a canonical two-commit pack (`README.md`, then updated `README.md` +
/// `lib.rs`) returning `(commit1_oid, commit2_oid, pack_bytes)`.
pub fn build_two_commit_pack(format: ObjectFormat) -> (Oid, Oid, Bytes) {
    let readme1 = b"# prusik\nhello\n";
    let t1 = make_tree(&[(
        "100644",
        "README.md",
        compute_object_oid(format, ObjectKind::Blob, readme1),
    )]);
    let c1 = make_commit_with_author(
        compute_object_oid(format, ObjectKind::Tree, &t1),
        &[],
        "alice",
        "alice@example.com",
        1_780_309_800,
        "+0000",
        "initial commit\n",
    );
    let c1_oid = compute_object_oid(format, ObjectKind::Commit, &c1);

    let readme2 = b"# prusik\nhello tangled\n";
    let lib_rs = b"pub fn answer() -> u32 { 42 }\n";
    let t2 = make_tree(&[
        (
            "100644",
            "README.md",
            compute_object_oid(format, ObjectKind::Blob, readme2),
        ),
        (
            "100644",
            "lib.rs",
            compute_object_oid(format, ObjectKind::Blob, lib_rs),
        ),
    ]);
    let c2 = make_commit_with_author(
        compute_object_oid(format, ObjectKind::Tree, &t2),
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

/// Builds a single-ref `git-receive-pack` HTTP request body with trailing pack.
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

/// Decoded item from a pkt-line stream used in `git-lfs-transfer` tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PktItem {
    Text(String),
    Bin(Vec<u8>),
    Delim,
}

/// Parses a Git pkt-line stream into flush-delimited turns of [`PktItem`]s.
pub fn split_pkt_turns(mut raw: &[u8]) -> Vec<Vec<PktItem>> {
    let (mut turns, mut cur) = (Vec::new(), Vec::new());
    while !raw.is_empty() {
        let len_hex = std::str::from_utf8(&raw[..4]).expect("pkt-line ASCII hex length");
        let len = usize::from_str_radix(len_hex, 16).expect("pkt-line hex length");

        match len {
            0 => {
                turns.push(std::mem::take(&mut cur));
                raw = &raw[4..];
            }

            1 => {
                cur.push(PktItem::Delim);
                raw = &raw[4..];
            }

            2 => raw = &raw[4..],

            n if n >= 4 => {
                let data = &raw[4..n];
                raw = &raw[n..];
                if let Ok(text) = std::str::from_utf8(data)
                    && let Some(stripped) = text.strip_suffix('\n')
                {
                    cur.push(PktItem::Text(stripped.to_owned()));
                } else {
                    cur.push(PktItem::Bin(data.to_vec()));
                }
            }

            n => panic!("invalid pkt-line length {n}"),
        }
    }

    turns
}

/// Builder for `git-lfs-transfer` pkt-line client session scripts.
#[derive(Default)]
pub struct LfsScript(Vec<u8>);

impl LfsScript {
    pub fn new() -> Self {
        let mut s = Self::default();
        s.line("version 1");
        s.flush();

        s
    }

    fn line(&mut self, text: &str) {
        let mut buf = text.as_bytes().to_vec();
        buf.push(b'\n');
        self.0.extend_from_slice(&pkt_line(&buf));
    }

    fn delim(&mut self) {
        self.0.extend_from_slice(b"0001");
    }

    fn flush(&mut self) {
        self.0.extend_from_slice(b"0000");
    }

    pub fn batch(mut self, items: &[(&str, u64)]) -> Self {
        self.line("batch");
        self.delim();
        for &(oid, size) in items {
            self.line(&format!("{oid} {size}"));
        }

        self.flush();

        self
    }

    pub fn put_object(mut self, oid: &str, size: u64, payload: &[u8]) -> Self {
        self.line(&format!("put-object {oid}"));
        self.line(&format!("size={size}"));
        self.delim();
        for chunk in payload.chunks(MAX_PKT_DATA_LEN) {
            self.0.extend_from_slice(&pkt_line(chunk));
        }

        self.flush();

        self
    }

    pub fn verify_object(mut self, oid: &str, size: Option<u64>) -> Self {
        self.line(&format!("verify-object {oid}"));
        if let Some(size) = size {
            self.line(&format!("size={size}"));
        }
        self.flush();

        self
    }

    pub fn get_object(mut self, oid: &str) -> Self {
        self.line(&format!("get-object {oid}"));
        self.flush();

        self
    }

    pub fn quit(mut self) -> Vec<u8> {
        self.line("quit");
        self.flush();

        self.0
    }
}
