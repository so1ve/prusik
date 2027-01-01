#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::io::Write;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use futures::executor::block_on;
use prusik_git::{
    BuiltPack, CompactedPack, CompactionPolicy, DeepenSpec, FetchFilter, FetchNegotiation,
    GitError, IngestedPack, MAX_PKT_DATA, MultiAckMode, PackBuildRequest, PackObjectReader,
    PackTransferOptions, PktLine, RESPONSE_END_PKT, RefClassification, RefStatus, RemoteProtocol,
    SideBandMode, SidebandChannel, UploadPackRequest, V1UploadCaps, V2FetchResponseOpts,
    advertise_receive_pack, advertise_upload_pack_v1, advertise_upload_pack_v2, build_pack,
    compact_packs, discover_remote_refs, fetch_remote_pack, format_ls_refs_response,
    format_receive_pack_report, format_v1_upload_pack_acks_only, format_v1_upload_pack_response,
    format_v2_error, format_v2_fetch_acks_only, format_v2_fetch_response, gunzip_bounded,
    ingest_pack, is_protocol_v2, pack_object_key, parse_hex_len, parse_pkt_lines,
    parse_receive_pack_request, parse_sideband, parse_tag_target, parse_upload_pack_request,
    push_hex_len, should_compact, write_band_chunks, write_data, write_delim, write_flush,
    write_str,
};
use prusik_ports::{
    GitMetaReader, GitObjectReader, ListPage, ObjectMeta, ObjectStore, PackLocation, PackMeta,
    PackState, PortError, PutOptions, ReceivePackCaps, RefSnapshot, RemoteSyncAuth,
    ReportStatusMode, portable_async_trait,
};
use prusik_testutil::git_fixtures::{
    compute_object_oid, encode_pack_entry_header, finalize_pack, make_commit,
    make_tag as build_tag, make_tree, zlib_compress,
};
use prusik_testutil::prusik_sqlite::{SqlParam, SqlSession};
use prusik_testutil::{
    MemObjectStore, MemRepoMetaStore, MemRepoTransport, MockHttpClient, encode_copy_insert_delta,
    encode_ofs_delta_offset, ok_bytes_response, write_pack_from_objects,
};
use prusik_types::{
    BranchName, ObjectFormat, ObjectKind, Oid, PackLimitExceeded, PackLimits, RefName,
    RefTransition, RepoDid, UnixSeconds,
};

// Shared test helpers

fn test_repo_did() -> RepoDid {
    RepoDid::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap()
}

fn new_meta(repo: &RepoDid) -> Arc<MemRepoMetaStore> {
    Arc::new(MemRepoTransport::with_repo(repo.clone(), "main").into_store())
}

fn empty_pack_bytes(format: ObjectFormat) -> Bytes {
    finalize_pack(format, 0, &[])
}

fn make_tag(target: Oid, kind: ObjectKind, name: &str, message: &str) -> Vec<u8> {
    build_tag(
        target,
        kind,
        name,
        Some(("Alice", "alice@example.com", 1_700_000_100, "+0000")),
        message,
    )
}

/// Builds a pkt-line request where `""` emits flush, `"---"` emits delim, and
/// any other string emits a data pkt-line.
fn pkt_req(lines: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for &line in lines {
        match line {
            "" => write_flush(&mut out),
            "---" => write_delim(&mut out),
            text => write_str(&mut out, text).unwrap(),
        }
    }

    out
}

fn pkt_data_bytes(wire: &[u8]) -> Vec<Vec<u8>> {
    parse_pkt_lines(wire, None)
        .filter_map(|r| match r.unwrap().0 {
            PktLine::Data(d) => Some(d.to_vec()),
            _ => None,
        })
        .collect()
}

fn pkt_data_lines(wire: &[u8]) -> Vec<String> {
    pkt_data_bytes(wire)
        .into_iter()
        .map(|b| String::from_utf8(b).unwrap())
        .collect()
}

/// Demuxes sideband data/progress/error channels from `wire`, optionally
/// asserting every packet stays within `max_pkt_len` bytes on the wire and
/// returning `(band1, band2, band3, band1_pkts, band2_pkts)`.
fn demux_sideband(
    wire: &[u8],
    max_pkt_len: Option<usize>,
) -> (Vec<u8>, Vec<u8>, Vec<u8>, usize, usize) {
    let (mut b1, mut b2, mut b3) = (Vec::new(), Vec::new(), Vec::new());
    let (mut c1, mut c2) = (0usize, 0usize);

    for frame in parse_pkt_lines(wire, None) {
        if let PktLine::Data(pkt) = frame.unwrap().0 {
            if let Some(cap) = max_pkt_len {
                assert!(
                    pkt.len() + 4 <= cap,
                    "pkt len {} exceeds {cap}",
                    pkt.len() + 4
                );
            }

            let (chan, chunk) = parse_sideband(pkt).unwrap();
            if let Some(cap) = max_pkt_len {
                assert!(chunk.len() <= cap - 5);
            }

            match chan {
                SidebandChannel::Data => {
                    b1.extend_from_slice(chunk);
                    c1 += 1;
                }
                SidebandChannel::Progress => {
                    b2.extend_from_slice(chunk);
                    c2 += 1;
                }
                SidebandChannel::Error => b3.extend_from_slice(chunk),
            }
        }
    }

    (b1, b2, b3, c1, c2)
}

/// Compact object-graph accumulator for building test packs without repeating
/// `compute_object_oid` + `write_pack_from_objects`.
struct TestGraph {
    format: ObjectFormat,
    objs: Vec<(ObjectKind, Vec<u8>)>,
}

impl TestGraph {
    fn new(format: ObjectFormat) -> Self {
        Self {
            format,
            objs: Vec::new(),
        }
    }

    fn push(&mut self, kind: ObjectKind, data: Vec<u8>) -> Oid {
        let oid = compute_object_oid(self.format, kind, &data);
        self.objs.push((kind, data));

        oid
    }

    fn blob(&mut self, data: &[u8]) -> Oid {
        self.push(ObjectKind::Blob, data.to_vec())
    }

    fn tree(&mut self, entries: &[(&str, &str, Oid)]) -> Oid {
        self.push(ObjectKind::Tree, make_tree(entries))
    }

    fn commit(&mut self, tree: Oid, parents: &[Oid], ts: i64, msg: &str) -> Oid {
        self.push(ObjectKind::Commit, make_commit(tree, parents, ts, msg))
    }

    fn tag(&mut self, target: Oid, kind: ObjectKind, name: &str, msg: &str) -> Oid {
        self.push(ObjectKind::Tag, make_tag(target, kind, name, msg))
    }

    fn pack(&self) -> Bytes {
        let refs: Vec<(ObjectKind, &[u8])> =
            self.objs.iter().map(|(k, d)| (*k, d.as_slice())).collect();

        write_pack_from_objects(self.format, &refs).0
    }
}

/// Compact builder for hand-assembled test PACK v2 payloads (base entries,
/// `OFS_DELTA`, `REF_DELTA`, and custom raw entries).
struct TestPackBuilder {
    format: ObjectFormat,
    count: u32,
    body: Vec<u8>,
}

impl TestPackBuilder {
    fn new(format: ObjectFormat) -> Self {
        Self {
            format,
            count: 0,
            body: Vec::new(),
        }
    }

    fn current_offset(&self) -> u64 {
        12 + self.body.len() as u64
    }

    fn add_base(&mut self, kind: ObjectKind, data: &[u8]) -> (Oid, u64) {
        let off = self.current_offset();
        encode_pack_entry_header(kind.as_u8(), data.len() as u64, &mut self.body);
        self.body.extend_from_slice(&zlib_compress(data));
        self.count += 1;

        (compute_object_oid(self.format, kind, data), off)
    }

    fn add_uncompressed_base(&mut self, kind: ObjectKind, data: &[u8]) -> (Oid, u64, Vec<u8>) {
        let start = self.body.len();
        let off = self.current_offset();
        encode_pack_entry_header(kind.as_u8(), data.len() as u64, &mut self.body);
        let mut enc = ZlibEncoder::new(&mut self.body, Compression::none());
        enc.write_all(data).unwrap();
        enc.finish().unwrap();
        self.count += 1;

        let raw_entry = self.body[start..].to_vec();

        (compute_object_oid(self.format, kind, data), off, raw_entry)
    }

    fn add_ofs_delta(&mut self, base_off: u64, delta: &[u8]) -> u64 {
        let off = self.current_offset();
        encode_pack_entry_header(6, delta.len() as u64, &mut self.body);
        encode_ofs_delta_offset(off - base_off, &mut self.body);
        self.body.extend_from_slice(&zlib_compress(delta));
        self.count += 1;

        off
    }

    fn add_ref_delta(&mut self, base_oid: Oid, delta: &[u8]) -> u64 {
        let off = self.current_offset();
        encode_pack_entry_header(7, delta.len() as u64, &mut self.body);
        self.body.extend_from_slice(base_oid.as_bytes());
        self.body.extend_from_slice(&zlib_compress(delta));
        self.count += 1;

        off
    }

    fn finish(self) -> Bytes {
        finalize_pack(self.format, self.count, &self.body)
    }
}

/// Computes `(reconstructed_bytes, oid, delta_instructions)` for appending
/// `suffix` to `base`.
fn append_delta(base: &[u8], suffix: &[u8], format: ObjectFormat) -> (Vec<u8>, Oid, Vec<u8>) {
    let delta = encode_copy_insert_delta(base.len(), 0, base.len(), suffix);
    let mut next = base.to_vec();
    next.extend_from_slice(suffix);
    let oid = compute_object_oid(format, ObjectKind::Blob, &next);

    (next, oid, delta)
}

fn store_ingested_pack(
    repo: &RepoDid,
    pack_id: &str,
    ingested: &IngestedPack,
    meta: &MemRepoMetaStore,
    objects: &MemObjectStore,
    inline: bool,
) {
    let inline_bytes = if inline {
        Some(ingested.pack_bytes.clone())
    } else {
        objects.insert(pack_object_key(repo, pack_id), ingested.pack_bytes.clone());
        None
    };

    meta.add_pack(
        repo,
        &PackMeta {
            pack_id: pack_id.to_string(),
            level: 0,
            byte_size: ingested.pack_bytes.len() as u64,
            object_count: ingested.object_count,
            inline_bytes,
            state: PackState::Active,
            created_at_secs: UnixSeconds::new(1_700_000_000),
            clean: false,
        },
        &ingested.objects,
        &ingested.commits,
    );
}

/// Repository fixture wrapping `MemRepoMetaStore` + `MemObjectStore`.
struct TestRepo {
    repo: RepoDid,
    format: ObjectFormat,
    meta: Arc<MemRepoMetaStore>,
    objects: Arc<MemObjectStore>,
}

impl TestRepo {
    fn new(format: ObjectFormat) -> Self {
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());

        Self {
            repo,
            format,
            meta,
            objects,
        }
    }

    fn reader(&self, limits: PackLimits) -> PackObjectReader {
        PackObjectReader::new(
            self.repo.clone(),
            self.format,
            Arc::clone(&self.meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            limits,
        )
    }

    fn default_reader(&self) -> PackObjectReader {
        self.reader(PackLimits::native_default())
    }

    fn set_ref(&self, name: &str, oid: Oid) {
        self.meta
            .set_ref(&self.repo, &RefName::new(name).unwrap(), oid);
    }

    async fn ingest_and_store(
        &self,
        pack_id: &str,
        pack_bytes: Bytes,
        limits: PackLimits,
        reader: Option<&PackObjectReader>,
        targets: &[Oid],
        inline: bool,
    ) -> IngestedPack {
        let ingested = ingest_pack(pack_bytes, pack_id, self.format, limits, reader, targets)
            .await
            .unwrap();

        store_ingested_pack(
            &self.repo,
            pack_id,
            &ingested,
            &self.meta,
            &self.objects,
            inline,
        );

        ingested
    }

    async fn build_and_unpack(
        &self,
        reader: &PackObjectReader,
        req: &PackBuildRequest,
    ) -> (BuiltPack, HashMap<Oid, (ObjectKind, Bytes)>) {
        let built = build_pack(reader, req).await.unwrap();
        let unpacked = unpack_via_ingest(
            built.pack_bytes.clone(),
            self.format,
            PackLimits::native_default(),
        )
        .await
        .unwrap();

        (built, unpacked)
    }
}

/// Unpacks a self-contained PACK v2 using `prusik-git`'s own `ingest_pack` +
/// `PackObjectReader`.
async fn unpack_via_ingest(
    pack_bytes: Bytes,
    format: ObjectFormat,
    limits: PackLimits,
) -> Result<HashMap<Oid, (ObjectKind, Bytes)>, GitError> {
    let ingested = ingest_pack(pack_bytes, "unpack", format, limits, None, &[]).await?;
    if ingested.objects.is_empty() {
        return Ok(HashMap::new());
    }

    let tmp = TestRepo::new(format);
    store_ingested_pack(
        &tmp.repo,
        "unpack",
        &ingested,
        &tmp.meta,
        &tmp.objects,
        true,
    );

    let oids: Vec<Oid> = ingested.objects.iter().map(|loc| loc.oid).collect();

    tmp.reader(limits).read_batch(&oids).await
}

fn assert_pack_kinds(
    pack_bytes: &[u8],
    format: ObjectFormat,
    count: u32,
    expected: (usize, usize, usize),
) {
    let mut pos = 12usize;
    let payload_end = pack_bytes.len() - format.hash_len();
    let (mut bases, mut refs, mut ofs) = (0, 0, 0);

    for _ in 0..count {
        let mut byte = pack_bytes[pos];
        pos += 1;
        let type_code = (byte >> 4) & 0x07;
        while byte & 0x80 != 0 {
            byte = pack_bytes[pos];
            pos += 1;
        }

        match type_code {
            1..=4 => bases += 1,
            6 => {
                ofs += 1;
                while pack_bytes[pos] & 0x80 != 0 {
                    pos += 1;
                }
                pos += 1;
            }
            7 => {
                refs += 1;
                pos += format.hash_len();
            }
            other => panic!("unexpected pack entry type {other}"),
        }

        let mut decomp = flate2::Decompress::new(true);
        let mut scratch = [0u8; 4096];

        loop {
            let before_in = decomp.total_in();
            let status = decomp
                .decompress(
                    &pack_bytes[pos..payload_end],
                    &mut scratch,
                    flate2::FlushDecompress::None,
                )
                .unwrap();
            pos += (decomp.total_in() - before_in) as usize;
            if status == flate2::Status::StreamEnd {
                break;
            }
        }
    }

    assert_eq!(pos, payload_end);
    assert_eq!((bases, refs, ofs), expected);
}

/// Verifies that a compacted L1 pack unpacks standalone and serves every
/// expected object (and none of `absent`) via `PackObjectReader`.
async fn verify_compacted_readback(
    format: ObjectFormat,
    limits: PackLimits,
    compacted: &CompactedPack,
    expected: &[(Oid, ObjectKind, &[u8])],
    absent: &[Oid],
) {
    let unpacked = unpack_via_ingest(compacted.pack_bytes.clone(), format, limits)
        .await
        .unwrap();

    assert_eq!(unpacked.len(), expected.len());
    for &(oid, kind, bytes) in expected {
        let (got_kind, got_data) = unpacked.get(&oid).unwrap();
        assert_eq!(*got_kind, kind);
        assert_eq!(got_data.as_ref(), bytes);
    }

    for oid in absent {
        assert!(!unpacked.contains_key(oid));
    }

    let post = TestRepo::new(format);
    let l1_meta = compacted
        .clone()
        .into_plan(UnixSeconds::new(1_700_000_200), 0)
        .new_pack;

    assert_eq!(l1_meta.level, 1);
    assert!(l1_meta.inline_bytes.is_none());

    post.objects.insert(
        pack_object_key(&post.repo, &compacted.pack_id),
        compacted.pack_bytes.clone(),
    );
    post.meta
        .add_pack(&post.repo, &l1_meta, &compacted.objects, &[]);

    let post_reader = post.reader(limits);
    for &(oid, kind, bytes) in expected {
        let (got_kind, got_data) = post_reader
            .read(&oid, limits.max_object_bytes)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(got_kind, kind);
        assert_eq!(got_data.as_ref(), bytes);
    }

    for oid in absent {
        assert!(
            post_reader
                .read(oid, limits.max_object_bytes)
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// Shared 5-blob cross-pack delta chain `b0 <- b1 <- b2 <- b3 <- b4` (depth 4
/// across 2 packs) under `max_delta_depth = 2`, simulating `INSERT OR IGNORE`
/// metadata persistence so `b2` retains Pack 1's `delta_base: Some(b1)`.
struct CrossPackChainFixture {
    tr: TestRepo,
    limits: PackLimits,
    chain_data: Vec<Vec<u8>>,
    chain_oids: Vec<Oid>,
    tree: Vec<u8>,
    tree_oid: Oid,
    commit: Vec<u8>,
    commit_oid: Oid,
    pruned: Option<(Oid, Oid, Vec<u8>)>,
}

async fn seed_cross_pack_delta_chain(
    format: ObjectFormat,
    base: Vec<u8>,
    hop_prefix: &str,
    hop2_as_ref: bool,
    with_pruned_orphan: bool,
) -> CrossPackChainFixture {
    let tr = TestRepo::new(format);
    let limits = PackLimits {
        max_delta_depth: 2,
        ..PackLimits::native_default()
    };

    let base_oid = compute_object_oid(format, ObjectKind::Blob, &base);
    let mut chain_data = vec![base];
    let mut chain_oids = vec![base_oid];
    let mut chain_deltas = Vec::new();

    for hop in 1..=4usize {
        let (next, next_oid, delta) = append_delta(
            chain_data.last().unwrap(),
            format!("{hop_prefix}-{hop}\n").as_bytes(),
            format,
        );
        chain_deltas.push(delta);
        chain_data.push(next);
        chain_oids.push(next_oid);
    }

    let mut p1 = TestPackBuilder::new(format);
    let (_, off0) = p1.add_base(ObjectKind::Blob, &chain_data[0]);
    let off1 = p1.add_ofs_delta(off0, &chain_deltas[0]);

    if hop2_as_ref {
        p1.add_ref_delta(chain_oids[1], &chain_deltas[1]);
    } else {
        p1.add_ofs_delta(off1, &chain_deltas[1]);
    }

    let pruned = with_pruned_orphan.then(|| {
        let orphan_base: Vec<u8> = (0u8..=255).rev().cycle().take(1024).collect();
        let (from_pruned, from_pruned_oid, from_pruned_delta) =
            append_delta(&orphan_base, b"from-pruned-base\n", format);
        let (orphan_base_oid, orphan_off) = p1.add_base(ObjectKind::Blob, &orphan_base);
        p1.add_ofs_delta(orphan_off, &from_pruned_delta);

        (orphan_base_oid, from_pruned_oid, from_pruned)
    });

    tr.ingest_and_store("pack-1", p1.finish(), limits, None, &[], false)
        .await;

    let mut entries = vec![
        ("100644", "b0.bin", chain_oids[0]),
        ("100644", "b1.bin", chain_oids[1]),
        ("100644", "b2.bin", chain_oids[2]),
        ("100644", "b3.bin", chain_oids[3]),
        ("100644", "b4.bin", chain_oids[4]),
    ];
    if let Some((_, from_pruned_oid, _)) = &pruned {
        entries.push(("100644", "pruned.bin", *from_pruned_oid));
    }

    let tree = make_tree(&entries);
    let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree);
    let commit = make_commit(tree_oid, &[], 1_700_000_500, "deep chain\n");
    let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit);

    let mut p2 = TestPackBuilder::new(format);
    p2.add_ref_delta(chain_oids[2], &chain_deltas[2]);
    p2.add_ref_delta(chain_oids[3], &chain_deltas[3]);
    p2.add_base(ObjectKind::Tree, &tree);
    p2.add_base(ObjectKind::Commit, &commit);

    let ingest_reader = tr.reader(limits);
    let ingested2 = ingest_pack(
        p2.finish(),
        "pack-2",
        format,
        limits,
        Some(&ingest_reader),
        &[commit_oid],
    )
    .await
    .unwrap();

    // Persist Pack 2 with INSERT OR IGNORE semantics so `b2` keeps pointing to
    // Pack 1 (`delta_base: Some(b1)`).
    tr.objects.insert(
        pack_object_key(&tr.repo, "pack-2"),
        ingested2.pack_bytes.clone(),
    );

    let new_only_locs: Vec<PackLocation> = ingested2
        .objects
        .into_iter()
        .filter(|loc| loc.oid != chain_oids[2])
        .collect();

    tr.meta.add_pack(
        &tr.repo,
        &PackMeta {
            pack_id: "pack-2".into(),
            level: 0,
            byte_size: ingested2.pack_bytes.len() as u64,
            object_count: ingested2.object_count,
            inline_bytes: None,
            state: PackState::Active,
            created_at_secs: UnixSeconds::new(1_700_000_500),
            clean: false,
        },
        &new_only_locs,
        &ingested2.commits,
    );

    CrossPackChainFixture {
        tr,
        limits,
        chain_data,
        chain_oids,
        tree,
        tree_oid,
        commit,
        commit_oid,
        pruned,
    }
}

// 1. Pkt-line & Wire Codec Tests

#[test]
fn pkt_line_roundtrip_sideband_hex_and_malformed_termination() {
    let mut hex_buf = Vec::new();
    push_hex_len(&mut hex_buf, 0x001a);

    assert_eq!(&hex_buf, b"001a");
    assert_eq!(parse_hex_len(&hex_buf).unwrap(), 0x001a);
    assert_eq!(parse_hex_len(b"00FF").unwrap(), 0x00ff);
    assert!(parse_hex_len(b"+010").is_err());
    assert!(parse_hex_len(b"00").is_err());

    let mut buf = Vec::new();
    write_str(&mut buf, "hello\n").unwrap();
    write_data(&mut buf, b"").unwrap(); // 0004 empty data frame
    write_delim(&mut buf);
    write_band_chunks(&mut buf, SidebandChannel::Data, &vec![b'x'; 70_000]);
    write_band_chunks(&mut buf, SidebandChannel::Progress, b"counting\n");
    write_band_chunks(&mut buf, SidebandChannel::Error, b"fatal\n");
    buf.extend_from_slice(RESPONSE_END_PKT);
    write_flush(&mut buf);

    let frames: Vec<PktLine<'_>> = parse_pkt_lines(&buf, None).map(|r| r.unwrap().0).collect();

    assert_eq!(frames[0], PktLine::Data(b"hello\n"));
    assert_eq!(frames[1], PktLine::Data(b""));
    assert_eq!(frames[2], PktLine::Delim);
    assert_eq!(frames[frames.len() - 2], PktLine::ResponseEnd);
    assert_eq!(frames[frames.len() - 1], PktLine::Flush);

    let mut sideband_wire = Vec::new();
    for frame in &frames[3..frames.len() - 2] {
        let PktLine::Data(p) = frame else {
            panic!("expected sideband frame");
        };
        write_data(&mut sideband_wire, p).unwrap();
    }

    let (data_out, progress_out, err_out, ..) = demux_sideband(&sideband_wire, None);

    assert_eq!(data_out.len(), 70_000);
    assert_eq!(progress_out, b"counting\n");
    assert_eq!(err_out, b"fatal\n");

    for input in [
        &b"0"[..],
        b"00",
        b"000",
        b"zzzzgarbage",
        b"+010abcdefghijkl",
        b"0003",
        b"0010short",
        b"ffffpayload",
    ] {
        let errs: Vec<_> = parse_pkt_lines(input, None).collect();

        assert_eq!(errs.len(), 1, "expected single error for {input:?}");
        assert!(errs[0].is_err(), "expected error for {input:?}");
    }

    let short: Vec<_> = parse_pkt_lines(b"0000ab", None).collect();

    assert_eq!(short.len(), 2);
    assert!(short[0].is_ok() && short[1].is_err());
}

#[test]
fn upload_and_receive_pack_advertisements_sha1_and_sha256() {
    assert!(is_protocol_v2(Some("version=2")));
    assert!(is_protocol_v2(Some("foo=bar:version=2")));
    assert!(!is_protocol_v2(Some("version=1")));
    assert!(!is_protocol_v2(None));

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let lines = pkt_data_lines(&advertise_upload_pack_v2(format, None));

        assert_eq!(lines[0], "# service=git-upload-pack\n");
        for expected in [
            "version 2\n",
            "agent=prusik/0.1\n",
            "ls-refs=unborn\n",
            &format!("object-format={}\n", format.capability()),
        ] {
            assert!(lines.iter().any(|l| l == expected));
        }

        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("fetch=") && l.contains("shallow") && l.contains("filter"))
        );

        let empty_refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let cap_zero = format!("{} capabilities^{{}}\0", format.null_oid());
        let obj_fmt = format!("object-format={}", format.capability());

        let v1_str = String::from_utf8_lossy(&advertise_upload_pack_v1(
            format,
            &empty_refs,
            &BTreeMap::new(),
            None,
        ))
        .into_owned();

        for tok in [
            cap_zero.as_str(),
            obj_fmt.as_str(),
            "symref=HEAD:refs/heads/main",
        ] {
            assert!(v1_str.contains(tok));
        }

        let recv_str = String::from_utf8_lossy(&advertise_receive_pack(format, &empty_refs, None))
            .into_owned();

        for tok in [
            "# service=git-receive-pack\n",
            cap_zero.as_str(),
            "report-status",
            "report-status-v2",
            "delete-refs",
            "ofs-delta",
            "atomic",
            "symref=HEAD:refs/heads/main",
            obj_fmt.as_str(),
        ] {
            assert!(recv_str.contains(tok));
        }
    }
}

#[test]
fn ls_refs_unborn_symrefs_peel_prefix_and_reserved_namespace_visibility() {
    let format = ObjectFormat::Sha1;
    let main_oid = compute_object_oid(format, ObjectKind::Blob, b"commit-tip");
    let tag_oid = compute_object_oid(format, ObjectKind::Tag, b"tag-obj");
    let keep_oid = compute_object_oid(format, ObjectKind::Blob, b"keep-obj");

    let run_ls_refs = |args: &[&str], snap: &RefSnapshot, peeled: &BTreeMap<RefName, Oid>| {
        let mut lines = vec!["command=ls-refs\n", "---"];
        lines.extend_from_slice(args);
        lines.push("");

        let UploadPackRequest::V2LsRefs(parsed) =
            parse_upload_pack_request(&pkt_req(&lines), format).unwrap()
        else {
            panic!("expected ls-refs");
        };

        let wire = format_ls_refs_response(&parsed, snap, peeled);

        (parsed, wire)
    };

    // 1 & 2. Unborn HEAD omitted without `unborn` arg, emitted with `unborn`.
    let empty_snap = RefSnapshot {
        default_branch: BranchName::new("main").unwrap(),
        refs: BTreeMap::new(),
    };

    let (p_no, w_no) = run_ls_refs(&["symrefs\n"], &empty_snap, &BTreeMap::new());
    assert!(!p_no.unborn && w_no == b"0000");

    let (p_unb, w_unb) = run_ls_refs(&["symrefs\n", "unborn\n"], &empty_snap, &BTreeMap::new());
    assert!(p_unb.unborn);
    assert_eq!(
        pkt_data_lines(&w_unb),
        vec!["unborn HEAD symref-target:refs/heads/main\n"]
    );

    // 3. Populated repo: symrefs, peel, prefixes, and reserved namespaces.
    let refs: BTreeMap<RefName, Oid> = [
        ("refs/heads/main", main_oid),
        ("refs/tags/v1.0", tag_oid),
        ("refs/tngl/keep/p1", keep_oid),
        ("refs/cobs/c1", keep_oid),
        ("refs/hidden/h1", keep_oid),
        ("refs/cob-checkpoints/cp1", keep_oid),
    ]
    .into_iter()
    .map(|(k, v)| (RefName::new(k).unwrap(), v))
    .collect();
    let snap = RefSnapshot {
        default_branch: BranchName::new("main").unwrap(),
        refs,
    };
    let peeled = BTreeMap::from([(RefName::new("refs/tags/v1.0").unwrap(), main_oid)]);

    let (_, w_full) = run_ls_refs(
        &[
            "symrefs\n",
            "peel\n",
            "ref-prefix HEAD\n",
            "ref-prefix refs/tags/\n",
        ],
        &snap,
        &peeled,
    );

    assert_eq!(
        pkt_data_lines(&w_full),
        vec![
            format!("{main_oid} HEAD symref-target:refs/heads/main\n"),
            format!("{tag_oid} refs/tags/v1.0 peeled:{main_oid}\n"),
        ]
    );

    for (args, present, absent) in [
        (
            &["ref-prefix refs/\n"][..],
            &["refs/heads/main"][..],
            &[
                "refs/tngl/",
                "refs/cobs/",
                "refs/hidden/",
                "refs/cob-checkpoints/",
            ][..],
        ),
        (
            &[
                "ref-prefix refs/tngl/keep/\n",
                "ref-prefix refs/cobs/\n",
                "ref-prefix refs/hidden/\n",
                "ref-prefix refs/cob-checkpoints/\n",
            ][..],
            &["refs/tngl/keep/p1", "refs/cobs/c1"][..],
            &["refs/hidden/h1", "refs/cob-checkpoints/cp1"][..],
        ),
    ] {
        let (_, wire) = run_ls_refs(args, &snap, &BTreeMap::new());
        let text = String::from_utf8(wire).unwrap();

        for p in present {
            assert!(text.contains(p), "missing {p}");
        }

        for a in absent {
            assert!(!text.contains(a), "unexpected {a}");
        }
    }
}

#[test]
fn fetch_request_filters_shallow_v1_and_v2_responses() {
    let format = ObjectFormat::Sha256;
    let want_oid = compute_object_oid(format, ObjectKind::Commit, b"want");
    let have_oid = compute_object_oid(format, ObjectKind::Commit, b"have");

    let want_line = format!("want {want_oid}\n");
    let have_line = format!("have {have_oid}\n");
    let body = pkt_req(&[
        "command=fetch\n",
        "agent=git/2.47\n",
        "object-format=sha256\n",
        "---",
        "ofs-delta\n",
        "thin-pack\n",
        "include-tag\n",
        "no-progress\n",
        &want_line,
        &have_line,
        "filter combine:blob:limit=2k+tree:0\n",
        "deepen 3\n",
        "done\n",
        "",
    ]);

    let UploadPackRequest::V2Fetch(req) = parse_upload_pack_request(&body, format).unwrap() else {
        panic!("expected v2 fetch");
    };

    assert_eq!(req.wants, vec![want_oid]);
    assert_eq!(req.haves, vec![have_oid]);
    assert_eq!(req.negotiation, FetchNegotiation::Done);
    assert!(req.pack_options.ofs_delta && req.no_progress);
    assert_eq!(req.deepen.depth, Some(3));
    assert_eq!(
        req.filter,
        FetchFilter::Combine(vec![
            FetchFilter::BlobLimit(2048),
            FetchFilter::TreeDepth(0)
        ])
    );

    assert!(matches!(
        parse_upload_pack_request(&body, ObjectFormat::Sha1),
        Err(GitError::UnsupportedObjectFormat { .. })
    ));

    let acks = String::from_utf8(format_v2_fetch_acks_only(&[have_oid], false)).unwrap();

    assert!(
        acks.contains("acknowledgments\n")
            && acks.contains(&format!("ACK {have_oid}\n"))
            && acks.ends_with("0000")
    );

    let pack = empty_pack_bytes(format);
    let resp = format_v2_fetch_response(
        &V2FetchResponseOpts {
            emit_acks_ready: true,
            common_haves: &[have_oid],
            shallow: &[want_oid],
            no_progress: true,
            progress_messages: &["ignored".into()],
            ..V2FetchResponseOpts::default()
        },
        &pack,
    );

    let resp_str = String::from_utf8_lossy(&resp);
    for tok in [
        "acknowledgments\n",
        "ready\n",
        "shallow-info\n",
        "packfile\n",
    ] {
        assert!(resp_str.contains(tok));
    }

    assert!(resp_str.ends_with("0000"));

    // Protocol v1 upload-pack parse & responses.
    let v1_want = format!(
        "want {want_oid} multi_ack_detailed side-band-64k ofs-delta thin-pack include-tag filter agent=git/2.47 object-format=sha256\n"
    );
    let v1_body = pkt_req(&[&v1_want, "filter blob:none\n", "", &have_line, "done\n"]);
    let UploadPackRequest::V1(v1_req) = parse_upload_pack_request(&v1_body, format).unwrap() else {
        panic!("expected v1 upload-pack");
    };

    assert_eq!(v1_req.wants, vec![want_oid]);
    assert_eq!(v1_req.haves, vec![have_oid]);
    assert!(v1_req.done && v1_req.caps.pack_options.ofs_delta);
    assert_eq!(v1_req.caps.side_band, SideBandMode::Large64k);
    assert_eq!(v1_req.caps.multi_ack, MultiAckMode::Detailed);
    assert_eq!(v1_req.filter, FetchFilter::BlobNone);

    let v1_done = format_v1_upload_pack_response(&v1_req.caps, &[have_oid], true, &[], &[], &pack);
    let done_frames = pkt_data_bytes(&v1_done);

    assert_eq!(
        done_frames[0],
        format!("ACK {have_oid} common\n").as_bytes()
    );
    assert_eq!(done_frames[1], format!("ACK {have_oid}\n").as_bytes());
    assert_eq!(
        parse_sideband(&done_frames[2]).unwrap().0,
        SidebandChannel::Data
    );

    let v1_done_str = String::from_utf8_lossy(&v1_done);
    assert!(!v1_done_str.contains("ready") && !v1_done_str.contains("NAK"));

    let mut no_done_caps = v1_req.caps.clone();
    no_done_caps.no_done = true;
    let nodone_frames = pkt_data_bytes(&format_v1_upload_pack_response(
        &no_done_caps,
        &[have_oid],
        false,
        &[],
        &[],
        &pack,
    ));

    assert_eq!(
        nodone_frames[0],
        format!("ACK {have_oid} common\n").as_bytes()
    );
    assert_eq!(
        nodone_frames[1],
        format!("ACK {have_oid} ready\n").as_bytes()
    );
    assert_eq!(nodone_frames[2], b"NAK\n");
    assert_eq!(nodone_frames[3], format!("ACK {have_oid}\n").as_bytes());
    assert_eq!(
        parse_sideband(&nodone_frames[4]).unwrap().0,
        SidebandChannel::Data
    );

    let v1_acks = String::from_utf8(format_v1_upload_pack_acks_only(
        &v1_req.caps,
        &[have_oid],
        true,
        &[],
        &[],
    ))
    .unwrap();

    assert!(
        v1_acks.contains(&format!("ACK {have_oid} common\n"))
            && v1_acks.contains(&format!("ACK {have_oid} ready\n"))
            && v1_acks.ends_with("NAK\n")
    );

    // FetchNegotiation states & v1 capability mode precedence.
    for (lines, expected) in [
        (
            &["command=fetch\n", "---", "wait-for-done\n", &want_line, ""][..],
            FetchNegotiation::WaitForDone,
        ),
        (
            &[
                "command=fetch\n",
                "---",
                "done\n",
                "wait-for-done\n",
                &want_line,
                "",
            ][..],
            FetchNegotiation::Done,
        ),
    ] {
        let UploadPackRequest::V2Fetch(parsed) =
            parse_upload_pack_request(&pkt_req(lines), format).unwrap()
        else {
            panic!("expected v2 fetch");
        };

        assert_eq!(parsed.negotiation, expected);
    }

    let prec_line =
        format!("want {want_oid} multi_ack_detailed multi_ack side-band-64k side-band\n");
    let UploadPackRequest::V1(v1_prec) =
        parse_upload_pack_request(&pkt_req(&[&prec_line, ""]), format).unwrap()
    else {
        panic!("expected v1");
    };

    assert_eq!(v1_prec.caps.multi_ack, MultiAckMode::Detailed);
    assert_eq!(v1_prec.caps.side_band, SideBandMode::Large64k);
}

#[test]
fn side_band_standard_caps_v1_upload_and_receive_pack_chunks_at_995_bytes() {
    // 1. v1 upload-pack with `side-band` (Standard, 1000-byte pkt limit = 995B
    //    data).
    let payload: Vec<u8> = (0..2_600usize).map(|i| (i % 251) as u8).collect();
    let v1_caps = V1UploadCaps {
        side_band: SideBandMode::Standard,
        ..V1UploadCaps::default()
    };
    let wire = format_v1_upload_pack_response(&v1_caps, &[], true, &[], &[], &payload);
    let frames: Vec<PktLine<'_>> = parse_pkt_lines(&wire, None).map(|r| r.unwrap().0).collect();

    assert_eq!(frames[0], PktLine::Data(b"NAK\n"));
    assert_eq!(*frames.last().unwrap(), PktLine::Flush);

    let (reassembled, _, _, chunk_count, _) = demux_sideband(&wire[8..], Some(1000));

    assert_eq!(chunk_count, 3);
    assert_eq!(reassembled, payload);

    // 2. receive-pack report with `side-band` (Standard) caps channels 1 & 2.
    let statuses: Vec<RefStatus> = (0..40)
        .map(|i| RefStatus::ok(format!("refs/heads/feature-branch-with-long-name-{i:03}")))
        .collect();
    let progress = vec!["p".repeat(1_500)];
    let recv_caps = ReceivePackCaps {
        report_status: ReportStatusMode::V1,
        side_band: SideBandMode::Standard,
        ..ReceivePackCaps::default()
    };

    let report_wire = format_receive_pack_report(Ok(()), &statuses, &recv_caps, &progress);
    let (band1, band2, band3, band1_pkts, band2_pkts) = demux_sideband(&report_wire, Some(1000));

    assert!(band3.is_empty());
    assert!(band1_pkts >= 2 && band2_pkts == 2);
    assert_eq!(band2, format!("{}\n", "p".repeat(1_500)).as_bytes());

    let inner_frames: Vec<PktLine<'_>> = parse_pkt_lines(&band1, None)
        .map(|r| r.unwrap().0)
        .collect();

    assert_eq!(inner_frames[0], PktLine::Data(b"unpack ok\n"));
    assert_eq!(inner_frames.len(), 42);
    assert_eq!(*inner_frames.last().unwrap(), PktLine::Flush);
}

#[test]
fn receive_pack_request_parsing_push_options_reserved_refs_and_report_status() {
    let format = ObjectFormat::Sha1;
    let null = format.null_oid();
    let new_oid = compute_object_oid(format, ObjectKind::Commit, b"new-commit");
    let old_oid = compute_object_oid(format, ObjectKind::Commit, b"old-commit");

    let pack = empty_pack_bytes(format);
    let mut body = pkt_req(&[
        &format!("shallow {old_oid}\n"),
        &format!(
            "{null} {new_oid} refs/heads/main\0report-status-v2 side-band-64k atomic push-options object-format=sha1 agent=git/2.47\n"
        ),
        &format!("{old_oid} {null} refs/heads/old-branch\n"),
        &format!("{null} {new_oid} refs/tngl/keep/forbidden\n"),
        &format!("{null} {new_oid} HEAD\n"),
        "",
        "ci-skip\n",
        "merge=fast\n",
        "",
    ]);
    body.extend_from_slice(&pack);

    let parsed = parse_receive_pack_request(&body, format).unwrap();

    assert_eq!(parsed.shallow, vec![old_oid]);
    assert_eq!(parsed.caps.report_status, ReportStatusMode::V2);
    assert_eq!(parsed.caps.side_band, SideBandMode::Large64k);
    assert!(parsed.caps.atomic && parsed.caps.push_options);
    assert_eq!(parsed.push_options, vec!["ci-skip", "merge=fast"]);
    assert_eq!(parsed.pack, pack.as_ref());
    assert_eq!(parsed.commands.len(), 4);

    assert!(matches!(
        parsed.commands[0].classification,
        RefClassification::Public(_)
    ));
    assert_eq!(
        parsed.commands[0].to_ref_update().unwrap().transition,
        RefTransition::Create { new: new_oid }
    );
    assert_eq!(
        parsed.commands[1].to_ref_update().unwrap().transition,
        RefTransition::Delete { old: old_oid }
    );
    assert!(matches!(
        parsed.commands[2].classification,
        RefClassification::Reserved(_)
    ));
    assert!(parsed.commands[2].to_ref_update().is_none());
    assert!(matches!(
        parsed.commands[3].classification,
        RefClassification::Invalid(_)
    ));
    assert!(parsed.commands[3].to_ref_update().is_none());

    // Sideband-64k report formatting + newline sanitization.
    let report = format_receive_pack_report(
        Ok(()),
        &[
            RefStatus::ok("refs/heads/main"),
            RefStatus::ng("refs/tngl/keep/forbidden", "reserved\nnamespace"),
        ],
        &parsed.caps,
        &["push accepted".to_string()],
    );

    let (band1, band2, band3, ..) = demux_sideband(&report, None);
    assert!(band3.is_empty());

    let band1_str = String::from_utf8(band1).unwrap();
    assert!(
        band1_str.contains("unpack ok\n")
            && band1_str.contains("ok refs/heads/main\n")
            && band1_str.contains("ng refs/tngl/keep/forbidden reserved namespace\n")
    );
    assert_eq!(band2, b"push accepted\n");

    // Plain non-sideband report-status formatting.
    let plain_caps = ReceivePackCaps {
        report_status: ReportStatusMode::V1,
        ..ReceivePackCaps::default()
    };
    let plain_str = String::from_utf8(format_receive_pack_report(
        Err("checksum mismatch"),
        &[RefStatus::ng("refs/heads/main", "unpack failed")],
        &plain_caps,
        &["dropped".to_string()],
    ))
    .unwrap();

    assert!(
        plain_str.contains("unpack checksum mismatch\n")
            && plain_str.contains("ng refs/heads/main unpack failed\n")
            && !plain_str.contains("dropped")
    );

    // Receive-pack mode precedence and ignored delete-refs / ofs-delta.
    let prec_body = pkt_req(&[
        &format!(
            "{null} {new_oid} refs/heads/main\0report-status-v2 report-status side-band-64k side-band delete-refs ofs-delta\n"
        ),
        "",
    ]);
    let prec_parsed = parse_receive_pack_request(&prec_body, format).unwrap();

    assert_eq!(prec_parsed.caps.report_status, ReportStatusMode::V2);
    assert_eq!(prec_parsed.caps.side_band, SideBandMode::Large64k);
}

#[test]
fn wire_formatters_truncate_oversized_messages_without_panicking() {
    let huge_utf8 = "🦀".repeat(25_000);
    assert_eq!(huge_utf8.len(), 100_000);

    // 1. format_v2_error emits a single valid UTF-8 `ERR ...\n` + flush.
    let v2_err = format_v2_error(&huge_utf8);
    let v2_frames: Vec<PktLine<'_>> = parse_pkt_lines(&v2_err, None)
        .map(|r| r.unwrap().0)
        .collect();

    assert_eq!(v2_frames.len(), 2);

    let PktLine::Data(err_payload) = v2_frames[0] else {
        panic!("expected data pkt-line");
    };

    assert!(err_payload.len() <= MAX_PKT_DATA);
    let err_str = std::str::from_utf8(err_payload).unwrap();
    assert!(err_str.starts_with("ERR 🦀") && err_str.ends_with('\n'));
    assert_eq!(v2_frames[1], PktLine::Flush);

    // 2. format_receive_pack_report with 100 KB inputs (plain & sideband).
    let huge_ref = format!("refs/heads/{}", "é".repeat(50_000));
    let plain_caps = ReceivePackCaps {
        report_status: ReportStatusMode::V1,
        ..ReceivePackCaps::default()
    };
    let plain_report = format_receive_pack_report(
        Err(&huge_utf8),
        &[
            RefStatus::ok(&huge_ref),
            RefStatus::ng(&huge_ref, &huge_utf8),
            RefStatus::ng("refs/heads/main", &huge_utf8),
        ],
        &plain_caps,
        &[],
    );
    let plain_frames: Vec<PktLine<'_>> = parse_pkt_lines(&plain_report, None)
        .map(|r| r.unwrap().0)
        .collect();

    assert_eq!(plain_frames.len(), 5);
    assert_eq!(plain_frames[4], PktLine::Flush);

    for (idx, prefix) in [
        (0, "unpack "),
        (1, "ok "),
        (2, "ng "),
        (3, "ng refs/heads/main "),
    ] {
        let PktLine::Data(payload) = plain_frames[idx] else {
            panic!("expected data pkt-line at {idx}");
        };

        assert!(payload.len() <= MAX_PKT_DATA);
        let text = std::str::from_utf8(payload).unwrap();
        assert!(text.starts_with(prefix) && text.ends_with('\n'));
        if idx == 2 {
            assert!(text.contains(" 🦀"));
        }
    }

    let sb_caps = ReceivePackCaps {
        report_status: ReportStatusMode::V1,
        side_band: SideBandMode::Large64k,
        ..ReceivePackCaps::default()
    };
    let (band1, ..) = demux_sideband(
        &format_receive_pack_report(
            Err(&huge_utf8),
            &[RefStatus::ng(&huge_ref, &huge_utf8)],
            &sb_caps,
            std::slice::from_ref(&huge_utf8),
        ),
        None,
    );

    let inner_frames: Vec<PktLine<'_>> = parse_pkt_lines(&band1, None)
        .map(|r| r.unwrap().0)
        .collect();

    assert_eq!(inner_frames.len(), 3);
    assert_eq!(inner_frames[2], PktLine::Flush);

    // 3. Oversized agent in advertisements yields valid pkt-lines.
    let empty_refs = RefSnapshot {
        default_branch: BranchName::new("main").unwrap(),
        refs: BTreeMap::new(),
    };

    for advert in [
        advertise_upload_pack_v2(ObjectFormat::Sha1, Some(&huge_utf8)),
        advertise_upload_pack_v1(
            ObjectFormat::Sha1,
            &empty_refs,
            &BTreeMap::new(),
            Some(&huge_utf8),
        ),
        advertise_receive_pack(ObjectFormat::Sha1, &empty_refs, Some(&huge_utf8)),
    ] {
        for frame in parse_pkt_lines(&advert, None) {
            if let PktLine::Data(payload) = frame.unwrap().0 {
                assert!(payload.len() <= MAX_PKT_DATA && std::str::from_utf8(payload).is_ok());
            }
        }
    }
}

// 2. Packfile Ingestion (SHA-1 & SHA-256), OFS_DELTA, REF_DELTA, Limits

#[test]
fn packfile_ingest_sha1_and_sha256_with_ofs_and_ref_deltas() {
    block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let base_blob =
                b"Hello Prusik packfile engine! This is the shared base content.\n".to_vec();
            let base_oid = compute_object_oid(format, ObjectKind::Blob, &base_blob);

            // Child 1: OFS_DELTA against base_blob; Child 2: forward REF_DELTA
            // on Child 1.
            let ofs_delta =
                encode_copy_insert_delta(base_blob.len(), 0, 30, b" OFS_DELTA suffix\n");
            let mut expected_ofs = base_blob[..30].to_vec();
            expected_ofs.extend_from_slice(b" OFS_DELTA suffix\n");
            let ofs_oid = compute_object_oid(format, ObjectKind::Blob, &expected_ofs);

            let ref_delta =
                encode_copy_insert_delta(expected_ofs.len(), 0, 20, b" REF_DELTA chained\n");
            let mut expected_ref = expected_ofs[..20].to_vec();
            expected_ref.extend_from_slice(b" REF_DELTA chained\n");
            let ref_oid = compute_object_oid(format, ObjectKind::Blob, &expected_ref);

            let tree_bytes = make_tree(&[
                ("100644", "a.txt", base_oid),
                ("100644", "b.txt", ofs_oid),
                ("100644", "c.txt", ref_oid),
            ]);
            let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree_bytes);
            let commit_bytes = make_commit(tree_oid, &[], 1_700_000_000, "initial commit\n");
            let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit_bytes);
            let tag_bytes = make_tag(commit_oid, ObjectKind::Commit, "v1.0", "release 1.0\n");
            let tag_oid = compute_object_oid(format, ObjectKind::Tag, &tag_bytes);

            let mut pb = TestPackBuilder::new(format);
            pb.add_ref_delta(ofs_oid, &ref_delta);
            let (_, base_off) = pb.add_base(ObjectKind::Blob, &base_blob);
            pb.add_ofs_delta(base_off, &ofs_delta);
            pb.add_base(ObjectKind::Tree, &tree_bytes);
            pb.add_base(ObjectKind::Commit, &commit_bytes);
            pb.add_base(ObjectKind::Tag, &tag_bytes);
            let pack = pb.finish();

            let ingested = ingest_pack(
                pack.clone(),
                "p1",
                format,
                PackLimits::native_default(),
                None,
                &[tag_oid],
            )
            .await
            .unwrap();

            assert_eq!(ingested.object_count, 6);
            assert_eq!(ingested.objects.len(), 6);
            assert_eq!(ingested.commits.len(), 1);
            assert_eq!(ingested.commits[0].oid, commit_oid);

            let locs: HashMap<Oid, PackLocation> =
                ingested.objects.into_iter().map(|l| (l.oid, l)).collect();

            assert_eq!(locs[&base_oid].delta_base, None);
            assert_eq!(locs[&ofs_oid].delta_base, Some(base_oid));
            assert_eq!(locs[&ref_oid].delta_base, Some(ofs_oid));

            let mut bad_pack = pack.to_vec();
            *bad_pack.last_mut().unwrap() ^= 0xff;

            assert!(matches!(
                ingest_pack(
                    Bytes::from(bad_pack),
                    "p1",
                    format,
                    PackLimits::native_default(),
                    None,
                    &[]
                )
                .await,
                Err(GitError::ChecksumMismatch { .. })
            ));

            let tight_depth = PackLimits {
                max_delta_depth: 1,
                ..PackLimits::native_default()
            };

            assert!(matches!(
                ingest_pack(pack, "p1", format, tight_depth, None, &[]).await,
                Err(GitError::LimitExceeded(PackLimitExceeded::DeltaDepth {
                    actual: 2,
                    limit: 1
                }))
            ));
        }
    });
}

#[test]
fn decompression_bomb_and_limit_guards_abort_immediately() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let def = PackLimits::native_default();

        // A) Single-object zlib bomb: 2 MiB of zeros compresses to ~2 KiB.
        let huge_zeros = vec![0u8; 2 * 1024 * 1024];
        let (bomb_pack, _) = write_pack_from_objects(format, &[(ObjectKind::Blob, &huge_zeros)]);

        assert!(bomb_pack.len() < 8 * 1024);
        assert!(matches!(
            ingest_pack(
                bomb_pack,
                "b",
                format,
                PackLimits {
                    max_object_bytes: 64 * 1024,
                    ..def
                },
                None,
                &[]
            )
            .await,
            Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                actual: 2_097_152,
                limit: 65_536
            }))
        ));

        // B) Forged header size bomb: claims 16 bytes, zlib inflates to 2 MiB.
        let mut forged_raw = Vec::new();
        encode_pack_entry_header(ObjectKind::Blob.as_u8(), 16, &mut forged_raw);
        forged_raw.extend_from_slice(&zlib_compress(&huge_zeros));
        let forged_pack = finalize_pack(format, 1, &forged_raw);

        assert!(matches!(
            ingest_pack(
                forged_pack.clone(),
                "b",
                format,
                PackLimits {
                    max_object_bytes: 4096,
                    ..def
                },
                None,
                &[]
            )
            .await,
            Err(GitError::LimitExceeded(
                PackLimitExceeded::ObjectBytes { .. }
            ))
        ));
        assert!(matches!(
            ingest_pack(forged_pack, "b", format, def, None, &[]).await,
            Err(GitError::Pack(msg)) if msg.contains("declared header size")
        ));

        // C) Cumulative total inflated bytes, max_objects, and max_pack_bytes.
        let mut g = TestGraph::new(format);
        for byte in *b"ABC" {
            g.blob(&vec![byte; 40_000]);
        }

        let multi_pack = g.pack();

        assert!(matches!(
            ingest_pack(
                multi_pack.clone(),
                "b",
                format,
                PackLimits {
                    max_object_bytes: 64 * 1024,
                    max_total_inflated_bytes: 100_000,
                    ..def
                },
                None,
                &[]
            )
            .await,
            Err(GitError::LimitExceeded(
                PackLimitExceeded::TotalInflatedBytes { .. }
            ))
        ));
        assert!(matches!(
            ingest_pack(
                multi_pack.clone(),
                "b",
                format,
                PackLimits {
                    max_objects: 2,
                    ..def
                },
                None,
                &[]
            )
            .await,
            Err(GitError::LimitExceeded(PackLimitExceeded::Objects {
                actual: 3,
                limit: 2
            }))
        ));
        assert!(matches!(
            ingest_pack(
                multi_pack,
                "b",
                format,
                PackLimits {
                    max_pack_bytes: 16,
                    ..def
                },
                None,
                &[]
            )
            .await,
            Err(GitError::LimitExceeded(PackLimitExceeded::PackBytes { .. }))
        ));
    });
}

// 3. Thin-Pack Completion (fix_thin), CommitRow Extraction, & Connectivity

#[test]
fn thin_pack_completion_emits_self_contained_pack_and_extracts_commits() {
    block_on(async {
        let limits = PackLimits::native_default();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let tr = TestRepo::new(format);
            let reader = tr.default_reader();

            let b1 = b"initial version of readme with plenty of shared prefix text\n".to_vec();
            let mut g = TestGraph::new(format);
            let b1_oid = g.blob(&b1);
            let t1_oid = g.tree(&[("100644", "README.md", b1_oid)]);
            let c1_oid = g.commit(t1_oid, &[], 1_700_000_000, "first commit\n");

            let ingested1 = tr
                .ingest_and_store("pack-1", g.pack(), limits, Some(&reader), &[c1_oid], false)
                .await;

            assert_eq!(ingested1.object_count, 3);
            assert_eq!(ingested1.commits.len(), 1);
            assert_eq!(ingested1.commits[0].oid, c1_oid);
            assert_eq!(ingested1.commits[0].tree_oid, t1_oid);
            assert_eq!(ingested1.commits[0].summary, "first commit");

            // Thin pack for C2 where B2 is a REF_DELTA referencing external B1.
            let b2_delta = encode_copy_insert_delta(b1.len(), 0, 32, b"updated v2!\n");
            let mut b2 = b1[..32].to_vec();
            b2.extend_from_slice(b"updated v2!\n");
            let b2_oid = compute_object_oid(format, ObjectKind::Blob, &b2);

            let t2 = make_tree(&[("100644", "README.md", b2_oid)]);
            let t2_oid = compute_object_oid(format, ObjectKind::Tree, &t2);
            let c2 = make_commit(
                t2_oid,
                &[c1_oid],
                1_700_000_500,
                "second commit\n\nbody details\n",
            );
            let c2_oid = compute_object_oid(format, ObjectKind::Commit, &c2);

            let mut thin = TestPackBuilder::new(format);
            thin.add_ref_delta(b1_oid, &b2_delta);
            thin.add_base(ObjectKind::Tree, &t2);
            thin.add_base(ObjectKind::Commit, &c2);
            let thin_pack = thin.finish();

            assert!(matches!(
                ingest_pack(thin_pack.clone(), "pack-2", format, limits, None, &[]).await,
                Err(GitError::MissingDeltaBase(oid)) if oid == b1_oid
            ));

            let ingested2 = tr
                .ingest_and_store("pack-2", thin_pack, limits, Some(&reader), &[c2_oid], false)
                .await;

            assert_eq!(ingested2.object_count, 4);
            assert_eq!(ingested2.objects.len(), 4);
            assert_eq!(ingested2.commits.len(), 1);
            assert_eq!(ingested2.commits[0].oid, c2_oid);
            assert_eq!(ingested2.commits[0].parents, vec![c1_oid]);
            assert_eq!(ingested2.commits[0].author_time, 1_700_000_500);
            assert_eq!(ingested2.commits[0].summary, "second commit");

            let standalone = unpack_via_ingest(ingested2.pack_bytes.clone(), format, limits)
                .await
                .unwrap();

            assert_eq!(standalone.len(), 4);
            assert_eq!(standalone[&b2_oid].1.as_ref(), b2.as_slice());
            assert_eq!(standalone[&b1_oid].1.as_ref(), b1.as_slice());

            let (kind, read_b2) = reader.read(&b2_oid, 1024).await.unwrap().unwrap();

            assert_eq!(kind, ObjectKind::Blob);
            assert_eq!(read_b2.as_ref(), b2.as_slice());
        }
    });
}

#[test]
fn connectivity_rejects_dangling_refs_type_confusion_and_allows_gitlinks() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let limits = PackLimits::native_default();
        let tr = TestRepo::new(format);
        let reader = tr.default_reader();

        let missing_parent = compute_object_oid(format, ObjectKind::Commit, b"does-not-exist");
        let missing_blob = compute_object_oid(format, ObjectKind::Blob, b"missing-blob");
        let submod_commit = compute_object_oid(format, ObjectKind::Commit, b"external-submodule");

        // 1. Dangling commit parent -> MissingObject (with reader &
        //    local-only).
        let mut g1 = TestGraph::new(format);
        let empty_tree = g1.tree(&[]);
        let bad_commit = g1.commit(empty_tree, &[missing_parent], 1_700_000_000, "dangling\n");
        let p1 = g1.pack();

        for r in [Some(&reader), None] {
            let err = ingest_pack(p1.clone(), "p-bad-parent", format, limits, r, &[bad_commit])
                .await
                .unwrap_err();

            assert!(matches!(err, GitError::MissingObject(oid) if oid == missing_parent));
        }

        // 2. Tree referencing missing blob -> MissingObject(missing_blob).
        let mut g2 = TestGraph::new(format);
        let broken_tree = g2.tree(&[("100644", "ghost.txt", missing_blob)]);
        let c_broken = g2.commit(broken_tree, &[], 1_700_000_000, "missing blob\n");
        let err2 = ingest_pack(
            g2.pack(),
            "p-missing-blob",
            format,
            limits,
            Some(&reader),
            &[c_broken],
        )
        .await
        .unwrap_err();

        assert!(matches!(err2, GitError::MissingObject(oid) if oid == missing_blob));

        // 3. Same-OID tree/parent type confusion -> ObjectTypeMismatch.
        let mut g3 = TestGraph::new(format);
        let et = g3.tree(&[]);
        let confused = g3.commit(et, &[et], 1_700_000_000, "confused\n");
        let err3 = ingest_pack(
            g3.pack(),
            "p-confused",
            format,
            limits,
            Some(&reader),
            &[confused],
        )
        .await
        .unwrap_err();

        assert!(matches!(
            err3,
            GitError::ObjectTypeMismatch {
                oid,
                expected: ObjectKind::Commit,
                actual: ObjectKind::Tree,
            } if oid == et
        ));

        // 4. Submodule gitlink (160000) passes even when absent.
        let mut g4 = TestGraph::new(format);
        let ok_blob = g4.blob(b"ok");
        let sub_tree = g4.tree(&[
            ("100644", "file.txt", ok_blob),
            ("160000", "vendor-lib", submod_commit),
        ]);
        let c_sub = g4.commit(sub_tree, &[], 1_700_000_000, "with submodule\n");
        ingest_pack(
            g4.pack(),
            "p-submod",
            format,
            limits,
            Some(&reader),
            &[c_sub],
        )
        .await
        .unwrap();

        // 5. Ingress fsck rejects `.gitmodules` symlink.
        let mut g5 = TestGraph::new(format);
        let sym = g5.blob(b".git/hooks");
        let evil_tree = g5.tree(&[("120000", ".gitmodules", sym)]);
        let evil_commit = g5.commit(evil_tree, &[], 1_700_000_001, "evil\n");
        let fsck_err = ingest_pack(
            g5.pack(),
            "p-evil",
            format,
            limits,
            Some(&reader),
            &[evil_commit],
        )
        .await
        .unwrap_err();

        assert!(matches!(fsck_err, GitError::Fsck { .. }));
    });
}

// 4. PackObjectReader: Inline Packs, Coalesced Reads, Trait Batching &
//    Fail-Fast

#[test]
fn reader_inline_hot_packs_coalesced_reads_and_git_object_reader_trait() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let limits = PackLimits::native_default();
        let tr = TestRepo::new(format);
        let reader = tr.default_reader();

        // Inline hot pack: 0 ObjectStore reads.
        let mut g_hot = TestGraph::new(format);
        let inline_oid = g_hot.blob(b"hot inline blob");
        tr.ingest_and_store("inline-1", g_hot.pack(), limits, None, &[], true)
            .await;

        let (k, data) = reader.read(&inline_oid, 1024).await.unwrap().unwrap();

        assert_eq!(
            (k, data.as_ref()),
            (ObjectKind::Blob, &b"hot inline blob"[..])
        );
        assert_eq!(tr.objects.range_read_count(), 0);

        // Remote pack with 4 adjacent blobs -> coalesces into 1 range read.
        let mut g_rem = TestGraph::new(format);
        let blobs: Vec<Vec<u8>> = (0..4)
            .map(|i| format!("remote blob number {i} with content").into_bytes())
            .collect();
        let blob_oids: Vec<Oid> = blobs.iter().map(|b| g_rem.blob(b)).collect();
        tr.ingest_and_store("remote-1", g_rem.pack(), limits, None, &[], false)
            .await;

        tr.objects.reset_counts();
        let fetched = reader.read_batch(&blob_oids).await.unwrap();

        assert_eq!(fetched.len(), 4);
        for (oid, expected) in blob_oids.iter().zip(&blobs) {
            assert_eq!(fetched[oid].1.as_ref(), expected.as_slice());
        }

        assert_eq!(tr.objects.range_read_count(), 1);

        // Trait dispatch (`headers`, `prefer_whole_pack_cache`, `read_batch`).
        let trait_reader: Arc<dyn GitObjectReader> = Arc::new(tr.default_reader());
        tr.meta.reset_counts();
        tr.objects.reset_counts();

        assert_eq!(trait_reader.headers(&blob_oids).await.unwrap().len(), 4);
        assert_eq!(tr.meta.lookup_calls(), 1);
        assert_eq!(tr.objects.range_read_count(), 0);
        assert_eq!(tr.objects.get_count(), 0);

        trait_reader.prefer_whole_pack_cache();

        assert_eq!(
            trait_reader
                .read_batch(&blob_oids, 1024)
                .await
                .unwrap()
                .len(),
            4
        );
        assert_eq!(tr.objects.get_count(), 1);
        assert_eq!(tr.objects.range_read_count(), 0);

        // `max_bytes` cap rejects BEFORE hitting ObjectStore.
        let fresh = tr.default_reader();
        tr.meta.reset_counts();
        tr.objects.reset_counts();

        assert!(matches!(
            fresh.read(&blob_oids[0], 5).await,
            Err(GitError::LimitExceeded(
                PackLimitExceeded::ObjectBytes { .. }
            ))
        ));
        assert_eq!(tr.meta.lookup_calls(), 1);
        assert_eq!(tr.objects.range_read_count(), 0);
        assert_eq!(tr.objects.get_count(), 0);
    });
}

#[test]
fn reader_read_max_bytes_applies_to_target_not_larger_delta_base_and_fails_fast_on_corrupt_meta() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let tr = TestRepo::new(format);

        let large_base = vec![b'B'; 16 * 1024];
        let small_delta =
            encode_copy_insert_delta(large_base.len(), 0, 80, b"01234567890123456789");
        let mut expected_small = large_base[..80].to_vec();
        expected_small.extend_from_slice(b"01234567890123456789");

        assert_eq!(expected_small.len(), 100);

        let small_oid = compute_object_oid(format, ObjectKind::Blob, &expected_small);

        let mut pb = TestPackBuilder::new(format);
        let (_, base_off) = pb.add_base(ObjectKind::Blob, &large_base);
        pb.add_ofs_delta(base_off, &small_delta);
        tr.ingest_and_store(
            "delta-large-base",
            pb.finish(),
            PackLimits::native_default(),
            None,
            &[],
            false,
        )
        .await;

        let reader = tr.default_reader();
        tr.meta.reset_counts();
        let (kind, bytes) = reader.read(&small_oid, 256).await.unwrap().unwrap();

        assert_eq!(
            (kind, bytes.as_ref()),
            (ObjectKind::Blob, expected_small.as_slice())
        );
        assert_eq!(tr.meta.lookup_calls(), 1);
        assert_eq!(tr.meta.lookup_with_bases_calls(), 1);

        assert!(matches!(
            reader.read(&small_oid, 50).await,
            Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                actual: 100,
                limit: 50
            }))
        ));

        tr.meta.with_repo_session(&tr.repo, |s| {
            s.exec(
                "UPDATE git_objects SET delta_base = NULL WHERE oid = ?",
                &[SqlParam::Blob(small_oid.as_bytes())],
            )
            .unwrap();
        });

        assert!(matches!(
            tr.default_reader().read(&small_oid, 256).await,
            Err(GitError::CorruptObject { oid: Some(oid), .. }) if oid == small_oid
        ));
    });
}

// 5. build_pack: Filters, Haves, Deepen, Tag Peeling, Prefetch & Delta Fast
//    Path

#[test]
fn build_pack_filters_haves_deepen_and_tag_peeling() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let limits = PackLimits::native_default();
        let tr = TestRepo::new(format);
        let reader = tr.default_reader();

        let mut g = TestGraph::new(format);
        let small_oid = g.blob(b"0123456789");
        let deep_oid = g.blob(&[b'd'; 64]);
        let big_oid = g.blob(&[b'X'; 200]);
        let deep2_oid = g.blob(b"deep-v2-data");
        let side_oid = g.blob(b"side-br!");

        let s1_oid = g.tree(&[("100644", "deep.txt", deep_oid)]);
        let t1_oid = g.tree(&[("100644", "small.txt", small_oid), ("40000", "sub", s1_oid)]);
        let c1_oid = g.commit(t1_oid, &[], 1_700_000_100, "c1\n");

        let t2_oid = g.tree(&[
            ("100644", "big.bin", big_oid),
            ("100644", "small.txt", small_oid),
            ("40000", "sub", s1_oid),
        ]);
        let c2_oid = g.commit(t2_oid, &[c1_oid], 1_700_000_200, "c2\n");

        let s2_oid = g.tree(&[("100644", "deep2.txt", deep2_oid)]);
        let t3_oid = g.tree(&[
            ("100644", "big.bin", big_oid),
            ("100644", "small.txt", small_oid),
            ("40000", "sub", s2_oid),
        ]);
        let c3_oid = g.commit(t3_oid, &[c2_oid], 1_700_000_300, "c3\n");

        let t4_oid = g.tree(&[("100644", "side.txt", side_oid)]);
        let c4_oid = g.commit(t4_oid, &[c1_oid], 1_700_000_250, "c4\n");

        tr.ingest_and_store("seed", g.pack(), limits, None, &[c3_oid, c4_oid], false)
            .await;
        tr.set_ref("refs/heads/main", c3_oid);
        tr.set_ref("refs/heads/side", c4_oid);

        let want_c3 = |filter: FetchFilter| PackBuildRequest {
            wants: vec![c3_oid],
            filter,
            ..PackBuildRequest::default()
        };

        // 1. Full build_pack for C3 (12 objects; excludes side branch C4).
        let (_, full_map) = tr
            .build_and_unpack(&reader, &want_c3(FetchFilter::None))
            .await;

        assert_eq!(full_map.len(), 12);
        assert!(
            full_map.contains_key(&c3_oid)
                && full_map.contains_key(&deep_oid)
                && full_map.contains_key(&big_oid)
                && !full_map.contains_key(&c4_oid)
                && !full_map.contains_key(&side_oid)
        );

        // 2. `--filter=tree:0`: commits only.
        let (_, tree0_objs) = tr
            .build_and_unpack(&reader, &want_c3(FetchFilter::TreeDepth(0)))
            .await;

        assert_eq!(tree0_objs.len(), 3);
        assert!(tree0_objs.values().all(|(k, _)| *k == ObjectKind::Commit));

        // 3. `--filter=blob:none`: 3 commits + 5 trees, 0 blobs.
        let (_, bn_objs) = tr
            .build_and_unpack(&reader, &want_c3(FetchFilter::BlobNone))
            .await;

        assert_eq!(bn_objs.len(), 8);
        assert!(bn_objs.values().all(|(k, _)| *k != ObjectKind::Blob));

        // 4. `--filter=blob:limit=50`: keeps small (10B) & deep2 (12B), drops
        //    64B/200B.
        let (_, bl_map) = tr
            .build_and_unpack(&reader, &want_c3(FetchFilter::BlobLimit(50)))
            .await;

        assert!(
            bl_map.contains_key(&small_oid)
                && bl_map.contains_key(&deep2_oid)
                && !bl_map.contains_key(&deep_oid)
                && !bl_map.contains_key(&big_oid)
        );

        // 5. `--filter=tree:1` and `tree:2` skip reading leaf-depth trees.
        tr.meta.reset_counts();
        let (_, t1_map) = tr
            .build_and_unpack(&tr.default_reader(), &want_c3(FetchFilter::TreeDepth(1)))
            .await;

        assert_eq!(tr.meta.lookup_with_bases_calls(), 0);
        assert_eq!(t1_map.len(), 6);
        assert!(
            t1_map.contains_key(&t3_oid)
                && !t1_map.contains_key(&s1_oid)
                && !t1_map.contains_key(&small_oid)
        );

        tr.meta.reset_counts();
        let (_, t2_map) = tr
            .build_and_unpack(&tr.default_reader(), &want_c3(FetchFilter::TreeDepth(2)))
            .await;

        assert_eq!(tr.meta.lookup_with_bases_calls(), 1);
        assert!(
            t2_map.contains_key(&s2_oid)
                && t2_map.contains_key(&small_oid)
                && t2_map.contains_key(&big_oid)
                && !t2_map.contains_key(&deep_oid)
                && !t2_map.contains_key(&deep2_oid)
        );

        // 6. Incremental negotiation with commit + non-commit `haves` (1
        //    prefetch).
        tr.meta.reset_counts();
        let (_, inc_map) = tr
            .build_and_unpack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c3_oid],
                    haves: vec![c1_oid, big_oid],
                    ..PackBuildRequest::default()
                },
            )
            .await;

        assert_eq!(tr.meta.prefetch_calls(), 1);
        assert!(
            inc_map.contains_key(&c3_oid)
                && inc_map.contains_key(&c2_oid)
                && inc_map.contains_key(&deep2_oid)
                && !inc_map.contains_key(&c1_oid)
                && !inc_map.contains_key(&big_oid)
                && !inc_map.contains_key(&small_oid)
        );

        // 7. Shallow clone (`deepen = 1`) + unshallow (`deepen = 2`).
        let (sh1, sh1_map) = tr
            .build_and_unpack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c3_oid],
                    deepen: DeepenSpec {
                        depth: Some(1),
                        ..DeepenSpec::default()
                    },
                    ..PackBuildRequest::default()
                },
            )
            .await;

        assert_eq!(sh1.shallow, vec![c3_oid]);
        assert!(sh1.unshallow.is_empty());
        let sh1_commits: Vec<Oid> = sh1_map
            .into_iter()
            .filter_map(|(oid, (k, _))| (k == ObjectKind::Commit).then_some(oid))
            .collect();

        assert_eq!(sh1_commits, vec![c3_oid]);

        let sh2 = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c3_oid],
                shallow: vec![c3_oid],
                deepen: DeepenSpec {
                    depth: Some(2),
                    ..DeepenSpec::default()
                },
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(sh2.shallow, vec![c2_oid]);
        assert_eq!(sh2.unshallow, vec![c3_oid]);

        // 8. Annotated tag in `wants` includes both tag object and peeled
        //    commits.
        let mut tg = TestGraph::new(format);
        let tag_oid = tg.tag(c3_oid, ObjectKind::Commit, "v3", "release 3\n");
        tr.ingest_and_store(
            "tag-pack",
            tg.pack(),
            limits,
            Some(&reader),
            &[tag_oid],
            true,
        )
        .await;
        let (_, tag_map) = tr
            .build_and_unpack(
                &reader,
                &PackBuildRequest {
                    wants: vec![tag_oid],
                    filter: FetchFilter::TreeDepth(0),
                    ..PackBuildRequest::default()
                },
            )
            .await;

        assert_eq!(tag_map.len(), 4);
        assert_eq!(
            tag_map.get(&tag_oid).map(|(k, _)| *k),
            Some(ObjectKind::Tag)
        );
        assert!(tag_map.contains_key(&c3_oid));
    });
}

#[test]
fn shallow_deepening_with_have_deepen_relative_and_deepen_not() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let limits = PackLimits::native_default();
        let tr = TestRepo::new(format);
        let reader = tr.default_reader();

        let mut g = TestGraph::new(format);
        let mut commits = Vec::new();
        let mut prev: Option<Oid> = None;

        for i in 1..=4 {
            let blob = g.blob(format!("blob-{i}").as_bytes());
            let tree = g.tree(&[("100644", "f.txt", blob)]);
            let parents: Vec<Oid> = prev.into_iter().collect();
            let cid = g.commit(tree, &parents, 1_700_000_000 + i * 100, &format!("c{i}\n"));
            commits.push(cid);
            prev = Some(cid);
        }

        let [c1, c2, c3, c4] = [commits[0], commits[1], commits[2], commits[3]];
        let ann_tag_oid = g.tag(c2, ObjectKind::Commit, "v-base", "tag on c2\n");
        let chained_tag_oid = g.tag(ann_tag_oid, ObjectKind::Tag, "v-base-outer", "outer tag\n");

        tr.ingest_and_store(
            "shallow-seed",
            g.pack(),
            limits,
            None,
            &[c4, chained_tag_oid],
            true,
        )
        .await;

        for (name, oid) in [
            ("refs/heads/main", c4),
            ("refs/heads/base", c2),
            ("refs/tags/v-base", ann_tag_oid),
            ("refs/tags/v-base-outer", chained_tag_oid),
        ] {
            tr.set_ref(name, oid);
        }

        let commit_oids = |map: &HashMap<Oid, (ObjectKind, Bytes)>| -> Vec<Oid> {
            map.iter()
                .filter_map(|(&oid, (k, _))| (*k == ObjectKind::Commit).then_some(oid))
                .collect()
        };

        // 1. Deepen existing shallow commit with both `shallow C4` and `have
        //    C4`.
        let (deepened, deep_map) = tr
            .build_and_unpack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c4],
                    haves: vec![c4],
                    shallow: vec![c4],
                    deepen: DeepenSpec {
                        depth: Some(2),
                        ..DeepenSpec::default()
                    },
                    ..PackBuildRequest::default()
                },
            )
            .await;

        assert_eq!((deepened.unshallow, deepened.shallow), (vec![c4], vec![c3]));
        assert_eq!(commit_oids(&deep_map), vec![c3]);

        // 2. `deepen-relative` + `deepen 1` from `shallow C3`.
        let (rel, rel_map) = tr
            .build_and_unpack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c4],
                    haves: vec![c4, c3],
                    shallow: vec![c3],
                    deepen: DeepenSpec {
                        depth: Some(1),
                        relative: true,
                        ..DeepenSpec::default()
                    },
                    ..PackBuildRequest::default()
                },
            )
            .await;

        assert_eq!((rel.unshallow, rel.shallow), (vec![c3], vec![c2]));
        assert_eq!(commit_oids(&rel_map), vec![c2]);

        // 3. `deepen-not` for branch, short tag, full chained tag, and raw tag
        //    OID.
        for spec in [
            "base".to_string(),
            "v-base".to_string(),
            "refs/tags/v-base-outer".to_string(),
            ann_tag_oid.to_hex(),
        ] {
            let (not_c2, not_map) = tr
                .build_and_unpack(
                    &reader,
                    &PackBuildRequest {
                        wants: vec![c4],
                        deepen: DeepenSpec {
                            not: vec![spec.clone()],
                            ..DeepenSpec::default()
                        },
                        ..PackBuildRequest::default()
                    },
                )
                .await;

            assert_eq!(not_c2.shallow, vec![c3], "deepen-not {spec}");
            let got = commit_oids(&not_map);
            assert_eq!(got.len(), 2, "deepen-not {spec}");
            assert!(
                got.contains(&c4) && got.contains(&c3) && !got.contains(&c2) && !got.contains(&c1)
            );
        }
    });
}

#[test]
fn walk_commits_standard_stops_uninteresting_have_at_client_shallow_boundary() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let tr = TestRepo::new(format);
        let reader = tr.default_reader();

        // P -> S (client shallow) and P -> C (wanted): P must NOT be painted
        // Uninteresting.
        let mut g = TestGraph::new(format);
        let p_blob = g.blob(b"ancestor-only payload\n");
        let p_tree = g.tree(&[("100644", "base.txt", p_blob)]);
        let p_oid = g.commit(p_tree, &[], 1_700_000_100, "ancestor P\n");

        let s_blob = g.blob(b"shallow branch payload\n");
        let s_tree = g.tree(&[("100644", "shallow.txt", s_blob)]);
        let s_oid = g.commit(s_tree, &[p_oid], 1_700_000_200, "shallow S\n");

        let c_blob = g.blob(b"feature branch payload\n");
        let c_tree = g.tree(&[
            ("100644", "base.txt", p_blob),
            ("100644", "feat.txt", c_blob),
        ]);
        let c_oid = g.commit(c_tree, &[p_oid], 1_700_000_250, "feature C\n");

        tr.ingest_and_store(
            "fork",
            g.pack(),
            PackLimits::native_default(),
            None,
            &[s_oid, c_oid],
            true,
        )
        .await;

        let (_, unpacked) = tr
            .build_and_unpack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c_oid],
                    haves: vec![s_oid],
                    shallow: vec![s_oid],
                    ..PackBuildRequest::default()
                },
            )
            .await;
        for present in [c_oid, c_tree, c_blob, p_oid, p_tree, p_blob] {
            assert!(unpacked.contains_key(&present));
        }

        assert!(!unpacked.contains_key(&s_oid) && !unpacked.contains_key(&s_blob));
    });
}

#[test]
fn build_pack_prefetches_commit_graph_caches_remote_pack_and_tracks_unindexed() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let tr = TestRepo::new(format);
        let reader = tr.default_reader();

        let mut g = TestGraph::new(format);
        let mut prev: Option<Oid> = None;

        for i in 0..10u32 {
            let leaf = g.blob(format!("leaf payload version {i}\n").as_bytes());
            let t_deep = g.tree(&[("100644", "file.txt", leaf)]);
            let t_mid = g.tree(&[("40000", "deep", t_deep)]);
            let t_root = g.tree(&[("40000", "mid", t_mid)]);
            let parents: Vec<Oid> = prev.into_iter().collect();
            prev = Some(g.commit(
                t_root,
                &parents,
                1_700_000_100 + i64::from(i) * 10,
                &format!("commit {i}\n"),
            ));
        }

        let tip_oid = prev.unwrap();
        tr.ingest_and_store(
            "remote-chain",
            g.pack(),
            PackLimits::native_default(),
            Some(&reader),
            &[],
            false,
        )
        .await;

        tr.meta.reset_counts();
        tr.objects.reset_counts();
        let built = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![tip_oid],
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(built.object_count, 50);
        assert_eq!(tr.meta.prefetch_calls(), 1);
        assert_eq!(tr.objects.get_count(), 1);
        assert_eq!(tr.objects.range_read_count(), 0);

        // Removing tip from commit-graph index must still only prefetch once.
        tr.meta.with_repo_session(&tr.repo, |s| {
            s.exec(
                "DELETE FROM git_commits WHERE oid = ?",
                &[SqlParam::Blob(tip_oid.as_bytes())],
            )
            .unwrap();
        });
        tr.meta.reset_counts();
        let unindexed = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![tip_oid],
                deepen: DeepenSpec {
                    depth: Some(1),
                    ..DeepenSpec::default()
                },
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(unindexed.shallow, vec![tip_oid]);
        assert_eq!(tr.meta.prefetch_calls(), 1);
    });
}

#[test]
fn delta_single_rpc_and_ref_delta_fast_path_sha1_and_sha256() {
    block_on(async {
        let limits = PackLimits::native_default();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let tr = TestRepo::new(format);

            // 3-hop delta chain: base <- OFS d1 <- OFS d2 <- REF d3.
            let base_data = b"The quick brown fox jumps over the lazy dog.\n".repeat(16);
            let base_oid = compute_object_oid(format, ObjectKind::Blob, &base_data);
            let (d1_data, d1_oid, d1_delta) = append_delta(&base_data, b"delta hop 1\n", format);
            let (d2_data, d2_oid, d2_delta) = append_delta(&d1_data, b"delta hop 2\n", format);
            let (d3_data, d3_oid, d3_delta) = append_delta(&d2_data, b"delta hop 3\n", format);

            let tree_base = make_tree(&[("100644", "base.txt", base_oid)]);
            let tree_base_oid = compute_object_oid(format, ObjectKind::Tree, &tree_base);
            let c1 = make_commit(tree_base_oid, &[], 1_700_000_100, "c1 base\n");
            let c1_oid = compute_object_oid(format, ObjectKind::Commit, &c1);

            let tree_tip = make_tree(&[
                ("100644", "base.txt", base_oid),
                ("100644", "d1.txt", d1_oid),
                ("100644", "d2.txt", d2_oid),
                ("100644", "d3.txt", d3_oid),
            ]);
            let tree_tip_oid = compute_object_oid(format, ObjectKind::Tree, &tree_tip);
            let c2 = make_commit(tree_tip_oid, &[c1_oid], 1_700_000_200, "c2 deltas\n");
            let c2_oid = compute_object_oid(format, ObjectKind::Commit, &c2);

            let mut pb = TestPackBuilder::new(format);
            let (_, base_off) = pb.add_base(ObjectKind::Blob, &base_data);
            let d1_off = pb.add_ofs_delta(base_off, &d1_delta);
            pb.add_ofs_delta(d1_off, &d2_delta);
            pb.add_ref_delta(d2_oid, &d3_delta);
            pb.add_base(ObjectKind::Tree, &tree_base);
            pb.add_base(ObjectKind::Commit, &c1);
            pb.add_base(ObjectKind::Tree, &tree_tip);
            pb.add_base(ObjectKind::Commit, &c2);
            tr.ingest_and_store("delta-remote", pb.finish(), limits, None, &[], false)
                .await;

            // 1. Single-object read resolves uncached 3-hop delta in 1 meta RPC
            //    + 1 range read.
            tr.meta.reset_counts();
            tr.objects.reset_counts();
            let (kind, got_d3) = tr
                .default_reader()
                .read(&d3_oid, limits.max_object_bytes)
                .await
                .unwrap()
                .unwrap();

            assert_eq!(
                (kind, got_d3.as_ref()),
                (ObjectKind::Blob, d3_data.as_slice())
            );
            assert_eq!(tr.meta.lookup_calls(), 1);
            assert_eq!(tr.meta.lookup_with_bases_calls(), 1);
            assert_eq!(tr.objects.range_read_count(), 1);
            assert_eq!(tr.objects.get_count(), 0);

            // 2. Full-clone build_pack preserves all 3 deltas as REF_DELTA.
            tr.meta.reset_counts();
            tr.objects.reset_counts();
            let (full, by_oid) = tr
                .build_and_unpack(
                    &tr.default_reader(),
                    &PackBuildRequest {
                        wants: vec![c2_oid],
                        ..PackBuildRequest::default()
                    },
                )
                .await;

            assert_eq!(full.object_count, 8);
            assert_eq!(tr.objects.get_count(), 1);
            assert_eq!(tr.objects.range_read_count(), 0);
            assert_eq!(tr.meta.prefetch_calls(), 1);
            assert_eq!(tr.meta.lookup_with_bases_calls(), 1);
            assert_pack_kinds(&full.pack_bytes, format, full.object_count, (5, 3, 0));
            for (oid, expected) in [
                (base_oid, base_data.as_slice()),
                (d1_oid, d1_data.as_slice()),
                (d2_oid, d2_data.as_slice()),
                (d3_oid, d3_data.as_slice()),
            ] {
                assert_eq!(by_oid[&oid].1.as_ref(), expected);
            }

            // 3. Incremental fetch excluding `base_blob`: d1 -> Base, d2/d3 ->
            //    REF_DELTA.
            let (inc, inc_by_oid) = tr
                .build_and_unpack(
                    &tr.default_reader(),
                    &PackBuildRequest {
                        wants: vec![c2_oid],
                        haves: vec![c1_oid],
                        ..PackBuildRequest::default()
                    },
                )
                .await;

            assert_eq!(inc.object_count, 5);
            assert_pack_kinds(&inc.pack_bytes, format, inc.object_count, (3, 2, 0));
            for (oid, expected) in [
                (d1_oid, d1_data.as_slice()),
                (d2_oid, d2_data.as_slice()),
                (d3_oid, d3_data.as_slice()),
            ] {
                assert_eq!(inc_by_oid[&oid].1.as_ref(), expected);
            }
        }
    });
}

#[test]
fn build_pack_breaks_cross_pack_ref_delta_chains_exceeding_max_delta_depth() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let base = b"cross-pack delta base payload with enough shared prefix bytes\n".repeat(4);
        let fx = seed_cross_pack_delta_chain(format, base, "hop", false, false).await;

        let built = build_pack(
            &fx.tr.reader(fx.limits),
            &PackBuildRequest {
                wants: vec![fx.commit_oid],
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(built.object_count, 7);
        // b1->b0 (1), b2->b1 (2), b3 broken->Base (0), b4->b3 (1): 4 Bases, 3
        // REF_DELTAs.
        assert_pack_kinds(&built.pack_bytes, format, built.object_count, (4, 3, 0));

        let by_oid = unpack_via_ingest(built.pack_bytes, format, fx.limits)
            .await
            .unwrap();

        assert_eq!(by_oid.len(), 7);
        for (oid, expected) in fx.chain_oids.iter().zip(&fx.chain_data) {
            assert_eq!(by_oid[oid].1.as_ref(), expected.as_slice());
        }
    });
}

// 6. LSM Packfile Compaction & Reachability GC

#[test]
fn compaction_policy_defaults_and_should_compact_rules() {
    let policy = CompactionPolicy::default();

    assert_eq!(policy.min_l0_packs, 16);
    assert_eq!(policy.max_l0_bytes, 32 * 1024 * 1024);
    assert_eq!(policy.retire_grace_secs, 900);

    let make_pack = |id: &str, level: u8, byte_size: u64, state: PackState| PackMeta {
        pack_id: id.to_string(),
        level,
        byte_size,
        object_count: 1,
        inline_bytes: None,
        state,
        created_at_secs: UnixSeconds::new(1_700_000_000),
        clean: false,
    };

    assert!(!should_compact(&[], &policy));

    let mut packs: Vec<PackMeta> = (0..15)
        .map(|i| make_pack(&format!("l0-{i}"), 0, 1024, PackState::Active))
        .chain((0..20).map(|i| {
            make_pack(
                &format!("ret-{i}"),
                0,
                64 * 1024 * 1024,
                PackState::Retiring {
                    retiring_at_secs: UnixSeconds::new(1_700_000_900),
                },
            )
        }))
        .chain(
            (0..5).map(|i| make_pack(&format!("l1-{i}"), 1, 64 * 1024 * 1024, PackState::Active)),
        )
        .collect();

    assert!(!should_compact(&packs, &policy));

    packs.push(make_pack("l0-15", 0, 1024, PackState::Active));

    assert!(should_compact(&packs, &policy));
    assert!(should_compact(
        &[make_pack("big-l0", 0, 32 * 1024 * 1024, PackState::Active)],
        &policy
    ));
}

#[test]
fn compaction_merges_l0_packs_prunes_orphans_preserves_keep_refs_and_batches_commits() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let tr = TestRepo::new(format);
        let limits = PackLimits::native_default();

        // Pack 1 (inline hot L0): base commit/tree/blobs + unreachable orphans.
        let blob1 = b"hello compacted prusik world -- base blob for thin delta!\n".repeat(4);
        let blob1_oid = compute_object_oid(format, ObjectKind::Blob, &blob1);
        let verbatim_blob = b"zero-recompression verbatim blob payload!\n".repeat(4);
        let verbatim_blob_oid = compute_object_oid(format, ObjectKind::Blob, &verbatim_blob);
        let tree1 = make_tree(&[
            ("100644", "README.md", blob1_oid),
            ("100644", "VERBATIM.txt", verbatim_blob_oid),
        ]);
        let tree1_oid = compute_object_oid(format, ObjectKind::Tree, &tree1);
        let commit1 = make_commit(tree1_oid, &[], 1_700_000_000, "initial commit\n");
        let commit1_oid = compute_object_oid(format, ObjectKind::Commit, &commit1);

        let orphan_blob = b"unreachable orphaned blob payload".to_vec();
        let orphan_blob_oid = compute_object_oid(format, ObjectKind::Blob, &orphan_blob);
        let orphan_tree = make_tree(&[("100644", "dead.txt", orphan_blob_oid)]);
        let orphan_tree_oid = compute_object_oid(format, ObjectKind::Tree, &orphan_tree);
        let orphan_commit = make_commit(orphan_tree_oid, &[], 1_700_000_010, "orphaned commit\n");
        let orphan_commit_oid = compute_object_oid(format, ObjectKind::Commit, &orphan_commit);

        let mut p1 = TestPackBuilder::new(format);
        p1.add_base(ObjectKind::Blob, &blob1);
        let (_, _, verbatim_raw_entry) = p1.add_uncompressed_base(ObjectKind::Blob, &verbatim_blob);
        p1.add_base(ObjectKind::Tree, &tree1);
        p1.add_base(ObjectKind::Commit, &commit1);
        p1.add_base(ObjectKind::Blob, &orphan_blob);
        p1.add_base(ObjectKind::Tree, &orphan_tree);
        p1.add_base(ObjectKind::Commit, &orphan_commit);
        tr.ingest_and_store("pack-l0-1", p1.finish(), limits, None, &[], true)
            .await;

        // Pack 2 (remote L0): OFS_DELTA on unreachable base, subtree, gitlink,
        // chained tags.
        let orphan_delta_base = b"base prefix that will be pruned after compaction!".to_vec();
        let (blob2, blob2_oid, ofs_delta) =
            append_delta(&orphan_delta_base, b" + reachable delta suffix", format);
        let sub_blob = b"nested file under src/\n".to_vec();
        let sub_blob_oid = compute_object_oid(format, ObjectKind::Blob, &sub_blob);
        let sub_tree = make_tree(&[("100644", "lib.rs", sub_blob_oid)]);
        let sub_tree_oid = compute_object_oid(format, ObjectKind::Tree, &sub_tree);
        let gitlink_oid = compute_object_oid(format, ObjectKind::Commit, b"external-submodule");
        let tree2 = make_tree(&[
            ("100644", "delta.txt", blob2_oid),
            ("40000", "src", sub_tree_oid),
            ("160000", "vendor", gitlink_oid),
        ]);
        let tree2_oid = compute_object_oid(format, ObjectKind::Tree, &tree2);
        let commit2 = make_commit(tree2_oid, &[commit1_oid], 1_700_000_050, "second commit\n");
        let commit2_oid = compute_object_oid(format, ObjectKind::Commit, &commit2);
        let tag_inner = make_tag(commit1_oid, ObjectKind::Commit, "v1-inner", "inner tag\n");
        let tag_inner_oid = compute_object_oid(format, ObjectKind::Tag, &tag_inner);
        let tag_outer = make_tag(
            tag_inner_oid,
            ObjectKind::Tag,
            "v1-outer",
            "chained outer tag\n",
        );
        let tag_outer_oid = compute_object_oid(format, ObjectKind::Tag, &tag_outer);

        let mut p2 = TestPackBuilder::new(format);
        let (orphan_delta_base_oid, base_off) = p2.add_base(ObjectKind::Blob, &orphan_delta_base);
        p2.add_ofs_delta(base_off, &ofs_delta);
        p2.add_base(ObjectKind::Blob, &sub_blob);
        p2.add_base(ObjectKind::Tree, &sub_tree);
        p2.add_base(ObjectKind::Tree, &tree2);
        p2.add_base(ObjectKind::Commit, &commit2);
        p2.add_base(ObjectKind::Tag, &tag_inner);
        p2.add_base(ObjectKind::Tag, &tag_outer);

        let reader = tr.default_reader();
        tr.ingest_and_store(
            "pack-l0-2",
            p2.finish(),
            limits,
            Some(&reader),
            &[commit2_oid, tag_outer_oid],
            false,
        )
        .await;

        // Pack 3 (remote thin L0): commit reachable ONLY from `refs/tngl/keep/`
        // + extra_roots.
        let (keep_blob, keep_blob_oid, ref_delta) =
            append_delta(&blob1, b"patch line added in PR #42\n", format);
        let keep_tree = make_tree(&[("100644", "README.md", keep_blob_oid)]);
        let keep_tree_oid = compute_object_oid(format, ObjectKind::Tree, &keep_tree);
        let keep_commit = make_commit(
            keep_tree_oid,
            &[commit1_oid],
            1_700_000_090,
            "open PR patch kept by refs/tngl/keep\n",
        );
        let keep_commit_oid = compute_object_oid(format, ObjectKind::Commit, &keep_commit);
        let extra_blob = b"pinned via caller extra_roots (active lease)".to_vec();
        let extra_blob_oid = compute_object_oid(format, ObjectKind::Blob, &extra_blob);

        let mut p3 = TestPackBuilder::new(format);
        p3.add_ref_delta(blob1_oid, &ref_delta);
        p3.add_base(ObjectKind::Tree, &keep_tree);
        p3.add_base(ObjectKind::Commit, &keep_commit);
        p3.add_base(ObjectKind::Blob, &extra_blob);
        let ingested3 = tr
            .ingest_and_store(
                "pack-l0-3",
                p3.finish(),
                limits,
                Some(&reader),
                &[keep_commit_oid],
                false,
            )
            .await;

        assert_eq!(ingested3.object_count, 5);

        // Already-retiring pack must not be re-added to `retire_pack_ids`.
        tr.meta.add_pack(
            &tr.repo,
            &PackMeta {
                pack_id: "pack-already-retiring".into(),
                level: 0,
                byte_size: 32,
                object_count: 1,
                inline_bytes: None,
                state: PackState::Retiring {
                    retiring_at_secs: UnixSeconds::new(1_700_000_500),
                },
                created_at_secs: UnixSeconds::new(1_699_999_000),
                clean: false,
            },
            &[],
            &[],
        );

        tr.set_ref("refs/heads/main", commit2_oid);
        tr.set_ref("refs/tags/v1-chain", tag_outer_oid);
        tr.set_ref("refs/tngl/keep/pr-42", keep_commit_oid);

        tr.meta.reset_counts();
        tr.objects.reset_counts();
        let compacted = compact_packs(&tr.default_reader(), "pack-l1-compacted", &[extra_blob_oid])
            .await
            .unwrap();

        assert_eq!(tr.meta.prefetch_calls(), 1);
        assert_eq!(tr.objects.get_count(), 2);
        assert_eq!(tr.objects.range_read_count(), 0);
        assert_eq!(compacted.pack_id, "pack-l1-compacted");
        assert!(!compacted.clean);
        assert_eq!(compacted.byte_size, compacted.pack_bytes.len() as u64);
        assert_eq!(
            compacted.retire_pack_ids,
            vec!["pack-l0-1", "pack-l0-2", "pack-l0-3"]
        );

        let expected: Vec<(Oid, ObjectKind, &[u8])> = vec![
            (commit1_oid, ObjectKind::Commit, commit1.as_slice()),
            (commit2_oid, ObjectKind::Commit, commit2.as_slice()),
            (keep_commit_oid, ObjectKind::Commit, keep_commit.as_slice()),
            (tag_outer_oid, ObjectKind::Tag, tag_outer.as_slice()),
            (tag_inner_oid, ObjectKind::Tag, tag_inner.as_slice()),
            (tree1_oid, ObjectKind::Tree, tree1.as_slice()),
            (tree2_oid, ObjectKind::Tree, tree2.as_slice()),
            (sub_tree_oid, ObjectKind::Tree, sub_tree.as_slice()),
            (keep_tree_oid, ObjectKind::Tree, keep_tree.as_slice()),
            (blob1_oid, ObjectKind::Blob, blob1.as_slice()),
            (
                verbatim_blob_oid,
                ObjectKind::Blob,
                verbatim_blob.as_slice(),
            ),
            (blob2_oid, ObjectKind::Blob, blob2.as_slice()),
            (sub_blob_oid, ObjectKind::Blob, sub_blob.as_slice()),
            (keep_blob_oid, ObjectKind::Blob, keep_blob.as_slice()),
            (extra_blob_oid, ObjectKind::Blob, extra_blob.as_slice()),
        ];

        assert_eq!(compacted.object_count, expected.len() as u64);
        assert_eq!(compacted.objects.len(), expected.len());
        assert_eq!(compacted.pruned_objects, 5);
        assert!(
            compacted
                .objects
                .iter()
                .all(|l| l.pack_id == "pack-l1-compacted")
        );

        let locs: HashMap<Oid, &PackLocation> =
            compacted.objects.iter().map(|l| (l.oid, l)).collect();

        assert_eq!(locs[&keep_blob_oid].delta_base, Some(blob1_oid));
        assert!(locs[&keep_blob_oid].pack_offset > locs[&blob1_oid].pack_offset);
        assert!(
            compacted
                .objects
                .iter()
                .all(|l| { l.delta_base == (l.oid == keep_blob_oid).then_some(blob1_oid) })
        );

        // Zero-recompression verbatim copy of `verbatim_blob`.
        let vloc = locs[&verbatim_blob_oid];
        let start = vloc.pack_offset as usize;

        assert_eq!(
            &compacted.pack_bytes[start..start + vloc.compressed_len as usize],
            verbatim_raw_entry.as_slice()
        );

        verify_compacted_readback(
            format,
            limits,
            &compacted,
            &expected,
            &[
                orphan_blob_oid,
                orphan_tree_oid,
                orphan_commit_oid,
                orphan_delta_base_oid,
            ],
        )
        .await;
    });
}

#[test]
fn compaction_handles_zero_refs_and_rejects_pack_id_collision_sha256() {
    block_on(async {
        let format = ObjectFormat::Sha256;
        let tr = TestRepo::new(format);
        let limits = PackLimits::native_default();

        let mut g = TestGraph::new(format);
        g.blob(b"all refs deleted");
        tr.ingest_and_store("l0-only", g.pack(), limits, None, &[], true)
            .await;

        let reader = tr.default_reader();
        for bad_id in ["l0-only", ""] {
            assert!(matches!(
                compact_packs(&reader, bad_id, &[]).await,
                Err(GitError::Pack(_))
            ));
        }

        let compacted = compact_packs(&reader, "l1-empty", &[]).await.unwrap();

        assert_eq!(compacted.object_count, 0);
        assert!(!compacted.clean);
        assert_eq!(compacted.pruned_objects, 1);
        assert_eq!(compacted.retire_pack_ids, vec!["l0-only"]);
        assert_eq!(compacted.pack_bytes, empty_pack_bytes(format));
        assert!(
            unpack_via_ingest(compacted.pack_bytes.clone(), format, limits)
                .await
                .unwrap()
                .is_empty()
        );

        let now = UnixSeconds::new(1_700_000_300);
        let retiring_at = now.saturating_add_secs(CompactionPolicy::default().retire_grace_secs);
        let plan = compacted.clone().into_plan(now, 64 * 1024);

        assert_eq!(plan.new_pack.level, 1);
        assert!(plan.new_pack.inline_bytes.is_some() && !plan.new_pack.clean);
        assert_eq!(plan.retire_pack_ids, vec!["l0-only"]);
        assert_eq!(
            plan.objects,
            prusik_ports::CompactionIndex::Inline {
                objects: Vec::new()
            }
        );

        let swap_tx = compacted.into_swap_tx(now, retiring_at, 64 * 1024);

        assert_eq!(swap_tx.new_pack.level, 1);
        assert!(swap_tx.new_pack.inline_bytes.is_some());
        assert_eq!(swap_tx.retire_pack_ids, vec!["l0-only"]);
        assert_eq!(swap_tx.retiring_at, UnixSeconds::new(1_700_001_200));
        assert_eq!(
            swap_tx.objects,
            prusik_ports::CompactionIndex::Inline {
                objects: Vec::new()
            }
        );
    });
}

#[test]
fn compaction_clean_flag_reflects_public_refs_inline_and_keep_refs() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let tr = TestRepo::new(format);
        let mut g = TestGraph::new(format);
        let blob_oid = g.blob(b"clean compaction fixture payload\n");
        let tree_oid = g.tree(&[("100644", "README.md", blob_oid)]);
        let commit_oid = g.commit(tree_oid, &[], 1_700_000_000, "initial\n");
        let tag_oid = g.tag(commit_oid, ObjectKind::Commit, "v1.0", "release 1.0\n");

        tr.ingest_and_store(
            "l0-public",
            g.pack(),
            PackLimits::native_default(),
            None,
            &[],
            false,
        )
        .await;
        tr.set_ref("refs/heads/main", commit_oid);
        tr.set_ref("refs/tags/v1.0", tag_oid);

        let reader = tr.default_reader();
        let now = UnixSeconds::new(1_700_000_100);

        let pub_c = compact_packs(&reader, "l1-public", &[]).await.unwrap();
        assert!(pub_c.clean);
        let remote_meta = pub_c.clone().into_plan(now, 0).new_pack;
        assert!(remote_meta.inline_bytes.is_none() && remote_meta.clean);
        let inline_meta = pub_c.into_plan(now, 64 * 1024).new_pack;
        assert!(inline_meta.inline_bytes.is_some() && !inline_meta.clean);

        let extra_c = compact_packs(&reader, "l1-extra", &[blob_oid])
            .await
            .unwrap();

        assert!(!extra_c.clean && !extra_c.into_plan(now, 0).new_pack.clean);

        tr.set_ref("refs/tngl/keep/pr-1", commit_oid);
        let keep_c = compact_packs(&reader, "l1-keep", &[]).await.unwrap();
        assert!(!keep_c.clean && !keep_c.into_plan(now, 0).new_pack.clean);
    });
}

// 7. Remote Git Smart HTTP Client (Protocol v2 + v1, SHA-1 + SHA-256)

fn build_sample_repo_pack(
    format: ObjectFormat,
) -> (Oid, Oid, Oid, RefSnapshot, BTreeMap<RefName, Oid>, Bytes) {
    let mut g = TestGraph::new(format);
    let blob = g.blob(b"remote imported content\n");
    let tree = g.tree(&[("100644", "hello.txt", blob)]);
    let c1 = g.commit(tree, &[], 1_700_000_000, "remote base\n");
    let c2 = g.commit(tree, &[c1], 1_700_000_100, "remote tip\n");
    let tag = g.tag(c2, ObjectKind::Commit, "v1.0", "release v1.0\n");

    let refs = BTreeMap::from([
        (RefName::new("refs/heads/main").unwrap(), c2),
        (RefName::new("refs/tags/v1.0").unwrap(), tag),
    ]);
    let peeled = BTreeMap::from([(RefName::new("refs/tags/v1.0").unwrap(), c2)]);
    let snapshot = RefSnapshot {
        default_branch: BranchName::new("main").unwrap(),
        refs,
    };

    (c1, c2, tag, snapshot, peeled, g.pack())
}

#[test]
fn remote_v2_discover_and_fetch_sha256() {
    block_on(async {
        let format = ObjectFormat::Sha256;
        let (c1, c2, tag_oid, snapshot, peeled, pack_bytes) = build_sample_repo_pack(format);
        let expected_pack = pack_bytes.clone();

        let client = MockHttpClient::with_handler(move |req| {
            assert_eq!(
                req.headers
                    .get("git-protocol")
                    .and_then(|v| v.to_str().ok()),
                Some("version=2")
            );
            assert_eq!(
                req.headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok()),
                Some("Bearer secret-token-123")
            );

            if req.method == http::Method::GET {
                assert_eq!(req.url.path(), "/org/repo.git/info/refs");
                assert_eq!(req.url.query(), Some("service=git-upload-pack"));
                return Ok(ok_bytes_response(advertise_upload_pack_v2(format, None)));
            }

            assert_eq!(req.method, http::Method::POST);
            assert_eq!(req.url.path(), "/org/repo.git/git-upload-pack");

            match parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap() {
                UploadPackRequest::V2LsRefs(ls_req) => {
                    assert!(ls_req.peel && ls_req.symrefs && ls_req.unborn);
                    Ok(ok_bytes_response(format_ls_refs_response(
                        &ls_req, &snapshot, &peeled,
                    )))
                }

                UploadPackRequest::V2Fetch(fetch_req) => {
                    assert_eq!(fetch_req.negotiation, FetchNegotiation::Done);
                    assert!(fetch_req.pack_options.ofs_delta && fetch_req.no_progress);
                    assert_eq!(fetch_req.wants, vec![c2, tag_oid]);
                    assert_eq!(fetch_req.haves, vec![c1]);

                    let progress = vec!["Counting objects: 5, done.".to_string()];

                    Ok(ok_bytes_response(format_v2_fetch_response(
                        &V2FetchResponseOpts {
                            emit_acks_ready: true,
                            common_haves: &[c1],
                            progress_messages: &progress,
                            ..V2FetchResponseOpts::default()
                        },
                        &pack_bytes,
                    )))
                }
                other => panic!("unexpected upload-pack request: {other:?}"),
            }
        });

        let url = url::Url::parse("https://git.example.com/org/repo.git/").unwrap();
        let auth = RemoteSyncAuth::Bearer {
            token: "secret-token-123".into(),
        };

        let disc = discover_remote_refs(&client, &url, &auth).await.unwrap();

        assert_eq!(
            (disc.protocol, disc.object_format),
            (RemoteProtocol::V2, format)
        );
        assert_eq!(disc.head_symref.as_deref(), Some("refs/heads/main"));
        assert_eq!(
            disc.default_branch(),
            Some(BranchName::new("main").unwrap())
        );
        assert!(!disc.is_empty());

        let tag_ref = disc
            .refs
            .iter()
            .find(|r| r.name == "refs/tags/v1.0")
            .unwrap();

        assert_eq!((tag_ref.oid, tag_ref.peeled), (Some(tag_oid), Some(c2)));

        let limits = PackLimits::native_default();
        let fetched = fetch_remote_pack(
            &client,
            &url,
            &auth,
            &disc,
            &[c2, tag_oid, c2],
            &[c1],
            &limits,
        )
        .await
        .unwrap();

        assert_eq!(fetched, expected_pack);
        assert_eq!(
            unpack_via_ingest(fetched, format, limits)
                .await
                .unwrap()
                .len(),
            5
        );

        let recorded = client.recorded_requests();
        assert_eq!(recorded.len(), 3);
        assert!(
            recorded[2]
                .max_response_bytes
                .is_some_and(|cap| cap > limits.max_pack_bytes)
        );
    });
}

#[test]
fn remote_v1_discover_and_fetch_sideband_and_raw() {
    block_on(async {
        for (format, sideband) in [(ObjectFormat::Sha1, true), (ObjectFormat::Sha256, false)] {
            let (c1, c2, tag_oid, snapshot, peeled, pack_bytes) = build_sample_repo_pack(format);
            let expected_pack = pack_bytes.clone();

            let client = MockHttpClient::with_handler(move |req| {
                assert_eq!(
                    req.headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok()),
                    Some("Basic YWxpY2U6czNjcjN0")
                );
                assert!(req.url.username().is_empty() && req.url.password().is_none());

                if req.method == http::Method::GET {
                    let advert = if sideband {
                        advertise_upload_pack_v1(format, &snapshot, &peeled, None)
                    } else {
                        let caps = format!(
                            "ofs-delta agent=legacy/1.0 object-format={} symref=HEAD:refs/heads/main",
                            format.capability()
                        );

                        pkt_req(&[
                            "# service=git-upload-pack\n",
                            "",
                            &format!("{c2} HEAD\0{caps}\n"),
                            &format!("{c2} refs/heads/main\n"),
                            &format!("{tag_oid} refs/tags/v1.0\n"),
                            &format!("{c2} refs/tags/v1.0^{{}}\n"),
                            "",
                        ])
                    };

                    return Ok(ok_bytes_response(advert));
                }

                assert_eq!(req.method, http::Method::POST);
                assert!(req.headers.get("git-protocol").is_none());

                let UploadPackRequest::V1(v1_req) =
                    parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap()
                else {
                    panic!("expected v1 upload-pack request");
                };

                assert!(v1_req.done);
                assert_eq!(v1_req.wants, vec![c2, tag_oid]);
                assert_eq!(v1_req.haves, vec![c1]);
                assert_eq!(v1_req.caps.side_band != SideBandMode::None, sideband);

                Ok(ok_bytes_response(format_v1_upload_pack_response(
                    &v1_req.caps,
                    &[c1],
                    true,
                    &[],
                    &[],
                    &pack_bytes,
                )))
            });

            let url = url::Url::parse("https://alice:s3cr3t@legacy.example.com/team/app").unwrap();
            let auth = RemoteSyncAuth::Basic {
                username: "alice".into(),
                password: "s3cr3t".into(),
            };

            let disc = discover_remote_refs(&client, &url, &auth).await.unwrap();

            assert_eq!(
                (disc.protocol, disc.object_format),
                (RemoteProtocol::V1, format)
            );
            assert_eq!(disc.head_symref.as_deref(), Some("refs/heads/main"));
            assert_eq!(disc.refs.len(), 3);

            let tag_ref = disc
                .refs
                .iter()
                .find(|r| r.name == "refs/tags/v1.0")
                .unwrap();

            assert_eq!((tag_ref.oid, tag_ref.peeled), (Some(tag_oid), Some(c2)));

            let limits = PackLimits::native_default();
            let fetched =
                fetch_remote_pack(&client, &url, &auth, &disc, &[c2, tag_oid], &[c1], &limits)
                    .await
                    .unwrap();

            assert_eq!(fetched, expected_pack);
            assert_eq!(
                unpack_via_ingest(fetched, format, limits)
                    .await
                    .unwrap()
                    .len(),
                5
            );
            assert_eq!(client.recorded_requests().len(), 2);
        }
    });
}

#[test]
fn remote_empty_repos_handled_cleanly_in_v2_and_v1() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let empty_snap = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let url = url::Url::parse("https://git.example.com/org/empty").unwrap();
        let limits = PackLimits::native_default();

        let v2_snap = empty_snap.clone();
        let v2_client = MockHttpClient::with_handler(move |req| {
            if req.method == http::Method::GET {
                return Ok(ok_bytes_response(advertise_upload_pack_v2(format, None)));
            }

            let UploadPackRequest::V2LsRefs(ls_req) =
                parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap()
            else {
                panic!("fetch should NOT be called for empty wants");
            };

            Ok(ok_bytes_response(format_ls_refs_response(
                &ls_req,
                &v2_snap,
                &BTreeMap::new(),
            )))
        });

        let disc_v2 = discover_remote_refs(&v2_client, &url, &RemoteSyncAuth::None)
            .await
            .unwrap();

        assert_eq!(disc_v2.protocol, RemoteProtocol::V2);
        assert!(disc_v2.is_empty());
        assert_eq!(
            disc_v2.default_branch(),
            Some(BranchName::new("main").unwrap())
        );
        assert_eq!(
            fetch_remote_pack(
                &v2_client,
                &url,
                &RemoteSyncAuth::None,
                &disc_v2,
                &[],
                &[],
                &limits
            )
            .await
            .unwrap(),
            empty_pack_bytes(format)
        );
        assert_eq!(v2_client.recorded_requests().len(), 2);

        let v1_client = MockHttpClient::with_handler(move |req| {
            assert_eq!(req.method, http::Method::GET);

            Ok(ok_bytes_response(advertise_upload_pack_v1(
                format,
                &empty_snap,
                &BTreeMap::new(),
                None,
            )))
        });

        let disc_v1 = discover_remote_refs(&v1_client, &url, &RemoteSyncAuth::None)
            .await
            .unwrap();

        assert_eq!(disc_v1.protocol, RemoteProtocol::V1);
        assert!(disc_v1.is_empty() && disc_v1.refs.is_empty());
        assert_eq!(
            fetch_remote_pack(
                &v1_client,
                &url,
                &RemoteSyncAuth::None,
                &disc_v1,
                &[],
                &[],
                &limits
            )
            .await
            .unwrap(),
            empty_pack_bytes(format)
        );
        assert_eq!(v1_client.recorded_requests().len(), 1);
    });
}

#[test]
fn remote_fetch_enforces_pack_limit_and_surfaces_protocol_and_url_errors() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let (_, c2, _, snapshot, peeled, pack_bytes) = build_sample_repo_pack(format);
        let url = url::Url::parse("https://git.example.com/org/big").unwrap();
        let tiny_limits = PackLimits {
            max_pack_bytes: 64,
            ..PackLimits::native_default()
        };

        // 1 & 2. Oversized pack rejection on v2 and v1 sideband fetch.
        let (big_v2, s2, p2) = (pack_bytes.clone(), snapshot.clone(), peeled.clone());
        let oversized_v2 = MockHttpClient::with_handler(move |req| {
            if req.method == http::Method::GET {
                return Ok(ok_bytes_response(advertise_upload_pack_v2(format, None)));
            }

            match parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap() {
                UploadPackRequest::V2LsRefs(ls) => {
                    Ok(ok_bytes_response(format_ls_refs_response(&ls, &s2, &p2)))
                }
                UploadPackRequest::V2Fetch(_) => Ok(ok_bytes_response(format_v2_fetch_response(
                    &V2FetchResponseOpts::default(),
                    &big_v2,
                ))),
                other => panic!("unexpected {other:?}"),
            }
        });

        let disc_v2 = discover_remote_refs(&oversized_v2, &url, &RemoteSyncAuth::None)
            .await
            .unwrap();

        let oversized_v1 = MockHttpClient::with_handler(move |req| {
            if req.method == http::Method::GET {
                return Ok(ok_bytes_response(advertise_upload_pack_v1(
                    format, &snapshot, &peeled, None,
                )));
            }

            let UploadPackRequest::V1(v1) =
                parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap()
            else {
                panic!("expected v1");
            };

            Ok(ok_bytes_response(format_v1_upload_pack_response(
                &v1.caps,
                &[],
                true,
                &[],
                &[],
                &pack_bytes,
            )))
        });

        let disc_v1 = discover_remote_refs(&oversized_v1, &url, &RemoteSyncAuth::None)
            .await
            .unwrap();

        for (client, disc) in [(&oversized_v2, &disc_v2), (&oversized_v1, &disc_v1)] {
            let err = fetch_remote_pack(
                client,
                &url,
                &RemoteSyncAuth::None,
                disc,
                &[c2],
                &[],
                &tiny_limits,
            )
            .await
            .unwrap_err();

            assert!(matches!(
                err,
                GitError::LimitExceeded(PackLimitExceeded::PackBytes { limit: 64, .. })
            ));
        }

        // 3-5. Sideband channel 3 (v2 & v1) and top-level v2 `ERR` packet.
        let mut v2_sb_err = pkt_req(&["packfile\n"]);
        write_band_chunks(&mut v2_sb_err, SidebandChannel::Progress, b"reading...\n");
        write_band_chunks(
            &mut v2_sb_err,
            SidebandChannel::Error,
            b"pack corrupted on remote\n",
        );
        write_flush(&mut v2_sb_err);

        let mut v1_sb_err = pkt_req(&["NAK\n"]);
        write_band_chunks(
            &mut v1_sb_err,
            SidebandChannel::Error,
            b"fatal: object missing\n",
        );
        write_flush(&mut v1_sb_err);

        for (disc, body, expected_msg) in [
            (&disc_v2, v2_sb_err, "pack corrupted on remote"),
            (&disc_v2, format_v2_error("access denied"), "access denied"),
            (&disc_v1, v1_sb_err, "fatal: object missing"),
        ] {
            let client = MockHttpClient::with_handler(move |_| Ok(ok_bytes_response(body.clone())));
            let err = fetch_remote_pack(
                &client,
                &url,
                &RemoteSyncAuth::None,
                disc,
                &[c2],
                &[],
                &PackLimits::native_default(),
            )
            .await
            .unwrap_err();

            assert!(matches!(&err, GitError::Protocol(msg) if msg.contains(expected_msg)));
        }

        // 6. Unsupported URL schemes and query strings rejected before HTTP
        //    call.
        let unused = MockHttpClient::new();
        for bad_url in [
            "file:///etc/passwd",
            "https://git.example.com/org/repo?foo=bar",
        ] {
            let parsed = url::Url::parse(bad_url).unwrap();

            assert!(matches!(
                discover_remote_refs(&unused, &parsed, &RemoteSyncAuth::None).await,
                Err(GitError::Protocol(_))
            ));
        }
    });
}

#[test]
fn gunzip_bounded_decompresses_and_rejects_bombs_and_garbage() {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(b"hello prusik gzip").unwrap();
    let gz = enc.finish().unwrap();

    assert_eq!(gunzip_bounded(&gz, 64).unwrap(), b"hello prusik gzip");
    assert!(matches!(
        gunzip_bounded(&gz, 10),
        Err(GitError::LimitExceeded(PackLimitExceeded::PackBytes {
            limit: 10,
            ..
        }))
    ));
    assert!(matches!(
        gunzip_bounded(b"not-valid-gzip", 64),
        Err(GitError::Protocol(_))
    ));
}

// 8. Parser Robustness: Truncated & Malformed Pack Inputs

#[test]
fn pack_parser_rejects_every_truncation_and_malformed_entry_without_panicking() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let limits = PackLimits::native_default();

        let base_blob = b"base blob content for pack parser robustness\n";
        let ofs_delta = encode_copy_insert_delta(base_blob.len(), 0, base_blob.len(), b"ofs\n");
        let ref_delta = encode_copy_insert_delta(base_blob.len(), 0, base_blob.len(), b"ref\n");

        let mut pb = TestPackBuilder::new(format);
        let (base_oid, base_off) = pb.add_base(ObjectKind::Blob, base_blob);
        pb.add_ofs_delta(base_off, &ofs_delta);
        pb.add_ref_delta(base_oid, &ref_delta);
        let valid_pack = pb.finish();

        assert_eq!(
            ingest_pack(valid_pack.clone(), "ok", format, limits, None, &[])
                .await
                .unwrap()
                .object_count,
            3
        );

        for len in 0..valid_pack.len() {
            assert!(
                ingest_pack(valid_pack.slice(..len), "trunc", format, limits, None, &[])
                    .await
                    .is_err(),
                "expected error on pack truncated to {len} of {} bytes",
                valid_pack.len()
            );
        }

        let mut bad_magic = valid_pack.to_vec();
        bad_magic[0..4].copy_from_slice(b"NOPE");
        let mut bad_version = valid_pack.to_vec();
        bad_version[4..8].copy_from_slice(&3u32.to_be_bytes());

        let mut malformed = vec![Bytes::from(bad_magic), Bytes::from(bad_version)];
        for bad_type in [0u8, 5u8] {
            let mut raw = Vec::new();
            encode_pack_entry_header(bad_type, 4, &mut raw);
            raw.extend_from_slice(&zlib_compress(b"abcd"));
            malformed.push(finalize_pack(format, 1, &raw));
        }

        let mut corrupt_zlib = Vec::new();
        encode_pack_entry_header(3, 5, &mut corrupt_zlib);
        corrupt_zlib.extend_from_slice(&[0xff, 0x00, 0xde, 0xad, 0xbe, 0xef]);
        malformed.push(finalize_pack(format, 1, &corrupt_zlib));

        let mut bad_ofs = Vec::new();
        encode_pack_entry_header(6, ofs_delta.len() as u64, &mut bad_ofs);
        encode_ofs_delta_offset(999_999, &mut bad_ofs);
        bad_ofs.extend_from_slice(&zlib_compress(&ofs_delta));
        malformed.push(finalize_pack(format, 1, &bad_ofs));

        for pack in malformed {
            assert!(
                ingest_pack(pack, "bad", format, limits, None, &[])
                    .await
                    .is_err()
            );
        }
    });
}

#[test]
fn parse_tag_target_handles_sha1_sha256_and_invalid_input() {
    for (format, other_format) in [
        (ObjectFormat::Sha1, ObjectFormat::Sha256),
        (ObjectFormat::Sha256, ObjectFormat::Sha1),
    ] {
        let blob_oid = compute_object_oid(format, ObjectKind::Blob, b"hello");
        let tag_bytes = make_tag(blob_oid, ObjectKind::Blob, "v1", "msg\n");

        assert_eq!(parse_tag_target(&tag_bytes, format), Some(blob_oid));
        assert_eq!(parse_tag_target(&tag_bytes, other_format), None);
        assert_eq!(parse_tag_target(b"not a tag", format), None);
    }
}

// 9. P0 Scaling, Zero-Decompress Compaction, & O(N) Zero-Copy Pack Ingestion

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

struct ConcurrencyTrackingObjectStore {
    inner: Arc<MemObjectStore>,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
}

impl ConcurrencyTrackingObjectStore {
    fn new(inner: Arc<MemObjectStore>) -> Self {
        Self {
            inner,
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
        }
    }

    fn reset_counts(&self) {
        self.inner.reset_counts();
        self.in_flight.store(0, Ordering::SeqCst);
        self.peak_in_flight.store(0, Ordering::SeqCst);
    }

    fn peak_in_flight(&self) -> usize {
        self.peak_in_flight.load(Ordering::SeqCst)
    }

    fn get_count(&self) -> usize {
        self.inner.get_count()
    }

    fn range_read_count(&self) -> usize {
        self.inner.range_read_count()
    }
}

#[portable_async_trait]
impl ObjectStore for ConcurrencyTrackingObjectStore {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, PortError> {
        self.inner.head(key).await
    }

    async fn get(&self, key: &str) -> Result<Option<Bytes>, PortError> {
        self.inner.get(key).await
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, PortError> {
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_in_flight.fetch_max(cur, Ordering::SeqCst);

        YieldOnce(false).await;
        let result = self.inner.get_range(key, range).await;
        self.in_flight.fetch_sub(1, Ordering::SeqCst);

        result
    }

    async fn put(&self, key: &str, body: Bytes, opts: PutOptions) -> Result<(), PortError> {
        self.inner.put(key, body, opts).await
    }

    async fn delete_batch(&self, keys: &[String]) -> Result<(), PortError> {
        self.inner.delete_batch(keys).await
    }

    async fn list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ListPage, PortError> {
        self.inner.list(prefix, cursor, limit).await
    }
}

#[test]
fn reader_scales_cache_coalesce_and_concurrency_by_pack_limits() {
    block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let mem_objects = Arc::new(MemObjectStore::new());
        let objects = Arc::new(ConcurrencyTrackingObjectStore::new(Arc::clone(
            &mem_objects,
        )));

        let make_reader = |limits: PackLimits| {
            PackObjectReader::new(
                repo.clone(),
                format,
                Arc::clone(&meta) as Arc<dyn GitMetaReader>,
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                limits,
            )
        };

        // ~4.6 MiB pack: 10 small target blobs separated by 40 KiB spacers +
        // 4.3 MiB tail.
        let mut pb = TestPackBuilder::new(format);
        let mut target_blobs: Vec<(Oid, Vec<u8>)> = Vec::new();

        for i in 0..10u8 {
            let target = format!("target-blob-payload-{i:02}\n").into_bytes();
            let (oid, ..) = pb.add_uncompressed_base(ObjectKind::Blob, &target);
            target_blobs.push((oid, target));

            if i < 9 {
                pb.add_uncompressed_base(ObjectKind::Blob, &vec![b'a'.wrapping_add(i); 40 * 1024]);
            }
        }

        pb.add_uncompressed_base(ObjectKind::Blob, &vec![b'Z'; 4_300_000]);
        let big_pack = pb.finish();

        assert!(big_pack.len() > 4 * 1024 * 1024 && big_pack.len() < 8 * 1024 * 1024);

        let big_ingested = ingest_pack(
            big_pack,
            "pack-large",
            format,
            PackLimits::native_default(),
            None,
            &[],
        )
        .await
        .unwrap();

        store_ingested_pack(
            &repo,
            "pack-large",
            &big_ingested,
            &meta,
            &mem_objects,
            false,
        );

        let target_oids: Vec<Oid> = target_blobs.iter().map(|(oid, _)| *oid).collect();

        // 1-3: Native cached (1 get/0 range), Native range (0 get/1 range),
        // WASM cached (0 get/2 range).
        for (limits, eager_cache, expected_gets, expected_ranges) in [
            (PackLimits::native_default(), true, 1, 0),
            (PackLimits::native_default(), false, 0, 1),
            (PackLimits::wasm_fast_path(), true, 0, 2),
        ] {
            let reader = make_reader(limits);
            if eager_cache {
                reader.prefer_whole_pack_cache();
            }

            objects.reset_counts();
            let fetched = reader.read_batch(&target_oids).await.unwrap();

            assert_eq!(objects.get_count(), expected_gets);
            assert_eq!(objects.range_read_count(), expected_ranges);
            for (oid, expected) in &target_blobs {
                assert_eq!(fetched[oid].1.as_ref(), expected.as_slice());
            }
        }

        // 4. Range-read concurrency: 6-wide on WASM, 12-wide on Native.
        let mut fanout_oids = Vec::with_capacity(12);
        for i in 0..12u8 {
            let mut g = TestGraph::new(format);
            let oid = g.blob(format!("fanout-pack-blob-{i:02}").as_bytes());
            let pack_id = format!("fanout-{i:02}");
            let ingested = ingest_pack(
                g.pack(),
                &pack_id,
                format,
                PackLimits::native_default(),
                None,
                &[],
            )
            .await
            .unwrap();

            store_ingested_pack(&repo, &pack_id, &ingested, &meta, &mem_objects, false);
            fanout_oids.push(oid);
        }

        for (limits, expected_peak) in [
            (PackLimits::wasm_fast_path(), 6),
            (PackLimits::native_default(), 12),
        ] {
            objects.reset_counts();

            assert_eq!(
                make_reader(limits)
                    .read_batch(&fanout_oids)
                    .await
                    .unwrap()
                    .len(),
                12
            );
            assert_eq!(objects.range_read_count(), 12);
            assert_eq!(objects.peak_in_flight(), expected_peak);
        }
    });
}

#[test]
fn compaction_preserves_intra_pack_deltas_and_reconstructs_pruned_or_overdeep_chains() {
    block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let base: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
            let fx = seed_cross_pack_delta_chain(format, base, "compact-hop", true, true).await;
            let (orphan_base_oid, from_pruned_oid, from_pruned) = fx.pruned.unwrap();
            fx.tr.set_ref("refs/heads/main", fx.commit_oid);

            fx.tr.objects.reset_counts();
            let compacted = compact_packs(&fx.tr.reader(fx.limits), "l1-deltas", &[])
                .await
                .unwrap();

            assert_eq!(fx.tr.objects.get_count(), 2);
            assert_eq!(fx.tr.objects.range_read_count(), 0);
            assert_eq!(compacted.object_count, 8);

            let locs: HashMap<Oid, &PackLocation> =
                compacted.objects.iter().map(|l| (l.oid, l)).collect();

            assert!(!locs.contains_key(&orphan_base_oid));
            assert_eq!(locs[&fx.chain_oids[0]].delta_base, None);
            assert_eq!(locs[&fx.chain_oids[1]].delta_base, Some(fx.chain_oids[0]));
            assert_eq!(locs[&fx.chain_oids[2]].delta_base, Some(fx.chain_oids[1]));
            assert_eq!(locs[&fx.chain_oids[3]].delta_base, None);
            assert_eq!(locs[&fx.chain_oids[4]].delta_base, Some(fx.chain_oids[3]));
            assert_eq!(locs[&from_pruned_oid].delta_base, None);

            // Bases precede dependents, and preserved deltas stay compact (<
            // 128B).
            for (parent, child) in [(0, 1), (1, 2), (3, 4)] {
                assert!(
                    locs[&fx.chain_oids[parent]].pack_offset
                        < locs[&fx.chain_oids[child]].pack_offset
                );

                let loc = locs[&fx.chain_oids[child]];
                assert!(loc.compressed_len < 128);
                assert_eq!(loc.uncompressed_len, fx.chain_data[child].len() as u64);
            }

            assert_pack_kinds(
                &compacted.pack_bytes,
                format,
                compacted.object_count as u32,
                (5, 0, 3),
            );

            let mut expected: Vec<(Oid, ObjectKind, &[u8])> = fx
                .chain_oids
                .iter()
                .zip(&fx.chain_data)
                .map(|(&oid, data)| (oid, ObjectKind::Blob, data.as_slice()))
                .collect();

            expected.push((from_pruned_oid, ObjectKind::Blob, from_pruned.as_slice()));
            expected.push((fx.tree_oid, ObjectKind::Tree, fx.tree.as_slice()));
            expected.push((fx.commit_oid, ObjectKind::Commit, fx.commit.as_slice()));

            verify_compacted_readback(format, fx.limits, &compacted, &expected, &[orphan_base_oid])
                .await;
        }
    });
}

#[test]
fn ingest_pack_zero_copy_bytes_reverse_ref_delta_chain_and_blob_connectivity() {
    block_on(async {
        let limits = PackLimits::native_default();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let mut chain_data = vec![b"reverse-chain-base-blob-content-0000\n".repeat(8)];
            let mut chain_oids = vec![compute_object_oid(format, ObjectKind::Blob, &chain_data[0])];
            let mut chain_deltas = Vec::with_capacity(39);

            for hop in 1..40usize {
                let (next, next_oid, delta) = append_delta(
                    &chain_data[hop - 1],
                    format!("rev-hop-{hop:02}\n").as_bytes(),
                    format,
                );
                chain_oids.push(next_oid);
                chain_data.push(next);
                chain_deltas.push(delta);
            }

            let (alt_blob, alt_oid, alt_delta) =
                append_delta(&chain_data[0], b"fanout-ref-delta\n", format);
            let (ofs_blob, ofs_oid, ofs_delta) =
                append_delta(&chain_data[0], b"fanout-ofs-delta\n", format);

            let mut tree_entries: Vec<(&str, String, Oid)> = chain_oids
                .iter()
                .enumerate()
                .map(|(i, &oid)| ("100644", format!("f{i:02}.txt"), oid))
                .collect();

            tree_entries.push(("100644", "alt.txt".into(), alt_oid));
            tree_entries.push(("100644", "ofs.txt".into(), ofs_oid));

            let tree_refs: Vec<(&str, &str, Oid)> = tree_entries
                .iter()
                .map(|(m, n, oid)| (*m, n.as_str(), *oid))
                .collect();
            let tree_bytes = make_tree(&tree_refs);
            let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree_bytes);
            let commit_bytes = make_commit(tree_oid, &[], 1_700_000_000, "reverse chain\n");
            let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit_bytes);
            let tag_bytes = make_tag(commit_oid, ObjectKind::Commit, "v-rev", "rev tag\n");
            let tag_oid = compute_object_oid(format, ObjectKind::Tag, &tag_bytes);

            let mut pb = TestPackBuilder::new(format);
            for hop in (1..40usize).rev() {
                pb.add_ref_delta(chain_oids[hop - 1], &chain_deltas[hop - 1]);
            }

            pb.add_ref_delta(chain_oids[0], &alt_delta);
            let (_, base_off) = pb.add_base(ObjectKind::Blob, &chain_data[0]);
            pb.add_ofs_delta(base_off, &ofs_delta);
            pb.add_base(ObjectKind::Tree, &tree_bytes);
            pb.add_base(ObjectKind::Commit, &commit_bytes);
            pb.add_base(ObjectKind::Tag, &tag_bytes);

            let pack = pb.finish();
            let original_ptr = pack.as_ptr();
            let ingested = ingest_pack(pack, "rev-chain", format, limits, None, &[tag_oid])
                .await
                .unwrap();

            // Zero-copy self-contained pack retains exact input Bytes
            // allocation.
            assert_eq!(ingested.pack_bytes.as_ptr(), original_ptr);
            assert_eq!(ingested.object_count, 45);
            assert_eq!(ingested.objects.len(), 45);
            assert_eq!(ingested.commits.len(), 1);
            assert_eq!(ingested.commits[0].oid, commit_oid);

            let locs: HashMap<Oid, PackLocation> =
                ingested.objects.into_iter().map(|l| (l.oid, l)).collect();

            assert_eq!(locs[&chain_oids[0]].delta_base, None);
            assert_eq!(
                locs[&chain_oids[0]].uncompressed_len,
                chain_data[0].len() as u64
            );
            for hop in 1..40usize {
                assert_eq!(locs[&chain_oids[hop]].delta_base, Some(chain_oids[hop - 1]));
                assert_eq!(
                    locs[&chain_oids[hop]].uncompressed_len,
                    chain_data[hop].len() as u64
                );
            }

            assert_eq!(locs[&alt_oid].delta_base, Some(chain_oids[0]));
            assert_eq!(locs[&alt_oid].uncompressed_len, alt_blob.len() as u64);
            assert_eq!(locs[&ofs_oid].delta_base, Some(chain_oids[0]));
            assert_eq!(locs[&ofs_oid].uncompressed_len, ofs_blob.len() as u64);

            // Connectivity still detects type confusion against incoming blobs
            // even though blob plaintext was dropped.
            let mut g_bad = TestGraph::new(format);
            let blob39 = g_bad.blob(&chain_data[39]);
            let bad_commit = g_bad.commit(blob39, &[], 1_700_000_001, "blob as tree\n");
            let err = ingest_pack(
                g_bad.pack(),
                "bad-type",
                format,
                limits,
                None,
                &[bad_commit],
            )
            .await
            .unwrap_err();

            assert!(matches!(
                err,
                GitError::ObjectTypeMismatch {
                    oid,
                    expected: ObjectKind::Tree,
                    actual: ObjectKind::Blob,
                } if oid == chain_oids[39]
            ));
        }
    });
}

#[test]
fn build_pack_supports_ofs_delta_thin_pack_include_tag_and_want_ref_wire() {
    block_on(async {
        let limits = PackLimits::native_default();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let tr = TestRepo::new(format);

            let blob1: Vec<u8> = (0u32..1024)
                .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xff) as u8)
                .collect();
            let blob1_oid = compute_object_oid(format, ObjectKind::Blob, &blob1);
            let (_, blob2_oid, delta_1_to_2) = append_delta(&blob1, b"PATCHED!", format);

            let tree1 = make_tree(&[("100644", "data.bin", blob1_oid)]);
            let tree1_oid = compute_object_oid(format, ObjectKind::Tree, &tree1);
            let c1 = make_commit(tree1_oid, &[], 1_700_000_001, "c1\n");
            let c1_oid = compute_object_oid(format, ObjectKind::Commit, &c1);

            let tree2 = make_tree(&[("100644", "data.bin", blob2_oid)]);
            let tree2_oid = compute_object_oid(format, ObjectKind::Tree, &tree2);
            let c2 = make_commit(tree2_oid, &[c1_oid], 1_700_000_002, "c2\n");
            let c2_oid = compute_object_oid(format, ObjectKind::Commit, &c2);

            let tag_c2 = make_tag(c2_oid, ObjectKind::Commit, "v2.0", "release 2\n");
            let tag_c2_oid = compute_object_oid(format, ObjectKind::Tag, &tag_c2);
            let tag_c1 = make_tag(c1_oid, ObjectKind::Commit, "v1.0", "release 1\n");
            let tag_c1_oid = compute_object_oid(format, ObjectKind::Tag, &tag_c1);

            let mut pb = TestPackBuilder::new(format);
            let (_, blob1_off) = pb.add_base(ObjectKind::Blob, &blob1);
            pb.add_ofs_delta(blob1_off, &delta_1_to_2);
            pb.add_base(ObjectKind::Tree, &tree1);
            pb.add_base(ObjectKind::Commit, &c1);
            pb.add_base(ObjectKind::Tree, &tree2);
            pb.add_base(ObjectKind::Commit, &c2);
            pb.add_base(ObjectKind::Tag, &tag_c2);
            pb.add_base(ObjectKind::Tag, &tag_c1);

            tr.ingest_and_store(
                "p1",
                pb.finish(),
                limits,
                None,
                &[c2_oid, tag_c2_oid, tag_c1_oid],
                false,
            )
            .await;
            tr.set_ref("refs/heads/main", c2_oid);
            tr.set_ref("refs/tags/v2.0", tag_c2_oid);
            tr.set_ref("refs/tags/v1.0", tag_c1_oid);

            let reader = tr.reader(limits);

            // 1. ofs-delta enabled vs disabled on full clone of c2.
            let full_ofs = build_pack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c2_oid],
                    pack_options: PackTransferOptions {
                        ofs_delta: true,
                        ..PackTransferOptions::default()
                    },
                    ..PackBuildRequest::default()
                },
            )
            .await
            .unwrap();
            let full_ref = build_pack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c2_oid],
                    ..PackBuildRequest::default()
                },
            )
            .await
            .unwrap();

            assert_pack_kinds(
                &full_ofs.pack_bytes,
                format,
                full_ofs.object_count,
                (5, 0, 1),
            );
            assert_pack_kinds(
                &full_ref.pack_bytes,
                format,
                full_ref.object_count,
                (5, 1, 0),
            );
            assert!(full_ofs.pack_bytes.len() < full_ref.pack_bytes.len());

            // 2. thin-pack + include-tag on incremental fetch (want c2, have
            //    c1).
            let thin = build_pack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c2_oid],
                    haves: vec![c1_oid],
                    pack_options: PackTransferOptions {
                        ofs_delta: true,
                        thin_pack: true,
                        include_tag: true,
                    },
                    ..PackBuildRequest::default()
                },
            )
            .await
            .unwrap();
            let thick = build_pack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c2_oid],
                    haves: vec![c1_oid],
                    pack_options: PackTransferOptions {
                        ofs_delta: true,
                        ..PackTransferOptions::default()
                    },
                    ..PackBuildRequest::default()
                },
            )
            .await
            .unwrap();

            assert_eq!(thin.object_count, 4);
            assert_pack_kinds(&thin.pack_bytes, format, thin.object_count, (3, 1, 0));
            assert!(thin.pack_bytes.len() < thick.pack_bytes.len());
            assert!(matches!(
                ingest_pack(thin.pack_bytes.clone(), "standalone", format, limits, None, &[]).await,
                Err(GitError::MissingDeltaBase(base)) if base == blob1_oid
            ));

            let repaired = ingest_pack(
                thin.pack_bytes.clone(),
                "repaired",
                format,
                limits,
                Some(&reader),
                &[c2_oid, tag_c2_oid],
            )
            .await
            .unwrap();

            let repaired_oids: HashSet<Oid> = repaired.objects.iter().map(|l| l.oid).collect();

            assert!(
                repaired_oids.contains(&blob2_oid)
                    && repaired_oids.contains(&tag_c2_oid)
                    && !repaired_oids.contains(&tag_c1_oid)
            );

            // 3. v2 want-ref wire parse + wanted-refs response section.
            let req_body = pkt_req(&[
                "command=fetch\n",
                "---",
                "want-ref refs/heads/main\n",
                "thin-pack\n",
                "ofs-delta\n",
                "include-tag\n",
                "done\n",
                "",
            ]);
            let UploadPackRequest::V2Fetch(parsed) =
                parse_upload_pack_request(&req_body, format).unwrap()
            else {
                panic!("expected V2Fetch");
            };

            assert_eq!(parsed.want_refs, vec!["refs/heads/main".to_owned()]);
            assert!(
                parsed.pack_options.thin_pack
                    && parsed.pack_options.ofs_delta
                    && parsed.pack_options.include_tag
            );

            let resp = format_v2_fetch_response(
                &V2FetchResponseOpts {
                    wanted_refs: &[(c2_oid, "refs/heads/main".to_owned())],
                    ..V2FetchResponseOpts::default()
                },
                &thin.pack_bytes,
            );

            let resp_text = String::from_utf8_lossy(&resp);

            assert!(
                resp_text.contains("wanted-refs\n")
                    && resp_text.contains(&format!("{c2_oid} refs/heads/main\n"))
                    && resp_text.contains("packfile\n")
            );
        }
    });
}
