#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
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
use prusik_git::{
    CompactionPolicy, DeepenSpec, FetchFilter, FetchNegotiation, GitError, MAX_PKT_DATA,
    MultiAckMode, PackBuildRequest, PackObjectReader, PktLine, RESPONSE_END_PKT, RawEntryKind,
    RefClassification, RefStatus, RemoteProtocol, SidebandChannel, UploadPackRequest,
    V2FetchResponseOpts, advertise_receive_pack, advertise_upload_pack_v1,
    advertise_upload_pack_v2, apply_delta, build_pack, coalesce_ranges, compact_packs,
    compress_entry, decode_entry_header, discover_remote_refs, empty_pack, encode_entry_header,
    fetch_remote_pack, format_ls_refs_response, format_receive_pack_report,
    format_v1_upload_pack_acks_only, format_v1_upload_pack_response, format_v2_error,
    format_v2_fetch_acks_only, format_v2_fetch_response, gunzip_bounded, inflate_bounded,
    ingest_pack, is_protocol_v2, pack_object_key, parse_hex_len, parse_pkt_lines,
    parse_receive_pack_request, parse_sideband, parse_tag_target, parse_tree_entries,
    parse_upload_pack_request, push_hex_len, should_compact, verify_connectivity,
    write_band_chunks, write_data, write_delim, write_flush, write_str,
};
use prusik_ports::{
    GitMetaReader, GitObjectReader, HttpResponse, ListPage, ObjectMeta, ObjectStore, PackLocation,
    PackMeta, PackState, PortError, PutOptions, ReceivePackCaps, RefSnapshot, RemoteSyncAuth,
    ReportStatusMode, SideBandMode, portable_async_trait,
};
use prusik_testutil::git_fixtures::{
    compute_object_oid, finalize_pack, make_commit, make_tag as build_tag, make_tree, zlib_compress,
};
use prusik_testutil::{
    MemObjectStore, MemRepoMetaStore, MockHttpClient, encode_copy_insert_delta,
    encode_ofs_delta_offset, encode_varint, ok_bytes_response, unpack_pack,
    write_pack_from_objects,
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
    Arc::new(MemRepoMetaStore::with_repo(repo.clone(), "main"))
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

fn store_ingested_pack(
    repo: &RepoDid,
    pack_id: &str,
    ingested: &prusik_git::IngestedPack,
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
        PackMeta {
            pack_id: pack_id.to_string(),
            level: 0,
            byte_size: ingested.pack_bytes.len() as u64,
            object_count: ingested.object_count,
            inline_bytes,
            state: PackState::Active,
            created_at_secs: 1_700_000_000,
            clean: false,
        },
        ingested.objects.clone(),
        ingested.commits.clone(),
    );
}

fn scan_pack_entry_kinds(
    pack_bytes: &[u8],
    format: ObjectFormat,
    count: u32,
) -> (usize, usize, usize) {
    let mut pos = 12usize;
    let payload_end = pack_bytes.len() - format.hash_len();
    let mut base_count = 0usize;
    let mut ref_delta_count = 0usize;
    let mut ofs_delta_count = 0usize;
    let mut inflated_total = 0u64;
    for _ in 0..count {
        let (entry_kind, declared, hdr_len) =
            decode_entry_header(&pack_bytes[pos..payload_end], format).unwrap();
        match entry_kind {
            RawEntryKind::Base(_) => base_count += 1,
            RawEntryKind::RefDelta { .. } => ref_delta_count += 1,
            RawEntryKind::OfsDelta { .. } => ofs_delta_count += 1,
        }
        let (_, consumed) = inflate_bounded(
            &pack_bytes[pos + hdr_len..payload_end],
            declared,
            PackLimits::native_default(),
            &mut inflated_total,
        )
        .unwrap();
        pos += hdr_len + consumed;
    }
    assert_eq!(pos, payload_end);
    (base_count, ref_delta_count, ofs_delta_count)
}

// 1. Pkt-line & Wire Codec Tests

#[test]
fn pkt_line_roundtrip_sideband_hex_and_malformed_termination() {
    let mut hex_buf = Vec::new();
    push_hex_len(&mut hex_buf, 0x001a);
    assert_eq!(&hex_buf, b"001a");
    assert_eq!(parse_hex_len(&hex_buf).unwrap(), 0x001a);
    assert_eq!(parse_hex_len(b"00FF").unwrap(), 0x00ff);
    assert!(
        parse_hex_len(b"+010").is_err(),
        "leading '+' must be rejected"
    );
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

    // Reassemble chunked sideband channel 1 payload (> 65515 bytes splits into
    // 2 frames).
    let mut data_out = Vec::new();
    let mut progress_out = Vec::new();
    let mut err_out = Vec::new();
    for frame in &frames[3..frames.len() - 2] {
        let PktLine::Data(payload) = frame else {
            panic!("expected sideband data frame");
        };
        let (chan, chunk) = parse_sideband(payload).unwrap();
        match chan {
            SidebandChannel::Data => data_out.extend_from_slice(chunk),
            SidebandChannel::Progress => progress_out.extend_from_slice(chunk),
            SidebandChannel::Error => err_out.extend_from_slice(chunk),
        }
    }
    assert_eq!(data_out.len(), 70_000);
    assert_eq!(progress_out, b"counting\n");
    assert_eq!(err_out, b"fatal\n");
    assert_eq!(frames[frames.len() - 2], PktLine::ResponseEnd);
    assert_eq!(frames[frames.len() - 1], PktLine::Flush);

    // Malformed / reserved / truncated pkt-line frames yield a single error
    // and terminate without spinning.
    let malformed_pkts: &[&[u8]] = &[
        b"0",
        b"00",
        b"000",
        b"zzzzgarbage",
        b"+010abcdefghijkl",
        b"0003",
        b"0010short",
        b"ffffpayload",
    ];
    for input in malformed_pkts {
        let errs: Vec<_> = parse_pkt_lines(input, None).collect();
        assert_eq!(errs.len(), 1, "expected single error for {input:?}");
        assert!(errs[0].is_err(), "expected error for {input:?}");
    }

    // Trailing 1-3 byte truncated prefix after valid flush rejected.
    let short: Vec<_> = parse_pkt_lines(b"0000ab", None).collect();
    assert_eq!(short.len(), 2);
    assert!(short[0].is_ok());
    assert!(short[1].is_err());
}

#[test]
fn upload_and_receive_pack_advertisements_sha1_and_sha256() {
    assert!(is_protocol_v2(Some("version=2")));
    assert!(is_protocol_v2(Some("foo=bar:version=2")));
    assert!(!is_protocol_v2(Some("version=1")));
    assert!(!is_protocol_v2(None));

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let v2_adv = advertise_upload_pack_v2(format, None);
        let lines: Vec<String> = parse_pkt_lines(&v2_adv, None)
            .filter_map(|r| match r.unwrap().0 {
                PktLine::Data(d) => Some(String::from_utf8(d.to_vec()).unwrap()),
                _ => None,
            })
            .collect();
        assert_eq!(lines[0], "# service=git-upload-pack\n");
        assert!(lines.iter().any(|l| l == "version 2\n"));
        assert!(lines.iter().any(|l| l == "agent=prusik/0.1\n"));
        assert!(lines.iter().any(|l| l == "ls-refs=unborn\n"));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("fetch=") && l.contains("shallow") && l.contains("filter"))
        );
        assert!(lines.contains(&format!("object-format={}\n", format.capability())));

        let empty_refs = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let v1_empty = advertise_upload_pack_v1(format, &empty_refs, &BTreeMap::new(), None);
        let v1_str = String::from_utf8_lossy(&v1_empty);
        assert!(v1_str.contains(&format!("{} capabilities^{{}}\0", format.null_oid())));
        assert!(v1_str.contains(&format!("object-format={}", format.capability())));
        assert!(v1_str.contains("symref=HEAD:refs/heads/main"));

        let recv_empty = advertise_receive_pack(format, &empty_refs, None);
        let recv_str = String::from_utf8_lossy(&recv_empty);
        assert!(recv_str.contains("# service=git-receive-pack\n"));
        assert!(recv_str.contains(&format!("{} capabilities^{{}}\0", format.null_oid())));
        assert!(recv_str.contains("report-status"));
        assert!(recv_str.contains("report-status-v2"));
        assert!(recv_str.contains("delete-refs"));
        assert!(recv_str.contains("ofs-delta"));
        assert!(recv_str.contains("atomic"));
        assert!(recv_str.contains("symref=HEAD:refs/heads/main"));
        assert!(recv_str.contains(&format!("object-format={}", format.capability())));
    }
}

#[test]
fn ls_refs_unborn_symrefs_peel_prefix_and_reserved_namespace_visibility() {
    let format = ObjectFormat::Sha1;
    let main_oid = compute_object_oid(format, ObjectKind::Blob, b"commit-tip");
    let tag_oid = compute_object_oid(format, ObjectKind::Tag, b"tag-obj");
    let keep_oid = compute_object_oid(format, ObjectKind::Blob, b"keep-obj");

    // 1. Empty repo (unborn HEAD) WITHOUT `unborn` arg -> HEAD must be omitted.
    let empty_snapshot = RefSnapshot {
        default_branch: BranchName::new("main").unwrap(),
        refs: BTreeMap::new(),
    };
    let mut req_no_unborn = Vec::new();
    write_str(&mut req_no_unborn, "command=ls-refs\n").unwrap();
    write_delim(&mut req_no_unborn);
    write_str(&mut req_no_unborn, "symrefs\n").unwrap();
    write_flush(&mut req_no_unborn);
    let UploadPackRequest::V2LsRefs(parsed_no_unborn) =
        parse_upload_pack_request(&req_no_unborn, format).unwrap()
    else {
        panic!("expected ls-refs");
    };
    assert!(!parsed_no_unborn.unborn);
    assert_eq!(
        format_ls_refs_response(&parsed_no_unborn, &empty_snapshot, &BTreeMap::new()),
        b"0000"
    );

    // 2. Empty repo WITH `unborn` arg -> emits `unborn HEAD symref-target:...`.
    let mut req_unborn = Vec::new();
    write_str(&mut req_unborn, "command=ls-refs\n").unwrap();
    write_delim(&mut req_unborn);
    write_str(&mut req_unborn, "symrefs\n").unwrap();
    write_str(&mut req_unborn, "unborn\n").unwrap();
    write_flush(&mut req_unborn);
    let UploadPackRequest::V2LsRefs(parsed_unborn) =
        parse_upload_pack_request(&req_unborn, format).unwrap()
    else {
        panic!("expected ls-refs");
    };
    assert!(parsed_unborn.unborn);
    let resp_unborn = format_ls_refs_response(&parsed_unborn, &empty_snapshot, &BTreeMap::new());
    let unborn_lines: Vec<String> = parse_pkt_lines(&resp_unborn, None)
        .filter_map(|r| match r.unwrap().0 {
            PktLine::Data(d) => Some(String::from_utf8(d.to_vec()).unwrap()),
            _ => None,
        })
        .collect();
    assert_eq!(
        unborn_lines,
        vec!["unborn HEAD symref-target:refs/heads/main\n"]
    );

    // 3. Populated repo with symrefs, peeled tag, ref-prefix, and reserved
    //    namespaces (broad `refs/` hides all reserved refs; explicit
    //    `refs/tngl/keep/` and `refs/cobs/` expose only those namespaces, while
    //    `refs/hidden/` and `refs/cob-checkpoints/` stay hidden).
    let mut refs_map = BTreeMap::new();
    refs_map.insert(RefName::new("refs/heads/main").unwrap(), main_oid);
    refs_map.insert(RefName::new("refs/tags/v1.0").unwrap(), tag_oid);
    refs_map.insert(RefName::new("refs/tngl/keep/p1").unwrap(), keep_oid);
    refs_map.insert(RefName::new("refs/cobs/c1").unwrap(), keep_oid);
    refs_map.insert(RefName::new("refs/hidden/h1").unwrap(), keep_oid);
    refs_map.insert(RefName::new("refs/cob-checkpoints/cp1").unwrap(), keep_oid);
    let snapshot = RefSnapshot {
        default_branch: BranchName::new("main").unwrap(),
        refs: refs_map,
    };
    let mut peeled = BTreeMap::new();
    peeled.insert(RefName::new("refs/tags/v1.0").unwrap(), main_oid);

    let mut req_full = Vec::new();
    write_str(&mut req_full, "command=ls-refs\n").unwrap();
    write_delim(&mut req_full);
    write_str(&mut req_full, "symrefs\n").unwrap();
    write_str(&mut req_full, "peel\n").unwrap();
    write_str(&mut req_full, "ref-prefix HEAD\n").unwrap();
    write_str(&mut req_full, "ref-prefix refs/tags/\n").unwrap();
    write_flush(&mut req_full);
    let UploadPackRequest::V2LsRefs(parsed_full) =
        parse_upload_pack_request(&req_full, format).unwrap()
    else {
        panic!("expected ls-refs");
    };
    let resp_full = format_ls_refs_response(&parsed_full, &snapshot, &peeled);
    let full_lines: Vec<String> = parse_pkt_lines(&resp_full, None)
        .filter_map(|r| match r.unwrap().0 {
            PktLine::Data(d) => Some(String::from_utf8(d.to_vec()).unwrap()),
            _ => None,
        })
        .collect();
    assert_eq!(
        full_lines,
        vec![
            format!("{main_oid} HEAD symref-target:refs/heads/main\n"),
            format!("{tag_oid} refs/tags/v1.0 peeled:{main_oid}\n"),
        ]
    );

    let mut req_broad = Vec::new();
    write_str(&mut req_broad, "command=ls-refs\n").unwrap();
    write_delim(&mut req_broad);
    write_str(&mut req_broad, "ref-prefix refs/\n").unwrap();
    write_flush(&mut req_broad);
    let UploadPackRequest::V2LsRefs(parsed_broad) =
        parse_upload_pack_request(&req_broad, format).unwrap()
    else {
        panic!("expected ls-refs");
    };
    let broad_str = String::from_utf8(format_ls_refs_response(
        &parsed_broad,
        &snapshot,
        &BTreeMap::new(),
    ))
    .unwrap();
    assert!(broad_str.contains("refs/heads/main"));
    assert!(!broad_str.contains("refs/tngl/"));
    assert!(!broad_str.contains("refs/cobs/"));
    assert!(!broad_str.contains("refs/hidden/"));
    assert!(!broad_str.contains("refs/cob-checkpoints/"));

    let mut req_explicit = Vec::new();
    write_str(&mut req_explicit, "command=ls-refs\n").unwrap();
    write_delim(&mut req_explicit);
    write_str(&mut req_explicit, "ref-prefix refs/tngl/keep/\n").unwrap();
    write_str(&mut req_explicit, "ref-prefix refs/cobs/\n").unwrap();
    write_str(&mut req_explicit, "ref-prefix refs/hidden/\n").unwrap();
    write_str(&mut req_explicit, "ref-prefix refs/cob-checkpoints/\n").unwrap();
    write_flush(&mut req_explicit);
    let UploadPackRequest::V2LsRefs(parsed_explicit) =
        parse_upload_pack_request(&req_explicit, format).unwrap()
    else {
        panic!("expected ls-refs");
    };
    let explicit_str = String::from_utf8(format_ls_refs_response(
        &parsed_explicit,
        &snapshot,
        &BTreeMap::new(),
    ))
    .unwrap();
    assert!(explicit_str.contains("refs/tngl/keep/p1"));
    assert!(explicit_str.contains("refs/cobs/c1"));
    assert!(!explicit_str.contains("refs/hidden/h1"));
    assert!(!explicit_str.contains("refs/cob-checkpoints/cp1"));
}

#[test]
fn fetch_request_filters_shallow_v1_and_v2_responses() {
    let format = ObjectFormat::Sha256;
    let want_oid = compute_object_oid(format, ObjectKind::Commit, b"want");
    let have_oid = compute_object_oid(format, ObjectKind::Commit, b"have");

    // Protocol v2 fetch with combine filter, shallow/deepen, and SHA-256
    // object-format.
    let mut body = Vec::new();
    write_str(&mut body, "command=fetch\n").unwrap();
    write_str(&mut body, "agent=git/2.47\n").unwrap();
    write_str(&mut body, "object-format=sha256\n").unwrap();
    write_delim(&mut body);
    write_str(&mut body, "ofs-delta\n").unwrap();
    write_str(&mut body, "thin-pack\n").unwrap();
    write_str(&mut body, "no-progress\n").unwrap();
    write_str(&mut body, &format!("want {want_oid}\n")).unwrap();
    write_str(&mut body, &format!("have {have_oid}\n")).unwrap();
    write_str(&mut body, "filter combine:blob:limit=2k+tree:0\n").unwrap();
    write_str(&mut body, "deepen 3\n").unwrap();
    write_str(&mut body, "done\n").unwrap();
    write_flush(&mut body);

    let UploadPackRequest::V2Fetch(req) = parse_upload_pack_request(&body, format).unwrap() else {
        panic!("expected v2 fetch");
    };
    assert_eq!(req.wants, vec![want_oid]);
    assert_eq!(req.haves, vec![have_oid]);
    assert_eq!(req.negotiation, FetchNegotiation::Done);
    assert!(req.pack_options.ofs_delta && req.pack_options.thin_pack && req.no_progress);
    assert_eq!(req.deepen.depth, Some(3));
    let norm = req.filter.normalize();
    assert_eq!(norm.blob_limit, Some(2048));
    assert_eq!(norm.tree_depth, Some(0));

    // Reject SHA-1 repo receiving SHA-256 fetch.
    assert!(matches!(
        parse_upload_pack_request(&body, ObjectFormat::Sha1),
        Err(GitError::UnsupportedObjectFormat { .. })
    ));

    // Verify v2 acks-only and packfile response framing.
    let acks = format_v2_fetch_acks_only(&[have_oid], false);
    let ack_str = String::from_utf8_lossy(&acks);
    assert!(ack_str.contains("acknowledgments\n"));
    assert!(ack_str.contains(&format!("ACK {have_oid}\n")));
    assert!(ack_str.ends_with("0000"));

    let (pack, _) = empty_pack(format);
    let resp = format_v2_fetch_response(
        &V2FetchResponseOpts {
            emit_acks_ready: true,
            common_haves: &[have_oid],
            shallow: &[want_oid],
            unshallow: &[],
            sideband_all: false,
            no_progress: true,
            progress_messages: &["ignored".into()],
        },
        &pack,
    );
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.contains("acknowledgments\n"));
    assert!(resp_str.contains("ready\n"));
    assert!(resp_str.contains("shallow-info\n"));
    assert!(resp_str.contains("packfile\n"));
    assert!(resp_str.ends_with("0000"));

    // Protocol v1 upload-pack parse & response.
    let mut v1_body = Vec::new();
    write_str(
        &mut v1_body,
        &format!("want {want_oid} multi_ack_detailed side-band-64k ofs-delta filter object-format=sha256\n"),
    )
    .unwrap();
    write_str(&mut v1_body, "filter blob:none\n").unwrap();
    write_flush(&mut v1_body);
    write_str(&mut v1_body, &format!("have {have_oid}\n")).unwrap();
    write_str(&mut v1_body, "done\n").unwrap();

    let UploadPackRequest::V1(v1_req) = parse_upload_pack_request(&v1_body, format).unwrap() else {
        panic!("expected v1 upload-pack");
    };
    assert_eq!(v1_req.wants, vec![want_oid]);
    assert_eq!(v1_req.haves, vec![have_oid]);
    assert!(v1_req.done);
    assert_eq!(v1_req.caps.side_band, SideBandMode::Large64k);
    assert_eq!(v1_req.caps.multi_ack, MultiAckMode::Detailed);
    assert!(v1_req.caps.pack_options.ofs_delta);
    assert!(v1_req.caps.filter);
    assert_eq!(v1_req.filter, FetchFilter::BlobNone);

    let v1_resp_done =
        format_v1_upload_pack_response(&v1_req.caps, &[have_oid], true, &[], &[], &pack);
    let v1_done_frames: Vec<Vec<u8>> = parse_pkt_lines(&v1_resp_done, None)
        .filter_map(|r| match r.unwrap().0 {
            PktLine::Data(d) => Some(d.to_vec()),
            _ => None,
        })
        .collect();
    assert_eq!(
        v1_done_frames[0],
        format!("ACK {have_oid} common\n").as_bytes()
    );
    assert_eq!(v1_done_frames[1], format!("ACK {have_oid}\n").as_bytes());
    assert_eq!(
        parse_sideband(&v1_done_frames[2]).unwrap().0,
        SidebandChannel::Data
    );
    assert!(!String::from_utf8_lossy(&v1_resp_done).contains("ready"));
    assert!(!String::from_utf8_lossy(&v1_resp_done).contains("NAK"));

    let mut no_done_caps = v1_req.caps.clone();
    no_done_caps.no_done = true;
    let v1_resp_nodone =
        format_v1_upload_pack_response(&no_done_caps, &[have_oid], false, &[], &[], &pack);
    let v1_nodone_frames: Vec<Vec<u8>> = parse_pkt_lines(&v1_resp_nodone, None)
        .filter_map(|r| match r.unwrap().0 {
            PktLine::Data(d) => Some(d.to_vec()),
            _ => None,
        })
        .collect();
    assert_eq!(
        v1_nodone_frames[0],
        format!("ACK {have_oid} common\n").as_bytes()
    );
    assert_eq!(
        v1_nodone_frames[1],
        format!("ACK {have_oid} ready\n").as_bytes()
    );
    assert_eq!(v1_nodone_frames[2], b"NAK\n");
    assert_eq!(v1_nodone_frames[3], format!("ACK {have_oid}\n").as_bytes());
    assert_eq!(
        parse_sideband(&v1_nodone_frames[4]).unwrap().0,
        SidebandChannel::Data
    );

    let v1_acks = format_v1_upload_pack_acks_only(&v1_req.caps, &[have_oid], true, &[], &[]);
    let v1_acks_str = String::from_utf8(v1_acks).unwrap();
    assert!(v1_acks_str.contains(&format!("ACK {have_oid} common\n")));
    assert!(v1_acks_str.contains(&format!("ACK {have_oid} ready\n")));
    assert!(v1_acks_str.ends_with("NAK\n"));

    // Verify FetchNegotiation states (Continue, WaitForDone, Done dominating
    // wait-for-done regardless of order) and v1 cap mode precedence.
    let mut wait_only = Vec::new();
    write_str(&mut wait_only, "command=fetch\n").unwrap();
    write_delim(&mut wait_only);
    write_str(&mut wait_only, "wait-for-done\n").unwrap();
    write_str(&mut wait_only, &format!("want {want_oid}\n")).unwrap();
    write_flush(&mut wait_only);
    let UploadPackRequest::V2Fetch(wait_req) =
        parse_upload_pack_request(&wait_only, format).unwrap()
    else {
        panic!("expected v2 fetch");
    };
    assert_eq!(wait_req.negotiation, FetchNegotiation::WaitForDone);

    let mut done_before_wait = Vec::new();
    write_str(&mut done_before_wait, "command=fetch\n").unwrap();
    write_delim(&mut done_before_wait);
    write_str(&mut done_before_wait, "done\n").unwrap();
    write_str(&mut done_before_wait, "wait-for-done\n").unwrap();
    write_str(&mut done_before_wait, &format!("want {want_oid}\n")).unwrap();
    write_flush(&mut done_before_wait);
    let UploadPackRequest::V2Fetch(done_wait_req) =
        parse_upload_pack_request(&done_before_wait, format).unwrap()
    else {
        panic!("expected v2 fetch");
    };
    assert_eq!(done_wait_req.negotiation, FetchNegotiation::Done);

    let mut v1_precedence = Vec::new();
    write_str(
        &mut v1_precedence,
        &format!("want {want_oid} multi_ack_detailed multi_ack side-band-64k side-band\n"),
    )
    .unwrap();
    write_flush(&mut v1_precedence);
    let UploadPackRequest::V1(v1_prec_req) =
        parse_upload_pack_request(&v1_precedence, format).unwrap()
    else {
        panic!("expected v1 upload-pack");
    };
    assert_eq!(v1_prec_req.caps.multi_ack, MultiAckMode::Detailed);
    assert_eq!(v1_prec_req.caps.side_band, SideBandMode::Large64k);
}

#[test]
fn receive_pack_request_parsing_push_options_reserved_refs_and_report_status() {
    let format = ObjectFormat::Sha1;
    let null = format.null_oid();
    let new_oid = compute_object_oid(format, ObjectKind::Commit, b"new-commit");
    let old_oid = compute_object_oid(format, ObjectKind::Commit, b"old-commit");

    let mut body = Vec::new();
    write_str(&mut body, &format!("shallow {old_oid}\n")).unwrap();
    write_str(
        &mut body,
        &format!(
            "{null} {new_oid} refs/heads/main\0report-status-v2 side-band-64k atomic push-options object-format=sha1 agent=git/2.47\n"
        ),
    )
    .unwrap();
    write_str(
        &mut body,
        &format!("{old_oid} {null} refs/heads/old-branch\n"),
    )
    .unwrap();
    write_str(
        &mut body,
        &format!("{null} {new_oid} refs/tngl/keep/forbidden\n"),
    )
    .unwrap();
    write_str(&mut body, &format!("{null} {new_oid} HEAD\n")).unwrap();
    write_flush(&mut body);
    write_str(&mut body, "ci-skip\n").unwrap();
    write_str(&mut body, "merge=fast\n").unwrap();
    write_flush(&mut body);
    let (pack, _) = empty_pack(format);
    body.extend_from_slice(&pack);

    let parsed = parse_receive_pack_request(&body, format).unwrap();
    assert_eq!(parsed.shallow, vec![old_oid]);
    assert_eq!(parsed.caps.report_status, ReportStatusMode::V2);
    assert_eq!(parsed.caps.side_band, SideBandMode::Large64k);
    assert!(parsed.caps.atomic);
    assert!(parsed.caps.push_options);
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
    let mut band1 = Vec::new();
    let mut band2 = Vec::new();
    for frame in parse_pkt_lines(&report, None) {
        if let PktLine::Data(payload) = frame.unwrap().0 {
            match parse_sideband(payload).unwrap() {
                (SidebandChannel::Data, chunk) => band1.extend_from_slice(chunk),
                (SidebandChannel::Progress, chunk) => band2.extend_from_slice(chunk),
                (SidebandChannel::Error, _) => panic!("unexpected error band"),
            }
        }
    }
    let band1_str = String::from_utf8(band1).unwrap();
    assert!(band1_str.contains("unpack ok\n"));
    assert!(band1_str.contains("ok refs/heads/main\n"));
    assert!(band1_str.contains("ng refs/tngl/keep/forbidden reserved namespace\n"));
    assert_eq!(band2, b"push accepted\n");

    // Plain non-sideband report-status formatting.
    let plain_caps = ReceivePackCaps {
        report_status: ReportStatusMode::V1,
        ..ReceivePackCaps::default()
    };
    let plain = format_receive_pack_report(
        Err("checksum mismatch"),
        &[RefStatus::ng("refs/heads/main", "unpack failed")],
        &plain_caps,
        &["dropped".to_string()],
    );
    let plain_str = String::from_utf8(plain).unwrap();
    assert!(plain_str.contains("unpack checksum mismatch\n"));
    assert!(plain_str.contains("ng refs/heads/main unpack failed\n"));
    assert!(!plain_str.contains("dropped"));

    // Verify receive-pack mode precedence and ignored delete-refs / ofs-delta.
    let mut prec_body = Vec::new();
    write_str(
        &mut prec_body,
        &format!(
            "{null} {new_oid} refs/heads/main\0report-status-v2 report-status side-band-64k side-band delete-refs ofs-delta\n"
        ),
    )
    .unwrap();
    write_flush(&mut prec_body);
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
        .map(|r| r.expect("valid v2 error pkt-line").0)
        .collect();
    assert_eq!(v2_frames.len(), 2);
    let PktLine::Data(err_payload) = v2_frames[0] else {
        panic!("expected data pkt-line for v2 error");
    };
    assert!(err_payload.len() <= MAX_PKT_DATA);
    let err_str = std::str::from_utf8(err_payload).expect("truncated on UTF-8 boundary");
    assert!(err_str.starts_with("ERR 🦀"));
    assert!(err_str.ends_with('\n'));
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
        .map(|r| r.expect("valid receive-pack report pkt-line").0)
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
            panic!("expected data pkt-line at index {idx}");
        };
        assert!(payload.len() <= MAX_PKT_DATA);
        let text = std::str::from_utf8(payload).expect("valid UTF-8 status line");
        assert!(text.starts_with(prefix));
        assert!(text.ends_with('\n'));
        if idx == 2 {
            assert!(text.contains(" 🦀"));
        }
    }

    let sb_caps = ReceivePackCaps {
        report_status: ReportStatusMode::V1,
        side_band: SideBandMode::Large64k,
        ..ReceivePackCaps::default()
    };
    let sb_report = format_receive_pack_report(
        Err(&huge_utf8),
        &[RefStatus::ng(&huge_ref, &huge_utf8)],
        &sb_caps,
        std::slice::from_ref(&huge_utf8),
    );
    let mut band1 = Vec::new();
    for frame in parse_pkt_lines(&sb_report, None) {
        if let PktLine::Data(payload) = frame.expect("valid sideband frame").0 {
            let (chan, chunk) = parse_sideband(payload).expect("valid sideband channel");
            if chan == SidebandChannel::Data {
                band1.extend_from_slice(chunk);
            }
        }
    }
    let inner_frames: Vec<PktLine<'_>> = parse_pkt_lines(&band1, None)
        .map(|r| r.expect("valid inner report pkt-line").0)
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
            if let PktLine::Data(payload) = frame.expect("valid advert pkt-line").0 {
                assert!(payload.len() <= MAX_PKT_DATA);
                assert!(std::str::from_utf8(payload).is_ok());
            }
        }
    }
}

// 2. Packfile Ingestion (SHA-1 & SHA-256), OFS_DELTA, REF_DELTA, Limits

#[test]
fn packfile_ingest_sha1_and_sha256_with_ofs_and_ref_deltas() {
    futures::executor::block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let base_blob =
                b"Hello Prusik packfile engine! This is the shared base content.\n".to_vec();
            let base_oid = compute_object_oid(format, ObjectKind::Blob, &base_blob);

            // Child 1: OFS_DELTA against base_blob
            let ofs_delta =
                encode_copy_insert_delta(base_blob.len(), 0, 30, b" OFS_DELTA suffix\n");
            let mut expected_ofs = base_blob[..30].to_vec();
            expected_ofs.extend_from_slice(b" OFS_DELTA suffix\n");
            let ofs_oid = compute_object_oid(format, ObjectKind::Blob, &expected_ofs);

            // Child 2: REF_DELTA chained onto Child 1 (forward reference!)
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

            let mut entries = Vec::new();
            encode_entry_header(7, ref_delta.len() as u64, &mut entries);
            entries.extend_from_slice(ofs_oid.as_bytes());
            entries.extend_from_slice(&zlib_compress(&ref_delta));

            let base_pack_offset = 12 + entries.len() as u64;
            compress_entry(ObjectKind::Blob, &base_blob, &mut entries).unwrap();

            let ofs_pack_offset = 12 + entries.len() as u64;
            encode_entry_header(6, ofs_delta.len() as u64, &mut entries);
            encode_ofs_delta_offset(ofs_pack_offset - base_pack_offset, &mut entries);
            entries.extend_from_slice(&zlib_compress(&ofs_delta));

            compress_entry(ObjectKind::Tree, &tree_bytes, &mut entries).unwrap();
            compress_entry(ObjectKind::Commit, &commit_bytes, &mut entries).unwrap();
            compress_entry(ObjectKind::Tag, &tag_bytes, &mut entries).unwrap();

            let pack = finalize_pack(format, 6, &entries);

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

            let loc_by_oid: HashMap<Oid, PackLocation> =
                ingested.objects.into_iter().map(|l| (l.oid, l)).collect();
            assert_eq!(loc_by_oid[&base_oid].delta_base, None);
            assert_eq!(loc_by_oid[&ofs_oid].delta_base, Some(base_oid));
            assert_eq!(loc_by_oid[&ref_oid].delta_base, Some(ofs_oid));

            // Corrupt trailing checksum byte -> ChecksumMismatch.
            let mut bad_pack = pack.to_vec();
            let last = bad_pack.len() - 1;
            bad_pack[last] ^= 0xff;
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

            // Restrict delta depth to 1 -> fails because ref_oid is depth 2.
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
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;

        // A) Single-object zlib bomb: 2 MiB of zeros compresses to ~2 KiB.
        let huge_zeros = vec![0u8; 2 * 1024 * 1024];
        let (bomb_pack, _) = write_pack_from_objects(format, &[(ObjectKind::Blob, &huge_zeros)]);
        assert!(bomb_pack.len() < 8 * 1024);

        let tight_obj_limits = PackLimits {
            max_object_bytes: 64 * 1024,
            max_total_inflated_bytes: 10 * 1024 * 1024,
            max_objects: 100,
            max_pack_bytes: 1024 * 1024,
            max_delta_depth: 50,
        };
        assert!(matches!(
            ingest_pack(bomb_pack, "b", format, tight_obj_limits, None, &[]).await,
            Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                actual: 2_097_152,
                limit: 65_536
            }))
        ));

        // B) Forged header size bomb: header lies and claims 16 bytes, zlib
        // stream inflates to 2 MiB.
        let mut forged_entries = Vec::new();
        encode_entry_header(ObjectKind::Blob.as_u8(), 16, &mut forged_entries);
        forged_entries.extend_from_slice(&zlib_compress(&huge_zeros));
        let forged_pack = finalize_pack(format, 1, &forged_entries);

        let tiny_limits = PackLimits {
            max_object_bytes: 4096,
            max_total_inflated_bytes: 1024 * 1024,
            max_objects: 10,
            max_pack_bytes: 1024 * 1024,
            max_delta_depth: 50,
        };
        assert!(matches!(
            ingest_pack(forged_pack.clone(), "b", format, tiny_limits, None, &[]).await,
            Err(GitError::LimitExceeded(
                PackLimitExceeded::ObjectBytes { .. }
            ))
        ));
        assert!(matches!(
            ingest_pack(
                forged_pack,
                "b",
                format,
                PackLimits::native_default(),
                None,
                &[]
            )
            .await,
            Err(GitError::Pack(msg)) if msg.contains("declared header size")
        ));

        // C) Cumulative total inflated bytes, max_objects, and max_pack_bytes.
        let chunk_blob = vec![b'A'; 40_000];
        let chunk_blob2 = vec![b'B'; 40_000];
        let chunk_blob3 = vec![b'C'; 40_000];
        let (multi_pack, _) = write_pack_from_objects(
            format,
            &[
                (ObjectKind::Blob, &chunk_blob),
                (ObjectKind::Blob, &chunk_blob2),
                (ObjectKind::Blob, &chunk_blob3),
            ],
        );
        let total_limits = PackLimits {
            max_object_bytes: 64 * 1024,
            max_total_inflated_bytes: 100_000,
            max_objects: 10,
            max_pack_bytes: 1024 * 1024,
            max_delta_depth: 50,
        };
        assert!(matches!(
            ingest_pack(multi_pack.clone(), "b", format, total_limits, None, &[]).await,
            Err(GitError::LimitExceeded(
                PackLimitExceeded::TotalInflatedBytes { .. }
            ))
        ));

        let obj_count_limits = PackLimits {
            max_objects: 2,
            ..PackLimits::native_default()
        };
        assert!(matches!(
            ingest_pack(multi_pack.clone(), "b", format, obj_count_limits, None, &[]).await,
            Err(GitError::LimitExceeded(PackLimitExceeded::Objects {
                actual: 3,
                limit: 2
            }))
        ));

        let pack_size_limits = PackLimits {
            max_pack_bytes: 16,
            ..PackLimits::native_default()
        };
        assert!(matches!(
            ingest_pack(multi_pack, "b", format, pack_size_limits, None, &[]).await,
            Err(GitError::LimitExceeded(PackLimitExceeded::PackBytes { .. }))
        ));
    });
}

// 3. Thin-Pack Completion (fix_thin), CommitRow Extraction, & Connectivity

#[test]
fn thin_pack_completion_emits_self_contained_pack_and_extracts_commits() {
    futures::executor::block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let repo = test_repo_did();
            let meta = new_meta(&repo);
            let objects = Arc::new(MemObjectStore::new());
            let reader = PackObjectReader::new(
                repo.clone(),
                format,
                Arc::clone(&meta) as Arc<dyn GitMetaReader>,
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                PackLimits::native_default(),
            );

            let b1 = b"initial version of readme with plenty of shared prefix text\n".to_vec();
            let b1_oid = compute_object_oid(format, ObjectKind::Blob, &b1);
            let t1 = make_tree(&[("100644", "README.md", b1_oid)]);
            let t1_oid = compute_object_oid(format, ObjectKind::Tree, &t1);
            let c1 = make_commit(t1_oid, &[], 1_700_000_000, "first commit\n");
            let c1_oid = compute_object_oid(format, ObjectKind::Commit, &c1);

            let (pack1, _) = write_pack_from_objects(
                format,
                &[
                    (ObjectKind::Blob, &b1),
                    (ObjectKind::Tree, &t1),
                    (ObjectKind::Commit, &c1),
                ],
            );
            let ingested1 = ingest_pack(
                pack1,
                "pack-1",
                format,
                PackLimits::native_default(),
                Some(&reader),
                &[c1_oid],
            )
            .await
            .unwrap();
            assert_eq!(ingested1.object_count, 3);
            assert_eq!(ingested1.commits.len(), 1);
            assert_eq!(ingested1.commits[0].oid, c1_oid);
            assert_eq!(ingested1.commits[0].tree_oid, t1_oid);
            assert_eq!(ingested1.commits[0].summary, "first commit");
            store_ingested_pack(&repo, "pack-1", &ingested1, &meta, &objects, false);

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

            let mut thin_entries = Vec::new();
            encode_entry_header(7, b2_delta.len() as u64, &mut thin_entries);
            thin_entries.extend_from_slice(b1_oid.as_bytes());
            thin_entries.extend_from_slice(&zlib_compress(&b2_delta));
            compress_entry(ObjectKind::Tree, &t2, &mut thin_entries).unwrap();
            compress_entry(ObjectKind::Commit, &c2, &mut thin_entries).unwrap();
            let thin_pack = finalize_pack(format, 3, &thin_entries);

            // Without reader, thin pack fails on missing external base.
            assert!(matches!(
                ingest_pack(
                    thin_pack.clone(),
                    "pack-2",
                    format,
                    PackLimits::native_default(),
                    None,
                    &[]
                )
                .await,
                Err(GitError::MissingDeltaBase(oid)) if oid == b1_oid
            ));

            // With reader, ingest_pack repairs the thin pack by appending
            // b1_oid.
            let ingested2 = ingest_pack(
                thin_pack,
                "pack-2",
                format,
                PackLimits::native_default(),
                Some(&reader),
                &[c2_oid],
            )
            .await
            .unwrap();
            assert_eq!(ingested2.object_count, 4);
            assert_eq!(ingested2.objects.len(), 4);
            assert_eq!(ingested2.commits.len(), 1);
            assert_eq!(ingested2.commits[0].oid, c2_oid);
            assert_eq!(ingested2.commits[0].parents, vec![c1_oid]);
            assert_eq!(ingested2.commits[0].author_time, 1_700_000_500);
            assert_eq!(ingested2.commits[0].summary, "second commit");

            // Repaired pack unpacks standalone with zero external store.
            let standalone =
                unpack_pack(&ingested2.pack_bytes, format, PackLimits::native_default()).unwrap();
            assert_eq!(standalone.len(), 4);
            assert!(
                standalone
                    .iter()
                    .any(|o| o.oid == b2_oid && o.data.as_ref() == b2.as_slice())
            );
            assert!(
                standalone
                    .iter()
                    .any(|o| o.oid == b1_oid && o.data.as_ref() == b1.as_slice())
            );

            store_ingested_pack(&repo, "pack-2", &ingested2, &meta, &objects, false);
            let (kind, read_b2) = reader.read(&b2_oid, 1024).await.unwrap().unwrap();
            assert_eq!(kind, ObjectKind::Blob);
            assert_eq!(read_b2.as_ref(), b2.as_slice());
        }
    });
}

#[test]
fn connectivity_rejects_dangling_refs_type_confusion_and_allows_gitlinks() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);

        let missing_parent = compute_object_oid(format, ObjectKind::Commit, b"does-not-exist");
        let missing_blob = compute_object_oid(format, ObjectKind::Blob, b"missing-blob");
        let submod_commit = compute_object_oid(format, ObjectKind::Commit, b"external-submodule");

        // 1. Dangling commit parent -> MissingObject(missing_parent).
        let empty_tree = Vec::new();
        let empty_tree_oid = compute_object_oid(format, ObjectKind::Tree, &empty_tree);
        let bad_commit = make_commit(
            empty_tree_oid,
            &[missing_parent],
            1_700_000_000,
            "dangling\n",
        );
        let bad_commit_oid = compute_object_oid(format, ObjectKind::Commit, &bad_commit);
        let mut incoming = HashMap::new();
        incoming.insert(
            empty_tree_oid,
            (ObjectKind::Tree, Bytes::from(empty_tree.clone())),
        );
        incoming.insert(
            bad_commit_oid,
            (ObjectKind::Commit, Bytes::from(bad_commit)),
        );

        let err = verify_connectivity(
            &[bad_commit_oid],
            &incoming,
            Some((meta.as_ref(), &repo)),
            format,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GitError::MissingObject(oid) if oid == missing_parent));

        // Local-only mode (`meta = None`) also rejects missing external object.
        let local_err = verify_connectivity(&[bad_commit_oid], &incoming, None, format)
            .await
            .unwrap_err();
        assert!(matches!(local_err, GitError::MissingObject(oid) if oid == missing_parent));

        // 2. Tree referencing missing blob -> MissingObject(missing_blob).
        let broken_tree = make_tree(&[("100644", "ghost.txt", missing_blob)]);
        let broken_tree_oid = compute_object_oid(format, ObjectKind::Tree, &broken_tree);
        let c_broken = make_commit(broken_tree_oid, &[], 1_700_000_000, "missing blob\n");
        let c_broken_oid = compute_object_oid(format, ObjectKind::Commit, &c_broken);
        let mut incoming2 = HashMap::new();
        incoming2.insert(
            broken_tree_oid,
            (ObjectKind::Tree, Bytes::from(broken_tree)),
        );
        incoming2.insert(c_broken_oid, (ObjectKind::Commit, Bytes::from(c_broken)));

        let err2 = verify_connectivity(
            &[c_broken_oid],
            &incoming2,
            Some((meta.as_ref(), &repo)),
            format,
        )
        .await
        .unwrap_err();
        assert!(matches!(err2, GitError::MissingObject(oid) if oid == missing_blob));

        // 3. Same-OID tree/parent type confusion -> ObjectTypeMismatch.
        let confused_commit = make_commit(
            empty_tree_oid,
            &[empty_tree_oid],
            1_700_000_000,
            "confused\n",
        );
        let confused_oid = compute_object_oid(format, ObjectKind::Commit, &confused_commit);
        let mut incoming_confused = HashMap::new();
        incoming_confused.insert(empty_tree_oid, (ObjectKind::Tree, Bytes::from(empty_tree)));
        incoming_confused.insert(
            confused_oid,
            (ObjectKind::Commit, Bytes::from(confused_commit)),
        );
        let err_type = verify_connectivity(
            &[confused_oid],
            &incoming_confused,
            Some((meta.as_ref(), &repo)),
            format,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err_type,
            GitError::ObjectTypeMismatch {
                oid,
                expected: ObjectKind::Commit,
                actual: ObjectKind::Tree,
            } if oid == empty_tree_oid
        ));

        // 4. Submodule gitlink (160000) passes even when absent.
        let ok_blob = b"ok".to_vec();
        let ok_blob_oid = compute_object_oid(format, ObjectKind::Blob, &ok_blob);
        let sub_tree = make_tree(&[
            ("100644", "file.txt", ok_blob_oid),
            ("160000", "vendor/lib", submod_commit),
        ]);
        let sub_tree_oid = compute_object_oid(format, ObjectKind::Tree, &sub_tree);
        let c_sub = make_commit(sub_tree_oid, &[], 1_700_000_000, "with submodule\n");
        let c_sub_oid = compute_object_oid(format, ObjectKind::Commit, &c_sub);
        let mut incoming3 = HashMap::new();
        incoming3.insert(ok_blob_oid, (ObjectKind::Blob, Bytes::from(ok_blob)));
        incoming3.insert(sub_tree_oid, (ObjectKind::Tree, Bytes::from(sub_tree)));
        incoming3.insert(c_sub_oid, (ObjectKind::Commit, Bytes::from(c_sub)));

        verify_connectivity(
            &[c_sub_oid],
            &incoming3,
            Some((meta.as_ref(), &repo)),
            format,
        )
        .await
        .unwrap();
    });
}

// 4. PackObjectReader: Inline Packs, Coalesced Reads, Trait Batching &
//    Fail-Fast

#[test]
fn reader_inline_hot_packs_coalesced_reads_and_git_object_reader_trait() {
    let ranges = vec![100..200, 250..300, 1000..1100, 1120..1200];
    assert_eq!(
        coalesce_ranges(&ranges, 100, 500),
        vec![100..300, 1000..1200]
    );

    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        // Inline hot pack: 0 ObjectStore reads.
        let inline_blob = b"hot inline blob".to_vec();
        let inline_oid = compute_object_oid(format, ObjectKind::Blob, &inline_blob);
        let (hot_pack, _) = write_pack_from_objects(format, &[(ObjectKind::Blob, &inline_blob)]);
        let hot_ingested = ingest_pack(
            hot_pack,
            "inline-1",
            format,
            PackLimits::native_default(),
            None,
            &[],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "inline-1", &hot_ingested, &meta, &objects, true);

        let (k, data) = reader.read(&inline_oid, 1024).await.unwrap().unwrap();
        assert_eq!(k, ObjectKind::Blob);
        assert_eq!(data.as_ref(), inline_blob.as_slice());
        assert_eq!(objects.range_read_count(), 0);

        // Remote pack with 4 adjacent blobs -> coalesces into 1 range read.
        let blobs: Vec<Vec<u8>> = (0..4)
            .map(|i| format!("remote blob number {i} with content").into_bytes())
            .collect();
        let blob_oids: Vec<Oid> = blobs
            .iter()
            .map(|b| compute_object_oid(format, ObjectKind::Blob, b))
            .collect();
        let raw_refs: Vec<(ObjectKind, &[u8])> = blobs
            .iter()
            .map(|b| (ObjectKind::Blob, b.as_slice()))
            .collect();
        let (remote_pack, _) = write_pack_from_objects(format, &raw_refs);
        let remote_ingested = ingest_pack(
            remote_pack,
            "remote-1",
            format,
            PackLimits::native_default(),
            None,
            &[],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "remote-1", &remote_ingested, &meta, &objects, false);

        objects.reset_counts();
        let fetched = reader.read_batch(&blob_oids).await.unwrap();
        assert_eq!(fetched.len(), 4);
        for (oid, expected) in blob_oids.iter().zip(blobs.iter()) {
            assert_eq!(fetched[oid].1.as_ref(), expected.as_slice());
        }
        assert_eq!(objects.range_read_count(), 1);

        // Verify `GitObjectReader::{headers, read_batch,
        // prefer_whole_pack_cache}` dispatch through the trait object using
        // coalesced batching.
        let trait_reader: Arc<dyn GitObjectReader> = Arc::new(PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        ));
        meta.reset_counts();
        objects.reset_counts();

        let headers = trait_reader.headers(&blob_oids).await.unwrap();
        assert_eq!(headers.len(), 4);
        assert_eq!(meta.lookup_calls(), 1);
        assert_eq!(objects.range_read_count(), 0);
        assert_eq!(objects.get_count(), 0);

        trait_reader.prefer_whole_pack_cache();
        let batch = trait_reader.read_batch(&blob_oids, 1024).await.unwrap();
        assert_eq!(batch.len(), 4);
        assert_eq!(objects.get_count(), 1);
        assert_eq!(objects.range_read_count(), 0);

        // `max_bytes` cap rejects BEFORE hitting ObjectStore.
        let fresh_reader = PackObjectReader::new(
            repo,
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );
        meta.reset_counts();
        objects.reset_counts();
        assert!(matches!(
            fresh_reader.read(&blob_oids[0], 5).await,
            Err(GitError::LimitExceeded(
                PackLimitExceeded::ObjectBytes { .. }
            ))
        ));
        assert_eq!(meta.lookup_calls(), 1);
        assert_eq!(objects.range_read_count(), 0);
        assert_eq!(objects.get_count(), 0);
    });
}

#[test]
fn reader_read_max_bytes_applies_to_target_not_larger_delta_base_and_fails_fast_on_corrupt_meta() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());

        let large_base = vec![b'B'; 16 * 1024];
        let small_delta =
            encode_copy_insert_delta(large_base.len(), 0, 80, b"01234567890123456789");
        let mut expected_small = large_base[..80].to_vec();
        expected_small.extend_from_slice(b"01234567890123456789");
        assert_eq!(expected_small.len(), 100);
        let small_oid = compute_object_oid(format, ObjectKind::Blob, &expected_small);

        let mut entries = Vec::new();
        let base_off = 12 + entries.len() as u64;
        compress_entry(ObjectKind::Blob, &large_base, &mut entries).unwrap();
        let small_off = 12 + entries.len() as u64;
        encode_entry_header(6, small_delta.len() as u64, &mut entries);
        encode_ofs_delta_offset(small_off - base_off, &mut entries);
        entries.extend_from_slice(&zlib_compress(&small_delta));
        let pack = finalize_pack(format, 2, &entries);

        let ingested = ingest_pack(
            pack,
            "delta-large-base",
            format,
            PackLimits::native_default(),
            None,
            &[],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "delta-large-base", &ingested, &meta, &objects, false);

        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        // max_bytes = 256 < 16 KiB base, > 100B target: MUST succeed in 1 RPC!
        meta.reset_counts();
        let (kind, bytes) = reader.read(&small_oid, 256).await.unwrap().unwrap();
        assert_eq!(kind, ObjectKind::Blob);
        assert_eq!(bytes.as_ref(), expected_small.as_slice());
        assert_eq!(meta.lookup_calls(), 1);
        assert_eq!(meta.lookup_with_bases_calls(), 1);

        // max_bytes = 50 < 100B target: MUST fail with ObjectBytes.
        assert!(matches!(
            reader.read(&small_oid, 50).await,
            Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                actual: 100,
                limit: 50
            }))
        ));

        // Corrupt metadata (`delta_base: None` on an on-disk OFS_DELTA) must
        // fail fast with `GitError::CorruptObject`.
        meta.with_repo_state_mut(&repo, |s| {
            s.objects.get_mut(&small_oid).unwrap().delta_base = None;
        });
        let corrupt_reader = PackObjectReader::new(
            repo,
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );
        assert!(matches!(
            corrupt_reader.read(&small_oid, 256).await,
            Err(GitError::CorruptObject { oid: Some(oid), .. }) if oid == small_oid
        ));
    });
}

// 5. build_pack: Filters, Haves, Deepen, Tag Peeling, Prefetch & Delta Fast
//    Path

#[test]
fn build_pack_filters_haves_deepen_and_tag_peeling() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        let small_blob = b"0123456789".to_vec(); // 10 bytes
        let deep_blob = vec![b'd'; 64]; // 64 bytes
        let big_blob = vec![b'X'; 200]; // 200 bytes
        let deep2_blob = b"deep-v2-data".to_vec(); // 12 bytes
        let side_blob = b"side-br!".to_vec(); // 8 bytes

        let small_oid = compute_object_oid(format, ObjectKind::Blob, &small_blob);
        let deep_oid = compute_object_oid(format, ObjectKind::Blob, &deep_blob);
        let big_oid = compute_object_oid(format, ObjectKind::Blob, &big_blob);
        let deep2_oid = compute_object_oid(format, ObjectKind::Blob, &deep2_blob);
        let side_oid = compute_object_oid(format, ObjectKind::Blob, &side_blob);

        let s1 = make_tree(&[("100644", "deep.txt", deep_oid)]);
        let s1_oid = compute_object_oid(format, ObjectKind::Tree, &s1);
        let t1 = make_tree(&[("100644", "small.txt", small_oid), ("40000", "sub", s1_oid)]);
        let t1_oid = compute_object_oid(format, ObjectKind::Tree, &t1);
        let c1 = make_commit(t1_oid, &[], 1_700_000_100, "c1\n");
        let c1_oid = compute_object_oid(format, ObjectKind::Commit, &c1);

        let t2 = make_tree(&[
            ("100644", "big.bin", big_oid),
            ("100644", "small.txt", small_oid),
            ("40000", "sub", s1_oid),
        ]);
        let t2_oid = compute_object_oid(format, ObjectKind::Tree, &t2);
        let c2 = make_commit(t2_oid, &[c1_oid], 1_700_000_200, "c2\n");
        let c2_oid = compute_object_oid(format, ObjectKind::Commit, &c2);

        let s2 = make_tree(&[("100644", "deep2.txt", deep2_oid)]);
        let s2_oid = compute_object_oid(format, ObjectKind::Tree, &s2);
        let t3 = make_tree(&[
            ("100644", "big.bin", big_oid),
            ("100644", "small.txt", small_oid),
            ("40000", "sub", s2_oid),
        ]);
        let t3_oid = compute_object_oid(format, ObjectKind::Tree, &t3);
        let c3 = make_commit(t3_oid, &[c2_oid], 1_700_000_300, "c3\n");
        let c3_oid = compute_object_oid(format, ObjectKind::Commit, &c3);

        let t4 = make_tree(&[("100644", "side.txt", side_oid)]);
        let t4_oid = compute_object_oid(format, ObjectKind::Tree, &t4);
        let c4 = make_commit(t4_oid, &[c1_oid], 1_700_000_250, "c4\n");
        let c4_oid = compute_object_oid(format, ObjectKind::Commit, &c4);

        let (seed_pack, _) = write_pack_from_objects(
            format,
            &[
                (ObjectKind::Blob, &small_blob),
                (ObjectKind::Blob, &deep_blob),
                (ObjectKind::Blob, &big_blob),
                (ObjectKind::Blob, &deep2_blob),
                (ObjectKind::Blob, &side_blob),
                (ObjectKind::Tree, &s1),
                (ObjectKind::Tree, &t1),
                (ObjectKind::Tree, &t2),
                (ObjectKind::Tree, &s2),
                (ObjectKind::Tree, &t3),
                (ObjectKind::Tree, &t4),
                (ObjectKind::Commit, &c1),
                (ObjectKind::Commit, &c2),
                (ObjectKind::Commit, &c3),
                (ObjectKind::Commit, &c4),
            ],
        );
        let ingested = ingest_pack(
            seed_pack,
            "seed",
            format,
            PackLimits::native_default(),
            None,
            &[c3_oid, c4_oid],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "seed", &ingested, &meta, &objects, false);
        meta.set_ref(&repo, RefName::new("refs/heads/main").unwrap(), c3_oid);
        meta.set_ref(&repo, RefName::new("refs/heads/side").unwrap(), c4_oid);

        // 1. Full build_pack for C3 (12 objects; excludes side branch C4).
        let full = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c3_oid],
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        let full_ids: Vec<Oid> =
            unpack_pack(&full.pack_bytes, format, PackLimits::native_default())
                .unwrap()
                .into_iter()
                .map(|o| o.oid)
                .collect();
        assert_eq!(full_ids.len(), 12);
        assert!(
            full_ids.contains(&c3_oid)
                && full_ids.contains(&deep_oid)
                && full_ids.contains(&big_oid)
        );
        assert!(!full_ids.contains(&c4_oid) && !full_ids.contains(&side_oid));

        // 2. `--filter=tree:0`: commits only.
        let tree0 = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c3_oid],
                filter: FetchFilter::TreeDepth(0),
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        let tree0_objs =
            unpack_pack(&tree0.pack_bytes, format, PackLimits::native_default()).unwrap();
        assert_eq!(tree0_objs.len(), 3);
        assert!(tree0_objs.iter().all(|o| o.kind == ObjectKind::Commit));

        // 3. `--filter=blob:none`: 3 commits + 5 trees, 0 blobs.
        let blob_none = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c3_oid],
                filter: FetchFilter::BlobNone,
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        let bn_objs =
            unpack_pack(&blob_none.pack_bytes, format, PackLimits::native_default()).unwrap();
        assert_eq!(bn_objs.len(), 8);
        assert!(bn_objs.iter().all(|o| o.kind != ObjectKind::Blob));

        // 4. `--filter=blob:limit=50`: keeps small (10B) & deep2 (12B), drops
        //    deep (64B) & big (200B).
        let blob_limit = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c3_oid],
                filter: FetchFilter::BlobLimit(50),
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        let bl_ids: Vec<Oid> =
            unpack_pack(&blob_limit.pack_bytes, format, PackLimits::native_default())
                .unwrap()
                .into_iter()
                .map(|o| o.oid)
                .collect();
        assert!(bl_ids.contains(&small_oid) && bl_ids.contains(&deep2_oid));
        assert!(!bl_ids.contains(&deep_oid) && !bl_ids.contains(&big_oid));

        // 5. `--filter=tree:1` and `--filter=tree:2`.
        let tree1 = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c3_oid],
                filter: FetchFilter::TreeDepth(1),
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        let t1_ids: Vec<Oid> = unpack_pack(&tree1.pack_bytes, format, PackLimits::native_default())
            .unwrap()
            .into_iter()
            .map(|o| o.oid)
            .collect();
        assert_eq!(t1_ids.len(), 6);
        assert!(
            t1_ids.contains(&t3_oid) && !t1_ids.contains(&s1_oid) && !t1_ids.contains(&small_oid)
        );

        let tree2 = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c3_oid],
                filter: FetchFilter::TreeDepth(2),
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        let t2_ids: Vec<Oid> = unpack_pack(&tree2.pack_bytes, format, PackLimits::native_default())
            .unwrap()
            .into_iter()
            .map(|o| o.oid)
            .collect();
        assert!(
            t2_ids.contains(&s2_oid) && t2_ids.contains(&small_oid) && t2_ids.contains(&big_oid)
        );
        assert!(!t2_ids.contains(&deep_oid) && !t2_ids.contains(&deep2_oid));

        // 6. Incremental negotiation with commit + non-commit `haves`
        //    (non-commit `have` excluded without triggering extra commit-graph
        //    RPCs).
        meta.reset_counts();
        let inc = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c3_oid],
                haves: vec![c1_oid, big_oid],
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            meta.prefetch_calls(),
            1,
            "non-commit have must not cause repeated prefetch_commit_graph calls"
        );
        let inc_ids: Vec<Oid> = unpack_pack(&inc.pack_bytes, format, PackLimits::native_default())
            .unwrap()
            .into_iter()
            .map(|o| o.oid)
            .collect();
        assert!(
            inc_ids.contains(&c3_oid) && inc_ids.contains(&c2_oid) && inc_ids.contains(&deep2_oid)
        );
        assert!(
            !inc_ids.contains(&c1_oid)
                && !inc_ids.contains(&big_oid)
                && !inc_ids.contains(&small_oid)
        );

        // 7. Shallow clone (`deepen = 1`) + unshallow (`deepen = 2`).
        let shallow1 = build_pack(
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
        .await
        .unwrap();
        assert_eq!(shallow1.shallow, vec![c3_oid]);
        assert!(shallow1.unshallow.is_empty());
        let sh1_commits: Vec<Oid> =
            unpack_pack(&shallow1.pack_bytes, format, PackLimits::native_default())
                .unwrap()
                .into_iter()
                .filter(|o| o.kind == ObjectKind::Commit)
                .map(|o| o.oid)
                .collect();
        assert_eq!(sh1_commits, vec![c3_oid]);

        let shallow2 = build_pack(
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
        assert_eq!(shallow2.shallow, vec![c2_oid]);
        assert_eq!(shallow2.unshallow, vec![c3_oid]);

        // 8. Annotated tag in `wants` includes both tag object and peeled
        //    commit.
        let tag_bytes = make_tag(c3_oid, ObjectKind::Commit, "v3", "release 3\n");
        let tag_oid = compute_object_oid(format, ObjectKind::Tag, &tag_bytes);
        let (tag_pack, _) = write_pack_from_objects(format, &[(ObjectKind::Tag, &tag_bytes)]);
        let tag_ingested = ingest_pack(
            tag_pack,
            "tag-pack",
            format,
            PackLimits::native_default(),
            Some(&reader),
            &[tag_oid],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "tag-pack", &tag_ingested, &meta, &objects, true);
        assert_eq!(reader.peel_tag(tag_oid).await.unwrap(), Some(c3_oid));
        let tag_built = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![tag_oid],
                filter: FetchFilter::TreeDepth(0),
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        let tag_unpacked =
            unpack_pack(&tag_built.pack_bytes, format, PackLimits::native_default()).unwrap();
        assert_eq!(tag_unpacked.len(), 4);
        assert!(
            tag_unpacked
                .iter()
                .any(|o| o.oid == tag_oid && o.kind == ObjectKind::Tag)
        );
    });
}

#[test]
fn shallow_deepening_with_have_deepen_relative_and_deepen_not() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        let mut raw_objs: Vec<(ObjectKind, Vec<u8>)> = Vec::new();
        let mut commits = Vec::new();
        let mut prev: Option<Oid> = None;
        for i in 1..=4 {
            let blob = format!("blob-{i}").into_bytes();
            let blob_oid = compute_object_oid(format, ObjectKind::Blob, &blob);
            let tree = make_tree(&[("100644", "f.txt", blob_oid)]);
            let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree);
            let parents: Vec<Oid> = prev.into_iter().collect();
            let commit = make_commit(
                tree_oid,
                &parents,
                1_700_000_000 + i * 100,
                &format!("c{i}\n"),
            );
            let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit);
            raw_objs.push((ObjectKind::Blob, blob));
            raw_objs.push((ObjectKind::Tree, tree));
            raw_objs.push((ObjectKind::Commit, commit));
            commits.push(commit_oid);
            prev = Some(commit_oid);
        }
        let [c1, c2, c3, c4] = [commits[0], commits[1], commits[2], commits[3]];
        let refs_slice: Vec<(ObjectKind, &[u8])> =
            raw_objs.iter().map(|(k, d)| (*k, d.as_slice())).collect();
        let (seed, _) = write_pack_from_objects(format, &refs_slice);
        let ingested = ingest_pack(
            seed,
            "shallow-seed",
            format,
            PackLimits::native_default(),
            None,
            &[c4],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "shallow-seed", &ingested, &meta, &objects, true);
        meta.set_ref(&repo, RefName::new("refs/heads/main").unwrap(), c4);
        meta.set_ref(&repo, RefName::new("refs/heads/base").unwrap(), c2);

        // 1. Deepen existing shallow commit with both `shallow C4` and `have
        //    C4`.
        let deepened = build_pack(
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
        .await
        .unwrap();
        assert_eq!(deepened.unshallow, vec![c4]);
        assert_eq!(deepened.shallow, vec![c3]);
        let deep_commits: Vec<Oid> =
            unpack_pack(&deepened.pack_bytes, format, PackLimits::native_default())
                .unwrap()
                .into_iter()
                .filter(|o| o.kind == ObjectKind::Commit)
                .map(|o| o.oid)
                .collect();
        assert_eq!(deep_commits, vec![c3]);

        // 2. `deepen-relative` + `deepen 1` from `shallow C3`.
        let rel = build_pack(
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
        .await
        .unwrap();
        assert_eq!(rel.unshallow, vec![c3]);
        assert_eq!(rel.shallow, vec![c2]);
        let rel_commits: Vec<Oid> =
            unpack_pack(&rel.pack_bytes, format, PackLimits::native_default())
                .unwrap()
                .into_iter()
                .filter(|o| o.kind == ObjectKind::Commit)
                .map(|o| o.oid)
                .collect();
        assert_eq!(rel_commits, vec![c2]);

        // 3. `deepen-not base` (C2): excludes C2 and C1, shallowing C3.
        let not_c2 = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c4],
                deepen: DeepenSpec {
                    not: vec!["base".to_string()],
                    ..DeepenSpec::default()
                },
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(not_c2.shallow, vec![c3]);
        let not_commits: Vec<Oid> =
            unpack_pack(&not_c2.pack_bytes, format, PackLimits::native_default())
                .unwrap()
                .into_iter()
                .filter(|o| o.kind == ObjectKind::Commit)
                .map(|o| o.oid)
                .collect();
        assert_eq!(not_commits.len(), 2);
        assert!(not_commits.contains(&c4) && not_commits.contains(&c3));
        assert!(!not_commits.contains(&c2) && !not_commits.contains(&c1));
    });
}

#[test]
fn build_pack_prefetches_commit_graph_caches_remote_pack_and_tracks_unindexed() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        let mut raw_objects: Vec<(ObjectKind, Vec<u8>)> = Vec::new();
        let mut prev_commit: Option<Oid> = None;
        for i in 0..10u32 {
            let leaf = format!("leaf payload version {i}\n").into_bytes();
            let leaf_oid = compute_object_oid(format, ObjectKind::Blob, &leaf);
            let t_deep = make_tree(&[("100644", "file.txt", leaf_oid)]);
            let t_deep_oid = compute_object_oid(format, ObjectKind::Tree, &t_deep);
            let t_mid = make_tree(&[("40000", "deep", t_deep_oid)]);
            let t_mid_oid = compute_object_oid(format, ObjectKind::Tree, &t_mid);
            let t_root = make_tree(&[("40000", "mid", t_mid_oid)]);
            let t_root_oid = compute_object_oid(format, ObjectKind::Tree, &t_root);
            let parents: Vec<Oid> = prev_commit.into_iter().collect();
            let commit = make_commit(
                t_root_oid,
                &parents,
                1_700_000_100 + i64::from(i) * 10,
                &format!("commit {i}\n"),
            );
            let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit);
            raw_objects.push((ObjectKind::Blob, leaf));
            raw_objects.push((ObjectKind::Tree, t_deep));
            raw_objects.push((ObjectKind::Tree, t_mid));
            raw_objects.push((ObjectKind::Tree, t_root));
            raw_objects.push((ObjectKind::Commit, commit));
            prev_commit = Some(commit_oid);
        }
        let tip_oid = prev_commit.unwrap();

        let obj_refs: Vec<(ObjectKind, &[u8])> = raw_objects
            .iter()
            .map(|(k, b)| (*k, b.as_slice()))
            .collect();
        let (pack_bytes, _) = write_pack_from_objects(format, &obj_refs);
        let ingested = ingest_pack(
            pack_bytes,
            "remote-chain",
            format,
            PackLimits::native_default(),
            Some(&reader),
            &[],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "remote-chain", &ingested, &meta, &objects, false);

        meta.reset_counts();
        objects.reset_counts();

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
        assert_eq!(meta.prefetch_calls(), 1);
        assert_eq!(objects.get_count(), 1);
        assert_eq!(objects.range_read_count(), 0);

        // Removing the tip from the commit-graph index exercises unindexed
        // fallback: `prefetch_commit_graph` must NOT double-query the tip.
        meta.with_repo_state_mut(&repo, |s| {
            s.commits.remove(&tip_oid);
        });
        meta.reset_counts();
        let unindexed_built = build_pack(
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
        assert_eq!(unindexed_built.shallow, vec![tip_oid]);
        assert_eq!(
            meta.prefetch_calls(),
            1,
            "unindexed tip must be queried once by prefetch and not double-queried in load_commit"
        );
    });
}

fn run_delta_single_rpc_and_ref_delta_fast_path(format: ObjectFormat) {
    futures::executor::block_on(async {
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());

        // Remote pack with a 3-hop delta chain:
        // base_blob <- OFS_DELTA d1 <- OFS_DELTA d2 <- REF_DELTA d3.
        let base_data = b"The quick brown fox jumps over the lazy dog.\n".repeat(16);
        let base_oid = compute_object_oid(format, ObjectKind::Blob, &base_data);

        let mut d1_data = base_data.clone();
        d1_data.extend_from_slice(b"delta hop 1\n");
        let d1_oid = compute_object_oid(format, ObjectKind::Blob, &d1_data);
        let d1_delta =
            encode_copy_insert_delta(base_data.len(), 0, base_data.len(), b"delta hop 1\n");

        let mut d2_data = d1_data.clone();
        d2_data.extend_from_slice(b"delta hop 2\n");
        let d2_oid = compute_object_oid(format, ObjectKind::Blob, &d2_data);
        let d2_delta = encode_copy_insert_delta(d1_data.len(), 0, d1_data.len(), b"delta hop 2\n");

        let mut d3_data = d2_data.clone();
        d3_data.extend_from_slice(b"delta hop 3\n");
        let d3_oid = compute_object_oid(format, ObjectKind::Blob, &d3_data);
        let d3_delta = encode_copy_insert_delta(d2_data.len(), 0, d2_data.len(), b"delta hop 3\n");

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

        let mut body = Vec::new();
        let base_off = 12u64 + body.len() as u64;
        compress_entry(ObjectKind::Blob, &base_data, &mut body).unwrap();

        let d1_off = 12u64 + body.len() as u64;
        encode_entry_header(6, d1_delta.len() as u64, &mut body);
        encode_ofs_delta_offset(d1_off - base_off, &mut body);
        body.extend_from_slice(&zlib_compress(&d1_delta));

        let d2_off = 12u64 + body.len() as u64;
        encode_entry_header(6, d2_delta.len() as u64, &mut body);
        encode_ofs_delta_offset(d2_off - d1_off, &mut body);
        body.extend_from_slice(&zlib_compress(&d2_delta));

        encode_entry_header(7, d3_delta.len() as u64, &mut body);
        body.extend_from_slice(d2_oid.as_bytes());
        body.extend_from_slice(&zlib_compress(&d3_delta));

        compress_entry(ObjectKind::Tree, &tree_base, &mut body).unwrap();
        compress_entry(ObjectKind::Commit, &c1, &mut body).unwrap();
        compress_entry(ObjectKind::Tree, &tree_tip, &mut body).unwrap();
        compress_entry(ObjectKind::Commit, &c2, &mut body).unwrap();

        let raw_pack = finalize_pack(format, 8, &body);
        let ingested = ingest_pack(
            raw_pack,
            "delta-remote",
            format,
            PackLimits::native_default(),
            None,
            &[],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "delta-remote", &ingested, &meta, &objects, false);

        // 1. Single-object read resolves the uncached 3-hop delta chain in
        //    EXACTLY ONE metadata RPC (`lookup_calls == 1`) and 1 range read!
        let single_reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );
        meta.reset_counts();
        objects.reset_counts();
        let (kind, got_d3) = single_reader
            .read(&d3_oid, PackLimits::native_default().max_object_bytes)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kind, ObjectKind::Blob);
        assert_eq!(got_d3.as_ref(), d3_data.as_slice());
        assert_eq!(
            meta.lookup_calls(),
            1,
            "uncached single-object delta read must use exactly 1 metadata RPC"
        );
        assert_eq!(meta.lookup_with_bases_calls(), 1);
        assert_eq!(objects.range_read_count(), 1);
        assert_eq!(objects.get_count(), 0);

        // 2. Full-clone `build_pack` preserves all 3 in-pack deltas as
        //    REF_DELTA without recompression and unpacks standalone.
        let full_reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );
        meta.reset_counts();
        objects.reset_counts();
        let full_pack = build_pack(
            &full_reader,
            &PackBuildRequest {
                wants: vec![c2_oid],
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(full_pack.object_count, 8);
        assert_eq!(objects.get_count(), 1);
        assert_eq!(objects.range_read_count(), 0);
        assert_eq!(meta.prefetch_calls(), 1);
        assert_eq!(
            meta.lookup_with_bases_calls(),
            1,
            "only root trees call read_batch; in-pack deltas emit directly without read_batch"
        );

        let (base_count, ref_delta_count, ofs_delta_count) =
            scan_pack_entry_kinds(&full_pack.pack_bytes, format, full_pack.object_count);
        assert_eq!(ofs_delta_count, 0);
        assert_eq!(ref_delta_count, 3, "d1, d2, d3 must emit as REF_DELTA");
        assert_eq!(base_count, 5);

        let unpacked =
            unpack_pack(&full_pack.pack_bytes, format, PackLimits::native_default()).unwrap();
        let by_oid: HashMap<Oid, Bytes> = unpacked.into_iter().map(|u| (u.oid, u.data)).collect();
        assert_eq!(by_oid[&base_oid].as_ref(), base_data.as_slice());
        assert_eq!(by_oid[&d1_oid].as_ref(), d1_data.as_slice());
        assert_eq!(by_oid[&d2_oid].as_ref(), d2_data.as_slice());
        assert_eq!(by_oid[&d3_oid].as_ref(), d3_data.as_slice());

        // 3. Incremental fetch excluding `base_blob`: `d1` reconstructs as Base
        //    while `d2` and `d3` stay `REF_DELTA`.
        let inc_reader = PackObjectReader::new(
            repo,
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );
        let inc_pack = build_pack(
            &inc_reader,
            &PackBuildRequest {
                wants: vec![c2_oid],
                haves: vec![c1_oid],
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(inc_pack.object_count, 5);
        let (inc_bases, inc_refs, inc_ofs) =
            scan_pack_entry_kinds(&inc_pack.pack_bytes, format, inc_pack.object_count);
        assert_eq!(inc_ofs, 0);
        assert_eq!(inc_refs, 2, "d2 and d3 stay REF_DELTA");
        assert_eq!(
            inc_bases, 3,
            "c2, tree_tip, and reconstructed d1 emit as Base"
        );

        let inc_by_oid: HashMap<Oid, Bytes> =
            unpack_pack(&inc_pack.pack_bytes, format, PackLimits::native_default())
                .unwrap()
                .into_iter()
                .map(|u| (u.oid, u.data))
                .collect();
        assert_eq!(inc_by_oid[&d1_oid].as_ref(), d1_data.as_slice());
        assert_eq!(inc_by_oid[&d2_oid].as_ref(), d2_data.as_slice());
        assert_eq!(inc_by_oid[&d3_oid].as_ref(), d3_data.as_slice());
    });
}

#[test]
fn delta_single_rpc_and_ref_delta_fast_path_sha1() {
    run_delta_single_rpc_and_ref_delta_fast_path(ObjectFormat::Sha1);
}

#[test]
fn delta_single_rpc_and_ref_delta_fast_path_sha256() {
    run_delta_single_rpc_and_ref_delta_fast_path(ObjectFormat::Sha256);
}

#[test]
fn build_pack_breaks_cross_pack_ref_delta_chains_exceeding_max_delta_depth() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());
        let tight_depth = PackLimits {
            max_delta_depth: 2,
            ..PackLimits::native_default()
        };

        // Construct a 5-object cross-pack delta chain `b0 <- b1 <- b2 <- b3 <-
        // b4`:
        // - Pack 1 holds `b0 <- b1 <- b2` (depth 2 <= max_delta_depth).
        // - Pack 2 (thin pack) holds `b3` (REF_DELTA on b2) and `b4` (REF_DELTA
        //   on b3) + tree/commit referencing all 5 blobs.
        // Because SQLite `commit_push` uses `INSERT OR IGNORE`, `b2`'s indexed
        // row continues pointing to Pack 1 (`delta_base: Some(b1)`), producing
        // a 4-hop logical chain `b4 -> b3 -> b2 -> b1 -> b0` across packs!
        let b0 = b"cross-pack delta base payload with enough shared prefix bytes\n".repeat(4);
        let b0_oid = compute_object_oid(format, ObjectKind::Blob, &b0);

        let mut chain_data = vec![b0];
        let mut chain_oids = vec![b0_oid];
        let mut chain_deltas = Vec::new();
        for hop in 1..=4usize {
            let prev = chain_data.last().unwrap();
            let suffix = format!("hop-{hop}\n");
            let delta = encode_copy_insert_delta(prev.len(), 0, prev.len(), suffix.as_bytes());
            let mut next = prev.clone();
            next.extend_from_slice(suffix.as_bytes());
            let next_oid = compute_object_oid(format, ObjectKind::Blob, &next);
            chain_deltas.push(delta);
            chain_data.push(next);
            chain_oids.push(next_oid);
        }

        // Pack 1: b0 (Base), b1 (OFS -> b0), b2 (OFS -> b1).
        let mut p1_body = Vec::new();
        let off0 = 12u64;
        compress_entry(ObjectKind::Blob, &chain_data[0], &mut p1_body).unwrap();
        let off1 = 12u64 + p1_body.len() as u64;
        encode_entry_header(6, chain_deltas[0].len() as u64, &mut p1_body);
        encode_ofs_delta_offset(off1 - off0, &mut p1_body);
        p1_body.extend_from_slice(&zlib_compress(&chain_deltas[0]));
        let off2 = 12u64 + p1_body.len() as u64;
        encode_entry_header(6, chain_deltas[1].len() as u64, &mut p1_body);
        encode_ofs_delta_offset(off2 - off1, &mut p1_body);
        p1_body.extend_from_slice(&zlib_compress(&chain_deltas[1]));
        let pack1 = finalize_pack(format, 3, &p1_body);

        let ingested1 = ingest_pack(pack1, "pack-1", format, tight_depth, None, &[])
            .await
            .unwrap();
        store_ingested_pack(&repo, "pack-1", &ingested1, &meta, &objects, false);

        // Pack 2 (thin): b3 (REF -> b2), b4 (REF -> b3), tree, commit.
        let tree = make_tree(&[
            ("100644", "b0.txt", chain_oids[0]),
            ("100644", "b1.txt", chain_oids[1]),
            ("100644", "b2.txt", chain_oids[2]),
            ("100644", "b3.txt", chain_oids[3]),
            ("100644", "b4.txt", chain_oids[4]),
        ]);
        let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_700_000_500, "deep chain\n");
        let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit);

        let mut p2_body = Vec::new();
        encode_entry_header(7, chain_deltas[2].len() as u64, &mut p2_body);
        p2_body.extend_from_slice(chain_oids[2].as_bytes());
        p2_body.extend_from_slice(&zlib_compress(&chain_deltas[2]));
        encode_entry_header(7, chain_deltas[3].len() as u64, &mut p2_body);
        p2_body.extend_from_slice(chain_oids[3].as_bytes());
        p2_body.extend_from_slice(&zlib_compress(&chain_deltas[3]));
        compress_entry(ObjectKind::Tree, &tree, &mut p2_body).unwrap();
        compress_entry(ObjectKind::Commit, &commit, &mut p2_body).unwrap();
        let pack2 = finalize_pack(format, 4, &p2_body);

        let ingest_reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            tight_depth,
        );
        let ingested2 = ingest_pack(
            pack2,
            "pack-2",
            format,
            tight_depth,
            Some(&ingest_reader),
            &[commit_oid],
        )
        .await
        .unwrap();

        // Persist Pack 2 with `INSERT OR IGNORE` semantics (keeping Pack 1's
        // `b2` row whose `delta_base` is `Some(b1)`).
        objects.insert(
            pack_object_key(&repo, "pack-2"),
            ingested2.pack_bytes.clone(),
        );
        let new_only_locs: Vec<PackLocation> = ingested2
            .objects
            .into_iter()
            .filter(|loc| loc.oid != chain_oids[2])
            .collect();
        meta.add_pack(
            &repo,
            PackMeta {
                pack_id: "pack-2".into(),
                level: 0,
                byte_size: ingested2.pack_bytes.len() as u64,
                object_count: ingested2.object_count,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: 1_700_000_500,
                clean: false,
            },
            new_only_locs,
            ingested2.commits,
        );

        // Build pack with `max_delta_depth = 2`: must break the chain at `b3`
        // (reconstructing `b3` as Base so depth resets to 0) and emit a pack
        // that unpacks cleanly under `max_delta_depth = 2`!
        let build_reader = PackObjectReader::new(
            repo,
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            tight_depth,
        );
        let built = build_pack(
            &build_reader,
            &PackBuildRequest {
                wants: vec![commit_oid],
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(built.object_count, 7);

        let (base_count, ref_delta_count, ofs_delta_count) =
            scan_pack_entry_kinds(&built.pack_bytes, format, built.object_count);
        assert_eq!(ofs_delta_count, 0);
        // b1 -> b0 (depth 1), b2 -> b1 (depth 2), b3 broken -> Base (depth 0),
        // b4 -> b3 (depth 1) => 3 REF_DELTAs + 4 Bases (commit, tree, b0, b3).
        assert_eq!(ref_delta_count, 3);
        assert_eq!(base_count, 4);

        let unpacked = unpack_pack(&built.pack_bytes, format, tight_depth).unwrap();
        assert_eq!(unpacked.len(), 7);
        let by_oid: HashMap<Oid, Bytes> = unpacked.into_iter().map(|u| (u.oid, u.data)).collect();
        for (oid, expected) in chain_oids.iter().zip(chain_data.iter()) {
            assert_eq!(by_oid[oid].as_ref(), expected.as_slice());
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
        created_at_secs: 1_700_000_000,
        clean: false,
    };

    assert!(!should_compact(&[], &policy));

    let mut packs: Vec<PackMeta> = (0..15)
        .map(|i| make_pack(&format!("l0-{i}"), 0, 1024, PackState::Active))
        .collect();
    for i in 0..20 {
        packs.push(make_pack(
            &format!("ret-{i}"),
            0,
            64 * 1024 * 1024,
            PackState::Retiring {
                retiring_at_secs: 1_700_000_900,
            },
        ));
    }
    for i in 0..5 {
        packs.push(make_pack(
            &format!("l1-{i}"),
            1,
            64 * 1024 * 1024,
            PackState::Active,
        ));
    }
    assert!(!should_compact(&packs, &policy));

    packs.push(make_pack("l0-15", 0, 1024, PackState::Active));
    assert!(should_compact(&packs, &policy));

    let big_l0 = vec![make_pack("big-l0", 0, 32 * 1024 * 1024, PackState::Active)];
    assert!(should_compact(&big_l0, &policy));
}

#[test]
fn compaction_merges_l0_packs_prunes_orphans_preserves_keep_refs_and_batches_commits() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());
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

        // Compress `verbatim_blob` with `Compression::none()` to prove verbatim
        // zero-recompression copying during compaction.
        let mut verbatim_raw_entry = Vec::new();
        encode_entry_header(
            ObjectKind::Blob.as_u8(),
            verbatim_blob.len() as u64,
            &mut verbatim_raw_entry,
        );
        {
            let mut enc = ZlibEncoder::new(&mut verbatim_raw_entry, Compression::none());
            enc.write_all(&verbatim_blob).unwrap();
            enc.finish().unwrap();
        }

        let mut p1_body = Vec::new();
        compress_entry(ObjectKind::Blob, &blob1, &mut p1_body).unwrap();
        p1_body.extend_from_slice(&verbatim_raw_entry);
        compress_entry(ObjectKind::Tree, &tree1, &mut p1_body).unwrap();
        compress_entry(ObjectKind::Commit, &commit1, &mut p1_body).unwrap();
        compress_entry(ObjectKind::Blob, &orphan_blob, &mut p1_body).unwrap();
        compress_entry(ObjectKind::Tree, &orphan_tree, &mut p1_body).unwrap();
        compress_entry(ObjectKind::Commit, &orphan_commit, &mut p1_body).unwrap();
        let pack1_bytes = finalize_pack(format, 7, &p1_body);

        let ingested1 = ingest_pack(pack1_bytes, "pack-l0-1", format, limits, None, &[])
            .await
            .unwrap();
        store_ingested_pack(&repo, "pack-l0-1", &ingested1, &meta, &objects, true);

        // Pack 2 (remote L0): OFS_DELTA on unreachable base, subtree, gitlink,
        // and chained annotated tags.
        let orphan_delta_base = b"base prefix that will be pruned after compaction!".to_vec();
        let orphan_delta_base_oid =
            compute_object_oid(format, ObjectKind::Blob, &orphan_delta_base);
        let blob2_suffix = b" + reachable delta suffix";
        let mut blob2 = orphan_delta_base.clone();
        blob2.extend_from_slice(blob2_suffix);
        let blob2_oid = compute_object_oid(format, ObjectKind::Blob, &blob2);
        let ofs_delta_instructions = encode_copy_insert_delta(
            orphan_delta_base.len(),
            0,
            orphan_delta_base.len(),
            blob2_suffix,
        );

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

        let mut p2_body = Vec::new();
        let base_off = 12u64;
        compress_entry(ObjectKind::Blob, &orphan_delta_base, &mut p2_body).unwrap();
        let delta_off = 12u64 + p2_body.len() as u64;
        encode_entry_header(6, ofs_delta_instructions.len() as u64, &mut p2_body);
        encode_ofs_delta_offset(delta_off - base_off, &mut p2_body);
        p2_body.extend_from_slice(&zlib_compress(&ofs_delta_instructions));
        compress_entry(ObjectKind::Blob, &sub_blob, &mut p2_body).unwrap();
        compress_entry(ObjectKind::Tree, &sub_tree, &mut p2_body).unwrap();
        compress_entry(ObjectKind::Tree, &tree2, &mut p2_body).unwrap();
        compress_entry(ObjectKind::Commit, &commit2, &mut p2_body).unwrap();
        compress_entry(ObjectKind::Tag, &tag_inner, &mut p2_body).unwrap();
        compress_entry(ObjectKind::Tag, &tag_outer, &mut p2_body).unwrap();
        let pack2_bytes = finalize_pack(format, 8, &p2_body);

        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            limits,
        );
        let ingested2 = ingest_pack(
            pack2_bytes,
            "pack-l0-2",
            format,
            limits,
            Some(&reader),
            &[commit2_oid, tag_outer_oid],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "pack-l0-2", &ingested2, &meta, &objects, false);

        // Pack 3 (remote thin L0): commit reachable ONLY from `refs/tngl/keep/`
        // plus blob pinned via `extra_roots`.
        let keep_suffix = b"patch line added in PR #42\n";
        let mut keep_blob = blob1.clone();
        keep_blob.extend_from_slice(keep_suffix);
        let keep_blob_oid = compute_object_oid(format, ObjectKind::Blob, &keep_blob);
        let ref_delta_instructions =
            encode_copy_insert_delta(blob1.len(), 0, blob1.len(), keep_suffix);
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

        let mut p3_body = Vec::new();
        encode_entry_header(7, ref_delta_instructions.len() as u64, &mut p3_body);
        p3_body.extend_from_slice(blob1_oid.as_bytes());
        p3_body.extend_from_slice(&zlib_compress(&ref_delta_instructions));
        compress_entry(ObjectKind::Tree, &keep_tree, &mut p3_body).unwrap();
        compress_entry(ObjectKind::Commit, &keep_commit, &mut p3_body).unwrap();
        compress_entry(ObjectKind::Blob, &extra_blob, &mut p3_body).unwrap();
        let pack3_bytes = finalize_pack(format, 4, &p3_body);

        let ingested3 = ingest_pack(
            pack3_bytes,
            "pack-l0-3",
            format,
            limits,
            Some(&reader),
            &[keep_commit_oid],
        )
        .await
        .unwrap();
        assert_eq!(ingested3.object_count, 5);
        store_ingested_pack(&repo, "pack-l0-3", &ingested3, &meta, &objects, false);

        // Already-retiring pack must not be re-added to `retire_pack_ids`.
        meta.add_pack(
            &repo,
            PackMeta {
                pack_id: "pack-already-retiring".to_string(),
                level: 0,
                byte_size: 32,
                object_count: 1,
                inline_bytes: None,
                state: PackState::Retiring {
                    retiring_at_secs: 1_700_000_500,
                },
                created_at_secs: 1_699_999_000,
                clean: false,
            },
            Vec::new(),
            Vec::new(),
        );

        meta.set_ref(&repo, RefName::new("refs/heads/main").unwrap(), commit2_oid);
        meta.set_ref(
            &repo,
            RefName::new("refs/tags/v1-chain").unwrap(),
            tag_outer_oid,
        );
        meta.set_ref(
            &repo,
            RefName::new("refs/tngl/keep/pr-42").unwrap(),
            keep_commit_oid,
        );

        let compact_reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            limits,
        );
        meta.reset_counts();
        objects.reset_counts();

        let compacted = compact_packs(&compact_reader, "pack-l1-compacted", &[extra_blob_oid])
            .await
            .unwrap();

        // Compaction batches all 3 commits into 1 `prefetch_commit_graph` call
        // and eagerly caches both small remote packs (2 GETs, 0 range reads).
        assert_eq!(meta.prefetch_calls(), 1);
        assert_eq!(objects.get_count(), 2);
        assert_eq!(objects.range_read_count(), 0);

        assert_eq!(compacted.pack_id, "pack-l1-compacted");
        assert!(!compacted.clean);
        assert_eq!(compacted.byte_size, compacted.pack_bytes.len() as u64);
        assert_eq!(
            compacted.retire_pack_ids,
            vec!["pack-l0-1", "pack-l0-2", "pack-l0-3"]
        );

        let expected_retained: HashMap<Oid, (ObjectKind, &[u8])> = HashMap::from([
            (commit1_oid, (ObjectKind::Commit, commit1.as_slice())),
            (commit2_oid, (ObjectKind::Commit, commit2.as_slice())),
            (
                keep_commit_oid,
                (ObjectKind::Commit, keep_commit.as_slice()),
            ),
            (tag_outer_oid, (ObjectKind::Tag, tag_outer.as_slice())),
            (tag_inner_oid, (ObjectKind::Tag, tag_inner.as_slice())),
            (tree1_oid, (ObjectKind::Tree, tree1.as_slice())),
            (tree2_oid, (ObjectKind::Tree, tree2.as_slice())),
            (sub_tree_oid, (ObjectKind::Tree, sub_tree.as_slice())),
            (keep_tree_oid, (ObjectKind::Tree, keep_tree.as_slice())),
            (blob1_oid, (ObjectKind::Blob, blob1.as_slice())),
            (
                verbatim_blob_oid,
                (ObjectKind::Blob, verbatim_blob.as_slice()),
            ),
            (blob2_oid, (ObjectKind::Blob, blob2.as_slice())),
            (sub_blob_oid, (ObjectKind::Blob, sub_blob.as_slice())),
            (keep_blob_oid, (ObjectKind::Blob, keep_blob.as_slice())),
            (extra_blob_oid, (ObjectKind::Blob, extra_blob.as_slice())),
        ]);

        assert_eq!(compacted.object_count, expected_retained.len() as u64);
        assert_eq!(compacted.objects.len(), expected_retained.len());
        assert_eq!(compacted.pruned_objects, 5);
        assert!(
            compacted
                .objects
                .iter()
                .all(|loc| loc.pack_id == "pack-l1-compacted")
        );
        let compacted_locs: HashMap<Oid, &PackLocation> =
            compacted.objects.iter().map(|l| (l.oid, l)).collect();
        // `keep_blob` is a REF_DELTA on surviving `blob1` -> preserved as an
        // intra-pack delta emitted after its base without decompression.
        assert_eq!(compacted_locs[&keep_blob_oid].delta_base, Some(blob1_oid));
        assert!(
            compacted_locs[&keep_blob_oid].pack_offset > compacted_locs[&blob1_oid].pack_offset
        );
        // `blob2` was an OFS_DELTA on pruned `orphan_delta_base` ->
        // reconstructed as a standalone base entry.
        assert_eq!(compacted_locs[&blob2_oid].delta_base, None);
        assert!(compacted.objects.iter().all(|loc| {
            if loc.oid == keep_blob_oid {
                loc.delta_base == Some(blob1_oid)
            } else {
                loc.delta_base.is_none()
            }
        }));

        // Verify zero-recompression verbatim copy of `verbatim_blob`.
        let verbatim_loc = compacted
            .objects
            .iter()
            .find(|l| l.oid == verbatim_blob_oid)
            .unwrap();
        let start = verbatim_loc.pack_offset as usize;
        let end = start + verbatim_loc.compressed_len as usize;
        assert_eq!(
            &compacted.pack_bytes[start..end],
            verbatim_raw_entry.as_slice()
        );

        // Unpack standalone and verify retained vs pruned objects.
        let unpacked_map: HashMap<Oid, (ObjectKind, Bytes)> =
            unpack_pack(&compacted.pack_bytes, format, limits)
                .unwrap()
                .into_iter()
                .map(|u| (u.oid, (u.kind, u.data)))
                .collect();
        assert_eq!(unpacked_map.len(), expected_retained.len());
        for (oid, (expected_kind, expected_bytes)) in &expected_retained {
            let (kind, data) = unpacked_map.get(oid).unwrap();
            assert_eq!(kind, expected_kind);
            assert_eq!(data.as_ref(), *expected_bytes);
        }
        assert!(!unpacked_map.contains_key(&orphan_blob_oid));
        assert!(!unpacked_map.contains_key(&orphan_tree_oid));
        assert!(!unpacked_map.contains_key(&orphan_commit_oid));
        assert!(!unpacked_map.contains_key(&orphan_delta_base_oid));

        // Verify every object reads back from the compacted L1 pack alone.
        let post_meta = new_meta(&repo);
        let post_objects = Arc::new(MemObjectStore::new());
        let l1_meta = compacted.to_pack_meta(1_700_000_200, 0);
        assert_eq!(l1_meta.level, 1);
        assert!(l1_meta.inline_bytes.is_none());
        assert!(!l1_meta.clean);
        post_objects.insert(
            pack_object_key(&repo, &compacted.pack_id),
            compacted.pack_bytes.clone(),
        );
        post_meta.add_pack(&repo, l1_meta, compacted.objects.clone(), Vec::new());

        let post_reader = PackObjectReader::new(
            repo,
            format,
            Arc::clone(&post_meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&post_objects) as Arc<dyn ObjectStore>,
            limits,
        );
        for (oid, (expected_kind, expected_bytes)) in &expected_retained {
            let (kind, data) = post_reader
                .read(oid, limits.max_object_bytes)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(kind, *expected_kind);
            assert_eq!(data.as_ref(), *expected_bytes);
        }
        assert!(
            post_reader
                .read(&orphan_commit_oid, limits.max_object_bytes)
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn compaction_handles_zero_refs_and_rejects_pack_id_collision_sha256() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha256;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());
        let limits = PackLimits::native_default();

        let orphan = b"all refs deleted";
        let (pack_bytes, _) =
            write_pack_from_objects(format, &[(ObjectKind::Blob, orphan.as_slice())]);
        let ingested = ingest_pack(pack_bytes, "l0-only", format, limits, None, &[])
            .await
            .unwrap();
        store_ingested_pack(&repo, "l0-only", &ingested, &meta, &objects, true);

        let reader = PackObjectReader::new(
            repo,
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            limits,
        );

        assert!(matches!(
            compact_packs(&reader, "l0-only", &[]).await,
            Err(GitError::Pack(_))
        ));
        assert!(matches!(
            compact_packs(&reader, "", &[]).await,
            Err(GitError::Pack(_))
        ));

        let compacted = compact_packs(&reader, "l1-empty", &[]).await.unwrap();
        assert_eq!(compacted.object_count, 0);
        assert!(!compacted.clean);
        assert_eq!(compacted.pruned_objects, 1);
        assert_eq!(compacted.retire_pack_ids, vec!["l0-only"]);
        assert_eq!(compacted.pack_bytes, empty_pack(format).0);
        assert!(
            unpack_pack(&compacted.pack_bytes, format, limits)
                .unwrap()
                .is_empty()
        );

        let policy = CompactionPolicy::default();
        let now = UnixSeconds::new(1_700_000_300);
        let retiring_at = now.saturating_add_secs(policy.retire_grace_secs);
        let plan = compacted.clone().into_plan(now, 64 * 1024);
        assert_eq!(plan.new_pack.level, 1);
        assert!(plan.new_pack.inline_bytes.is_some());
        assert!(!plan.new_pack.clean);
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
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let objects = Arc::new(MemObjectStore::new());
        let limits = PackLimits::native_default();

        let blob = b"clean compaction fixture payload\n";
        let blob_oid = compute_object_oid(format, ObjectKind::Blob, blob);
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_700_000_000, "initial\n");
        let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit);
        let tag = make_tag(commit_oid, ObjectKind::Commit, "v1.0", "release 1.0\n");
        let tag_oid = compute_object_oid(format, ObjectKind::Tag, &tag);

        let (pack_bytes, _) = write_pack_from_objects(
            format,
            &[
                (ObjectKind::Blob, blob.as_slice()),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Commit, commit.as_slice()),
                (ObjectKind::Tag, tag.as_slice()),
            ],
        );
        let ingested = ingest_pack(pack_bytes, "l0-public", format, limits, None, &[])
            .await
            .unwrap();
        store_ingested_pack(&repo, "l0-public", &ingested, &meta, &objects, false);

        meta.set_ref(&repo, RefName::new("refs/heads/main").unwrap(), commit_oid);
        meta.set_ref(&repo, RefName::new("refs/tags/v1.0").unwrap(), tag_oid);

        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            limits,
        );

        // 1. Public refs only, no extra_roots: compacted.clean is true;
        //    to_pack_meta().clean is true for remote packs and false when
        //    inline.
        let public_compacted = compact_packs(&reader, "l1-public", &[]).await.unwrap();
        assert!(public_compacted.clean);
        let remote_meta = public_compacted.to_pack_meta(1_700_000_100, 0);
        assert!(remote_meta.inline_bytes.is_none());
        assert!(remote_meta.clean);
        let inline_meta = public_compacted.to_pack_meta(1_700_000_100, 64 * 1024);
        assert!(inline_meta.inline_bytes.is_some());
        assert!(!inline_meta.clean);

        // 2. Caller-supplied extra_roots disqualifies clean even with public
        //    refs.
        let extra_root_compacted = compact_packs(&reader, "l1-extra", &[blob_oid])
            .await
            .unwrap();
        assert!(!extra_root_compacted.clean);
        assert!(!extra_root_compacted.to_pack_meta(1_700_000_100, 0).clean);

        // 3. Adding a reserved `refs/tngl/keep/*` ref disqualifies clean.
        meta.set_ref(
            &repo,
            RefName::new("refs/tngl/keep/pr-1").unwrap(),
            commit_oid,
        );
        let keep_compacted = compact_packs(&reader, "l1-keep", &[]).await.unwrap();
        assert!(!keep_compacted.clean);
        assert!(!keep_compacted.to_pack_meta(1_700_000_100, 0).clean);
    });
}

// 7. Remote Git Smart HTTP Client (Protocol v2 + v1, SHA-1 + SHA-256)

fn ok_response(body: impl Into<Bytes>) -> Result<HttpResponse, PortError> {
    Ok(ok_bytes_response(body))
}

fn build_sample_repo_pack(
    format: ObjectFormat,
) -> (Oid, Oid, Oid, RefSnapshot, BTreeMap<RefName, Oid>, Bytes) {
    let blob = b"remote imported content\n".to_vec();
    let blob_oid = compute_object_oid(format, ObjectKind::Blob, &blob);
    let tree = make_tree(&[("100644", "hello.txt", blob_oid)]);
    let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree);
    let commit1 = make_commit(tree_oid, &[], 1_700_000_000, "remote base\n");
    let commit1_oid = compute_object_oid(format, ObjectKind::Commit, &commit1);
    let commit2 = make_commit(tree_oid, &[commit1_oid], 1_700_000_100, "remote tip\n");
    let commit2_oid = compute_object_oid(format, ObjectKind::Commit, &commit2);
    let tag = make_tag(commit2_oid, ObjectKind::Commit, "v1.0", "release v1.0\n");
    let tag_oid = compute_object_oid(format, ObjectKind::Tag, &tag);

    let (pack, _) = write_pack_from_objects(
        format,
        &[
            (ObjectKind::Blob, &blob),
            (ObjectKind::Tree, &tree),
            (ObjectKind::Commit, &commit1),
            (ObjectKind::Commit, &commit2),
            (ObjectKind::Tag, &tag),
        ],
    );

    let mut refs = BTreeMap::new();
    refs.insert(RefName::new("refs/heads/main").unwrap(), commit2_oid);
    refs.insert(RefName::new("refs/tags/v1.0").unwrap(), tag_oid);
    let mut peeled = BTreeMap::new();
    peeled.insert(RefName::new("refs/tags/v1.0").unwrap(), commit2_oid);
    let snapshot = RefSnapshot {
        default_branch: BranchName::new("main").unwrap(),
        refs,
    };

    (commit1_oid, commit2_oid, tag_oid, snapshot, peeled, pack)
}

#[test]
fn remote_v2_discover_and_fetch_sha256() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha256;
        let (commit1_oid, commit2_oid, tag_oid, snapshot, peeled, pack_bytes) =
            build_sample_repo_pack(format);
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
                return ok_response(advertise_upload_pack_v2(format, None));
            }

            assert_eq!(req.method, http::Method::POST);
            assert_eq!(req.url.path(), "/org/repo.git/git-upload-pack");
            let body = req.body.as_deref().unwrap_or(&[]);
            match parse_upload_pack_request(body, format).unwrap() {
                UploadPackRequest::V2LsRefs(ls_req) => {
                    assert!(ls_req.peel && ls_req.symrefs && ls_req.unborn);
                    ok_response(format_ls_refs_response(&ls_req, &snapshot, &peeled))
                }
                UploadPackRequest::V2Fetch(fetch_req) => {
                    assert_eq!(fetch_req.negotiation, FetchNegotiation::Done);
                    assert!(fetch_req.pack_options.ofs_delta && fetch_req.no_progress);
                    assert_eq!(fetch_req.wants, vec![commit2_oid, tag_oid]);
                    assert_eq!(fetch_req.haves, vec![commit1_oid]);
                    let progress = vec!["Counting objects: 5, done.".to_string()];
                    let resp = format_v2_fetch_response(
                        &V2FetchResponseOpts {
                            emit_acks_ready: true,
                            common_haves: &[commit1_oid],
                            shallow: &[],
                            unshallow: &[],
                            sideband_all: false,
                            no_progress: false,
                            progress_messages: &progress,
                        },
                        &pack_bytes,
                    );
                    ok_response(resp)
                }
                other => panic!("unexpected upload-pack request: {other:?}"),
            }
        });

        let url = url::Url::parse("https://git.example.com/org/repo.git/").unwrap();
        let auth = RemoteSyncAuth::Bearer {
            token: "secret-token-123".to_string(),
        };

        let discovery = discover_remote_refs(&client, &url, &auth).await.unwrap();
        assert_eq!(discovery.protocol, RemoteProtocol::V2);
        assert_eq!(discovery.object_format, format);
        assert_eq!(discovery.head_symref.as_deref(), Some("refs/heads/main"));
        assert_eq!(
            discovery.default_branch(),
            Some(BranchName::new("main").unwrap())
        );
        assert!(!discovery.is_empty());
        let tag_ref = discovery
            .refs
            .iter()
            .find(|r| r.name == "refs/tags/v1.0")
            .unwrap();
        assert_eq!(tag_ref.oid, Some(tag_oid));
        assert_eq!(tag_ref.peeled, Some(commit2_oid));

        let fetched = fetch_remote_pack(
            &client,
            &url,
            &auth,
            &discovery,
            &[commit2_oid, tag_oid, commit2_oid],
            &[commit1_oid],
            &PackLimits::native_default(),
        )
        .await
        .unwrap();
        assert_eq!(fetched, expected_pack);
        assert_eq!(
            unpack_pack(&fetched, format, PackLimits::native_default())
                .unwrap()
                .len(),
            5
        );
        let recorded = client.recorded_requests();
        assert_eq!(recorded.len(), 3);
        let max_pack = PackLimits::native_default().max_pack_bytes;
        assert_eq!(
            recorded[2].max_response_bytes,
            Some(
                max_pack
                    .saturating_add(max_pack.div_ceil(65_000).saturating_mul(16))
                    .saturating_add(64 * 1024)
            )
        );
    });
}

fn run_remote_v1_roundtrip(format: ObjectFormat, sideband: bool) {
    futures::executor::block_on(async {
        let (commit1_oid, commit2_oid, tag_oid, snapshot, peeled, pack_bytes) =
            build_sample_repo_pack(format);
        let expected_pack = pack_bytes.clone();

        let client = MockHttpClient::with_handler(move |req| {
            assert_eq!(
                req.headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok()),
                Some("Basic YWxpY2U6czNjcjN0")
            );
            assert!(req.url.username().is_empty());
            assert!(req.url.password().is_none());

            if req.method == http::Method::GET {
                let advert = if sideband {
                    advertise_upload_pack_v1(format, &snapshot, &peeled, None)
                } else {
                    let mut raw = Vec::new();
                    write_str(&mut raw, "# service=git-upload-pack\n").unwrap();
                    write_flush(&mut raw);
                    let caps = format!(
                        "ofs-delta agent=legacy/1.0 object-format={} symref=HEAD:refs/heads/main",
                        format.capability()
                    );
                    write_str(&mut raw, &format!("{commit2_oid} HEAD\0{caps}\n")).unwrap();
                    write_str(&mut raw, &format!("{commit2_oid} refs/heads/main\n")).unwrap();
                    write_str(&mut raw, &format!("{tag_oid} refs/tags/v1.0\n")).unwrap();
                    write_str(&mut raw, &format!("{commit2_oid} refs/tags/v1.0^{{}}\n")).unwrap();
                    write_flush(&mut raw);
                    raw
                };
                return ok_response(advert);
            }

            assert_eq!(req.method, http::Method::POST);
            assert!(req.headers.get("git-protocol").is_none());
            let body = req.body.as_deref().unwrap_or(&[]);
            let UploadPackRequest::V1(v1_req) = parse_upload_pack_request(body, format).unwrap()
            else {
                panic!("expected v1 upload-pack request");
            };
            assert!(v1_req.done);
            assert_eq!(v1_req.wants, vec![commit2_oid, tag_oid]);
            assert_eq!(v1_req.haves, vec![commit1_oid]);
            assert_eq!(v1_req.caps.uses_sideband(), sideband);

            let resp = format_v1_upload_pack_response(
                &v1_req.caps,
                &[commit1_oid],
                true,
                &[],
                &[],
                &pack_bytes,
            );
            ok_response(resp)
        });

        let url = url::Url::parse("https://alice:s3cr3t@legacy.example.com/team/app").unwrap();
        let auth = RemoteSyncAuth::Basic {
            username: "alice".to_string(),
            password: "s3cr3t".to_string(),
        };

        let discovery = discover_remote_refs(&client, &url, &auth).await.unwrap();
        assert_eq!(discovery.protocol, RemoteProtocol::V1);
        assert_eq!(discovery.object_format, format);
        assert_eq!(discovery.head_symref.as_deref(), Some("refs/heads/main"));
        assert_eq!(discovery.refs.len(), 3);
        let tag_ref = discovery
            .refs
            .iter()
            .find(|r| r.name == "refs/tags/v1.0")
            .unwrap();
        assert_eq!(tag_ref.oid, Some(tag_oid));
        assert_eq!(tag_ref.peeled, Some(commit2_oid));

        let fetched = fetch_remote_pack(
            &client,
            &url,
            &auth,
            &discovery,
            &[commit2_oid, tag_oid],
            &[commit1_oid],
            &PackLimits::native_default(),
        )
        .await
        .unwrap();
        assert_eq!(fetched, expected_pack);
        assert_eq!(
            unpack_pack(&fetched, format, PackLimits::native_default())
                .unwrap()
                .len(),
            5
        );
        assert_eq!(client.recorded_requests().len(), 2);
    });
}

#[test]
fn remote_v1_discover_and_fetch_sideband_and_raw() {
    run_remote_v1_roundtrip(ObjectFormat::Sha1, true);
    run_remote_v1_roundtrip(ObjectFormat::Sha256, false);
}

#[test]
fn remote_empty_repos_handled_cleanly_in_v2_and_v1() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let empty_snapshot = RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: BTreeMap::new(),
        };
        let peeled = BTreeMap::new();

        let v2_snap = empty_snapshot.clone();
        let v2_peeled = peeled.clone();
        let v2_client = MockHttpClient::with_handler(move |req| {
            if req.method == http::Method::GET {
                return ok_response(advertise_upload_pack_v2(format, None));
            }
            let UploadPackRequest::V2LsRefs(ls_req) =
                parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap()
            else {
                panic!("fetch should NOT be called for empty wants");
            };
            ok_response(format_ls_refs_response(&ls_req, &v2_snap, &v2_peeled))
        });

        let url = url::Url::parse("https://git.example.com/org/empty").unwrap();
        let disc_v2 = discover_remote_refs(&v2_client, &url, &RemoteSyncAuth::None)
            .await
            .unwrap();
        assert_eq!(disc_v2.protocol, RemoteProtocol::V2);
        assert!(disc_v2.is_empty());
        assert_eq!(
            disc_v2.default_branch(),
            Some(BranchName::new("main").unwrap())
        );
        let pack_v2 = fetch_remote_pack(
            &v2_client,
            &url,
            &RemoteSyncAuth::None,
            &disc_v2,
            &[],
            &[],
            &PackLimits::native_default(),
        )
        .await
        .unwrap();
        assert_eq!(pack_v2, empty_pack(format).0);
        assert_eq!(v2_client.recorded_requests().len(), 2);

        let v1_client = MockHttpClient::with_handler(move |req| {
            assert_eq!(req.method, http::Method::GET);
            ok_response(advertise_upload_pack_v1(
                format,
                &empty_snapshot,
                &peeled,
                None,
            ))
        });
        let disc_v1 = discover_remote_refs(&v1_client, &url, &RemoteSyncAuth::None)
            .await
            .unwrap();
        assert_eq!(disc_v1.protocol, RemoteProtocol::V1);
        assert!(disc_v1.is_empty() && disc_v1.refs.is_empty());
        let pack_v1 = fetch_remote_pack(
            &v1_client,
            &url,
            &RemoteSyncAuth::None,
            &disc_v1,
            &[],
            &[],
            &PackLimits::native_default(),
        )
        .await
        .unwrap();
        assert_eq!(pack_v1, empty_pack(format).0);
        assert_eq!(v1_client.recorded_requests().len(), 1);
    });
}

#[test]
fn remote_fetch_enforces_pack_limit_and_surfaces_protocol_and_url_errors() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let (_, commit2_oid, _, snapshot, peeled, pack_bytes) = build_sample_repo_pack(format);
        let url = url::Url::parse("https://git.example.com/org/big").unwrap();
        let tiny_limits = PackLimits {
            max_pack_bytes: 64,
            ..PackLimits::native_default()
        };

        // 1. Oversized pack rejection on v2 fetch.
        let big_pack = pack_bytes.clone();
        let v2_snap = snapshot.clone();
        let v2_peeled = peeled.clone();
        let oversized_v2 = MockHttpClient::with_handler(move |req| {
            if req.method == http::Method::GET {
                return ok_response(advertise_upload_pack_v2(format, None));
            }
            match parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap() {
                UploadPackRequest::V2LsRefs(ls_req) => {
                    ok_response(format_ls_refs_response(&ls_req, &v2_snap, &v2_peeled))
                }
                UploadPackRequest::V2Fetch(_) => ok_response(format_v2_fetch_response(
                    &V2FetchResponseOpts::default(),
                    &big_pack,
                )),
                other => panic!("unexpected {other:?}"),
            }
        });
        let disc_v2 = discover_remote_refs(&oversized_v2, &url, &RemoteSyncAuth::None)
            .await
            .unwrap();
        let err = fetch_remote_pack(
            &oversized_v2,
            &url,
            &RemoteSyncAuth::None,
            &disc_v2,
            &[commit2_oid],
            &[],
            &tiny_limits,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            GitError::LimitExceeded(PackLimitExceeded::PackBytes { limit: 64, .. })
        ));

        // 2. Oversized pack rejection on v1 sideband fetch.
        let v1_big = pack_bytes.clone();
        let v1_snap = snapshot.clone();
        let v1_peeled = peeled.clone();
        let oversized_v1 = MockHttpClient::with_handler(move |req| {
            if req.method == http::Method::GET {
                return ok_response(advertise_upload_pack_v1(format, &v1_snap, &v1_peeled, None));
            }
            let UploadPackRequest::V1(v1_req) =
                parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap()
            else {
                panic!("expected v1");
            };
            ok_response(format_v1_upload_pack_response(
                &v1_req.caps,
                &[],
                true,
                &[],
                &[],
                &v1_big,
            ))
        });
        let disc_v1 = discover_remote_refs(&oversized_v1, &url, &RemoteSyncAuth::None)
            .await
            .unwrap();
        let err = fetch_remote_pack(
            &oversized_v1,
            &url,
            &RemoteSyncAuth::None,
            &disc_v1,
            &[commit2_oid],
            &[],
            &tiny_limits,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            GitError::LimitExceeded(PackLimitExceeded::PackBytes { limit: 64, .. })
        ));

        // 3. Sideband channel 3 (Error) in v2 fetch.
        let v2_sideband_err = MockHttpClient::with_handler(move |_| {
            let mut body = Vec::new();
            write_str(&mut body, "packfile\n").unwrap();
            write_band_chunks(&mut body, SidebandChannel::Progress, b"reading...\n");
            write_band_chunks(
                &mut body,
                SidebandChannel::Error,
                b"pack corrupted on remote\n",
            );
            write_flush(&mut body);
            ok_response(body)
        });
        let err = fetch_remote_pack(
            &v2_sideband_err,
            &url,
            &RemoteSyncAuth::None,
            &disc_v2,
            &[commit2_oid],
            &[],
            &PackLimits::native_default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, GitError::Protocol(msg) if msg.contains("pack corrupted on remote"))
        );

        // 4. Protocol v2 top-level `ERR` packet.
        let v2_err_pkt =
            MockHttpClient::with_handler(move |_| ok_response(format_v2_error("access denied")));
        let err = fetch_remote_pack(
            &v2_err_pkt,
            &url,
            &RemoteSyncAuth::None,
            &disc_v2,
            &[commit2_oid],
            &[],
            &PackLimits::native_default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(&err, GitError::Protocol(msg) if msg.contains("access denied")));

        // 5. Sideband channel 3 (Error) in v1 fetch.
        let v1_sideband_err = MockHttpClient::with_handler(move |_| {
            let mut body = Vec::new();
            write_str(&mut body, "NAK\n").unwrap();
            write_band_chunks(
                &mut body,
                SidebandChannel::Error,
                b"fatal: object missing\n",
            );
            write_flush(&mut body);
            ok_response(body)
        });
        let err = fetch_remote_pack(
            &v1_sideband_err,
            &url,
            &RemoteSyncAuth::None,
            &disc_v1,
            &[commit2_oid],
            &[],
            &PackLimits::native_default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(&err, GitError::Protocol(msg) if msg.contains("fatal: object missing")));

        // 6. Unsupported URL schemes and query strings rejected before HTTP
        //    call.
        let unused_client = MockHttpClient::new();
        let file_url = url::Url::parse("file:///etc/passwd").unwrap();
        assert!(matches!(
            discover_remote_refs(&unused_client, &file_url, &RemoteSyncAuth::None).await,
            Err(GitError::Protocol(_))
        ));
        let query_url = url::Url::parse("https://git.example.com/org/repo?foo=bar").unwrap();
        assert!(matches!(
            discover_remote_refs(&unused_client, &query_url, &RemoteSyncAuth::None).await,
            Err(GitError::Protocol(_))
        ));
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

// 8. Parser Robustness: Truncated & Malformed Pack and Delta Inputs

#[test]
fn pack_parser_rejects_every_truncation_and_malformed_entry_without_panicking() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let limits = PackLimits::native_default();

        let base_blob = b"base blob content for pack parser robustness\n";
        let base_oid = compute_object_oid(format, ObjectKind::Blob, base_blob);
        let ofs_delta = encode_copy_insert_delta(base_blob.len(), 0, base_blob.len(), b"ofs\n");
        let ref_delta = encode_copy_insert_delta(base_blob.len(), 0, base_blob.len(), b"ref\n");

        let mut entries = Vec::new();
        let base_off = 12 + entries.len() as u64;
        compress_entry(ObjectKind::Blob, base_blob, &mut entries).unwrap();
        let ofs_off = 12 + entries.len() as u64;
        encode_entry_header(6, ofs_delta.len() as u64, &mut entries);
        encode_ofs_delta_offset(ofs_off - base_off, &mut entries);
        entries.extend_from_slice(&zlib_compress(&ofs_delta));
        encode_entry_header(7, ref_delta.len() as u64, &mut entries);
        entries.extend_from_slice(base_oid.as_bytes());
        entries.extend_from_slice(&zlib_compress(&ref_delta));
        let valid_pack = finalize_pack(format, 3, &entries);

        assert_eq!(
            ingest_pack(valid_pack.clone(), "ok", format, limits, None, &[])
                .await
                .unwrap()
                .object_count,
            3
        );

        // Every strict prefix truncation must return Err cleanly.
        for len in 0..valid_pack.len() {
            assert!(
                ingest_pack(valid_pack.slice(..len), "trunc", format, limits, None, &[])
                    .await
                    .is_err(),
                "expected error on pack truncated to {len} of {} bytes",
                valid_pack.len()
            );
        }

        // Wrong magic & wrong version.
        let mut bad_magic = valid_pack.to_vec();
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert!(
            ingest_pack(Bytes::from(bad_magic), "m", format, limits, None, &[])
                .await
                .is_err()
        );

        let mut bad_version = valid_pack.to_vec();
        bad_version[4..8].copy_from_slice(&3u32.to_be_bytes());
        assert!(
            ingest_pack(Bytes::from(bad_version), "v", format, limits, None, &[])
                .await
                .is_err()
        );

        // Invalid entry type codes (0 and 5) and corrupt zlib payload.
        for bad_type in [0u8, 5u8] {
            let mut raw = Vec::new();
            encode_entry_header(bad_type, 4, &mut raw);
            raw.extend_from_slice(&zlib_compress(b"abcd"));
            let pack = finalize_pack(format, 1, &raw);
            assert!(
                ingest_pack(pack, "t", format, limits, None, &[])
                    .await
                    .is_err()
            );
        }

        let mut corrupt_zlib = Vec::new();
        encode_entry_header(3, 5, &mut corrupt_zlib);
        corrupt_zlib.extend_from_slice(&[0xff, 0x00, 0xde, 0xad, 0xbe, 0xef]);
        let pack = finalize_pack(format, 1, &corrupt_zlib);
        assert!(
            ingest_pack(pack, "z", format, limits, None, &[])
                .await
                .is_err()
        );

        // OFS_DELTA with offset exceeding current pack position (underflow).
        let mut bad_ofs = Vec::new();
        encode_entry_header(6, ofs_delta.len() as u64, &mut bad_ofs);
        encode_ofs_delta_offset(999_999, &mut bad_ofs);
        bad_ofs.extend_from_slice(&zlib_compress(&ofs_delta));
        let pack = finalize_pack(format, 1, &bad_ofs);
        assert!(
            ingest_pack(pack, "o", format, limits, None, &[])
                .await
                .is_err()
        );
    });
}

#[test]
fn delta_parser_rejects_truncated_malformed_and_expansion_bomb_streams() {
    let base = b"hello world from prusik delta parser";
    let limits = PackLimits::native_default();
    let valid = encode_copy_insert_delta(base.len(), 0, base.len(), b"!");
    assert_eq!(
        apply_delta(base, &valid, limits).unwrap(),
        b"hello world from prusik delta parser!"
    );

    for len in 0..valid.len() {
        assert!(
            apply_delta(base, &valid[..len], limits).is_err(),
            "expected error on delta truncated to {len} bytes"
        );
    }

    let malformed: &[&[u8]] = &[
        &[],
        &[0x80, 0x00, 0x01, 0x01, b'a'], // non-canonical base varint
        &[base.len() as u8, 0x01, 0x00], // reserved opcode 0x00
        &[(base.len() as u8) + 1, 0x01, 0x01, b'a'], // base length mismatch
        &[base.len() as u8, 0x05, 0x81], // truncated copy offset byte
        &[base.len() as u8, 0x05, 0x90], // truncated copy size byte
        &[base.len() as u8, 0x10, 0x91, 0xfe, 0x10], // copy offset out of bounds
        &[base.len() as u8, 0x05, 0x05, b'a', b'b'], // truncated insert payload
        &[base.len() as u8, 0x01, 0x02, b'a', b'b'], // insert exceeds declared result len
    ];
    for input in malformed {
        assert!(apply_delta(base, input, limits).is_err());
    }

    // Delta expansion bomb: 1 KiB base + tiny delta claiming 256 KiB via
    // copies.
    let bomb_base = vec![b'Z'; 1024];
    let mut bomb_delta = Vec::new();
    encode_varint(bomb_base.len() as u64, &mut bomb_delta);
    encode_varint(256 * 1024, &mut bomb_delta);
    for _ in 0..256 {
        bomb_delta.push(0x80 | 0x20);
        bomb_delta.push(0x04);
    }
    let tight = PackLimits {
        max_object_bytes: 32 * 1024,
        ..limits
    };
    assert!(matches!(
        apply_delta(&bomb_base, &bomb_delta, tight),
        Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
            actual: 262_144,
            limit: 32_768
        }))
    ));
}

#[test]
fn parse_tag_target_and_parse_tree_entries_handle_sha1_sha256_and_special_modes() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let other_format = match format {
            ObjectFormat::Sha1 => ObjectFormat::Sha256,
            ObjectFormat::Sha256 => ObjectFormat::Sha1,
        };
        let blob_oid = compute_object_oid(format, ObjectKind::Blob, b"hello");
        let exec_oid = compute_object_oid(format, ObjectKind::Blob, b"#!/bin/sh");
        let link_oid = compute_object_oid(format, ObjectKind::Blob, b"README.md");
        let sub_oid = compute_object_oid(format, ObjectKind::Commit, b"sub");
        let tree_oid = compute_object_oid(format, ObjectKind::Tree, b"");

        let tag_bytes = make_tag(blob_oid, ObjectKind::Blob, "v1", "msg\n");
        assert_eq!(parse_tag_target(&tag_bytes, format), Some(blob_oid));
        assert_eq!(parse_tag_target(&tag_bytes, other_format), None);
        assert_eq!(parse_tag_target(b"not a tag", format), None);

        let tree_bytes = make_tree(&[
            ("100644", "file.txt", blob_oid),
            ("100755", "run.sh", exec_oid),
            ("120000", "sym", link_oid),
            ("40000", "dir", tree_oid),
            ("160000", "submod", sub_oid),
        ]);
        let entries = parse_tree_entries(&tree_bytes, format).unwrap();
        assert_eq!(entries.len(), 5);

        let by_name = |name: &[u8]| entries.iter().find(|e| e.name == name).copied().unwrap();
        let file = by_name(b"file.txt");
        assert_eq!(file.oid, blob_oid);
        assert!(file.is_blob && !file.is_tree);

        let exec = by_name(b"run.sh");
        assert_eq!(exec.oid, exec_oid);
        assert!(exec.is_blob && !exec.is_tree);

        let sym = by_name(b"sym");
        assert_eq!(sym.oid, link_oid);
        assert!(sym.is_blob && !sym.is_tree);

        let dir = by_name(b"dir");
        assert_eq!(dir.oid, tree_oid);
        assert!(dir.is_tree && !dir.is_blob);

        let sub = by_name(b"submod");
        assert_eq!(sub.oid, sub_oid);
        assert!(!sub.is_tree && !sub.is_blob);

        // Truncated tree bytes fail cleanly.
        assert!(parse_tree_entries(&tree_bytes[..tree_bytes.len() - 1], format).is_err());
    }
}

// 9. P0 Scaling, Zero-Decompress Compaction, & O(N) Zero-Copy Pack Ingestion

struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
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
        YieldOnce { yielded: false }.await;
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

fn push_uncompressed_pack_entry(kind: ObjectKind, data: &[u8], out: &mut Vec<u8>) {
    encode_entry_header(kind.as_u8(), data.len() as u64, out);
    let mut enc = ZlibEncoder::new(out, Compression::none());
    enc.write_all(data).unwrap();
    enc.finish().unwrap();
}

#[test]
fn reader_scales_cache_coalesce_and_concurrency_by_pack_limits() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = new_meta(&repo);
        let mem_objects = Arc::new(MemObjectStore::new());
        let objects = Arc::new(ConcurrencyTrackingObjectStore::new(Arc::clone(
            &mem_objects,
        )));

        // Build a ~4.6 MiB pack (> 4 MiB WASM whole-pack cache cap, < 8 MiB
        // WASM max_pack_bytes): 10 small target blobs separated by 40 KiB
        // spacers (~360 KiB span: > 256 KiB WASM coalesce span, <= 4 MiB
        // native coalesce span) plus a 4.2 MiB tail spacer.
        let mut big_body = Vec::new();
        let mut target_blobs: Vec<(Oid, Vec<u8>)> = Vec::new();
        let mut entry_count = 0u32;
        for i in 0..10u8 {
            let target = format!("target-blob-payload-{i:02}\n").into_bytes();
            let target_oid = compute_object_oid(format, ObjectKind::Blob, &target);
            push_uncompressed_pack_entry(ObjectKind::Blob, &target, &mut big_body);
            target_blobs.push((target_oid, target));
            entry_count += 1;

            if i < 9 {
                let spacer = vec![b'a'.wrapping_add(i); 40 * 1024];
                push_uncompressed_pack_entry(ObjectKind::Blob, &spacer, &mut big_body);
                entry_count += 1;
            }
        }
        let tail_spacer = vec![b'Z'; 4_300_000];
        push_uncompressed_pack_entry(ObjectKind::Blob, &tail_spacer, &mut big_body);
        entry_count += 1;

        let big_pack = finalize_pack(format, entry_count, &big_body);
        assert!(big_pack.len() > 4 * 1024 * 1024);
        assert!(big_pack.len() < 8 * 1024 * 1024);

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

        // 1. Native profile with `prefer_whole_pack_cache()` caches the >4 MiB
        //    pack in 1 single `get()` call and 0 range reads.
        let native_cached_reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );
        native_cached_reader.prefer_whole_pack_cache();
        objects.reset_counts();
        let fetched = native_cached_reader.read_batch(&target_oids).await.unwrap();
        assert_eq!(objects.get_count(), 1);
        assert_eq!(objects.range_read_count(), 0);
        for (oid, expected) in &target_blobs {
            assert_eq!(fetched[oid].1.as_ref(), expected.as_slice());
        }

        // 2. Native profile without eager whole-pack cache coalesces the ~360
        //    KiB span (40 KiB gaps <= 64 KiB) into 1 range read (<= 4 MiB
        //    span).
        let native_range_reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );
        objects.reset_counts();
        let fetched_range = native_range_reader.read_batch(&target_oids).await.unwrap();
        assert_eq!(objects.get_count(), 0);
        assert_eq!(objects.range_read_count(), 1);
        for (oid, expected) in &target_blobs {
            assert_eq!(fetched_range[oid].1.as_ref(), expected.as_slice());
        }

        // 3. WASM profile refuses to whole-pack cache the >4 MiB pack and
        //    splits the ~360 KiB span at 256 KiB into 2 range reads, slicing
        //    all 10 entries accurately via binary-searched windows.
        let wasm_reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::wasm_fast_path(),
        );
        wasm_reader.prefer_whole_pack_cache();
        objects.reset_counts();
        let fetched_wasm = wasm_reader.read_batch(&target_oids).await.unwrap();
        assert_eq!(objects.get_count(), 0);
        assert_eq!(objects.range_read_count(), 2);
        for (oid, expected) in &target_blobs {
            assert_eq!(fetched_wasm[oid].1.as_ref(), expected.as_slice());
        }

        // 4. Range-read concurrency scales from 6 (WASM) to 32 (Native): 12
        //    disjoint single-blob packs run 6-wide on WASM and 12-wide on
        //    Native.
        let mut fanout_oids = Vec::with_capacity(12);
        for i in 0..12u8 {
            let blob = format!("fanout-pack-blob-{i:02}").into_bytes();
            let oid = compute_object_oid(format, ObjectKind::Blob, &blob);
            let (pack, _) = write_pack_from_objects(format, &[(ObjectKind::Blob, blob.as_slice())]);
            let pack_id = format!("fanout-{i:02}");
            let ingested = ingest_pack(
                pack,
                &pack_id,
                format,
                PackLimits::native_default(),
                None,
                &[],
            )
            .await
            .unwrap();
            store_ingested_pack(&repo, &pack_id, &ingested, &meta, &mem_objects, false);
            fanout_oids.push((oid, blob));
        }
        let fanout_oid_list: Vec<Oid> = fanout_oids.iter().map(|(oid, _)| *oid).collect();

        let wasm_fanout = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::wasm_fast_path(),
        );
        objects.reset_counts();
        let got_wasm = wasm_fanout.read_batch(&fanout_oid_list).await.unwrap();
        assert_eq!(got_wasm.len(), 12);
        assert_eq!(objects.range_read_count(), 12);
        assert_eq!(objects.peak_in_flight(), 6);

        let native_fanout = PackObjectReader::new(
            repo,
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );
        objects.reset_counts();
        let got_native = native_fanout.read_batch(&fanout_oid_list).await.unwrap();
        assert_eq!(got_native.len(), 12);
        assert_eq!(objects.range_read_count(), 12);
        assert_eq!(objects.peak_in_flight(), 12);
    });
}

#[test]
fn compaction_preserves_intra_pack_deltas_and_reconstructs_pruned_or_overdeep_chains() {
    futures::executor::block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let repo = test_repo_did();
            let meta = new_meta(&repo);
            let objects = Arc::new(MemObjectStore::new());
            let tight_depth = PackLimits {
                max_delta_depth: 2,
                ..PackLimits::native_default()
            };

            // Chain: base <- OFS d1 <- REF d2 <- REF d3 <- REF d4 (depth 4).
            // With `max_delta_depth = 2`, compaction must keep d1 (depth 1) and
            // d2 (depth 2) as deltas, reconstruct d3 as full Base (depth 0),
            // and keep d4 as delta on d3 (depth 1).
            let base: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
            let base_oid = compute_object_oid(format, ObjectKind::Blob, &base);

            let mut chain_data = vec![base];
            let mut chain_oids = vec![base_oid];
            let mut chain_deltas = Vec::new();
            for hop in 1..=4usize {
                let prev = chain_data.last().unwrap();
                let suffix = format!("compact-hop-{hop}\n");
                let delta = encode_copy_insert_delta(prev.len(), 0, prev.len(), suffix.as_bytes());
                let mut next = prev.clone();
                next.extend_from_slice(suffix.as_bytes());
                let next_oid = compute_object_oid(format, ObjectKind::Blob, &next);
                chain_deltas.push(delta);
                chain_data.push(next);
                chain_oids.push(next_oid);
            }

            // Plus an unreachable base with a reachable OFS_DELTA child that
            // must be reconstructed as a standalone Base when its base is
            // pruned.
            let orphan_base: Vec<u8> = (0u8..=255).rev().cycle().take(1024).collect();
            let orphan_base_oid = compute_object_oid(format, ObjectKind::Blob, &orphan_base);
            let pruned_suffix = b"from-pruned-base\n";
            let from_pruned_delta =
                encode_copy_insert_delta(orphan_base.len(), 0, orphan_base.len(), pruned_suffix);
            let mut from_pruned = orphan_base.clone();
            from_pruned.extend_from_slice(pruned_suffix);
            let from_pruned_oid = compute_object_oid(format, ObjectKind::Blob, &from_pruned);

            // Pack 1: base, d1 (OFS -> base), d2 (REF -> d1), orphan_base,
            // from_pruned (OFS -> orphan_base).
            let mut p1_body = Vec::new();
            let base_off = 12u64;
            compress_entry(ObjectKind::Blob, &chain_data[0], &mut p1_body).unwrap();
            let d1_off = 12u64 + p1_body.len() as u64;
            encode_entry_header(6, chain_deltas[0].len() as u64, &mut p1_body);
            encode_ofs_delta_offset(d1_off - base_off, &mut p1_body);
            p1_body.extend_from_slice(&zlib_compress(&chain_deltas[0]));
            encode_entry_header(7, chain_deltas[1].len() as u64, &mut p1_body);
            p1_body.extend_from_slice(chain_oids[1].as_bytes());
            p1_body.extend_from_slice(&zlib_compress(&chain_deltas[1]));
            let orphan_off = 12u64 + p1_body.len() as u64;
            compress_entry(ObjectKind::Blob, &orphan_base, &mut p1_body).unwrap();
            let pruned_delta_off = 12u64 + p1_body.len() as u64;
            encode_entry_header(6, from_pruned_delta.len() as u64, &mut p1_body);
            encode_ofs_delta_offset(pruned_delta_off - orphan_off, &mut p1_body);
            p1_body.extend_from_slice(&zlib_compress(&from_pruned_delta));
            let pack1 = finalize_pack(format, 5, &p1_body);

            let ingested1 = ingest_pack(pack1, "l0-1", format, tight_depth, None, &[])
                .await
                .unwrap();
            store_ingested_pack(&repo, "l0-1", &ingested1, &meta, &objects, false);

            // Pack 2 (thin): d3 (REF -> d2), d4 (REF -> d3), tree, commit.
            let tree = make_tree(&[
                ("100644", "b0.bin", chain_oids[0]),
                ("100644", "b1.bin", chain_oids[1]),
                ("100644", "b2.bin", chain_oids[2]),
                ("100644", "b3.bin", chain_oids[3]),
                ("100644", "b4.bin", chain_oids[4]),
                ("100644", "pruned.bin", from_pruned_oid),
            ]);
            let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree);
            let commit = make_commit(tree_oid, &[], 1_700_000_500, "delta compaction\n");
            let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit);

            let mut p2_body = Vec::new();
            encode_entry_header(7, chain_deltas[2].len() as u64, &mut p2_body);
            p2_body.extend_from_slice(chain_oids[2].as_bytes());
            p2_body.extend_from_slice(&zlib_compress(&chain_deltas[2]));
            encode_entry_header(7, chain_deltas[3].len() as u64, &mut p2_body);
            p2_body.extend_from_slice(chain_oids[3].as_bytes());
            p2_body.extend_from_slice(&zlib_compress(&chain_deltas[3]));
            compress_entry(ObjectKind::Tree, &tree, &mut p2_body).unwrap();
            compress_entry(ObjectKind::Commit, &commit, &mut p2_body).unwrap();
            let pack2 = finalize_pack(format, 4, &p2_body);

            let ingest_reader = PackObjectReader::new(
                repo.clone(),
                format,
                Arc::clone(&meta) as Arc<dyn GitMetaReader>,
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                tight_depth,
            );
            let ingested2 = ingest_pack(
                pack2,
                "l0-2",
                format,
                tight_depth,
                Some(&ingest_reader),
                &[commit_oid],
            )
            .await
            .unwrap();

            // Persist Pack 2 with INSERT OR IGNORE semantics so `d2` keeps
            // pointing to Pack 1 (`delta_base: Some(d1)`).
            objects.insert(pack_object_key(&repo, "l0-2"), ingested2.pack_bytes.clone());
            let new_only_locs: Vec<PackLocation> = ingested2
                .objects
                .into_iter()
                .filter(|loc| loc.oid != chain_oids[2])
                .collect();
            meta.add_pack(
                &repo,
                PackMeta {
                    pack_id: "l0-2".into(),
                    level: 0,
                    byte_size: ingested2.pack_bytes.len() as u64,
                    object_count: ingested2.object_count,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: 1_700_000_500,
                    clean: false,
                },
                new_only_locs,
                ingested2.commits,
            );
            meta.set_ref(&repo, RefName::new("refs/heads/main").unwrap(), commit_oid);

            let compact_reader = PackObjectReader::new(
                repo.clone(),
                format,
                Arc::clone(&meta) as Arc<dyn GitMetaReader>,
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                tight_depth,
            );
            objects.reset_counts();
            let compacted = compact_packs(&compact_reader, "l1-deltas", &[])
                .await
                .unwrap();
            assert_eq!(objects.get_count(), 2);
            assert_eq!(objects.range_read_count(), 0);
            assert_eq!(compacted.object_count, 8);

            let loc_by_oid: HashMap<Oid, &PackLocation> =
                compacted.objects.iter().map(|l| (l.oid, l)).collect();
            assert!(!loc_by_oid.contains_key(&orphan_base_oid));
            assert_eq!(loc_by_oid[&chain_oids[0]].delta_base, None);
            assert_eq!(loc_by_oid[&chain_oids[1]].delta_base, Some(chain_oids[0]));
            assert_eq!(loc_by_oid[&chain_oids[2]].delta_base, Some(chain_oids[1]));
            assert_eq!(loc_by_oid[&chain_oids[3]].delta_base, None);
            assert_eq!(loc_by_oid[&chain_oids[4]].delta_base, Some(chain_oids[3]));
            assert_eq!(loc_by_oid[&from_pruned_oid].delta_base, None);

            // Bases must precede dependents in output pack offsets.
            assert!(
                loc_by_oid[&chain_oids[0]].pack_offset < loc_by_oid[&chain_oids[1]].pack_offset
            );
            assert!(
                loc_by_oid[&chain_oids[1]].pack_offset < loc_by_oid[&chain_oids[2]].pack_offset
            );
            assert!(
                loc_by_oid[&chain_oids[3]].pack_offset < loc_by_oid[&chain_oids[4]].pack_offset
            );

            // Preserved deltas must stay compact (zero expansion of 1024-byte
            // incompressible blobs).
            for idx in [1usize, 2, 4] {
                let loc = loc_by_oid[&chain_oids[idx]];
                assert!(
                    loc.compressed_len < 128,
                    "delta hop {idx} expanded unexpectedly to {} bytes",
                    loc.compressed_len
                );
                assert_eq!(loc.uncompressed_len, chain_data[idx].len() as u64);
            }

            let (base_count, ref_delta_count, ofs_delta_count) =
                scan_pack_entry_kinds(&compacted.pack_bytes, format, compacted.object_count as u32);
            assert_eq!(ofs_delta_count, 0);
            assert_eq!(ref_delta_count, 3);
            assert_eq!(base_count, 5);

            // Unpacks standalone under tight_depth and reads back via
            // PackObjectReader backed solely by the compacted L1 pack.
            let unpacked: HashMap<Oid, Bytes> =
                unpack_pack(&compacted.pack_bytes, format, tight_depth)
                    .unwrap()
                    .into_iter()
                    .map(|u| (u.oid, u.data))
                    .collect();
            for (oid, expected) in chain_oids.iter().zip(chain_data.iter()) {
                assert_eq!(unpacked[oid].as_ref(), expected.as_slice());
            }
            assert_eq!(unpacked[&from_pruned_oid].as_ref(), from_pruned.as_slice());

            let post_meta = new_meta(&repo);
            let post_objects = Arc::new(MemObjectStore::new());
            post_objects.insert(
                pack_object_key(&repo, &compacted.pack_id),
                compacted.pack_bytes.clone(),
            );
            post_meta.add_pack(
                &repo,
                compacted.to_pack_meta(1_700_000_600, 0),
                compacted.objects.clone(),
                Vec::new(),
            );
            let post_reader = PackObjectReader::new(
                repo,
                format,
                Arc::clone(&post_meta) as Arc<dyn GitMetaReader>,
                Arc::clone(&post_objects) as Arc<dyn ObjectStore>,
                tight_depth,
            );
            for (oid, expected) in chain_oids.iter().zip(chain_data.iter()) {
                let (_, data) = post_reader
                    .read(oid, tight_depth.max_object_bytes)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(data.as_ref(), expected.as_slice());
            }
            let (_, got_pruned_child) = post_reader
                .read(&from_pruned_oid, tight_depth.max_object_bytes)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got_pruned_child.as_ref(), from_pruned.as_slice());
            assert!(
                post_reader
                    .read(&orphan_base_oid, tight_depth.max_object_bytes)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    });
}

#[test]
fn ingest_pack_zero_copy_bytes_reverse_ref_delta_chain_and_blob_connectivity() {
    futures::executor::block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            // Build a 40-hop REF_DELTA chain b0 <- b1 <- ... <- b39, plus a
            // fan-out REF_DELTA `b1_alt` on `b0` and an OFS_DELTA `b0_ofs` on
            // `b0`, serialized in REVERSE order (b39 down to b1, then b1_alt,
            // then b0, then b0_ofs).
            let mut chain_data: Vec<Vec<u8>> = Vec::with_capacity(40);
            let mut chain_oids: Vec<Oid> = Vec::with_capacity(40);
            let mut chain_deltas: Vec<Vec<u8>> = Vec::with_capacity(39);

            let base = b"reverse-chain-base-blob-content-0000\n".repeat(8);
            chain_oids.push(compute_object_oid(format, ObjectKind::Blob, &base));
            chain_data.push(base);

            for hop in 1..40usize {
                let prev = &chain_data[hop - 1];
                let suffix = format!("rev-hop-{hop:02}\n");
                let delta = encode_copy_insert_delta(prev.len(), 0, prev.len(), suffix.as_bytes());
                let mut next = prev.clone();
                next.extend_from_slice(suffix.as_bytes());
                chain_oids.push(compute_object_oid(format, ObjectKind::Blob, &next));
                chain_data.push(next);
                chain_deltas.push(delta);
            }

            let alt_suffix = b"fanout-ref-delta\n";
            let alt_delta =
                encode_copy_insert_delta(chain_data[0].len(), 0, chain_data[0].len(), alt_suffix);
            let mut alt_blob = chain_data[0].clone();
            alt_blob.extend_from_slice(alt_suffix);
            let alt_oid = compute_object_oid(format, ObjectKind::Blob, &alt_blob);

            let ofs_suffix = b"fanout-ofs-delta\n";
            let ofs_delta =
                encode_copy_insert_delta(chain_data[0].len(), 0, chain_data[0].len(), ofs_suffix);
            let mut ofs_blob = chain_data[0].clone();
            ofs_blob.extend_from_slice(ofs_suffix);
            let ofs_oid = compute_object_oid(format, ObjectKind::Blob, &ofs_blob);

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

            let mut entries = Vec::new();
            // Emit REF_DELTA entries in strict reverse order: b39 -> ... -> b1.
            for hop in (1..40usize).rev() {
                let delta = &chain_deltas[hop - 1];
                encode_entry_header(7, delta.len() as u64, &mut entries);
                entries.extend_from_slice(chain_oids[hop - 1].as_bytes());
                entries.extend_from_slice(&zlib_compress(delta));
            }
            // Emit fan-out REF_DELTA on b0 before b0 itself.
            encode_entry_header(7, alt_delta.len() as u64, &mut entries);
            entries.extend_from_slice(chain_oids[0].as_bytes());
            entries.extend_from_slice(&zlib_compress(&alt_delta));

            let base_off = 12u64 + entries.len() as u64;
            compress_entry(ObjectKind::Blob, &chain_data[0], &mut entries).unwrap();

            let ofs_off = 12u64 + entries.len() as u64;
            encode_entry_header(6, ofs_delta.len() as u64, &mut entries);
            encode_ofs_delta_offset(ofs_off - base_off, &mut entries);
            entries.extend_from_slice(&zlib_compress(&ofs_delta));

            compress_entry(ObjectKind::Tree, &tree_bytes, &mut entries).unwrap();
            compress_entry(ObjectKind::Commit, &commit_bytes, &mut entries).unwrap();
            compress_entry(ObjectKind::Tag, &tag_bytes, &mut entries).unwrap();

            let pack = finalize_pack(format, 45, &entries);
            let original_ptr = pack.as_ptr();

            let ingested = ingest_pack(
                pack,
                "rev-chain",
                format,
                PackLimits::native_default(),
                None,
                &[tag_oid],
            )
            .await
            .unwrap();

            // Zero-copy: self-contained pack returns the exact input Bytes
            // allocation without copying.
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
            let bad_commit = make_commit(chain_oids[39], &[], 1_700_000_001, "blob as tree\n");
            let bad_commit_oid = compute_object_oid(format, ObjectKind::Commit, &bad_commit);
            let (confused_pack, _) = write_pack_from_objects(
                format,
                &[
                    (ObjectKind::Blob, &chain_data[39]),
                    (ObjectKind::Commit, &bad_commit),
                ],
            );
            let err = ingest_pack(
                confused_pack,
                "bad-type",
                format,
                PackLimits::native_default(),
                None,
                &[bad_commit_oid],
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

            // Connectivity detects missing blobs referenced by incoming trees.
            let missing_blob_oid = compute_object_oid(format, ObjectKind::Blob, b"absent-blob");
            let dangling_tree = make_tree(&[("100644", "missing.txt", missing_blob_oid)]);
            let dangling_tree_oid = compute_object_oid(format, ObjectKind::Tree, &dangling_tree);
            let dangling_commit =
                make_commit(dangling_tree_oid, &[], 1_700_000_002, "missing blob\n");
            let dangling_commit_oid =
                compute_object_oid(format, ObjectKind::Commit, &dangling_commit);
            let (dangling_pack, _) = write_pack_from_objects(
                format,
                &[
                    (ObjectKind::Tree, &dangling_tree),
                    (ObjectKind::Commit, &dangling_commit),
                ],
            );
            let missing_err = ingest_pack(
                dangling_pack,
                "missing-blob",
                format,
                PackLimits::native_default(),
                None,
                &[dangling_commit_oid],
            )
            .await
            .unwrap_err();
            assert!(matches!(missing_err, GitError::MissingObject(oid) if oid == missing_blob_oid));
        }
    });
}
