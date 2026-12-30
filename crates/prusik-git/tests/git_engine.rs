#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use prusik_git::{
    CompactionPolicy, DeepenSpec, FetchFilter, GitError, MAX_PKT_DATA, PackBuildRequest,
    PackObjectReader, PktLine, RawEntryKind, RefClassification, RefStatus, RemoteProtocol,
    SidebandChannel, UploadPackRequest, V2FetchResponseOpts, advertise_receive_pack,
    advertise_upload_pack_v1, advertise_upload_pack_v2, ancestry_reaches,
    ancestry_reaches_with_reader, apply_delta, build_pack, coalesce_ranges, compact_packs,
    compress_entry, decode_entry_header, discover_remote_refs, empty_pack,
    encode_copy_insert_delta, encode_entry_header, encode_ofs_delta_offset, fetch_remote_pack,
    format_ls_refs_response, format_receive_pack_report, format_v1_upload_pack_acks_only,
    format_v1_upload_pack_response, format_v2_error, format_v2_fetch_acks_only,
    format_v2_fetch_response, gunzip_bounded, ingest_pack, is_protocol_v2, is_public_ref,
    is_reserved_ref, pack_object_key, parse_pkt_lines, parse_receive_pack_request, parse_sideband,
    parse_upload_pack_request, should_compact, unpack_pack, verify_connectivity, write_band,
    write_band_chunks, write_data, write_delim, write_flush, write_pack_from_objects,
    write_response_end, write_str,
};
use prusik_ports::{
    BoxFuture, CommitGraphPage, CommitGraphQuery, CommitRow, GitMetaReader, HttpResponse,
    ObjectStore, PackLocation, PackMeta, PackState, PortError, ReceivePackCaps, RefSnapshot,
    RemoteSyncAuth,
};
use prusik_testutil::git_fixtures::{
    compute_object_oid, finalize_pack, make_commit, make_tag as build_tag, make_tree, zlib_compress,
};
use prusik_testutil::{MemObjectStore, MockHttpClient, ok_bytes_response};
use prusik_types::{
    BranchName, ObjectFormat, ObjectKind, Oid, PackLimitExceeded, PackLimits, RefName, RepoDid,
    UnixSeconds,
};

// ---------------------------------------------------------------------------
// Shared in-memory test fixtures (ObjectStore + RepoMetaStore)
// ---------------------------------------------------------------------------

type CountingObjectStore = MemObjectStore;

#[derive(Default)]
struct MemMetaState {
    refs: BTreeMap<RefName, Oid>,
    default_branch: Option<BranchName>,
    packs: Vec<PackMeta>,
    objects: HashMap<Oid, PackLocation>,
    commits: HashMap<Oid, CommitRow>,
    get_commit_calls: usize,
    prefetch_commit_graph_calls: usize,
    lookup_objects_calls: usize,
    lookup_objects_with_bases_calls: usize,
}

struct MemRepoMetaStore {
    state: Mutex<MemMetaState>,
}

impl MemRepoMetaStore {
    fn new() -> Self {
        Self {
            state: Mutex::new(MemMetaState {
                default_branch: Some(BranchName::new("main").unwrap()),
                ..MemMetaState::default()
            }),
        }
    }

    fn reset_counts(&self) {
        let mut s = self.state.lock().unwrap();
        s.get_commit_calls = 0;
        s.prefetch_commit_graph_calls = 0;
        s.lookup_objects_calls = 0;
        s.lookup_objects_with_bases_calls = 0;
    }

    fn counts(&self) -> (usize, usize, usize, usize) {
        let s = self.state.lock().unwrap();
        (
            s.get_commit_calls,
            s.prefetch_commit_graph_calls,
            s.lookup_objects_calls,
            s.lookup_objects_with_bases_calls,
        )
    }

    fn add_pack(&self, meta: PackMeta, locations: Vec<PackLocation>, commits: Vec<CommitRow>) {
        let mut s = self.state.lock().unwrap();
        s.packs.push(meta);
        for loc in locations {
            s.objects.insert(loc.oid, loc);
        }
        for c in commits {
            s.commits.insert(c.oid, c);
        }
    }

    fn set_ref(&self, name: &str, oid: Oid) {
        self.state
            .lock()
            .unwrap()
            .refs
            .insert(RefName::new(name).unwrap(), oid);
    }
}

impl GitMetaReader for MemRepoMetaStore {
    fn list_refs<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        let s = self.state.lock().unwrap();
        let snap = RefSnapshot {
            default_branch: s
                .default_branch
                .clone()
                .unwrap_or_else(|| BranchName::new("main").unwrap()),
            refs: s.refs.clone(),
        };
        Box::pin(async move { Ok(snap) })
    }

    fn lookup_objects<'a>(
        &'a self,
        _repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        let mut s = self.state.lock().unwrap();
        s.lookup_objects_calls += 1;
        let found = oids.iter().map(|oid| s.objects.get(oid).cloned()).collect();
        Box::pin(async move { Ok(found) })
    }

    fn lookup_objects_with_bases<'a>(
        &'a self,
        _repo: &'a RepoDid,
        oids: &'a [Oid],
        max_depth: usize,
    ) -> BoxFuture<'a, Result<Vec<PackLocation>, PortError>> {
        use std::collections::HashSet;

        let mut s = self.state.lock().unwrap();
        s.lookup_objects_with_bases_calls += 1;
        let mut found: HashMap<Oid, PackLocation> = HashMap::new();
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut frontier: Vec<Oid> = Vec::new();
        for &oid in oids {
            if seen.insert(oid) {
                frontier.push(oid);
            }
        }
        for depth in 0..=max_depth {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for oid in frontier {
                let Some(loc) = s.objects.get(&oid).cloned() else {
                    continue;
                };
                if depth < max_depth
                    && let Some(base) = loc.delta_base
                    && seen.insert(base)
                {
                    next.push(base);
                }
                found.insert(loc.oid, loc);
            }
            frontier = next;
        }
        let out: Vec<PackLocation> = found.into_values().collect();
        Box::pin(async move { Ok(out) })
    }

    fn list_packs<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        let packs = self.state.lock().unwrap().packs.clone();
        Box::pin(async move { Ok(packs) })
    }

    fn get_commit<'a>(
        &'a self,
        _repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        let mut s = self.state.lock().unwrap();
        s.get_commit_calls += 1;
        let row = s.commits.get(&oid).cloned();
        Box::pin(async move { Ok(row) })
    }

    fn prefetch_commit_graph<'a>(
        &'a self,
        _repo: &'a RepoDid,
        starts: &'a [Oid],
        stop_at: &'a [Oid],
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<CommitRow>, PortError>> {
        use std::collections::{HashSet, VecDeque};

        let mut s = self.state.lock().unwrap();
        s.prefetch_commit_graph_calls += 1;
        let stop_set: HashSet<Oid> = stop_at.iter().copied().collect();
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        for &oid in starts {
            if seen.insert(oid) {
                queue.push_back(oid);
            }
        }
        let mut out = Vec::new();
        while let Some(oid) = queue.pop_front() {
            if out.len() >= limit {
                break;
            }
            let Some(row) = s.commits.get(&oid).cloned() else {
                continue;
            };
            if !stop_set.contains(&oid) {
                for &parent in &row.parents {
                    if seen.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
            out.push(row);
        }
        Box::pin(async move { Ok(out) })
    }

    fn query_commits<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        Box::pin(async { Ok(CommitGraphPage::default()) })
    }
}

// ---------------------------------------------------------------------------
// Git object construction helpers (SHA-1 and SHA-256)
// ---------------------------------------------------------------------------

fn test_repo_did() -> RepoDid {
    RepoDid::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap()
}

fn make_tag(target: Oid, target_type: &str, name: &str, message: &str) -> Vec<u8> {
    let kind = match target_type {
        "commit" => ObjectKind::Commit,
        "tree" => ObjectKind::Tree,
        "blob" => ObjectKind::Blob,
        "tag" => ObjectKind::Tag,
        other => panic!("unexpected tag target type: {other}"),
    };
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
    objects: &CountingObjectStore,
    inline: bool,
) {
    let inline_bytes = if inline {
        Some(ingested.pack_bytes.clone())
    } else {
        objects.insert(pack_object_key(repo, pack_id), ingested.pack_bytes.clone());
        None
    };
    meta.add_pack(
        PackMeta {
            pack_id: pack_id.to_string(),
            level: 0,
            byte_size: ingested.pack_bytes.len() as u64,
            object_count: ingested.object_count,
            inline_bytes,
            state: PackState::Active,
            created_at_secs: 1_700_000_000,
        },
        ingested.objects.clone(),
        ingested.commits.clone(),
    );
}

// ---------------------------------------------------------------------------
// 1. Pkt-line & Wire Codec Tests
// ---------------------------------------------------------------------------

#[test]
fn pkt_line_roundtrip_sideband_and_malformed_termination() {
    let mut buf = Vec::new();
    write_str(&mut buf, "hello\n").unwrap();
    write_data(&mut buf, b"").unwrap(); // 0004 empty data frame
    write_delim(&mut buf);
    write_band_chunks(&mut buf, SidebandChannel::Data, &vec![b'x'; 70_000]);
    write_band_chunks(&mut buf, SidebandChannel::Progress, b"counting\n");
    write_band_chunks(&mut buf, SidebandChannel::Error, b"fatal\n");
    write_response_end(&mut buf);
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

    // Malformed length prefix yields exactly one error and terminates (no
    // spin).
    let bad = b"zzzzgarbage";
    let errs: Vec<_> = parse_pkt_lines(bad, None).collect();
    assert_eq!(errs.len(), 1);
    assert!(errs[0].is_err());

    // Reserved 0003 length rejected.
    let reserved: Vec<_> = parse_pkt_lines(b"0003", None).collect();
    assert_eq!(reserved.len(), 1);
    assert!(reserved[0].is_err());

    // Trailing 1-3 byte truncated prefix rejected.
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
        // v2 upload-pack advertisement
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

        // Empty repo v1 upload-pack & receive-pack advertisements use
        // capabilities^{} + null OID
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
fn ls_refs_unborn_symrefs_peel_prefix_and_hidden_ref_filtering() {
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
    let resp_no_unborn =
        format_ls_refs_response(&parsed_no_unborn, &empty_snapshot, &BTreeMap::new());
    assert_eq!(resp_no_unborn, b"0000");

    // 2. Empty repo (unborn HEAD) WITH `unborn` arg -> emits `unborn HEAD
    //    symref-target:refs/heads/main\n`.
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

    // 3. Populated repo with symrefs, peeled tag, ref-prefix, and reserved refs
    //    hidden.
    let mut refs_map = BTreeMap::new();
    refs_map.insert(RefName::new("refs/heads/main").unwrap(), main_oid);
    refs_map.insert(RefName::new("refs/tags/v1.0").unwrap(), tag_oid);
    refs_map.insert(RefName::new("refs/tngl/keep/secret").unwrap(), keep_oid);
    refs_map.insert(RefName::new("refs/cobs/hidden").unwrap(), keep_oid);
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
    assert!(req.done && req.ofs_delta && req.thin_pack && req.no_progress);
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

    let pack = empty_pack(format);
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
    assert!(v1_req.done && v1_req.caps.side_band_64k && v1_req.caps.multi_ack_detailed);
    assert_eq!(v1_req.filter, FetchFilter::BlobNone);

    let v1_resp_done =
        format_v1_upload_pack_response(&v1_req.caps, &[have_oid], true, &[], &[], &pack);
    let v1_done_frames: Vec<Vec<u8>> = parse_pkt_lines(&v1_resp_done, None)
        .filter_map(|r| match r.unwrap().0 {
            PktLine::Data(d) => Some(d.to_vec()),
            _ => None,
        })
        .collect();
    // When `done == true` with `multi_ack_detailed`, emit `ACK common`, `ACK
    // <last>`, then band-1 pack (NO `ready`, NO `NAK`).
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

    // When `!done && no_done`, emit `ACK common`, `ACK ready`, `NAK`, `ACK
    // <last>`, then band-1 pack.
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

    // Multi-round `!done` acks-only helper.
    let v1_acks = format_v1_upload_pack_acks_only(&v1_req.caps, &[have_oid], true, &[], &[]);
    let v1_acks_str = String::from_utf8(v1_acks).unwrap();
    assert!(v1_acks_str.contains(&format!("ACK {have_oid} common\n")));
    assert!(v1_acks_str.contains(&format!("ACK {have_oid} ready\n")));
    assert!(v1_acks_str.ends_with("NAK\n"));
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
    let pack = empty_pack(format);
    body.extend_from_slice(&pack);

    let parsed = parse_receive_pack_request(&body, format).unwrap();
    assert_eq!(parsed.shallow, vec![old_oid]);
    assert!(parsed.caps.report_status_v2);
    assert!(parsed.caps.side_band_64k);
    assert!(parsed.caps.atomic);
    assert!(parsed.caps.push_options);
    assert_eq!(parsed.push_options, vec!["ci-skip", "merge=fast"]);
    assert_eq!(parsed.pack, pack.as_ref());
    assert_eq!(parsed.commands.len(), 4);

    assert!(parsed.commands[0].is_create());
    assert!(matches!(
        parsed.commands[0].classification,
        RefClassification::Public(_)
    ));
    assert!(parsed.commands[0].to_ref_update().is_some());

    assert!(parsed.commands[1].is_delete());
    assert!(parsed.commands[1].to_ref_update().is_some());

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
        report_status: true,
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
}

#[test]
fn wire_formatters_truncate_oversized_messages_without_panicking() {
    // 100 KB multi-byte UTF-8 payload (each '🦀' is 4 bytes -> 100,000 bytes).
    let huge_utf8 = "🦀".repeat(25_000);
    assert_eq!(huge_utf8.len(), 100_000);

    // 1. format_v2_error must never panic and must emit a single valid UTF-8
    //    `ERR ...\n` pkt-line followed by flush.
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

    // 2. format_receive_pack_report with 100 KB unpack error, 100 KB ref_name,
    //    and 100 KB ref status error must never panic (plain & sideband).
    let huge_ref = format!("refs/heads/{}", "é".repeat(50_000));
    let plain_caps = ReceivePackCaps {
        report_status: true,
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
        assert!(
            text.starts_with(prefix),
            "line {idx} missing prefix {prefix}"
        );
        assert!(text.ends_with('\n'));
        if idx == 2 {
            // Even with a 100 KB ref name, the rejection reason must survive.
            assert!(text.contains(" 🦀"));
        }
    }

    // 3. Sideband-64k receive-pack report with oversized errors produces valid
    //    sideband frames whose channel-1 payload parses cleanly.
    let sb_caps = ReceivePackCaps {
        report_status: true,
        side_band_64k: true,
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

    // 4. Oversized agent in advertisements never panics and yields valid
    //    pkt-lines.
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

// ---------------------------------------------------------------------------
// 2. Packfile Round-Trip (SHA-1 & SHA-256), OFS_DELTA, REF_DELTA, Checksum
// ---------------------------------------------------------------------------

#[test]
fn packfile_roundtrip_sha1_and_sha256_with_ofs_and_ref_deltas() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let base_blob =
            b"Hello Prusik packfile engine! This is the shared base content.\n".to_vec();
        let base_oid = compute_object_oid(format, ObjectKind::Blob, &base_blob);

        // Verify compute_object_oid agrees 100% with gix_object::compute_hash.
        let gix_oid =
            gix_object::compute_hash(format.kind(), gix_object::Kind::Blob, &base_blob).unwrap();
        assert_eq!(base_oid, Oid::from(gix_oid));

        // Child 1: OFS_DELTA against base_blob
        let ofs_delta = encode_copy_insert_delta(base_blob.len(), 0, 30, b" OFS_DELTA suffix\n");
        let mut expected_ofs = base_blob[..30].to_vec();
        expected_ofs.extend_from_slice(b" OFS_DELTA suffix\n");
        let ofs_oid = compute_object_oid(format, ObjectKind::Blob, &expected_ofs);

        // Child 2: REF_DELTA chained onto Child 1 (tests multi-hop OFS -> REF
        // delta chain!)
        let ref_delta =
            encode_copy_insert_delta(expected_ofs.len(), 0, 20, b" REF_DELTA chained\n");
        let mut expected_ref = expected_ofs[..20].to_vec();
        expected_ref.extend_from_slice(b" REF_DELTA chained\n");
        let ref_oid = compute_object_oid(format, ObjectKind::Blob, &expected_ref);

        // Tree, Commit, and Annotated Tag referencing those blobs.
        let tree_bytes = make_tree(&[
            ("100644", "a.txt", base_oid),
            ("100644", "b.txt", ofs_oid),
            ("100644", "c.txt", ref_oid),
        ]);
        let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree_bytes);
        let commit_bytes = make_commit(tree_oid, &[], 1_700_000_000, "initial commit\n");
        let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit_bytes);
        let tag_bytes = make_tag(commit_oid, "commit", "v1.0", "release 1.0\n");
        let tag_oid = compute_object_oid(format, ObjectKind::Tag, &tag_bytes);

        // Assemble pack with:
        //   0: REF_DELTA (forward reference to Child 1!)
        //   1: Base blob
        //   2: OFS_DELTA pointing back to entry 1 (Base blob)
        //   3: Tree
        //   4: Commit
        //   5: Tag
        let mut entries = Vec::new();

        // Entry 0: REF_DELTA referencing ofs_oid (which appears LATER at entry
        // 2!)
        encode_entry_header(7, ref_delta.len() as u64, &mut entries);
        entries.extend_from_slice(ofs_oid.as_bytes());
        entries.extend_from_slice(&zlib_compress(&ref_delta));

        // Entry 1: Base blob
        let base_pack_offset = 12 + entries.len() as u64;
        compress_entry(ObjectKind::Blob, &base_blob, &mut entries).unwrap();

        // Entry 2: OFS_DELTA referencing Entry 1
        let ofs_pack_offset = 12 + entries.len() as u64;
        encode_entry_header(6, ofs_delta.len() as u64, &mut entries);
        encode_ofs_delta_offset(ofs_pack_offset - base_pack_offset, &mut entries);
        entries.extend_from_slice(&zlib_compress(&ofs_delta));

        // Entry 3..5: Tree, Commit, Tag
        compress_entry(ObjectKind::Tree, &tree_bytes, &mut entries).unwrap();
        compress_entry(ObjectKind::Commit, &commit_bytes, &mut entries).unwrap();
        compress_entry(ObjectKind::Tag, &tag_bytes, &mut entries).unwrap();

        let pack = finalize_pack(format, 6, &entries);

        let unpacked = unpack_pack(&pack, format, PackLimits::native_default()).unwrap();
        assert_eq!(unpacked.len(), 6);
        let by_oid: HashMap<Oid, (ObjectKind, Bytes)> = unpacked
            .iter()
            .map(|u| (u.oid, (u.kind, u.data.clone())))
            .collect();
        assert_eq!(
            by_oid[&base_oid],
            (ObjectKind::Blob, Bytes::from(base_blob))
        );
        assert_eq!(
            by_oid[&ofs_oid],
            (ObjectKind::Blob, Bytes::from(expected_ofs))
        );
        assert_eq!(
            by_oid[&ref_oid],
            (ObjectKind::Blob, Bytes::from(expected_ref))
        );
        assert_eq!(
            by_oid[&tree_oid],
            (ObjectKind::Tree, Bytes::from(tree_bytes))
        );
        assert_eq!(
            by_oid[&commit_oid],
            (ObjectKind::Commit, Bytes::from(commit_bytes))
        );
        assert_eq!(by_oid[&tag_oid], (ObjectKind::Tag, Bytes::from(tag_bytes)));

        // Corrupt trailing checksum byte -> ChecksumMismatch.
        let mut bad_pack = pack.to_vec();
        let last = bad_pack.len() - 1;
        bad_pack[last] ^= 0xff;
        assert!(matches!(
            unpack_pack(&bad_pack, format, PackLimits::native_default()),
            Err(GitError::ChecksumMismatch { .. })
        ));

        // Restrict delta depth to 1 -> fails because ref_oid is depth 2 (ref ->
        // ofs -> base).
        let tight_depth = PackLimits {
            max_delta_depth: 1,
            ..PackLimits::native_default()
        };
        assert!(matches!(
            unpack_pack(&pack, format, tight_depth),
            Err(GitError::LimitExceeded(PackLimitExceeded::DeltaDepth {
                actual: 2,
                limit: 1
            }))
        ));
    }
}

// ---------------------------------------------------------------------------
// 3. Decompression Bomb & Limit Guards
// ---------------------------------------------------------------------------

#[test]
fn decompression_bomb_and_limit_guards_abort_immediately() {
    let format = ObjectFormat::Sha1;

    // A) Single-object zlib bomb: 2 MiB of zeros compresses to ~2 KiB.
    let huge_zeros = vec![0u8; 2 * 1024 * 1024];
    let (bomb_pack, _) =
        write_pack_from_objects(format, &[(ObjectKind::Blob, &huge_zeros)]).unwrap();
    assert!(
        bomb_pack.len() < 8 * 1024,
        "zero blob should compress tightly"
    );

    let tight_obj_limits = PackLimits {
        max_object_bytes: 64 * 1024,
        max_total_inflated_bytes: 10 * 1024 * 1024,
        max_objects: 100,
        max_pack_bytes: 1024 * 1024,
        max_delta_depth: 50,
    };
    assert!(matches!(
        unpack_pack(&bomb_pack, format, tight_obj_limits),
        Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
            actual: 2_097_152,
            limit: 65_536
        }))
    ));

    // B) Forged header size bomb: header lies and claims 16 bytes, zlib stream
    // inflates to 2 MiB!
    let mut forged_entries = Vec::new();
    encode_entry_header(ObjectKind::Blob.as_u8(), 16, &mut forged_entries);
    forged_entries.extend_from_slice(&zlib_compress(&huge_zeros));
    let forged_pack = finalize_pack(format, 1, &forged_entries);

    // With max_object_bytes = 4096 (< 16 KiB inflate chunk), bomb hits
    // ObjectBytes on chunk 1!
    let tiny_limits = PackLimits {
        max_object_bytes: 4096,
        max_total_inflated_bytes: 1024 * 1024,
        max_objects: 10,
        max_pack_bytes: 1024 * 1024,
        max_delta_depth: 50,
    };
    assert!(matches!(
        unpack_pack(&forged_pack, format, tiny_limits),
        Err(GitError::LimitExceeded(
            PackLimitExceeded::ObjectBytes { .. }
        ))
    ));

    // With larger max_object_bytes, forged header still aborts immediately on
    // chunk 1!
    assert!(matches!(
        unpack_pack(&forged_pack, format, PackLimits::native_default()),
        Err(GitError::Pack(msg)) if msg.contains("declared header size")
    ));

    // C) Cumulative total inflated bytes guard across multiple compliant
    // objects.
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
    )
    .unwrap();
    let total_limits = PackLimits {
        max_object_bytes: 64 * 1024,
        max_total_inflated_bytes: 100_000,
        max_objects: 10,
        max_pack_bytes: 1024 * 1024,
        max_delta_depth: 50,
    };
    assert!(matches!(
        unpack_pack(&multi_pack, format, total_limits),
        Err(GitError::LimitExceeded(
            PackLimitExceeded::TotalInflatedBytes { .. }
        ))
    ));

    // D) max_objects and max_pack_bytes guards.
    let obj_count_limits = PackLimits {
        max_objects: 2,
        ..PackLimits::native_default()
    };
    assert!(matches!(
        unpack_pack(&multi_pack, format, obj_count_limits),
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
        unpack_pack(&multi_pack, format, pack_size_limits),
        Err(GitError::LimitExceeded(PackLimitExceeded::PackBytes { .. }))
    ));
}

// ---------------------------------------------------------------------------
// 4. Thin-Pack Completion (fix_thin), CommitRow Extraction, & Connectivity
// ---------------------------------------------------------------------------

#[test]
fn thin_pack_completion_emits_self_contained_pack_and_extracts_commits() {
    futures::executor::block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let repo = test_repo_did();
            let meta = Arc::new(MemRepoMetaStore::new());
            let objects = Arc::new(CountingObjectStore::new());
            let reader = PackObjectReader::new(
                repo.clone(),
                format,
                Arc::clone(&meta) as Arc<dyn GitMetaReader>,
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                PackLimits::native_default(),
            );

            // Seed repository with initial commit C1 + tree T1 + blob B1.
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
            )
            .unwrap();
            let ingested1 = ingest_pack(
                &pack1,
                "pack-1",
                format,
                PackLimits::native_default(),
                Some(&reader),
                &[c1_oid],
            )
            .await
            .unwrap();
            assert!(!ingested1.was_thin);
            assert_eq!(ingested1.commits.len(), 1);
            assert_eq!(ingested1.commits[0].oid, c1_oid);
            assert_eq!(ingested1.commits[0].tree_oid, t1_oid);
            assert_eq!(ingested1.commits[0].summary, "first commit");
            store_ingested_pack(&repo, "pack-1", &ingested1, &meta, &objects, false);

            // Now build a THIN pack for C2 where B2 is a REF_DELTA referencing
            // B1 (NOT in pack2!).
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
            // REF_DELTA referencing b1_oid (external base!)
            encode_entry_header(7, b2_delta.len() as u64, &mut thin_entries);
            thin_entries.extend_from_slice(b1_oid.as_bytes());
            thin_entries.extend_from_slice(&zlib_compress(&b2_delta));
            compress_entry(ObjectKind::Tree, &t2, &mut thin_entries).unwrap();
            compress_entry(ObjectKind::Commit, &c2, &mut thin_entries).unwrap();
            let thin_pack = finalize_pack(format, 3, &thin_entries);

            // Standalone unpack fails because thin pack misses b1_oid.
            assert!(matches!(
                unpack_pack(&thin_pack, format, PackLimits::native_default()),
                Err(GitError::MissingDeltaBase(oid)) if oid == b1_oid
            ));

            // ingest_pack repairs the thin pack by fetching b1_oid from
            // ObjectStore + RepoMetaStore!
            let ingested2 = ingest_pack(
                &thin_pack,
                "pack-2",
                format,
                PackLimits::native_default(),
                Some(&reader),
                &[c2_oid],
            )
            .await
            .unwrap();
            assert!(ingested2.was_thin);
            assert_eq!(ingested2.appended_bases, vec![b1_oid]);
            assert_eq!(ingested2.object_count, 4);
            assert_eq!(ingested2.objects.len(), 4);
            assert_eq!(ingested2.commits.len(), 1);
            assert_eq!(ingested2.commits[0].oid, c2_oid);
            assert_eq!(ingested2.commits[0].parents, vec![c1_oid]);
            assert_eq!(ingested2.commits[0].author_time, 1_700_000_500);
            assert_eq!(ingested2.commits[0].summary, "second commit");

            // The repaired pack MUST now unpack standalone with ZERO external
            // store!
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

            // Store pack-2 and verify PackObjectReader reads B2 cleanly through
            // the stored delta!
            store_ingested_pack(&repo, "pack-2", &ingested2, &meta, &objects, false);
            let (kind, read_b2) = reader.read(&b2_oid, 1024).await.unwrap().unwrap();
            assert_eq!(kind, ObjectKind::Blob);
            assert_eq!(read_b2.as_ref(), b2.as_slice());
        }
    });
}

#[test]
fn connectivity_rejects_dangling_refs_and_allows_submodule_gitlinks() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());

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
        incoming.insert(empty_tree_oid, (ObjectKind::Tree, Bytes::from(empty_tree)));
        incoming.insert(
            bad_commit_oid,
            (ObjectKind::Commit, Bytes::from(bad_commit)),
        );

        let err = verify_connectivity(&[bad_commit_oid], &incoming, meta.as_ref(), &repo, format)
            .await
            .unwrap_err();
        assert!(matches!(err, GitError::MissingObject(oid) if oid == missing_parent));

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

        let err2 = verify_connectivity(&[c_broken_oid], &incoming2, meta.as_ref(), &repo, format)
            .await
            .unwrap_err();
        assert!(matches!(err2, GitError::MissingObject(oid) if oid == missing_blob));

        // 3. Tree with gitlink submodule entry (160000) passes even though
        //    submod_commit is absent.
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

        verify_connectivity(&[c_sub_oid], &incoming3, meta.as_ref(), &repo, format)
            .await
            .unwrap();
    });
}

// ---------------------------------------------------------------------------
// 5. PackObjectReader: Inline Packs & Coalesced R2 Range Reads
// ---------------------------------------------------------------------------

#[test]
fn reader_inline_hot_packs_and_coalesced_range_reads() {
    // Pure range coalescing unit check.
    let ranges = vec![100..200, 250..300, 1000..1100, 1120..1200];
    let merged = coalesce_ranges(&ranges, 100, 500);
    assert_eq!(merged, vec![100..300, 1000..1200]);

    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());
        let objects = Arc::new(CountingObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        // Inline hot pack: 0 ObjectStore range reads!
        let inline_blob = b"hot inline blob".to_vec();
        let inline_oid = compute_object_oid(format, ObjectKind::Blob, &inline_blob);
        let (hot_pack, _) =
            write_pack_from_objects(format, &[(ObjectKind::Blob, &inline_blob)]).unwrap();
        let hot_ingested = ingest_pack(
            &hot_pack,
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
        assert_eq!(
            objects.range_read_count(),
            0,
            "inline pack must not hit ObjectStore"
        );

        // Remote pack with 4 adjacent blobs -> batch read coalesces into 1
        // range read!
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
        let (remote_pack, _) = write_pack_from_objects(format, &raw_refs).unwrap();
        let remote_ingested = ingest_pack(
            &remote_pack,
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
        assert_eq!(
            objects.range_read_count(),
            1,
            "adjacent entries in the same pack must coalesce into a single range fetch"
        );

        // max_bytes cap rejects BEFORE hitting ObjectStore.
        objects.reset_counts();
        assert!(matches!(
            reader.read(&blob_oids[0], 5).await,
            Err(GitError::LimitExceeded(
                PackLimitExceeded::ObjectBytes { .. }
            ))
        ));
        assert_eq!(objects.range_read_count(), 0);
    });
}

// ---------------------------------------------------------------------------
// 6. build_pack (Filters: tree:0, blob:none, blob:limit, tree:1/2, haves,
//    deepen)
//    + ancestry_reaches
// ---------------------------------------------------------------------------

#[test]
fn build_pack_filters_haves_deepen_and_ancestry_reaches() {
    futures::executor::block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let repo = test_repo_did();
            let meta = Arc::new(MemRepoMetaStore::new());
            let objects = Arc::new(CountingObjectStore::new());
            let reader = PackObjectReader::new(
                repo.clone(),
                format,
                Arc::clone(&meta) as Arc<dyn GitMetaReader>,
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                PackLimits::native_default(),
            );

            // Build a 3-commit linear history C1 <- C2 <- C3 plus side branch
            // C1 <- C4:   C1: root tree T1 -> small.txt (10 bytes), sub/ (tree
            // S1 -> deep.txt 64 bytes)   C2: root tree T2 -> small.txt
            // (unchanged), sub/ (S1 unchanged), big.bin (200 bytes)   C3: root
            // tree T3 -> small.txt (unchanged), sub/ (S2 -> deep2.txt 12
            // bytes), big.bin   C4: branch off C1 with side.txt (8 bytes)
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
            )
            .unwrap();
            let ingested = ingest_pack(
                &seed_pack,
                "seed",
                format,
                PackLimits::native_default(),
                None,
                &[c3_oid, c4_oid],
            )
            .await
            .unwrap();
            store_ingested_pack(&repo, "seed", &ingested, &meta, &objects, false);
            meta.set_ref("refs/heads/main", c3_oid);
            meta.set_ref("refs/heads/side", c4_oid);

            // 1. Full build_pack for C3.
            let full = build_pack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c3_oid],
                    ..PackBuildRequest::default()
                },
            )
            .await
            .unwrap();
            let full_objs =
                unpack_pack(&full.pack_bytes, format, PackLimits::native_default()).unwrap();
            let full_ids: Vec<Oid> = full_objs.iter().map(|o| o.oid).collect();
            // Should include C1, C2, C3, T1, T2, T3, S1, S2, small, deep, big,
            // deep2 (12 objects; NOT C4/T4/side).
            assert_eq!(full_ids.len(), 12);
            assert!(full_ids.contains(&c3_oid));
            assert!(full_ids.contains(&deep_oid));
            assert!(full_ids.contains(&big_oid));
            assert!(!full_ids.contains(&c4_oid));
            assert!(!full_ids.contains(&side_oid));

            // 2. `--filter=tree:0`: ONLY commits C1, C2, C3 (zero trees, zero
            //    blobs)!
            let tree0 = build_pack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c3_oid],
                    filter: FetchFilter::TreeZero,
                    ..PackBuildRequest::default()
                },
            )
            .await
            .unwrap();
            let tree0_objs =
                unpack_pack(&tree0.pack_bytes, format, PackLimits::native_default()).unwrap();
            assert_eq!(tree0_objs.len(), 3);
            assert!(tree0_objs.iter().all(|o| o.kind == ObjectKind::Commit));

            // 3. `--filter=blob:none`: commits + all trees/subtrees, ZERO
            //    blobs!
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
            assert_eq!(bn_objs.len(), 8); // 3 commits + 5 trees (T1, T2, T3, S1, S2)
            assert!(bn_objs.iter().all(|o| o.kind != ObjectKind::Blob));

            // 4. `--filter=blob:limit=50`: includes small (10B) & deep2 (12B),
            //    excludes deep (64B) & big (200B)!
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
            assert!(bl_ids.contains(&small_oid));
            assert!(bl_ids.contains(&deep2_oid));
            assert!(!bl_ids.contains(&deep_oid));
            assert!(!bl_ids.contains(&big_oid));

            // 5. `--filter=tree:1`: commits + root trees ONLY (no subtrees
            //    S1/S2, no blobs)!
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
            let t1_ids: Vec<Oid> =
                unpack_pack(&tree1.pack_bytes, format, PackLimits::native_default())
                    .unwrap()
                    .into_iter()
                    .map(|o| o.oid)
                    .collect();
            assert_eq!(t1_ids.len(), 6); // C1, C2, C3, T1, T2, T3
            assert!(t1_ids.contains(&t3_oid));
            assert!(!t1_ids.contains(&s1_oid));
            assert!(!t1_ids.contains(&s2_oid));
            assert!(!t1_ids.contains(&small_oid));

            // 6. `--filter=tree:2`: root trees + root blobs + level-1 subtrees,
            //    NO level-2 blobs (deep/deep2)!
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
            let t2_ids: Vec<Oid> =
                unpack_pack(&tree2.pack_bytes, format, PackLimits::native_default())
                    .unwrap()
                    .into_iter()
                    .map(|o| o.oid)
                    .collect();
            assert!(t2_ids.contains(&s2_oid));
            assert!(t2_ids.contains(&small_oid));
            assert!(t2_ids.contains(&big_oid));
            assert!(!t2_ids.contains(&deep_oid));
            assert!(!t2_ids.contains(&deep2_oid));

            // 7. Incremental negotiation (`wants: [C3]`, `haves: [C1]`):
            //    excludes C1, T1, S1, small, deep!
            let inc = build_pack(
                &reader,
                &PackBuildRequest {
                    wants: vec![c3_oid],
                    haves: vec![c1_oid],
                    ..PackBuildRequest::default()
                },
            )
            .await
            .unwrap();
            let inc_ids: Vec<Oid> =
                unpack_pack(&inc.pack_bytes, format, PackLimits::native_default())
                    .unwrap()
                    .into_iter()
                    .map(|o| o.oid)
                    .collect();
            assert!(inc_ids.contains(&c3_oid));
            assert!(inc_ids.contains(&c2_oid));
            assert!(inc_ids.contains(&big_oid));
            assert!(inc_ids.contains(&deep2_oid));
            assert!(!inc_ids.contains(&c1_oid));
            assert!(!inc_ids.contains(&small_oid));
            assert!(!inc_ids.contains(&deep_oid));

            // 8. Shallow clone (`deepen = 1`) + unshallow (`deepen = 2`).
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

            // 9. ancestry_reaches (both pure commit-graph and reader fallback).
            assert!(
                ancestry_reaches(meta.as_ref(), &repo, c1_oid, c3_oid)
                    .await
                    .unwrap()
            );
            assert!(
                ancestry_reaches(meta.as_ref(), &repo, c2_oid, c3_oid)
                    .await
                    .unwrap()
            );
            assert!(
                ancestry_reaches(meta.as_ref(), &repo, c3_oid, c3_oid)
                    .await
                    .unwrap()
            );
            assert!(
                !ancestry_reaches(meta.as_ref(), &repo, c3_oid, c1_oid)
                    .await
                    .unwrap()
            );
            assert!(
                !ancestry_reaches(meta.as_ref(), &repo, c4_oid, c3_oid)
                    .await
                    .unwrap()
            );
            assert!(
                !ancestry_reaches(meta.as_ref(), &repo, format.null_oid(), c3_oid)
                    .await
                    .unwrap()
            );
            assert!(
                ancestry_reaches_with_reader(&reader, c1_oid, c3_oid)
                    .await
                    .unwrap()
            );
            assert!(
                !ancestry_reaches_with_reader(&reader, c4_oid, c3_oid)
                    .await
                    .unwrap()
            );

            // 10. Annotated tag in `wants` includes both tag object and peeled
            //     commit/tree/blobs.
            let tag_bytes = make_tag(c3_oid, "commit", "v3", "release 3\n");
            let tag_oid = compute_object_oid(format, ObjectKind::Tag, &tag_bytes);
            let (tag_pack, _) =
                write_pack_from_objects(format, &[(ObjectKind::Tag, &tag_bytes)]).unwrap();
            let tag_ingested = ingest_pack(
                &tag_pack,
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
                    filter: FetchFilter::TreeZero,
                    ..PackBuildRequest::default()
                },
            )
            .await
            .unwrap();
            let tag_unpacked =
                unpack_pack(&tag_built.pack_bytes, format, PackLimits::native_default()).unwrap();
            assert_eq!(tag_unpacked.len(), 4); // tag + C1 + C2 + C3
            assert!(
                tag_unpacked
                    .iter()
                    .any(|o| o.oid == tag_oid && o.kind == ObjectKind::Tag)
            );
        }
    });
}

#[test]
fn delta_expansion_bomb_and_ofs_fallback_reader_and_delta_build_pack() {
    // Delta expansion bomb: tiny base (1 KiB) + tiny delta claiming 256 KiB
    // output via repeated copies.
    let base = vec![b'Z'; 1024];
    let mut bomb_delta = Vec::new();
    prusik_git::delta::encode_varint(base.len() as u64, &mut bomb_delta);
    prusik_git::delta::encode_varint(256 * 1024, &mut bomb_delta);
    for _ in 0..256 {
        // Copy offset=0, size=1024 (0x0400 -> byte1=0x04 -> op bit 5 = 0x20)
        bomb_delta.push(0x80 | 0x20);
        bomb_delta.push(0x04);
    }
    let tight = PackLimits {
        max_object_bytes: 32 * 1024,
        ..PackLimits::native_default()
    };
    assert!(matches!(
        prusik_git::apply_delta(&base, &bomb_delta, tight),
        Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
            actual: 262_144,
            limit: 32_768
        }))
    ));

    // PackObjectReader fallback OFS_DELTA resolution (delta_base = None) +
    // build_pack exporting stored delta!
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());
        let objects = Arc::new(CountingObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        let b1 = b"shared prefix for delta stored in remote pack\n".to_vec();
        let b1_oid = compute_object_oid(format, ObjectKind::Blob, &b1);
        let delta = encode_copy_insert_delta(b1.len(), 0, 20, b"modified via OFS_DELTA\n");
        let mut b2 = b1[..20].to_vec();
        b2.extend_from_slice(b"modified via OFS_DELTA\n");
        let b2_oid = compute_object_oid(format, ObjectKind::Blob, &b2);

        let t1 = make_tree(&[("100644", "file.txt", b2_oid)]);
        let t1_oid = compute_object_oid(format, ObjectKind::Tree, &t1);
        let c1 = make_commit(t1_oid, &[], 1_700_000_000, "delta commit\n");
        let c1_oid = compute_object_oid(format, ObjectKind::Commit, &c1);

        let mut entries = Vec::new();
        let b1_off = 12 + entries.len() as u64;
        compress_entry(ObjectKind::Blob, &b1, &mut entries).unwrap();
        let b2_off = 12 + entries.len() as u64;
        encode_entry_header(6, delta.len() as u64, &mut entries);
        encode_ofs_delta_offset(b2_off - b1_off, &mut entries);
        entries.extend_from_slice(&zlib_compress(&delta));
        compress_entry(ObjectKind::Tree, &t1, &mut entries).unwrap();
        compress_entry(ObjectKind::Commit, &c1, &mut entries).unwrap();
        let pack = finalize_pack(format, 4, &entries);

        let ingested = ingest_pack(
            &pack,
            "ofs-pack",
            format,
            PackLimits::native_default(),
            None,
            &[c1_oid],
        )
        .await
        .unwrap();

        // Store once with delta_base stripped on b2 to prove OFS fallback works
        // even without hint!
        let mut stripped_locs = ingested.objects.clone();
        for loc in &mut stripped_locs {
            if loc.oid == b2_oid {
                loc.delta_base = None;
            }
        }
        objects.insert(
            pack_object_key(&repo, "ofs-pack"),
            ingested.pack_bytes.clone(),
        );
        meta.add_pack(
            PackMeta {
                pack_id: "ofs-pack".into(),
                level: 0,
                byte_size: ingested.pack_bytes.len() as u64,
                object_count: ingested.object_count,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: 1_700_000_000,
            },
            stripped_locs,
            ingested.commits.clone(),
        );
        let (k, data) = reader.read(&b2_oid, 1024).await.unwrap().unwrap();
        assert_eq!(k, ObjectKind::Blob);
        assert_eq!(data.as_ref(), b2.as_slice());

        // Restore real delta_base metadata and verify build_pack reconstructs
        // delta cleanly into a self-contained pack!
        ingested.objects.iter().for_each(|loc| {
            meta.state
                .lock()
                .unwrap()
                .objects
                .insert(loc.oid, loc.clone());
        });
        let built = build_pack(
            &reader,
            &PackBuildRequest {
                wants: vec![c1_oid],
                ..PackBuildRequest::default()
            },
        )
        .await
        .unwrap();
        let unpacked =
            unpack_pack(&built.pack_bytes, format, PackLimits::native_default()).unwrap();
        assert_eq!(unpacked.len(), 3); // C1, T1, B2 (B1 wasn't needed!)
        assert!(
            unpacked
                .iter()
                .any(|o| o.oid == b2_oid && o.data.as_ref() == b2.as_slice())
        );
        assert!(!unpacked.iter().any(|o| o.oid == b1_oid));
    });
}

#[test]
fn reserved_ref_namespaces_and_explicit_ls_refs_keep_visibility() {
    for reserved in [
        "refs/tngl",
        "refs/tngl/keep/repo/patch/oid",
        "refs/cobs",
        "refs/cobs/123",
        "refs/cob-checkpoints",
        "refs/cob-checkpoints/abc",
        "refs/hidden",
        "refs/hidden/secret",
        "refs/atproto",
        "refs/atproto/head",
        "refs/knot",
        "refs/knot/internal",
    ] {
        assert!(is_reserved_ref(reserved), "{reserved} must be reserved");
        assert!(!is_public_ref(reserved), "{reserved} must not be public");
    }
    for public in [
        "refs/heads/main",
        "refs/heads/hidden",
        "refs/heads/tngl",
        "refs/tags/v1",
        "refs/tngl-other/foo",
    ] {
        assert!(!is_reserved_ref(public), "{public} must not be reserved");
        assert!(is_public_ref(public), "{public} must be public");
    }

    let format = ObjectFormat::Sha1;
    let oid = compute_object_oid(format, ObjectKind::Commit, b"tip");
    let mut refs_map = BTreeMap::new();
    refs_map.insert(RefName::new("refs/heads/main").unwrap(), oid);
    refs_map.insert(RefName::new("refs/tngl/keep/p1").unwrap(), oid);
    refs_map.insert(RefName::new("refs/cobs/c1").unwrap(), oid);
    refs_map.insert(RefName::new("refs/hidden/h1").unwrap(), oid);
    refs_map.insert(RefName::new("refs/cob-checkpoints/cp1").unwrap(), oid);
    let snapshot = RefSnapshot {
        default_branch: BranchName::new("main").unwrap(),
        refs: refs_map,
    };

    // Broad prefix `refs/` MUST hide all reserved refs.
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

    // Explicit `ref-prefix refs/tngl/keep/` and `ref-prefix refs/cobs/` expose
    // those namespaces, while `refs/hidden/` and `refs/cob-checkpoints/` stay
    // hidden even if requested.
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
fn reader_read_max_bytes_applies_to_target_not_larger_delta_base() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());
        let objects = Arc::new(CountingObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        // Large 16 KiB base blob; tiny 100-byte target blob stored as OFS_DELTA
        // against it.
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
            &pack,
            "delta-large-base",
            format,
            PackLimits::native_default(),
            None,
            &[],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "delta-large-base", &ingested, &meta, &objects, false);

        // max_bytes = 256 is far smaller than the 16 KiB base, yet larger than
        // the 100B target: MUST succeed!
        let (kind, bytes) = reader.read(&small_oid, 256).await.unwrap().unwrap();
        assert_eq!(kind, ObjectKind::Blob);
        assert_eq!(bytes.as_ref(), expected_small.as_slice());

        // max_bytes = 50 is smaller than the 100B target: MUST fail with
        // ObjectBytes.
        assert!(matches!(
            reader.read(&small_oid, 50).await,
            Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                actual: 100,
                limit: 50
            }))
        ));
    });
}

#[test]
fn shallow_deepening_with_have_deepen_relative_and_deepen_not() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());
        let objects = Arc::new(CountingObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        // Linear history C1 <- C2 <- C3 <- C4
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
        let (seed, _) = write_pack_from_objects(format, &refs_slice).unwrap();
        let ingested = ingest_pack(
            &seed,
            "shallow-seed",
            format,
            PackLimits::native_default(),
            None,
            &[c4],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "shallow-seed", &ingested, &meta, &objects, true);
        meta.set_ref("refs/heads/main", c4);
        meta.set_ref("refs/heads/base", c2);

        // 1. Deepen existing shallow commit with BOTH `shallow C4` AND `have
        //    C4`, `deepen 2`: Must unshallow C4, shallow C3, and send ONLY C3
        //    (not C4)!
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

        // 2. `deepen-relative` + `deepen 1` from `shallow C3` (with `have C4,
        //    C3`): Client shallow C3 starts at depth 0, so `deepen 1` walks 1
        //    parent to C2!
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

        // 3. `deepen-not base` (points to C2): excludes C2 AND its ancestor C1,
        //    shallowing C3!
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
        assert!(not_commits.contains(&c4));
        assert!(not_commits.contains(&c3));
        assert!(!not_commits.contains(&c2));
        assert!(!not_commits.contains(&c1));
    });
}

#[test]
fn connectivity_rejects_same_oid_tree_parent_type_confusion() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());

        // Craft a commit whose `tree` AND `parent` both point to the exact same
        // Tree OID.
        let empty_tree = Vec::new();
        let tree_oid = compute_object_oid(format, ObjectKind::Tree, &empty_tree);
        let confused_commit = make_commit(tree_oid, &[tree_oid], 1_700_000_000, "confused\n");
        let confused_oid = compute_object_oid(format, ObjectKind::Commit, &confused_commit);

        let mut incoming = HashMap::new();
        incoming.insert(tree_oid, (ObjectKind::Tree, Bytes::from(empty_tree)));
        incoming.insert(
            confused_oid,
            (ObjectKind::Commit, Bytes::from(confused_commit)),
        );

        let err = verify_connectivity(&[confused_oid], &incoming, meta.as_ref(), &repo, format)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            GitError::ObjectTypeMismatch {
                oid,
                expected: ObjectKind::Commit,
                actual: ObjectKind::Tree,
            } if oid == tree_oid
        ));
    });
}

// ---------------------------------------------------------------------------
// Milestone 3: LSM packfile compaction & reachability GC
// ---------------------------------------------------------------------------

#[test]
fn compaction_policy_defaults_and_should_compact_rules() {
    let policy = CompactionPolicy::default();
    assert_eq!(policy.min_l0_packs, 16);
    assert_eq!(policy.max_l0_bytes, 32 * 1024 * 1024);
    assert_eq!(policy.retire_grace_secs, 900);
    assert_eq!(policy.retiring_at(1_700_000_000), 1_700_000_900);

    let make_pack = |id: &str, level: u8, byte_size: u64, state: PackState| PackMeta {
        pack_id: id.to_string(),
        level,
        byte_size,
        object_count: 1,
        inline_bytes: None,
        state,
        created_at_secs: 1_700_000_000,
    };

    // Empty pack list never triggers compaction.
    assert!(!should_compact(&[], &policy));

    // 15 small active L0 packs are below both thresholds.
    let mut packs: Vec<PackMeta> = (0..15)
        .map(|i| make_pack(&format!("l0-{i}"), 0, 1024, PackState::Active))
        .collect();
    // Retiring L0 packs and active L1 packs do not count toward L0 thresholds.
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

    // 16th active L0 pack triggers compaction by count.
    packs.push(make_pack("l0-15", 0, 1024, PackState::Active));
    assert!(should_compact(&packs, &policy));

    // Single active L0 pack at 32 MiB triggers compaction by byte size.
    let big_l0 = vec![make_pack("big-l0", 0, 32 * 1024 * 1024, PackState::Active)];
    assert!(should_compact(&big_l0, &policy));
}

fn run_compaction_end_to_end(format: ObjectFormat) {
    futures::executor::block_on(async {
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());
        let objects = Arc::new(CountingObjectStore::new());
        let limits = PackLimits::native_default();

        // Pack 1 (inline hot L0): base commit/tree/blobs + unreachable orphans.
        // Compress `verbatim_blob` with `Compression::none()` so its raw entry
        // bytes differ from `Compression::default()` — proving
        // zero-recompression verbatim copying during compaction.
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

        let ingested1 = ingest_pack(&pack1_bytes, "pack-l0-1", format, limits, None, &[])
            .await
            .unwrap();
        store_ingested_pack(&repo, "pack-l0-1", &ingested1, &meta, &objects, true);

        // Pack 2 (remote L0): contains an OFS_DELTA whose base is an
        // UNREACHABLE orphan blob, a subtree, a 160000 submodule gitlink, and
        // chained annotated tags.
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

        // External submodule gitlink OID (does NOT exist in this repository!).
        let gitlink_oid = compute_object_oid(format, ObjectKind::Commit, b"external-submodule");
        let tree2 = make_tree(&[
            ("100644", "delta.txt", blob2_oid),
            ("40000", "src", sub_tree_oid),
            ("160000", "vendor", gitlink_oid),
        ]);
        let tree2_oid = compute_object_oid(format, ObjectKind::Tree, &tree2);
        let commit2 = make_commit(tree2_oid, &[commit1_oid], 1_700_000_050, "second commit\n");
        let commit2_oid = compute_object_oid(format, ObjectKind::Commit, &commit2);

        let tag_inner = make_tag(commit1_oid, "commit", "v1-inner", "inner tag\n");
        let tag_inner_oid = compute_object_oid(format, ObjectKind::Tag, &tag_inner);
        let tag_outer = make_tag(tag_inner_oid, "tag", "v1-outer", "chained outer tag\n");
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
            &pack2_bytes,
            "pack-l0-2",
            format,
            limits,
            Some(&reader),
            &[commit2_oid, tag_outer_oid],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "pack-l0-2", &ingested2, &meta, &objects, false);

        // Pack 3 (remote thin L0 with REF_DELTA against `blob1` from Pack 1):
        // holds a PR patch commit reachable ONLY from `refs/tngl/keep/pr-42`
        // plus a blob pinned ONLY via `extra_roots`.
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
            &pack3_bytes,
            "pack-l0-3",
            format,
            limits,
            Some(&reader),
            &[keep_commit_oid],
        )
        .await
        .unwrap();
        assert!(ingested3.was_thin);
        assert_eq!(ingested3.appended_bases, vec![blob1_oid]);
        store_ingested_pack(&repo, "pack-l0-3", &ingested3, &meta, &objects, false);

        // Also register an already-retiring pack to ensure compaction ignores
        // it when constructing `retire_pack_ids`.
        meta.add_pack(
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
            },
            Vec::new(),
            Vec::new(),
        );

        // Set live refs: main, chained tag, and `refs/tngl/keep/pr-42`.
        meta.set_ref("refs/heads/main", commit2_oid);
        meta.set_ref("refs/tags/v1-chain", tag_outer_oid);
        meta.set_ref("refs/tngl/keep/pr-42", keep_commit_oid);

        // Run compaction!
        let compacted = compact_packs(&reader, "pack-l1-compacted", &[extra_blob_oid])
            .await
            .unwrap();

        assert_eq!(compacted.pack_id, "pack-l1-compacted");
        assert_eq!(compacted.byte_size, compacted.pack_bytes.len() as u64);
        assert_eq!(
            compacted.retire_pack_ids,
            vec!["pack-l0-1", "pack-l0-2", "pack-l0-3"]
        );

        // Expected retained objects (15 total):
        // commits: commit1, commit2, keep_commit (3)
        // tags: tag_outer, tag_inner (2)
        // trees: tree1, tree2, sub_tree, keep_tree (4)
        // blobs: blob1, verbatim_blob, blob2, sub_blob, keep_blob, extra_blob
        // (6)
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
        // Active pack entries = 7 (p1) + 8 (p2) + 5 (p3 incl. thin-pack
        // appended blob1) = 20; kept = 15 -> pruned = 5 (4 unreachable + 1
        // duplicate).
        assert_eq!(compacted.pruned_objects, 5);
        assert!(
            compacted
                .objects
                .iter()
                .all(|loc| loc.pack_id == "pack-l1-compacted" && loc.delta_base.is_none())
        );

        // Verify zero-recompression fast path copied `verbatim_blob`'s
        // Compression::none() entry verbatim into the L1 pack.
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

        // Unpack the compacted L1 pack standalone and confirm every retained
        // object is present and every unreachable orphan is absent.
        let unpacked = unpack_pack(&compacted.pack_bytes, format, limits).unwrap();
        assert_eq!(unpacked.len(), expected_retained.len());
        let unpacked_map: HashMap<Oid, (ObjectKind, Bytes)> = unpacked
            .into_iter()
            .map(|u| (u.oid, (u.kind, u.data)))
            .collect();
        for (oid, (expected_kind, expected_bytes)) in &expected_retained {
            let (kind, data) = unpacked_map
                .get(oid)
                .unwrap_or_else(|| panic!("missing retained object {oid}"));
            assert_eq!(kind, expected_kind);
            assert_eq!(data.as_ref(), *expected_bytes);
        }
        assert!(!unpacked_map.contains_key(&orphan_blob_oid));
        assert!(!unpacked_map.contains_key(&orphan_tree_oid));
        assert!(!unpacked_map.contains_key(&orphan_commit_oid));
        assert!(!unpacked_map.contains_key(&orphan_delta_base_oid));

        // Simulate applying the compaction into a clean repo store where ALL
        // old L0 packs have been deleted — verify every object reads back via
        // `PackObjectReader`.
        let post_meta = Arc::new(MemRepoMetaStore::new());
        let post_objects = Arc::new(CountingObjectStore::new());
        let l1_meta = compacted.to_pack_meta(1_700_000_200, 0);
        assert_eq!(l1_meta.level, 1);
        assert!(l1_meta.inline_bytes.is_none());
        post_objects.insert(
            pack_object_key(&repo, &compacted.pack_id),
            compacted.pack_bytes.clone(),
        );
        post_meta.add_pack(l1_meta, compacted.objects.clone(), Vec::new());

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
                .unwrap_or_else(|| panic!("failed to read retained {oid} from compacted L1 pack"));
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
        assert!(
            post_reader
                .read(&orphan_delta_base_oid, limits.max_object_bytes)
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn compaction_merges_l0_packs_prunes_orphans_and_preserves_keep_refs_sha1() {
    run_compaction_end_to_end(ObjectFormat::Sha1);
}

#[test]
fn compaction_merges_l0_packs_prunes_orphans_and_preserves_keep_refs_sha256() {
    run_compaction_end_to_end(ObjectFormat::Sha256);
}

#[test]
fn compaction_handles_zero_refs_and_rejects_pack_id_collision() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha256;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());
        let objects = Arc::new(CountingObjectStore::new());
        let limits = PackLimits::native_default();

        let orphan = b"all refs deleted";
        let (pack_bytes, _) =
            write_pack_from_objects(format, &[(ObjectKind::Blob, orphan.as_slice())]).unwrap();
        let ingested = ingest_pack(&pack_bytes, "l0-only", format, limits, None, &[])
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

        // Colliding pack_id or empty pack_id is rejected.
        assert!(matches!(
            compact_packs(&reader, "l0-only", &[]).await,
            Err(GitError::Pack(_))
        ));
        assert!(matches!(
            compact_packs(&reader, "", &[]).await,
            Err(GitError::Pack(_))
        ));

        // With zero refs, compaction produces a valid 0-object empty PACK v2
        // and retires the active L0 pack.
        let compacted = compact_packs(&reader, "l1-empty", &[]).await.unwrap();
        assert_eq!(compacted.object_count, 0);
        assert_eq!(compacted.pruned_objects, 1);
        assert_eq!(compacted.retire_pack_ids, vec!["l0-only"]);
        assert_eq!(compacted.pack_bytes, empty_pack(format));
        assert!(
            unpack_pack(&compacted.pack_bytes, format, limits)
                .unwrap()
                .is_empty()
        );
        // Inline pack threshold keeps small compacted packs inline and converts
        // cleanly into `CompactionSwapTx`.
        let policy = CompactionPolicy::default();
        let now = UnixSeconds::new(1_700_000_300);
        let swap_tx = compacted.into_swap_tx(now, &policy, 64 * 1024);
        assert_eq!(swap_tx.new_pack.level, 1);
        assert!(swap_tx.new_pack.inline_bytes.is_some());
        assert_eq!(swap_tx.retire_pack_ids, vec!["l0-only"]);
        assert_eq!(swap_tx.retiring_at, UnixSeconds::new(1_700_001_200));
    });
}

// ---------------------------------------------------------------------------
// Milestone 3: Remote Git Smart HTTP client (Protocol v2 + v1, SHA-1 + SHA-256)
// ---------------------------------------------------------------------------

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
    let tag = make_tag(commit2_oid, "commit", "v1.0", "release v1.0\n");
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
    )
    .unwrap();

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

fn run_remote_v2_roundtrip(format: ObjectFormat) {
    futures::executor::block_on(async {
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
                    assert!(ls_req.peel);
                    assert!(ls_req.symrefs);
                    assert!(ls_req.unborn);
                    ok_response(format_ls_refs_response(&ls_req, &snapshot, &peeled))
                }
                UploadPackRequest::V2Fetch(fetch_req) => {
                    assert!(fetch_req.ofs_delta);
                    assert!(fetch_req.no_progress);
                    assert!(fetch_req.done);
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
        assert!(!format!("{auth:?}").contains("secret-token-123"));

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
        assert_eq!(
            recorded[2].max_response_bytes,
            Some(
                PackLimits::native_default()
                    .max_pack_bytes
                    .saturating_add(64 * 1024)
            )
        );
    });
}

#[test]
fn remote_v2_discover_and_fetch_sha1() {
    run_remote_v2_roundtrip(ObjectFormat::Sha1);
}

#[test]
fn remote_v2_discover_and_fetch_sha256() {
    run_remote_v2_roundtrip(ObjectFormat::Sha256);
}

fn run_remote_v1_roundtrip(format: ObjectFormat, sideband: bool) {
    futures::executor::block_on(async {
        let (commit1_oid, commit2_oid, tag_oid, snapshot, peeled, pack_bytes) =
            build_sample_repo_pack(format);
        let expected_pack = pack_bytes.clone();

        let client = MockHttpClient::with_handler(move |req| {
            // Basic auth header for `alice:s3cr3t` -> `YWxpY2U6czNjcjN0`.
            assert_eq!(
                req.headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok()),
                Some("Basic YWxpY2U6czNjcjN0")
            );
            // Userinfo must never remain on the dispatched URL.
            assert!(req.url.username().is_empty());
            assert!(req.url.password().is_none());

            if req.method == http::Method::GET {
                let advert = if sideband {
                    advertise_upload_pack_v1(format, &snapshot, &peeled, None)
                } else {
                    // Build a legacy v1 pkt-line advert without side-band-64k
                    // to exercise raw non-sideband v1 response parsing.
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
        assert!(!format!("{auth:?}").contains("s3cr3t"));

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
        // Only 2 HTTP calls for v1 (GET info/refs + POST git-upload-pack).
        let recorded = client.recorded_requests();
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[1].max_response_bytes,
            Some(
                PackLimits::native_default()
                    .max_pack_bytes
                    .saturating_add(64 * 1024)
            )
        );
    });
}

#[test]
fn remote_v1_discover_and_fetch_sha1_and_sha256() {
    run_remote_v1_roundtrip(ObjectFormat::Sha1, true);
    run_remote_v1_roundtrip(ObjectFormat::Sha256, true);
    run_remote_v1_roundtrip(ObjectFormat::Sha1, false);
    run_remote_v1_roundtrip(ObjectFormat::Sha256, false);
}

#[test]
fn remote_empty_repos_handled_cleanly_in_v2_and_v1() {
    futures::executor::block_on(async {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let empty_snapshot = RefSnapshot {
                default_branch: BranchName::new("main").unwrap(),
                refs: BTreeMap::new(),
            };
            let peeled = BTreeMap::new();

            // Protocol v2 empty repo with `unborn HEAD`.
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
            assert_eq!(disc_v2.object_format, format);
            assert!(disc_v2.is_empty());
            assert!(disc_v2.want_oids().is_empty());
            assert_eq!(
                disc_v2.default_branch(),
                Some(BranchName::new("main").unwrap())
            );
            let pack_v2 = fetch_remote_pack(
                &v2_client,
                &url,
                &RemoteSyncAuth::None,
                &disc_v2,
                &disc_v2.want_oids(),
                &[],
                &PackLimits::native_default(),
            )
            .await
            .unwrap();
            assert_eq!(pack_v2, empty_pack(format));
            assert_eq!(v2_client.recorded_requests().len(), 2);

            // Protocol v1 empty repo with `capabilities^{}` placeholder.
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
            assert_eq!(disc_v1.object_format, format);
            assert!(disc_v1.is_empty());
            assert!(disc_v1.refs.is_empty());
            assert_eq!(
                disc_v1.default_branch(),
                Some(BranchName::new("main").unwrap())
            );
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
            assert_eq!(pack_v1, empty_pack(format));
            assert_eq!(v1_client.recorded_requests().len(), 1);
        }
    });
}

#[test]
fn remote_fetch_enforces_pack_limit_and_surfaces_errors_and_ssrf() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let (_, commit2_oid, _, snapshot, peeled, pack_bytes) = build_sample_repo_pack(format);
        let url = url::Url::parse("https://git.example.com/org/big").unwrap();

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
        let tiny_limits = PackLimits {
            max_pack_bytes: 64,
            ..PackLimits::native_default()
        };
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

        // 3. Sideband channel 3 (Error) surfaced cleanly in v2 fetch.
        let v2_sideband_err = MockHttpClient::with_handler(move |_| {
            let mut body = Vec::new();
            write_str(&mut body, "packfile\n").unwrap();
            write_band(&mut body, SidebandChannel::Progress, b"reading...\n").unwrap();
            write_band(
                &mut body,
                SidebandChannel::Error,
                b"pack corrupted on remote\n",
            )
            .unwrap();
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
            matches!(&err, GitError::Protocol(msg) if msg.contains("pack corrupted on remote")),
            "unexpected error: {err:?}"
        );

        // 4. Protocol v2 top-level `ERR` packet surfaced cleanly.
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
        assert!(
            matches!(&err, GitError::Protocol(msg) if msg.contains("access denied")),
            "unexpected error: {err:?}"
        );

        // 5. Sideband channel 3 (Error) surfaced cleanly in v1 fetch.
        let v1_sideband_err = MockHttpClient::with_handler(move |_| {
            let mut body = Vec::new();
            write_str(&mut body, "NAK\n").unwrap();
            write_band(
                &mut body,
                SidebandChannel::Error,
                b"fatal: object missing\n",
            )
            .unwrap();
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
        assert!(
            matches!(&err, GitError::Protocol(msg) if msg.contains("fatal: object missing")),
            "unexpected error: {err:?}"
        );

        // 6. SSRF `PortError::BlockedHost` from `HttpClient` propagates
        //    directly.
        let ssrf_client =
            MockHttpClient::with_handler(|req| Err(PortError::BlockedHost(req.url.to_string())));
        let blocked_url = url::Url::parse("http://169.254.169.254/latest/meta-data").unwrap();
        let err = discover_remote_refs(&ssrf_client, &blocked_url, &RemoteSyncAuth::None)
            .await
            .unwrap_err();
        assert!(matches!(err, GitError::Port(PortError::BlockedHost(_))));

        // 7. Unsupported URL schemes and query strings rejected before HTTP
        //    call.
        let file_url = url::Url::parse("file:///etc/passwd").unwrap();
        assert!(matches!(
            discover_remote_refs(&ssrf_client, &file_url, &RemoteSyncAuth::None).await,
            Err(GitError::Protocol(_))
        ));
        let query_url = url::Url::parse("https://git.example.com/org/repo?foo=bar").unwrap();
        assert!(matches!(
            discover_remote_refs(&ssrf_client, &query_url, &RemoteSyncAuth::None).await,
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

// ---------------------------------------------------------------------------
// Parser Robustness: Truncated & Malformed Pack, Delta, and Pkt-Line Inputs
// ---------------------------------------------------------------------------

#[test]
fn pack_parser_rejects_every_truncation_and_malformed_entry_without_panicking() {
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

    assert_eq!(unpack_pack(&valid_pack, format, limits).unwrap().len(), 3);

    // Every single prefix truncation must return Err cleanly (zero panics).
    for len in 0..valid_pack.len() {
        assert!(
            unpack_pack(&valid_pack[..len], format, limits).is_err(),
            "expected error on pack truncated to {len} of {} bytes",
            valid_pack.len()
        );
    }

    // Corrupted trailing checksum.
    let mut bad_checksum = valid_pack.to_vec();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] ^= 0xff;
    assert!(unpack_pack(&bad_checksum, format, limits).is_err());

    // Wrong magic & wrong version.
    let mut bad_magic = valid_pack.to_vec();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert!(unpack_pack(&bad_magic, format, limits).is_err());

    let mut bad_version = valid_pack.to_vec();
    bad_version[4..8].copy_from_slice(&3u32.to_be_bytes());
    assert!(unpack_pack(&bad_version, format, limits).is_err());

    // Invalid entry type codes (0 and 5) and corrupt zlib payload.
    for bad_type in [0u8, 5u8] {
        let mut raw = Vec::new();
        encode_entry_header(bad_type, 4, &mut raw);
        raw.extend_from_slice(&zlib_compress(b"abcd"));
        let pack = finalize_pack(format, 1, &raw);
        assert!(unpack_pack(&pack, format, limits).is_err());
    }

    let mut corrupt_zlib = Vec::new();
    encode_entry_header(3, 5, &mut corrupt_zlib);
    corrupt_zlib.extend_from_slice(&[0xff, 0x00, 0xde, 0xad, 0xbe, 0xef]);
    let pack = finalize_pack(format, 1, &corrupt_zlib);
    assert!(unpack_pack(&pack, format, limits).is_err());

    // OFS_DELTA with offset exceeding current pack position (underflow).
    let mut bad_ofs = Vec::new();
    encode_entry_header(6, ofs_delta.len() as u64, &mut bad_ofs);
    encode_ofs_delta_offset(999_999, &mut bad_ofs);
    bad_ofs.extend_from_slice(&zlib_compress(&ofs_delta));
    let pack = finalize_pack(format, 1, &bad_ofs);
    assert!(unpack_pack(&pack, format, limits).is_err());
}

#[test]
fn delta_parser_rejects_truncated_and_malformed_streams_without_panicking() {
    let base = b"hello world from prusik delta parser";
    let limits = PackLimits::native_default();
    let valid = encode_copy_insert_delta(base.len(), 0, base.len(), b"!");
    assert_eq!(
        apply_delta(base, &valid, limits).unwrap(),
        b"hello world from prusik delta parser!"
    );

    // Every strict prefix truncation of a valid delta fails cleanly.
    for len in 0..valid.len() {
        assert!(
            apply_delta(base, &valid[..len], limits).is_err(),
            "expected error on delta truncated to {len} bytes"
        );
    }

    // Specific malformed cases: non-canonical varint, reserved 0x00 opcode,
    // base size mismatch, out-of-bounds copy, truncated copy/insert,
    // and result exceeding max_object_bytes.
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

    let tight = PackLimits {
        max_object_bytes: 8,
        ..limits
    };
    assert!(apply_delta(base, &valid, tight).is_err());
}

#[test]
fn pkt_line_and_wire_parsers_reject_truncated_and_malformed_inputs_without_panicking() {
    let mut valid_pkts = Vec::new();
    write_str(&mut valid_pkts, "command=ls-refs\n").unwrap();
    write_delim(&mut valid_pkts);
    write_str(&mut valid_pkts, "ref-prefix refs/heads/\n").unwrap();
    write_flush(&mut valid_pkts);

    let parsed: Vec<_> = parse_pkt_lines(&valid_pkts, None)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(parsed.len(), 4);

    // Every strict prefix truncation of a pkt-line stream must either return
    // Err or parse cleanly without panicking; malformed headers must always
    // return Err.
    for len in 1..valid_pkts.len() {
        let _ = parse_pkt_lines(&valid_pkts[..len], None).collect::<Result<Vec<_>, _>>();
        let _ = parse_receive_pack_request(&valid_pkts[..len], ObjectFormat::Sha1);
        let _ = parse_upload_pack_request(&valid_pkts[..len], ObjectFormat::Sha1);
    }

    let malformed_pkts: &[&[u8]] = &[
        b"0",
        b"00",
        b"000",
        b"zzzz",
        b"0003",
        b"0010short",
        b"ffffpayload",
    ];
    for input in malformed_pkts {
        assert!(
            parse_pkt_lines(input, None)
                .collect::<Result<Vec<_>, _>>()
                .is_err(),
            "expected pkt-line error for {input:?}"
        );
    }
}

#[test]
fn build_pack_prefetches_commit_graph_and_caches_small_remote_pack() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());
        let objects = Arc::new(CountingObjectStore::new());
        let reader = PackObjectReader::new(
            repo.clone(),
            format,
            Arc::clone(&meta) as Arc<dyn GitMetaReader>,
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            PackLimits::native_default(),
        );

        // Build a 10-commit linear history with 3-level nested trees in a
        // remote (non-inline) pack.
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
        let (pack_bytes, _) = write_pack_from_objects(format, &obj_refs).unwrap();
        let ingested = ingest_pack(
            &pack_bytes,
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

        let (get_commit_calls, prefetch_calls, ..) = meta.counts();
        assert_eq!(
            get_commit_calls, 0,
            "build_pack must not issue per-commit get_commit RPCs"
        );
        assert_eq!(
            prefetch_calls, 1,
            "build_pack must fetch the entire 10-commit chain in 1 prefetch_commit_graph call"
        );

        // `build_pack` enables eager whole-pack caching for small remote packs:
        // 1 GET total and 0 range reads across all tree depths and pack
        // emission.
        assert_eq!(objects.get_count(), 1);
        assert_eq!(objects.range_read_count(), 0);
    });
}

#[test]
fn delta_chain_uses_single_rpc_and_build_pack_preserves_in_pack_ref_deltas() {
    futures::executor::block_on(async {
        let format = ObjectFormat::Sha1;
        let repo = test_repo_did();
        let meta = Arc::new(MemRepoMetaStore::new());
        let objects = Arc::new(CountingObjectStore::new());

        // Construct a remote pack with a 3-hop delta chain:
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
            &raw_pack,
            "delta-remote",
            format,
            PackLimits::native_default(),
            None,
            &[],
        )
        .await
        .unwrap();
        store_ingested_pack(&repo, "delta-remote", &ingested, &meta, &objects, false);

        // 1. Single-object read resolves the full 3-hop delta chain in ONE
        //    `lookup_objects_with_bases` RPC and uses range read (not whole
        //    GET).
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
        let (_, _, lookup_calls, with_bases_calls) = meta.counts();
        assert_eq!(lookup_calls, 1, "header() performs 1 lookup_objects call");
        assert_eq!(
            with_bases_calls, 1,
            "entire 3-hop delta chain resolves in 1 lookup_objects_with_bases RPC"
        );
        assert_eq!(objects.range_read_count(), 1);
        assert_eq!(objects.get_count(), 0);

        // 2. Full-clone `build_pack` uses eager whole-pack cache (1 GET, 0
        //    range reads), preserves all 3 in-pack deltas as REF_DELTA without
        //    recompression, and produces a valid self-contained packfile.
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
        // Zero `lookup_objects_with_bases` needed for delta blobs because all
        // 3 deltas stay raw REF_DELTA (trees use 1 call total).
        let (_, prefetch_calls, _, with_bases_calls) = meta.counts();
        assert_eq!(prefetch_calls, 1);
        assert_eq!(
            with_bases_calls, 1,
            "only root trees call read_batch; in-pack delta blobs emit directly without read_batch"
        );

        // Scan emitted PACK v2 entry headers to confirm REF_DELTA preservation.
        let mut pos = 12usize;
        let payload_end = full_pack.pack_bytes.len() - format.hash_len();
        let mut ref_delta_count = 0usize;
        let mut ofs_delta_count = 0usize;
        let mut base_count = 0usize;
        let mut inflated_total = 0u64;
        for _ in 0..full_pack.object_count {
            let (entry_kind, declared, hdr_len) =
                decode_entry_header(&full_pack.pack_bytes[pos..payload_end], format).unwrap();
            match entry_kind {
                RawEntryKind::Base(_) => base_count += 1,
                RawEntryKind::RefDelta { .. } => ref_delta_count += 1,
                RawEntryKind::OfsDelta { .. } => ofs_delta_count += 1,
            }
            let (_, consumed) = prusik_git::inflate_bounded(
                &full_pack.pack_bytes[pos + hdr_len..payload_end],
                declared,
                PackLimits::native_default(),
                &mut inflated_total,
            )
            .unwrap();
            pos += hdr_len + consumed;
        }
        assert_eq!(pos, payload_end);
        assert_eq!(ofs_delta_count, 0);
        assert_eq!(ref_delta_count, 3, "d1, d2, d3 must emit as REF_DELTA");
        assert_eq!(
            base_count, 5,
            "base blob + 2 trees + 2 commits emit as base"
        );

        // Re-ingest emitted pack standalone (no external bases) to verify it is
        // 100% self-contained and reconstructs every exact blob byte-for-byte.
        let unpacked =
            unpack_pack(&full_pack.pack_bytes, format, PackLimits::native_default()).unwrap();
        let by_oid: HashMap<Oid, Bytes> = unpacked.into_iter().map(|u| (u.oid, u.data)).collect();
        assert_eq!(by_oid[&base_oid].as_ref(), base_data.as_slice());
        assert_eq!(by_oid[&d1_oid].as_ref(), d1_data.as_slice());
        assert_eq!(by_oid[&d2_oid].as_ref(), d2_data.as_slice());
        assert_eq!(by_oid[&d3_oid].as_ref(), d3_data.as_slice());

        // 3. Incremental fetch with `haves: [c1_oid]` excludes `base_blob`:
        //    `d1` (whose base is excluded) must be reconstructed as a full Base
        //    object while `d2` and `d3` (whose bases `d1` and `d2` ARE in the
        //    incremental pack) still emit as REF_DELTA and unpack standalone!
        let inc_reader = PackObjectReader::new(
            repo.clone(),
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
        assert_eq!(inc_pack.object_count, 5); // c2, tree_tip, d1, d2, d3
        let inc_unpacked =
            unpack_pack(&inc_pack.pack_bytes, format, PackLimits::native_default()).unwrap();
        let inc_by_oid: HashMap<Oid, Bytes> =
            inc_unpacked.into_iter().map(|u| (u.oid, u.data)).collect();
        assert_eq!(inc_by_oid[&d1_oid].as_ref(), d1_data.as_slice());
        assert_eq!(inc_by_oid[&d2_oid].as_ref(), d2_data.as_slice());
        assert_eq!(inc_by_oid[&d3_oid].as_ref(), d3_data.as_slice());
    });
}
