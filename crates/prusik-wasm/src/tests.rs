use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_atrepo::{Ipld, commit_records, decode_car, decode_frame, encode, identity_frame};
use prusik_git::CompactionPolicy;
use prusik_ports::{
    BlobListPage, BlockRecord, BoxFuture, CompactionRequest, CompactionSummary, CompactionSwapTx,
    ComputeOffload, FirehoseHub, HandoverRecord, HeavyIngestRequest, HeavyReadKind,
    HeavyReadRequest, HostedRepo, ImportState, InviteCodeRecord, KeyReservation, ListPage,
    MemberRecord, NotifyRegistration, ObjectMeta, OffloadedReceivePackResult, OutboxEntry,
    PackLocation, PackMeta, PackState, PortError, PreparedPackSummary, PushCommitResult,
    ReceivePackCaps, RefSnapshot, RefUpdate, RegistryStore, RemoteSyncAuth, RemoteSyncKind,
    RemoteSyncRequest, RemoteSyncSummary, RepoGitSnapshot, RepoListPage, RepoMetaStore, RepoPatch,
    SpaceLease, StoredBlobMeta, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, ObjectKind, Oid, PackLimits, RecordBody, RecordCid, RecordCollection, RecordRkey,
    RefName, RefTransition, RepoDid, RepoName, RepoPath, RepoRkey, ServiceDid, Sha256Digest,
    StorageQuota, StorageUsage, Tid, UnixSeconds, Visibility,
};

use crate::adapters::{
    BridgeComputeOffload, BridgeFirehoseHub, BridgeRegistryStore, BridgeRepoMetaStore,
};
use crate::bridge::{HostBridge, RawHttpFetchResponse, parse_js_error_message};
use crate::dto::{
    ComputeReadResultDto, R2StreamSpec, RpcEnvelope, WasmHttpRequest, WasmKnotConfig, encode_b64,
};
use crate::{
    WasmPrepareStreamingOutcome, build_car_bytes, execute_commit_streaming_receive_pack,
    execute_http, execute_prepare_streaming_receive_pack, execute_run_compaction,
    make_error_frame_bytes, make_info_frame_bytes, parse_firehose_cursor_str, parse_signing_key,
    stamp_firehose_frame_bytes,
};

const TEST_SIGNING_KEY_HEX: &str =
    "0303030303030303030303030303030303030303030303030303030303030303";

fn test_config_json() -> String {
    serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "plc_url": "local",
        "admission": "open"
    })
    .to_string()
}

fn sample_hosted_repo(did: &str, visibility: Visibility) -> HostedRepo {
    HostedRepo {
        did: RepoDid::new(did).unwrap(),
        owner: AccountDid::new("did:plc:owner1234567890abcdef").unwrap(),
        rkey: RepoRkey::new("demo").unwrap(),
        name: RepoName::new("demo").unwrap(),
        object_format: ObjectFormat::Sha256,
        visibility,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: Some("Demo repo".to_owned()),
        created_at_secs: 1_700_000_000,
    }
}

#[derive(Default)]
struct MockState {
    objects: BTreeMap<String, Bytes>,
    r2_get_calls: Vec<String>,
    r2_range_calls: Vec<(String, u64, u64)>,
    repos: BTreeMap<String, HostedRepo>,
    outbox: BTreeMap<String, Vec<OutboxEntry>>,
    delivered_revs: Vec<(String, String)>,
    firehose_frames: Vec<(String, String, String)>,
    next_seq: i64,
}

#[derive(Clone, Default)]
struct MockHostBridge {
    state: Arc<Mutex<MockState>>,
}

impl MockHostBridge {
    fn put_object(&self, key: &str, bytes: Bytes) {
        self.state
            .lock()
            .unwrap()
            .objects
            .insert(key.to_owned(), bytes);
    }

    fn insert_repo(&self, repo: HostedRepo) {
        self.state
            .lock()
            .unwrap()
            .repos
            .insert(repo.did.as_str().to_owned(), repo);
    }

    fn push_outbox(&self, repo_did: &str, entry: OutboxEntry) {
        self.state
            .lock()
            .unwrap()
            .outbox
            .entry(repo_did.to_owned())
            .or_default()
            .push(entry);
    }
}

impl HostBridge for MockHostBridge {
    fn r2_head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        let meta = self.state.lock().unwrap().objects.get(key).map(|bytes| {
            serde_json::to_string(&ObjectMeta {
                key: key.to_owned(),
                size: bytes.len() as u64,
                etag: None,
                content_type: Some("application/octet-stream".to_owned()),
                last_modified_secs: Some(1_700_000_000),
            })
            .unwrap()
        });
        Box::pin(async move { Ok(meta) })
    }

    fn r2_get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        let mut guard = self.state.lock().unwrap();
        guard.r2_get_calls.push(key.to_owned());
        let found = guard.objects.get(key).cloned();
        Box::pin(async move { Ok(found) })
    }

    fn r2_get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end: u64,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        let mut guard = self.state.lock().unwrap();
        guard.r2_range_calls.push((key.to_owned(), start, end));
        let res = match guard.objects.get(key) {
            Some(bytes) => {
                let s = (start as usize).min(bytes.len());
                let e = (end as usize).min(bytes.len());
                Ok(bytes.slice(s..e))
            }
            None => Err(PortError::NotFound(key.to_owned())),
        };
        Box::pin(async move { res })
    }

    fn r2_put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        _opts_json: String,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.state
            .lock()
            .unwrap()
            .objects
            .insert(key.to_owned(), body);
        Box::pin(async { Ok(()) })
    }

    fn r2_delete_batch<'a>(&'a self, keys_json: String) -> BoxFuture<'a, Result<(), PortError>> {
        let keys: Vec<String> = serde_json::from_str(&keys_json).unwrap();
        let mut guard = self.state.lock().unwrap();
        for key in keys {
            guard.objects.remove(&key);
        }
        Box::pin(async { Ok(()) })
    }

    fn r2_list<'a>(
        &'a self,
        prefix: &'a str,
        _cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let objects: Vec<ObjectMeta> = self
            .state
            .lock()
            .unwrap()
            .objects
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .take(limit as usize)
            .map(|(k, v)| ObjectMeta {
                key: k.clone(),
                size: v.len() as u64,
                etag: None,
                content_type: None,
                last_modified_secs: None,
            })
            .collect();
        let page = serde_json::to_string(&ListPage {
            objects,
            next_cursor: None,
        })
        .unwrap();
        Box::pin(async move { Ok(page) })
    }

    fn r2_presign<'a>(
        &'a self,
        _req_json: String,
    ) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async { Ok(None) })
    }

    fn repo_rpc<'a>(
        &'a self,
        repo_did: &'a str,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let mut guard = self.state.lock().unwrap();
        let response = match method {
            "getRepo" => {
                let repo = guard.repos.get(repo_did).cloned();
                serde_json::to_string(&RpcEnvelope::Ok(repo)).unwrap()
            }
            "outboxPending" => {
                let entries: Vec<OutboxEntry> = guard
                    .outbox
                    .get(repo_did)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.delivered && e.visibility == Visibility::Public)
                    .collect();
                serde_json::to_string(&RpcEnvelope::Ok(entries)).unwrap()
            }
            "markOutboxDelivered" => {
                let val: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
                let rev = val["rev"].as_str().unwrap().to_owned();
                guard
                    .delivered_revs
                    .push((repo_did.to_owned(), rev.clone()));
                if let Some(entries) = guard.outbox.get_mut(repo_did) {
                    for entry in entries {
                        if entry.rev.as_str() == rev {
                            entry.delivered = true;
                        }
                    }
                }
                serde_json::to_string(&RpcEnvelope::Ok(())).unwrap()
            }
            other => serde_json::to_string(&RpcEnvelope::<()>::Err(PortError::Unsupported(
                format!("unhandled mock repoRpc: {other}"),
            )))
            .unwrap(),
        };
        Box::pin(async move { Ok(response) })
    }

    fn registry_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let guard = self.state.lock().unwrap();
        let response = match method {
            "getRepo" => {
                let val: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
                let did = val["did"].as_str().unwrap();
                let repo = guard.repos.get(did).cloned();
                serde_json::to_string(&RpcEnvelope::Ok(repo)).unwrap()
            }
            "listRepos" => {
                let repos: Vec<HostedRepo> = guard.repos.values().cloned().collect();
                serde_json::to_string(&RpcEnvelope::Ok(RepoListPage {
                    repos,
                    next_cursor: None,
                }))
                .unwrap()
            }
            other => serde_json::to_string(&RpcEnvelope::<()>::Err(PortError::Unsupported(
                format!("unhandled mock registryRpc: {other}"),
            )))
            .unwrap(),
        };
        Box::pin(async move { Ok(response) })
    }

    fn firehose_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let mut guard = self.state.lock().unwrap();
        let response = match method {
            "deliverPublicFrame" => {
                let val: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
                let repo_did = val["repo_did"].as_str().unwrap().to_owned();
                let rev = val["rev"].as_str().unwrap().to_owned();
                let frame_b64 = val["frame_b64"].as_str().unwrap().to_owned();
                guard.next_seq += 1;
                let seq = guard.next_seq;
                guard.firehose_frames.push((repo_did, rev, frame_b64));
                serde_json::to_string(&RpcEnvelope::Ok(seq)).unwrap()
            }
            "latestSeq" => serde_json::to_string(&RpcEnvelope::Ok(guard.next_seq)).unwrap(),
            "oldestSeq" => {
                let oldest = if guard.next_seq > 0 { Some(1i64) } else { None };
                serde_json::to_string(&RpcEnvelope::Ok(oldest)).unwrap()
            }
            other => serde_json::to_string(&RpcEnvelope::<()>::Err(PortError::Unsupported(
                format!("unhandled mock firehoseRpc: {other}"),
            )))
            .unwrap(),
        };
        Box::pin(async move { Ok(response) })
    }

    fn http_fetch<'a>(
        &'a self,
        _req_json: String,
        _body: Bytes,
    ) -> BoxFuture<'a, Result<RawHttpFetchResponse, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("no outbound HTTP in mock".into())) })
    }

    fn now_unix_micros(&self) -> u64 {
        1_700_000_000_000_000
    }

    fn random_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        for (i, slot) in dest.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_add(1);
        }
        Ok(())
    }
}

#[test]
fn wasm_config_defaults_to_wasm_fast_path_and_supports_overrides() {
    let raw = test_config_json();
    let cfg = serde_json::from_str::<WasmKnotConfig>(&raw)
        .unwrap()
        .into_knot_config()
        .unwrap();
    assert_eq!(cfg.pack_limits, PackLimits::wasm_fast_path());
    assert_eq!(cfg.hostname, "knot.example.com");

    let custom = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "pack_limits": { "max_pack_bytes": 16777216 },
        "read_budgets": { "blame_timeout_micros": null, "max_blame_steps": 500 }
    })
    .to_string();
    let cfg2 = serde_json::from_str::<WasmKnotConfig>(&custom)
        .unwrap()
        .into_knot_config()
        .unwrap();
    assert_eq!(cfg2.pack_limits.max_pack_bytes, 16 * 1024 * 1024);
    assert_eq!(
        cfg2.pack_limits.max_objects,
        PackLimits::wasm_fast_path().max_objects
    );
    assert_eq!(cfg2.read_budgets.blame_timeout_micros, None);
    assert_eq!(cfg2.read_budgets.max_blame_steps, 500);
}

#[test]
fn port_error_dto_and_js_error_parser_round_trip() {
    let cid = RecordBody::from_cbor(&"v1").unwrap().cid();
    let errors = [
        PortError::NotFound("missing".into()),
        PortError::AlreadyExists("dup".into()),
        PortError::CasConflict("ref moved".into()),
        PortError::InvalidSwap {
            uri: "at://did:plc:repo/org.tangled.track.ticket/1".into(),
            current_cid: cid,
            message: "stale".into(),
        },
        PortError::InvalidInput("bad".into()),
        PortError::QuotaExceeded("full".into()),
        PortError::Unauthorized("denied".into()),
        PortError::Unavailable("down".into()),
        PortError::Timeout("slow".into()),
        PortError::BlockedHost("127.0.0.1".into()),
        PortError::TooLarge { limit: 1024 },
        PortError::Unsupported("nope".into()),
        PortError::Corrupt("broken".into()),
        PortError::Internal("oops".into()),
    ];
    for err in errors {
        let env: RpcEnvelope<()> = RpcEnvelope::Err(err.clone());
        let json = serde_json::to_string(&env).unwrap();
        let parsed: RpcEnvelope<()> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.into_result().unwrap_err(), err);

        let err_json = serde_json::to_string(&err).unwrap();
        assert_eq!(parse_js_error_message(&err_json), err);
    }

    assert_eq!(
        parse_js_error_message("ALREADY_EXISTS: key present"),
        PortError::AlreadyExists("key present".into())
    );
    assert_eq!(
        parse_js_error_message("BLOCKED_HOST: private ip"),
        PortError::BlockedHost("private ip".into())
    );
}

#[test]
fn repo_patch_and_blob_cid_dtos_serialize_cleanly() {
    let keep: RepoPatch = serde_json::from_str(r#"{"visibility":"private"}"#).unwrap();
    assert_eq!(keep.description, None);
    assert_eq!(keep.visibility, Some(Visibility::Private));

    let clear: RepoPatch = serde_json::from_str(r#"{"description":null}"#).unwrap();
    assert_eq!(clear.description, Some(None));

    let set: RepoPatch = serde_json::from_str(r#"{"description":"hello"}"#).unwrap();
    assert_eq!(set.description, Some(Some("hello".to_owned())));

    let patch_json = serde_json::to_string(&RepoPatch {
        description: Some(None),
        ..RepoPatch::default()
    })
    .unwrap();
    assert_eq!(patch_json, r#"{"description":null}"#);

    let blob_cid = BlobCid::from_bytes(b"hello blob");
    let blob_meta = StoredBlobMeta {
        cid: blob_cid,
        mime_type: "text/plain".into(),
        size: 10,
        rev: None,
        created_at_secs: 42,
    };
    let blob_val = serde_json::to_value(&blob_meta).unwrap();
    assert_eq!(blob_val["cid"], serde_json::json!(blob_cid.to_string()));

    let page_json = serde_json::json!({
        "cids": [blob_cid.to_string()],
        "next_cursor": null,
    });
    let page: BlobListPage = serde_json::from_value(page_json).unwrap();
    assert_eq!(page.cids, vec![blob_cid]);
}

#[test]
fn build_car_produces_valid_full_and_proof_cars() {
    let signer = parse_signing_key(TEST_SIGNING_KEY_HEX).unwrap();
    let rec_a = encode(&Ipld::String("record-a".into())).unwrap();
    let rec_b = encode(&Ipld::String("record-b".into())).unwrap();
    let cid_a = RecordCid::from_dag_cbor(&rec_a);
    let cid_b = RecordCid::from_dag_cbor(&rec_b);

    let mut entries = BTreeMap::new();
    entries.insert("org.tangled.track.ticket/1".to_owned(), cid_a.cid());
    entries.insert("org.tangled.track.ticket/2".to_owned(), cid_b.cid());
    let committed = commit_records(
        "did:plc:repo1234567890abcdef",
        "3lubrptx57d22",
        &entries,
        &[(&cid_a.cid(), &rec_a), (&cid_b.cid(), &rec_b)],
        &signer,
    )
    .unwrap();

    let records_json = serde_json::to_string(&vec![
        StoredRecord {
            collection: RecordCollection::new("org.tangled.track.ticket").unwrap(),
            rkey: RecordRkey::new("1").unwrap(),
            cid: cid_a,
            body: Bytes::from(rec_a.clone()),
        },
        StoredRecord {
            collection: RecordCollection::new("org.tangled.track.ticket").unwrap(),
            rkey: RecordRkey::new("2").unwrap(),
            cid: cid_b,
            body: Bytes::from(rec_b.clone()),
        },
    ])
    .unwrap();

    let full_car = build_car_bytes(
        &committed.commit.record_cid.to_string(),
        &committed.commit.bytes,
        &records_json,
        None,
    )
    .unwrap();
    let decoded_full = decode_car(&full_car).unwrap();
    assert_eq!(decoded_full.roots, vec![committed.commit.cid]);
    assert!(decoded_full.blocks.iter().any(|(c, _)| *c == cid_a.cid()));
    assert!(decoded_full.blocks.iter().any(|(c, _)| *c == cid_b.cid()));

    let proof_car = build_car_bytes(
        &committed.commit.record_cid.to_string(),
        &committed.commit.bytes,
        &records_json,
        Some("org.tangled.track.ticket/1"),
    )
    .unwrap();
    let decoded_proof = decode_car(&proof_car).unwrap();
    assert_eq!(decoded_proof.roots, vec![committed.commit.cid]);
    assert!(decoded_proof.blocks.iter().any(|(c, _)| *c == cid_a.cid()));
    assert!(!decoded_proof.blocks.iter().any(|(c, _)| *c == cid_b.cid()));
}

#[test]
fn firehose_frame_and_cursor_helpers_work() {
    let raw_id = identity_frame(0, "did:plc:abc", "2026-01-01T00:00:00Z").unwrap();
    let stamped = stamp_firehose_frame_bytes(&raw_id, 99).unwrap();
    let decoded = decode_frame(&stamped).unwrap();
    assert_eq!(decoded.op, 1);
    assert_eq!(decoded.event_type.as_deref(), Some("#identity"));
    if let Ipld::Map(map) = decoded.body {
        assert_eq!(map.get("seq"), Some(&Ipld::Integer(99)));
    } else {
        panic!("expected CBOR map body");
    }

    let info = make_info_frame_bytes("OutdatedCursor", "too old").unwrap();
    let dec_info = decode_frame(&info).unwrap();
    assert_eq!(dec_info.op, 1);
    assert_eq!(dec_info.event_type.as_deref(), Some("#info"));

    let err = make_error_frame_bytes("FutureCursor", "too new").unwrap();
    let dec_err = decode_frame(&err).unwrap();
    assert_eq!(dec_err.op, -1);

    assert_eq!(parse_firehose_cursor_str(None).unwrap(), None);
    assert_eq!(parse_firehose_cursor_str(Some("")).unwrap(), None);
    assert_eq!(parse_firehose_cursor_str(Some("0")).unwrap(), Some(0));
    assert_eq!(parse_firehose_cursor_str(Some("42")).unwrap(), Some(42));
    assert!(parse_firehose_cursor_str(Some("-1")).is_err());
    assert!(parse_firehose_cursor_str(Some("abc")).is_err());
}

#[test]
fn handle_http_streams_atproto_blobs_and_lfs_objects_zero_copy() {
    let bridge = Arc::new(MockHostBridge::default());
    let repo = sample_hosted_repo("did:plc:repo1234567890abcdef", Visibility::Public);
    bridge.insert_repo(repo.clone());

    // 1. ATProto sync.getBlob (> 512 bytes PNG) defers full download to R2
    //    streaming while preserving sniffed image/png and true Content-Length.
    let mut png_blob = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png_blob.resize(2048, 0xAB);
    let blob_cid = BlobCid::from_bytes(&png_blob);
    let blob_key = format!("blobs/{}/{blob_cid}", repo.did);
    bridge.put_object(&blob_key, Bytes::from(png_blob));

    futures::executor::block_on(async {
        let req_json = serde_json::to_string(&WasmHttpRequest {
            method: "GET".into(),
            path: "/xrpc/com.atproto.sync.getBlob".into(),
            query: Some(format!("did={}&cid={blob_cid}", repo.did)),
            headers: Vec::new(),
        })
        .unwrap();
        let outcome = execute_http(
            &req_json,
            Vec::new(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();

        assert_eq!(outcome.status, 200);
        assert!(
            outcome.body.is_empty(),
            "zero-copy R2 stream should not duplicate body bytes"
        );
        let stream: R2StreamSpec =
            serde_json::from_str(outcome.r2_stream_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            stream,
            R2StreamSpec {
                key: blob_key.clone(),
                offset: None,
                length: None,
            }
        );

        let headers: Vec<(String, String)> = serde_json::from_str(&outcome.headers_json).unwrap();
        let header_val = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(header_val("content-type"), Some("image/png"));
        assert_eq!(header_val("content-length"), Some("2048"));
        assert_eq!(header_val("x-content-type-options"), Some("nosniff"));
        assert_eq!(
            header_val("cache-control"),
            Some("public, max-age=31536000, immutable")
        );

        {
            let state = bridge.state.lock().unwrap();
            assert!(
                state.r2_get_calls.is_empty(),
                "full r2Get must not run for deferred blob downloads"
            );
            assert_eq!(state.r2_range_calls, vec![(blob_key.clone(), 0, 512)]);
        }

        // 2. Git LFS object: full GET (200), Range GET (206), If-None-Match
        //    (304), and HEAD (no stream).
        let lfs_bytes = Bytes::from(vec![0x5Au8; 100]);
        let lfs_oid = Sha256Digest::hash(&lfs_bytes).to_hex();
        let lfs_key = format!("lfs/{}/{lfs_oid}", repo.did);
        bridge.put_object(&lfs_key, lfs_bytes);

        let lfs_path = format!("/{}/info/lfs/objects/{lfs_oid}", repo.did);
        let lfs_get = execute_http(
            &serde_json::to_string(&WasmHttpRequest {
                method: "GET".into(),
                path: lfs_path.clone(),
                query: None,
                headers: Vec::new(),
            })
            .unwrap(),
            Vec::new(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();
        assert_eq!(lfs_get.status, 200);
        assert!(lfs_get.body.is_empty());
        let lfs_stream: R2StreamSpec =
            serde_json::from_str(lfs_get.r2_stream_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            lfs_stream,
            R2StreamSpec {
                key: lfs_key.clone(),
                offset: None,
                length: None,
            }
        );

        let lfs_range = execute_http(
            &serde_json::to_string(&WasmHttpRequest {
                method: "GET".into(),
                path: lfs_path.clone(),
                query: None,
                headers: vec![("Range".into(), "bytes=10-29".into())],
            })
            .unwrap(),
            Vec::new(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();
        assert_eq!(lfs_range.status, 206);
        assert!(lfs_range.body.is_empty());
        let range_stream: R2StreamSpec =
            serde_json::from_str(lfs_range.r2_stream_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            range_stream,
            R2StreamSpec {
                key: lfs_key.clone(),
                offset: Some(10),
                length: Some(20),
            }
        );

        let lfs_304 = execute_http(
            &serde_json::to_string(&WasmHttpRequest {
                method: "GET".into(),
                path: lfs_path.clone(),
                query: None,
                headers: vec![("If-None-Match".into(), format!("\"{lfs_oid}\""))],
            })
            .unwrap(),
            Vec::new(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();
        assert_eq!(lfs_304.status, 304);
        assert_eq!(lfs_304.r2_stream_json, None);

        let lfs_head = execute_http(
            &serde_json::to_string(&WasmHttpRequest {
                method: "HEAD".into(),
                path: lfs_path,
                query: None,
                headers: Vec::new(),
            })
            .unwrap(),
            Vec::new(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();
        assert_eq!(lfs_head.status, 200);
        assert!(lfs_head.body.is_empty());
        assert_eq!(lfs_head.r2_stream_json, None);
    });
}

#[test]
fn outbox_and_firehose_adapters_deliver_only_public_frames_and_mark_them_done() {
    let bridge = Arc::new(MockHostBridge::default());
    let repo_did = RepoDid::new("did:plc:repo1234567890abcdef").unwrap();
    let rev_pub = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let rev_priv = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();

    bridge.push_outbox(
        repo_did.as_str(),
        OutboxEntry {
            repo_did: repo_did.clone(),
            rev: rev_pub,
            visibility: Visibility::Public,
            frame: Bytes::from_static(b"public-frame"),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: 0,
        },
    );
    bridge.push_outbox(
        repo_did.as_str(),
        OutboxEntry {
            repo_did: repo_did.clone(),
            rev: rev_priv,
            visibility: Visibility::Private,
            frame: Bytes::from_static(b"private-frame"),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: 0,
        },
    );

    futures::executor::block_on(async {
        let meta = BridgeRepoMetaStore::new(Arc::clone(&bridge));
        let firehose = BridgeFirehoseHub::new(Arc::clone(&bridge));
        let pending = meta.outbox_pending(&repo_did, 10).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].rev, rev_pub);

        for entry in pending {
            let seq = firehose
                .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame)
                .await
                .unwrap();
            assert_eq!(seq, 1);
            meta.mark_outbox_delivered(&repo_did, &entry.rev)
                .await
                .unwrap();
        }

        let state = bridge.state.lock().unwrap();
        assert_eq!(state.firehose_frames.len(), 1);
        assert_eq!(state.firehose_frames[0].1, rev_pub.as_str());
        assert_eq!(
            state.delivered_revs,
            vec![(repo_did.as_str().to_owned(), rev_pub.as_str().to_owned())]
        );
    });
}

#[test]
fn wasm_config_m3_fields_and_compaction_swap_dto_round_trip() {
    let raw = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "storage_quota": {
            "max_repo_bytes": 10_485_760,
            "max_owner_bytes": 104_857_600
        },
        "legacy_admin_secret": "admin-secret",
        "trusted_indexers": ["did:web:indexer.example.com"],
        "compute_offload_threshold_bytes": 2_097_152,
        "compute_offload_enabled": true,
        "compaction_policy": {
            "min_l0_packs": 8,
            "max_l0_bytes": 16_777_216,
            "retire_grace_secs": 600
        }
    })
    .to_string();
    let parsed: WasmKnotConfig = serde_json::from_str(&raw).unwrap();
    assert!(parsed.compute_offload_enabled);
    let knot_cfg = parsed.into_knot_config().unwrap();
    assert_eq!(
        knot_cfg.storage_quota,
        StorageQuota {
            max_repo_bytes: Some(10_485_760),
            max_owner_bytes: Some(104_857_600),
        }
    );
    assert_eq!(
        knot_cfg.legacy_admin_secret.as_deref(),
        Some("admin-secret")
    );
    assert_eq!(knot_cfg.trusted_indexers.len(), 1);
    assert_eq!(knot_cfg.compute_offload_threshold_bytes, 2_097_152);
    assert_eq!(
        knot_cfg.compaction_policy,
        CompactionPolicy {
            min_l0_packs: 8,
            max_l0_bytes: 16_777_216,
            retire_grace_secs: 600,
        }
    );

    let oid = Oid::from_hex(&"a".repeat(40)).unwrap();
    let swap = CompactionSwapTx {
        new_pack: PackMeta {
            pack_id: "l1-001".to_owned(),
            level: 1,
            byte_size: 16,
            object_count: 1,
            inline_bytes: Some(Bytes::from_static(b"PACK\x00\x00\x00\x02")),
            state: PackState::Active,
            created_at_secs: 1_700_000_000,
        },
        new_objects: vec![PackLocation {
            oid,
            kind: ObjectKind::Blob,
            pack_id: "l1-001".to_owned(),
            pack_offset: 12,
            compressed_len: 4,
            uncompressed_len: 10,
            delta_base: None,
        }],
        retire_pack_ids: vec!["l0-1".to_owned(), "l0-2".to_owned()],
        retiring_at: UnixSeconds::new(1_700_000_900),
    };
    let json = serde_json::to_string(&swap).unwrap();
    assert!(json.contains("\"inline_bytes\":\"UEFDSwAAAAI=\""));
    let back: CompactionSwapTx = serde_json::from_str(&json).unwrap();
    assert_eq!(back, swap);
}

struct M3RpcRecorderBridge {
    compute_enabled: bool,
    calls: Arc<Mutex<Vec<(String, String)>>>,
    r2_puts: Arc<Mutex<BTreeMap<String, Bytes>>>,
    plc_docs: Arc<Mutex<BTreeMap<String, String>>>,
}

impl M3RpcRecorderBridge {
    fn new(compute_enabled: bool) -> Self {
        Self {
            compute_enabled,
            calls: Arc::new(Mutex::new(Vec::new())),
            r2_puts: Arc::new(Mutex::new(BTreeMap::new())),
            plc_docs: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

impl HostBridge for M3RpcRecorderBridge {
    fn r2_head<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn r2_get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn r2_get_range<'a>(
        &'a self,
        _key: &'a str,
        _start: u64,
        _end: u64,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        Box::pin(async { Ok(Bytes::new()) })
    }
    fn r2_put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        _opts_json: String,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.r2_puts.lock().unwrap().insert(key.to_owned(), body);
        Box::pin(async { Ok(()) })
    }
    fn r2_delete_batch<'a>(&'a self, _keys_json: String) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Ok(()) })
    }
    fn r2_list<'a>(
        &'a self,
        _prefix: &'a str,
        _cursor: Option<&'a str>,
        _limit: u32,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async { Ok(serde_json::to_string(&ListPage::default()).unwrap()) })
    }
    fn r2_presign<'a>(
        &'a self,
        _req_json: String,
    ) -> BoxFuture<'a, Result<Option<String>, PortError>> {
        Box::pin(async { Ok(None) })
    }

    fn repo_rpc<'a>(
        &'a self,
        repo_did: &'a str,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        self.calls
            .lock()
            .unwrap()
            .push((format!("repo:{method}"), payload_json.clone()));
        let resp = match method {
            "getRepo" => {
                let repo = sample_hosted_repo(repo_did, Visibility::Public);
                serde_json::to_string(&RpcEnvelope::Ok(Some(repo))).unwrap()
            }
            "listPacks" | "allRecords" => {
                let empty: Vec<serde_json::Value> = Vec::new();
                serde_json::to_string(&RpcEnvelope::Ok(empty)).unwrap()
            }
            "exportGitSnapshot" => {
                let snap = RepoGitSnapshot {
                    object_format: ObjectFormat::Sha256,
                    default_branch: Some(BranchName::new("main").unwrap()),
                    refs: BTreeMap::new(),
                    packs: vec![PackMeta {
                        pack_id: "l0-inline".to_owned(),
                        level: 0,
                        byte_size: 8,
                        object_count: 1,
                        inline_bytes: Some(Bytes::from_static(b"PACK\x00\x00\x00\x02")),
                        state: PackState::Active,
                        created_at_secs: 1_700_000_000,
                    }],
                    objects: Vec::new(),
                    commits: Vec::new(),
                };
                serde_json::to_string(&RpcEnvelope::Ok(snap)).unwrap()
            }
            "listRefs" => {
                let snap = RefSnapshot {
                    default_branch: BranchName::new("main").unwrap(),
                    refs: BTreeMap::new(),
                };
                serde_json::to_string(&RpcEnvelope::Ok(snap)).unwrap()
            }
            "head" => {
                let none: Option<serde_json::Value> = None;
                serde_json::to_string(&RpcEnvelope::Ok(none)).unwrap()
            }
            "commitPush" => {
                let res = PushCommitResult {
                    refs: RefSnapshot {
                        default_branch: BranchName::new("main").unwrap(),
                        refs: BTreeMap::new(),
                    },
                    commit_head: None,
                };
                serde_json::to_string(&RpcEnvelope::Ok(res)).unwrap()
            }
            "upsertLease" => {
                let mut lease: SpaceLease = serde_json::from_str(&payload_json).unwrap();
                lease.lease_version = 7;
                serde_json::to_string(&RpcEnvelope::Ok(lease)).unwrap()
            }
            "listLeases" => {
                let empty: Vec<SpaceLease> = Vec::new();
                serde_json::to_string(&RpcEnvelope::Ok(empty)).unwrap()
            }
            "revokeExpiredLeases" => serde_json::to_string(&RpcEnvelope::Ok(2u64)).unwrap(),
            "getImportState" => {
                let none: Option<ImportState> = None;
                serde_json::to_string(&RpcEnvelope::Ok(none)).unwrap()
            }
            "getHandover" => {
                let none: Option<HandoverRecord> = None;
                serde_json::to_string(&RpcEnvelope::Ok(none)).unwrap()
            }
            "storageUsage" => serde_json::to_string(&RpcEnvelope::Ok(StorageUsage {
                pack_bytes: 100,
                lfs_bytes: 200,
                blob_bytes: 300,
            }))
            .unwrap(),
            "putImportState"
            | "putHandover"
            | "applyCompaction"
            | "recordLfsObject"
            | "deleteLfsObject"
            | "markOutboxDelivered" => serde_json::to_string(&RpcEnvelope::Ok(())).unwrap(),
            other => panic!("unexpected repo_rpc: {other}"),
        };
        Box::pin(async move { Ok(resp) })
    }

    fn registry_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        self.calls
            .lock()
            .unwrap()
            .push((format!("registry:{method}"), payload_json.clone()));
        let resp = match method {
            "getRepo" => {
                let val: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
                let did = val["did"].as_str().unwrap();
                let repo = sample_hosted_repo(did, Visibility::Public);
                serde_json::to_string(&RpcEnvelope::Ok(Some(repo))).unwrap()
            }
            "createInviteCode"
            | "addMember"
            | "removeMember"
            | "blockAccount"
            | "unblockAccount"
            | "putReservation"
            | "updateRepoStorageBytes" => serde_json::to_string(&RpcEnvelope::Ok(())).unwrap(),
            "redeemInviteCode" => {
                let val: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
                let rec = InviteCodeRecord {
                    code: val["code"].as_str().unwrap().to_owned(),
                    created_by: AccountDid::new("did:plc:admin").unwrap(),
                    created_at: UnixSeconds::new(1_700_000_000),
                    expires_at: None,
                    max_uses: 1,
                    uses: 1,
                    revoked: false,
                };
                serde_json::to_string(&RpcEnvelope::Ok(rec)).unwrap()
            }
            "listInviteCodes" => {
                let empty: Vec<InviteCodeRecord> = Vec::new();
                serde_json::to_string(&RpcEnvelope::Ok(empty)).unwrap()
            }
            "isMember" | "registerNotify" => serde_json::to_string(&RpcEnvelope::Ok(true)).unwrap(),
            "isBlocked" => serde_json::to_string(&RpcEnvelope::Ok(false)).unwrap(),
            "listMembers" => {
                let empty: Vec<MemberRecord> = Vec::new();
                serde_json::to_string(&RpcEnvelope::Ok(empty)).unwrap()
            }
            "listBlocked" => {
                let empty: Vec<BlockRecord> = Vec::new();
                serde_json::to_string(&RpcEnvelope::Ok(empty)).unwrap()
            }
            "takeReservation" | "getReservation" => {
                let none: Option<KeyReservation> = None;
                serde_json::to_string(&RpcEnvelope::Ok(none)).unwrap()
            }
            "listNotifyTargets" => {
                let empty: Vec<NotifyRegistration> = Vec::new();
                serde_json::to_string(&RpcEnvelope::Ok(empty)).unwrap()
            }
            "ownerStorageBytes" => serde_json::to_string(&RpcEnvelope::Ok(4_096u64)).unwrap(),
            other => panic!("unexpected registry_rpc: {other}"),
        };
        Box::pin(async move { Ok(resp) })
    }

    fn firehose_rpc<'a>(
        &'a self,
        _method: &'a str,
        _payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async { Ok(serde_json::to_string(&RpcEnvelope::Ok(0i64)).unwrap()) })
    }

    fn http_fetch<'a>(
        &'a self,
        req_json: String,
        _body: Bytes,
    ) -> BoxFuture<'a, Result<RawHttpFetchResponse, PortError>> {
        let req: serde_json::Value = serde_json::from_str(&req_json).unwrap();
        let url = req["url"].as_str().unwrap_or("");
        let doc = self
            .plc_docs
            .lock()
            .unwrap()
            .iter()
            .find(|(did, _)| url.ends_with(did.as_str()))
            .map(|(_, body)| body.clone());
        Box::pin(async move {
            match doc {
                Some(body) => Ok(RawHttpFetchResponse {
                    status: 200,
                    headers_json: "[[\"content-type\",\"application/json\"]]".to_owned(),
                    body: Bytes::from(body),
                }),
                None => Err(PortError::Unsupported("unused".into())),
            }
        })
    }

    fn has_compute_rpc(&self) -> bool {
        self.compute_enabled
    }

    fn compute_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        self.calls
            .lock()
            .unwrap()
            .push((format!("compute:{method}"), payload_json));
        let resp = match method {
            "ingestHeavyPack" => serde_json::to_string(&RpcEnvelope::Ok(PreparedPackSummary {
                pack_id: "offload-p1".to_owned(),
                byte_size: 512,
                object_count: 3,
                pack_key: Some("packs/did:plc:r/offload-p1.pack".to_owned()),
                objects: Vec::new(),
                commits: Vec::new(),
            }))
            .unwrap(),
            "runCompaction" => serde_json::to_string(&RpcEnvelope::Ok(CompactionSummary {
                new_pack_id: Some("l1-offload".to_owned()),
                packs_merged: 4,
                packs_retired: 4,
                objects_kept: 20,
                objects_pruned: 3,
                bytes_written: 1_024,
                bytes_reclaimed: 512,
                swap_tx: Some(CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "l1-offload".to_owned(),
                        level: 1,
                        byte_size: 1_024,
                        object_count: 20,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 1_700_000_000,
                    },
                    new_objects: Vec::new(),
                    retire_pack_ids: vec!["l0-inline".to_owned()],
                    retiring_at: UnixSeconds::new(1_700_000_900),
                }),
            }))
            .unwrap(),
            "runHeavyRead" => serde_json::to_string(&RpcEnvelope::Ok(ComputeReadResultDto {
                body_b64: encode_b64(b"archive-bytes"),
            }))
            .unwrap(),
            "runRemoteSync" => serde_json::to_string(&RpcEnvelope::Ok(RemoteSyncSummary {
                object_format: ObjectFormat::Sha256,
                default_branch: Some(BranchName::new("main").unwrap()),
                pack: None,
                refs: BTreeMap::new(),
            }))
            .unwrap(),
            other => panic!("unexpected compute_rpc: {other}"),
        };
        Box::pin(async move { Ok(resp) })
    }

    fn now_unix_micros(&self) -> u64 {
        1_700_000_000_000_000
    }

    fn random_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        Ok(())
    }
}

#[test]
fn m3_repo_registry_compute_adapters_and_run_repo_compaction_work() {
    let bridge = Arc::new(M3RpcRecorderBridge::new(true));
    let meta = BridgeRepoMetaStore::new(Arc::clone(&bridge));
    let reg = BridgeRegistryStore::new(Arc::clone(&bridge));
    let compute = BridgeComputeOffload::new(Arc::clone(&bridge));

    let repo = RepoDid::new("did:plc:m3wasmrepo").unwrap();
    let actor = AccountDid::new("did:plc:alice").unwrap();
    let service = ServiceDid::new("did:web:idx.example.com").unwrap();
    let now = UnixSeconds::new(1_700_000_000);
    let oid = Oid::from_hex(&"a".repeat(40)).unwrap();

    futures::executor::block_on(async {
        // All 11 RepoMetaStore M3 RPCs
        let lease = meta
            .upsert_lease(
                &repo,
                SpaceLease {
                    indexer: service.clone(),
                    expires_at: now.saturating_add_secs(3600),
                    lease_seconds: 3600,
                    notify_url: None,
                    lease_version: 0,
                },
            )
            .await
            .unwrap();
        assert_eq!(lease.lease_version, 7);
        assert!(meta.list_leases(&repo).await.unwrap().is_empty());
        assert_eq!(meta.revoke_expired_leases(&repo, now).await.unwrap(), 2);
        assert!(meta.get_import_state(&repo).await.unwrap().is_none());
        meta.put_import_state(
            &repo,
            ImportState {
                repo: repo.clone(),
                source_url: "https://git.example.com/a/b".to_owned(),
                status: ImportStatusKind::Fetching,
                message: None,
                updated_at: now,
            },
        )
        .await
        .unwrap();
        assert!(meta.get_handover(&repo).await.unwrap().is_none());
        meta.put_handover(
            &repo,
            HandoverRecord {
                repo: repo.clone(),
                target_knot: KnotId::new("did:web:foster.example.com").unwrap(),
                target_url: "https://foster.example.com".to_owned(),
                phase: HandoverPhase::Pending,
                token_hash: "abc".to_owned(),
                updated_at: now,
            },
        )
        .await
        .unwrap();
        meta.apply_compaction(
            &repo,
            CompactionSwapTx {
                new_pack: PackMeta {
                    pack_id: "l1".to_owned(),
                    level: 1,
                    byte_size: 32,
                    object_count: 0,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: 100,
                },
                new_objects: Vec::new(),
                retire_pack_ids: vec!["l0".to_owned()],
                retiring_at: now.saturating_add_secs(900),
            },
        )
        .await
        .unwrap();
        assert_eq!(meta.storage_usage(&repo).await.unwrap().total_bytes(), 600);
        let lfs_digest = Sha256Digest::from_hex(&"0".repeat(64)).unwrap();
        meta.record_lfs_object(&repo, &lfs_digest, 123)
            .await
            .unwrap();
        meta.delete_lfs_object(&repo, &lfs_digest).await.unwrap();

        // All 18 RegistryStore M3 RPCs
        reg.create_invite_code(InviteCodeRecord {
            code: "CODE1".to_owned(),
            created_by: actor.clone(),
            created_at: now,
            expires_at: None,
            max_uses: 1,
            uses: 0,
            revoked: false,
        })
        .await
        .unwrap();
        assert_eq!(
            reg.redeem_invite_code("CODE1", &actor, now)
                .await
                .unwrap()
                .uses,
            1
        );
        assert!(reg.list_invite_codes().await.unwrap().is_empty());
        reg.add_member(MemberRecord {
            did: actor.clone(),
            invited_by: None,
            created_at: now,
        })
        .await
        .unwrap();
        assert!(reg.is_member(&actor).await.unwrap());
        assert!(reg.list_members().await.unwrap().is_empty());
        reg.remove_member(&actor).await.unwrap();
        reg.block_account(BlockRecord {
            did: actor.clone(),
            reason: None,
            created_at: now,
        })
        .await
        .unwrap();
        assert!(!reg.is_blocked(&actor).await.unwrap());
        assert!(reg.list_blocked().await.unwrap().is_empty());
        reg.unblock_account(&actor).await.unwrap();
        reg.put_reservation(KeyReservation {
            repo_did: repo.clone(),
            owner: actor.clone(),
            rkey: RepoRkey::new("demo").unwrap(),
            signing_key_multibase: "zQ3sh".to_owned(),
            expires_at: now.saturating_add_secs(3600),
        })
        .await
        .unwrap();
        assert!(reg.get_reservation(&repo, now).await.unwrap().is_none());
        assert!(
            reg.take_reservation(&repo, &actor, now)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            reg.register_notify(NotifyRegistration {
                service: service.clone(),
                endpoint: "https://idx.example.com".to_owned(),
                token_hash: None,
                registered_at: now,
            })
            .await
            .unwrap()
        );
        assert!(
            reg.list_notify_targets(Some(&service))
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(reg.owner_storage_bytes(&actor).await.unwrap(), 4_096);
        reg.update_repo_storage_bytes(&repo, 1_024).await.unwrap();

        // Export Git snapshot RPC
        let snap = meta.export_git_snapshot(&repo).await.unwrap();
        assert_eq!(snap.object_format, ObjectFormat::Sha256);
        assert_eq!(snap.packs.len(), 1);
        assert_eq!(
            snap.packs[0].inline_bytes.as_deref(),
            Some(b"PACK\x00\x00\x00\x02".as_slice())
        );

        // All 4 ComputeOffload RPCs
        let prep = compute
            .ingest_heavy_pack(HeavyIngestRequest {
                repo_did: repo.clone(),
                object_format: ObjectFormat::Sha1,
                staging_key: None,
                pack_bytes: Some(Bytes::from_static(b"PACK")),
                ref_commands: Vec::new(),
                limits: PackLimits::wasm_fast_path(),
                git_snapshot: Some(snap.clone()),
                snapshot_key: None,
            })
            .await
            .unwrap();
        assert_eq!(prep.pack_id, "offload-p1");

        let comp = compute
            .run_compaction(CompactionRequest {
                repo_did: repo.clone(),
                object_format: Some(ObjectFormat::Sha256),
                extra_roots: Vec::new(),
                inline_threshold_bytes: Some(65_536),
                retire_grace_secs: Some(900),
                git_snapshot: Some(snap),
                snapshot_key: None,
            })
            .await
            .unwrap();
        assert_eq!(comp.new_pack_id.as_deref(), Some("l1-offload"));
        assert!(comp.swap_tx.is_some());

        let stream = compute
            .run_heavy_read(HeavyReadRequest {
                repo_did: repo.clone(),
                object_format: ObjectFormat::Sha1,
                kind: HeavyReadKind::Blame {
                    commit: oid,
                    path: RepoPath::new("README.md").unwrap(),
                },
                max_response_bytes: None,
                git_snapshot: None,
                snapshot_key: None,
            })
            .await
            .unwrap();
        let read_bytes = prusik_ports::object_store::collect_bounded(stream, 1024)
            .await
            .unwrap();
        assert_eq!(read_bytes.as_ref(), b"archive-bytes");

        let sync = compute
            .run_remote_sync(RemoteSyncRequest {
                repo_did: repo.clone(),
                source_url: "https://git.example.com/a/b".to_owned(),
                kind: RemoteSyncKind::Import,
                object_format: Some(ObjectFormat::Sha256),
                auth: RemoteSyncAuth::None,
                ref_prefixes: Vec::new(),
                limits: PackLimits::wasm_fast_path(),
            })
            .await
            .unwrap();
        assert_eq!(sync.object_format, ObjectFormat::Sha256);

        // `execute_run_compaction` exports snapshot, delegates to
        // ComputeOffload, and applies returned `swap_tx` back to `RepoDO`.
        bridge.calls.lock().unwrap().clear();
        let offload_cfg = serde_json::json!({
            "hostname": "knot.example.com",
            "service_url": "https://knot.example.com",
            "plc_url": "local",
            "compute_offload_enabled": true
        })
        .to_string();
        let offload_json = execute_run_compaction(
            repo.as_str(),
            &offload_cfg,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();
        let offload_summary: CompactionSummary = serde_json::from_str(&offload_json).unwrap();
        assert_eq!(offload_summary.new_pack_id.as_deref(), Some("l1-offload"));
        assert!(offload_summary.swap_tx.is_none());
        {
            let recorded = bridge.calls.lock().unwrap();
            assert!(recorded.iter().any(|(m, _)| m == "repo:exportGitSnapshot"));
            let compact_payload = recorded
                .iter()
                .find(|(m, _)| m == "compute:runCompaction")
                .map(|(_, p)| p.clone())
                .expect("compute:runCompaction called");
            let compact_req: CompactionRequest = serde_json::from_str(&compact_payload).unwrap();
            assert!(compact_req.git_snapshot.is_some());
            assert!(recorded.iter().any(|(m, _)| m == "repo:applyCompaction"));
        }

        // `execute_prepare_streaming_receive_pack` rejects unauth without
        // staging a snapshot to R2...
        let unauth_req = serde_json::to_string(&WasmHttpRequest {
            method: "POST".to_owned(),
            path: format!("/{repo}/git-receive-pack"),
            query: None,
            headers: Vec::new(),
        })
        .unwrap();
        let rejected = execute_prepare_streaming_receive_pack(
            &unauth_req,
            &offload_cfg,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();
        match rejected {
            WasmPrepareStreamingOutcome::Rejected(resp) => assert_eq!(resp.status, 401),
            WasmPrepareStreamingOutcome::Ready(_) => panic!("expected 401 rejection"),
        }
        assert!(bridge.r2_puts.lock().unwrap().is_empty());

        // ...and when authorized, stages `RepoGitSnapshot` to R2 and commits
        // the offloaded result atomically via
        // `execute_commit_streaming_receive_pack`.
        let owner_signer = K256Signer::from_slice(&[7u8; 32]).unwrap();
        let owner_did = "did:plc:owner1234567890abcdef";
        bridge.plc_docs.lock().unwrap().insert(
            owner_did.to_owned(),
            serde_json::json!({
                "id": owner_did,
                "alsoKnownAs": ["at://alice.example.com"],
                "verificationMethod": [{
                    "id": format!("{owner_did}#atproto"),
                    "type": "Multikey",
                    "controller": owner_did,
                    "publicKeyMultibase": owner_signer.multikey(),
                }],
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://pds.example.com",
                }]
            })
            .to_string(),
        );
        let push_jwt = mint_service_jwt(
            &owner_signer,
            owner_did,
            repo.as_str(),
            "org.tangled.git.receivePack",
            "wasm-stream-jti",
            1_700_000_000,
            1_700_000_060,
        )
        .unwrap();
        let auth_req = serde_json::to_string(&WasmHttpRequest {
            method: "POST".to_owned(),
            path: format!("/{repo}/git-receive-pack"),
            query: None,
            headers: vec![("authorization".to_owned(), format!("Bearer {push_jwt}"))],
        })
        .unwrap();
        let ready = execute_prepare_streaming_receive_pack(
            &auth_req,
            &offload_cfg,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();
        let plan = match ready {
            WasmPrepareStreamingOutcome::Ready(plan) => plan,
            WasmPrepareStreamingOutcome::Rejected(resp) => {
                panic!("expected ready plan, got status {}", resp.status)
            }
        };
        assert_eq!(plan.repo_did, repo);
        assert_eq!(plan.object_format, ObjectFormat::Sha256);
        assert!(
            bridge
                .r2_puts
                .lock()
                .unwrap()
                .contains_key(&plan.snapshot_key)
        );
        assert_eq!(plan.limits, PackLimits::native_default());

        let oid256 = Oid::from_hex(&"b".repeat(64)).unwrap();
        let offloaded_json = serde_json::to_string(&OffloadedReceivePackResult {
            ref_updates: vec![RefUpdate {
                name: RefName::new("refs/heads/main").unwrap(),
                transition: RefTransition::Create { new: oid256 },
            }],
            rejected_commands: Vec::new(),
            caps: ReceivePackCaps {
                report_status: true,
                ..ReceivePackCaps::default()
            },
            push_options: Vec::new(),
            pack: Some(PreparedPackSummary {
                pack_id: "stream-p1".to_owned(),
                byte_size: 64,
                object_count: 1,
                pack_key: Some(format!("packs/{repo}/stream-p1.pack")),
                objects: vec![PackLocation {
                    oid: oid256,
                    kind: ObjectKind::Commit,
                    pack_id: "stream-p1".to_owned(),
                    pack_offset: 12,
                    compressed_len: 10,
                    uncompressed_len: 20,
                    delta_base: None,
                }],
                commits: Vec::new(),
            }),
            unpack_error: None,
        })
        .unwrap();
        let commit_out = execute_commit_streaming_receive_pack(
            &auth_req,
            &offloaded_json,
            &offload_cfg,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge),
        )
        .await
        .unwrap();
        assert_eq!(commit_out.status, 200);
        assert!(String::from_utf8_lossy(&commit_out.body).contains("ok refs/heads/main"));

        // ...and runs inline cleanly when compute_offload_enabled is false.
        let inline_bridge = Arc::new(M3RpcRecorderBridge::new(false));
        let inline_json = execute_run_compaction(
            repo.as_str(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&inline_bridge),
        )
        .await
        .unwrap();
        let inline_summary: CompactionSummary = serde_json::from_str(&inline_json).unwrap();
        assert_eq!(inline_summary.new_pack_id, None);
        assert!(
            !inline_bridge
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|(m, _)| m.starts_with("compute:"))
        );
    });
}
