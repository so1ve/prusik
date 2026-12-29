use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_atproto::{IdentityCache, K256Signer, mint_service_jwt, parse_service_jwt};
use prusik_atrepo::{Ipld, commit_records, decode_car, decode_frame, encode, identity_frame};
use prusik_core::{KnotConfig, KnotSettings, RuntimeProfile};
use prusik_git::CompactionPolicy;
use prusik_ports::{
    BoxFuture, Clock, CompactionRequest, CompactionSummary, CompactionSwapTx, FirehoseHub,
    HostedRepo, HttpClient, HttpRequest, ListPage, ObjectMeta, OffloadedReceivePackResult,
    OutboxEntry, PackLocation, PackMeta, PackState, PortError, PreparedPackSummary,
    PushCommitResult, ReceivePackCaps, RefSnapshot, RefUpdate, RepoGitSnapshot, RepoListPage,
    RepoMetaStore, StoredBlobMeta, StoredRecord,
};
use prusik_reads::ReadBudgets;
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, ObjectFormat, ObjectKind, Oid, PackLimits,
    RecordBody, RecordCid, RecordCollection, RecordRkey, RefName, RefTransition, RepoDid, RepoName,
    RepoRkey, Sha256Digest, StorageQuota, Tid, UnixSeconds, Visibility,
};

use crate::adapters::BridgePorts;
use crate::bridge::{HostBridge, RawHttpFetchResponse, parse_js_error_message};
use crate::dto::{R2StreamSpec, RpcEnvelope, WasmHttpRequest};
use crate::{
    WasmPrepareStreamingOutcome, build_car_bytes, execute_commit_streaming_receive_pack,
    execute_http, execute_http_with_identity_cache, execute_prepare_streaming_receive_pack,
    execute_run_compaction, execute_sign_service_jwt, make_error_frame_bytes,
    make_info_frame_bytes, parse_firehose_cursor_str, parse_signing_key,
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
    r2_deletes: Vec<String>,
    repos: BTreeMap<String, HostedRepo>,
    outbox: BTreeMap<String, Vec<OutboxEntry>>,
    delivered_revs: Vec<(String, String)>,
    firehose_frames: Vec<(String, String, String)>,
    next_seq: i64,
    plc_docs: BTreeMap<String, String>,
    http_req_jsons: Vec<String>,
    rpc_calls: Vec<(String, String)>,
    rng_counter: u8,
    compute_enabled: bool,
}

#[derive(Clone, Default)]
struct MockHostBridge {
    state: Arc<Mutex<MockState>>,
}

impl MockHostBridge {
    fn with_compute(enabled: bool) -> Self {
        let bridge = Self::default();
        bridge.state.lock().unwrap().compute_enabled = enabled;
        bridge
    }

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

    fn insert_plc_actor(&self, did: &str, handle: &str, signer: &K256Signer) {
        let doc = serde_json::json!({
            "id": did,
            "alsoKnownAs": [format!("at://{handle}")],
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signer.multikey(),
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.example.com",
            }]
        })
        .to_string();
        self.state
            .lock()
            .unwrap()
            .plc_docs
            .insert(did.to_owned(), doc);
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
            guard.r2_deletes.push(key);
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
        guard
            .rpc_calls
            .push((format!("repo:{method}"), payload_json.clone()));
        let response = match method {
            "getRepo" => {
                let repo = guard.repos.get(repo_did).cloned();
                serde_json::to_string(&RpcEnvelope::Ok(repo)).unwrap()
            }
            "getBlobMeta" => {
                let none: Option<StoredBlobMeta> = None;
                serde_json::to_string(&RpcEnvelope::Ok(none)).unwrap()
            }
            "listRefs" => {
                let snap = RefSnapshot {
                    default_branch: BranchName::new("main").unwrap(),
                    refs: BTreeMap::new(),
                };
                serde_json::to_string(&RpcEnvelope::Ok(snap)).unwrap()
            }
            "listPacks" | "listPackHeaders" | "listRecordCids" | "allRecords" => {
                let empty: Vec<serde_json::Value> = Vec::new();
                serde_json::to_string(&RpcEnvelope::Ok(empty)).unwrap()
            }
            "head" => {
                let none: Option<serde_json::Value> = None;
                serde_json::to_string(&RpcEnvelope::Ok(none)).unwrap()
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
            "applyCompaction" => serde_json::to_string(&RpcEnvelope::Ok(())).unwrap(),
            "storageUsage" => {
                serde_json::to_string(&RpcEnvelope::Ok(prusik_types::StorageUsage::default()))
                    .unwrap()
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
        let mut guard = self.state.lock().unwrap();
        guard
            .rpc_calls
            .push((format!("registry:{method}"), payload_json.clone()));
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
            "isBlocked" => serde_json::to_string(&RpcEnvelope::Ok(false)).unwrap(),
            "updateRepoStorageBytes" => serde_json::to_string(&RpcEnvelope::Ok(())).unwrap(),
            "ownerStorageBytes" => serde_json::to_string(&RpcEnvelope::Ok(0u64)).unwrap(),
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

    fn has_compute_rpc(&self) -> bool {
        self.state.lock().unwrap().compute_enabled
    }

    fn compute_rpc<'a>(
        &'a self,
        method: &'a str,
        payload_json: String,
    ) -> BoxFuture<'a, Result<String, PortError>> {
        let mut guard = self.state.lock().unwrap();
        guard
            .rpc_calls
            .push((format!("compute:{method}"), payload_json));
        let resp = match method {
            "runCompaction" => serde_json::to_string(&RpcEnvelope::Ok(CompactionSummary {
                new_pack_id: Some("l1-offload".to_owned()),
                packs_merged: 1,
                packs_retired: 1,
                objects_kept: 1,
                objects_pruned: 0,
                bytes_written: 1_024,
                bytes_reclaimed: 0,
                swap_tx: Some(CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "l1-offload".to_owned(),
                        level: 1,
                        byte_size: 1_024,
                        object_count: 1,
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
            other => serde_json::to_string(&RpcEnvelope::<()>::Err(PortError::Unsupported(
                format!("unhandled mock computeRpc: {other}"),
            )))
            .unwrap(),
        };
        Box::pin(async move { Ok(resp) })
    }

    fn http_fetch<'a>(
        &'a self,
        req_json: String,
        _body: Bytes,
    ) -> BoxFuture<'a, Result<RawHttpFetchResponse, PortError>> {
        let mut guard = self.state.lock().unwrap();
        guard.http_req_jsons.push(req_json.clone());
        let req: serde_json::Value = serde_json::from_str(&req_json).unwrap();
        let url = req["url"].as_str().unwrap_or("").to_owned();
        let found = guard
            .plc_docs
            .iter()
            .find(|(did, _)| url.ends_with(did.as_str()))
            .map(|(_, doc)| doc.clone());
        Box::pin(async move {
            match found {
                Some(body) => Ok(RawHttpFetchResponse {
                    status: 200,
                    headers_json: "[[\"content-type\",\"application/json\"]]".to_owned(),
                    body: Bytes::from(body),
                }),
                None => Err(PortError::NotFound(url)),
            }
        })
    }

    fn now_unix_micros(&self) -> u64 {
        1_700_000_000_000_000
    }

    fn random_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        let mut guard = self.state.lock().unwrap();
        guard.rng_counter = guard.rng_counter.wrapping_add(1);
        let seed = guard.rng_counter;
        for (i, slot) in dest.iter_mut().enumerate() {
            *slot = seed.wrapping_add(i as u8);
        }
        Ok(())
    }
}

#[test]
fn wasm_config_defaults_to_wasm_fast_path_and_supports_overrides() {
    let raw = test_config_json();
    let settings = KnotSettings::from_json_for_profile(&raw, RuntimeProfile::Wasm).unwrap();
    let cfg = KnotConfig::from_settings(settings).unwrap();
    assert_eq!(cfg.pack_limits, PackLimits::wasm_fast_path());
    assert_eq!(cfg.read_budgets, ReadBudgets::wasm_fast_path());
    assert_eq!(cfg.default_object_format, ObjectFormat::Sha256);
    assert_eq!(cfg.runtime_profile, RuntimeProfile::Wasm);
    assert_eq!(cfg.hostname, "knot.example.com");

    let custom = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "pack_limits": { "max_pack_bytes": 16777216 },
        "read_budgets": { "blame_timeout_micros": null, "max_blame_steps": 500 },
        "storage_quota": {
            "max_repo_bytes": 10_485_760,
            "max_owner_bytes": 104_857_600
        },
        "legacy_admin_secret": "admin-secret",
        "ssh_gateway_secret": "ssh-gw-secret",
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
    let settings2 = KnotSettings::from_json_for_profile(&custom, RuntimeProfile::Wasm).unwrap();
    assert!(settings2.compute_offload_enabled);
    let cfg2 = KnotConfig::from_settings(settings2).unwrap();
    assert_eq!(cfg2.pack_limits.max_pack_bytes, 16 * 1024 * 1024);
    assert_eq!(
        cfg2.pack_limits.max_objects,
        PackLimits::wasm_fast_path().max_objects
    );
    assert_eq!(cfg2.read_budgets.blame_timeout_micros, None);
    assert_eq!(cfg2.read_budgets.max_blame_steps, 500);
    assert_eq!(
        cfg2.storage_quota,
        StorageQuota {
            max_repo_bytes: Some(10_485_760),
            max_owner_bytes: Some(104_857_600),
        }
    );
    assert_eq!(cfg2.legacy_admin_secret.as_deref(), Some("admin-secret"));
    assert_eq!(cfg2.ssh_gateway_secret.as_deref(), Some("ssh-gw-secret"));
    assert_eq!(cfg2.trusted_indexers.len(), 1);
    assert_eq!(cfg2.compute_offload_threshold_bytes, 2_097_152);
    assert_eq!(
        cfg2.compaction_policy,
        CompactionPolicy {
            min_l0_packs: 8,
            max_l0_bytes: 16_777_216,
            retire_grace_secs: 600,
        }
    );
}

#[test]
fn rpc_envelope_and_js_error_parser_map_wire_errors() {
    let cid = RecordBody::from_cbor(&"v1").unwrap().cid();
    for err in [
        PortError::NotFound("missing".into()),
        PortError::InvalidSwap {
            uri: "at://did:plc:repo/org.tangled.track.ticket/1".into(),
            current_cid: cid,
            message: "stale".into(),
        },
        PortError::TooLarge { limit: 1024 },
    ] {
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
            body: Bytes::from(rec_a),
        },
        StoredRecord {
            collection: RecordCollection::new("org.tangled.track.ticket").unwrap(),
            rkey: RecordRkey::new("2").unwrap(),
            cid: cid_b,
            body: Bytes::from(rec_b),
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
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
        )
        .await
        .unwrap();

        assert_eq!(outcome.status, 200);
        assert!(outcome.body.is_empty());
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
            assert!(state.r2_get_calls.is_empty());
            assert_eq!(state.r2_range_calls, vec![(blob_key.clone(), 0, 512)]);
        }

        // Git LFS object: full GET (200), Range GET (206), If-None-Match
        // (304), and HEAD (no stream).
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
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
        )
        .await
        .unwrap();
        assert_eq!(lfs_get.status, 200);
        assert!(lfs_get.body.is_empty());
        assert_eq!(
            serde_json::from_str::<R2StreamSpec>(lfs_get.r2_stream_json.as_deref().unwrap())
                .unwrap(),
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
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
        )
        .await
        .unwrap();
        assert_eq!(lfs_range.status, 206);
        assert!(lfs_range.body.is_empty());
        assert_eq!(
            serde_json::from_str::<R2StreamSpec>(lfs_range.r2_stream_json.as_deref().unwrap())
                .unwrap(),
            R2StreamSpec {
                key: lfs_key,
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
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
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
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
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
        let ports = BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>);
        let pending = ports.outbox_pending(&repo_did, 10).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].rev, rev_pub);

        for entry in pending {
            let seq = ports
                .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame)
                .await
                .unwrap();
            assert_eq!(seq, 1);
            ports
                .mark_outbox_delivered(&repo_did, &entry.rev)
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
fn http_client_adapter_forwards_optional_max_response_bytes() {
    let bridge = Arc::new(MockHostBridge::default());
    let ports = BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>);
    let url = url::Url::parse("https://git.example.com/repo.git/git-upload-pack").unwrap();

    futures::executor::block_on(async {
        let _ = ports
            .execute(HttpRequest::get(url.clone()).with_max_response_bytes(48 * 1024 * 1024))
            .await;
        let _ = ports.execute(HttpRequest::get(url)).await;
    });

    let recorded = &bridge.state.lock().unwrap().http_req_jsons;
    let first: serde_json::Value = serde_json::from_str(&recorded[0]).unwrap();
    let second: serde_json::Value = serde_json::from_str(&recorded[1]).unwrap();
    assert_eq!(
        first["max_response_bytes"],
        serde_json::json!(48 * 1024 * 1024)
    );
    assert!(second.get("max_response_bytes").is_none());
}

#[test]
fn run_compaction_offloads_with_staged_snapshot_or_runs_inline() {
    let repo = sample_hosted_repo("did:plc:m3wasmrepo", Visibility::Public);

    let offload_bridge = Arc::new(MockHostBridge::with_compute(true));
    offload_bridge.insert_repo(repo.clone());
    let offload_cfg = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "plc_url": "local",
        "compute_offload_enabled": true
    })
    .to_string();

    futures::executor::block_on(async {
        let offload_json = execute_run_compaction(
            repo.did.as_str(),
            &offload_cfg,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&offload_bridge) as Arc<dyn HostBridge>,
        )
        .await
        .unwrap();
        let summary: CompactionSummary = serde_json::from_str(&offload_json).unwrap();
        assert_eq!(summary.new_pack_id.as_deref(), Some("l1-offload"));
        assert!(summary.swap_tx.is_none());

        let state = offload_bridge.state.lock().unwrap();
        let compact_payload = state
            .rpc_calls
            .iter()
            .find(|(m, _)| m == "compute:runCompaction")
            .map(|(_, p)| p.clone())
            .expect("compute:runCompaction called");
        let compact_req: CompactionRequest = serde_json::from_str(&compact_payload).unwrap();
        assert!(compact_req.git_snapshot.is_none());
        let staged_key = compact_req
            .snapshot_key
            .as_deref()
            .expect("compaction stages snapshot_key in R2");
        assert!(staged_key.starts_with(&format!("staging/snapshots/{}/", repo.did)));
        assert!(state.r2_deletes.iter().any(|k| k == staged_key));
        assert!(
            state
                .rpc_calls
                .iter()
                .any(|(m, _)| m == "repo:applyCompaction")
        );
    });

    let inline_bridge = Arc::new(MockHostBridge::with_compute(false));
    inline_bridge.insert_repo(repo.clone());
    futures::executor::block_on(async {
        let inline_json = execute_run_compaction(
            repo.did.as_str(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&inline_bridge) as Arc<dyn HostBridge>,
        )
        .await
        .unwrap();
        let summary: CompactionSummary = serde_json::from_str(&inline_json).unwrap();
        assert_eq!(summary.new_pack_id, None);
        assert!(
            !inline_bridge
                .state
                .lock()
                .unwrap()
                .rpc_calls
                .iter()
                .any(|(m, _)| m.starts_with("compute:"))
        );
    });
}

#[test]
fn streaming_receive_pack_prepares_snapshot_and_commits_offloaded_result() {
    let bridge = Arc::new(MockHostBridge::with_compute(true));
    let repo = sample_hosted_repo("did:plc:m3wasmrepo", Visibility::Public);
    bridge.insert_repo(repo.clone());

    let offload_cfg = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "plc_url": "local",
        "compute_offload_enabled": true
    })
    .to_string();

    futures::executor::block_on(async {
        // Unauthorized prepare rejects without staging a snapshot to R2.
        let unauth_req = serde_json::to_string(&WasmHttpRequest {
            method: "POST".to_owned(),
            path: format!("/{}/git-receive-pack", repo.did),
            query: None,
            headers: Vec::new(),
        })
        .unwrap();
        let rejected = execute_prepare_streaming_receive_pack(
            &unauth_req,
            &offload_cfg,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
        )
        .await
        .unwrap();
        match rejected {
            WasmPrepareStreamingOutcome::Rejected(resp) => assert_eq!(resp.status, 401),
            WasmPrepareStreamingOutcome::Ready(_) => panic!("expected 401 rejection"),
        }
        assert!(bridge.state.lock().unwrap().objects.is_empty());

        // Authorized prepare stages RepoGitSnapshot to R2 with native_default
        // limits and commits the offloaded result atomically.
        let owner_signer = K256Signer::from_slice(&[7u8; 32]).unwrap();
        let owner_did = "did:plc:owner1234567890abcdef";
        bridge.insert_plc_actor(owner_did, "alice.example.com", &owner_signer);
        let push_jwt = mint_service_jwt(
            &owner_signer,
            owner_did,
            repo.did.as_str(),
            "org.tangled.git.receivePack",
            "wasm-stream-jti",
            1_700_000_000,
            1_700_000_060,
        )
        .unwrap();
        let auth_req = serde_json::to_string(&WasmHttpRequest {
            method: "POST".to_owned(),
            path: format!("/{}/git-receive-pack", repo.did),
            query: None,
            headers: vec![("authorization".to_owned(), format!("Bearer {push_jwt}"))],
        })
        .unwrap();
        let ready = execute_prepare_streaming_receive_pack(
            &auth_req,
            &offload_cfg,
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
        )
        .await
        .unwrap();
        let plan = match ready {
            WasmPrepareStreamingOutcome::Ready(plan) => plan,
            WasmPrepareStreamingOutcome::Rejected(resp) => {
                panic!("expected ready plan, got status {}", resp.status)
            }
        };
        assert_eq!(plan.repo_did, repo.did);
        assert_eq!(plan.object_format, ObjectFormat::Sha256);
        assert!(
            bridge
                .state
                .lock()
                .unwrap()
                .objects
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
                pack_key: Some(format!("packs/{}/stream-p1.pack", repo.did)),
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
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
        )
        .await
        .unwrap();
        assert_eq!(commit_out.status, 200);
        assert!(String::from_utf8_lossy(&commit_out.body).contains("ok refs/heads/main"));
    });
}

#[test]
fn sign_service_jwt_mints_fresh_60s_tokens_and_rejects_invalid_inputs() {
    let bridge = Arc::new(MockHostBridge::default());

    let tok1 = execute_sign_service_jwt(
        "did:web:indexer.example.com",
        "org.tangled.space.notifyWrite",
        &test_config_json(),
        TEST_SIGNING_KEY_HEX,
        Arc::clone(&bridge) as Arc<dyn HostBridge>,
    )
    .unwrap();
    let tok2 = execute_sign_service_jwt(
        "did:web:indexer.example.com",
        "org.tangled.knot.notifyLeaseChanged",
        &test_config_json(),
        TEST_SIGNING_KEY_HEX,
        Arc::clone(&bridge) as Arc<dyn HostBridge>,
    )
    .unwrap();

    let p1 = parse_service_jwt(&tok1).unwrap();
    let p2 = parse_service_jwt(&tok2).unwrap();
    assert_eq!(p1.claims.iss.as_str(), "did:web:knot.example.com");
    assert_eq!(p1.claims.aud_did, "did:web:indexer.example.com");
    assert_eq!(
        p1.claims.lxm.as_ref().map(|n| n.as_str()),
        Some("org.tangled.space.notifyWrite")
    );
    assert_eq!(p1.claims.iat, 1_700_000_000);
    assert_eq!(p1.claims.exp, 1_700_000_060);
    assert_eq!(
        p2.claims.lxm.as_ref().map(|n| n.as_str()),
        Some("org.tangled.knot.notifyLeaseChanged")
    );
    assert_ne!(p1.claims.jti, p2.claims.jti);

    let pubkey = prusik_atproto::decode_multikey(
        &parse_signing_key(TEST_SIGNING_KEY_HEX).unwrap().multikey(),
    )
    .unwrap();
    p1.verify_signature(&pubkey).unwrap();
    p2.verify_signature(&pubkey).unwrap();

    assert!(
        execute_sign_service_jwt(
            "",
            "org.tangled.space.notifyWrite",
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
        )
        .is_err()
    );
    assert!(
        execute_sign_service_jwt(
            "did:web:indexer.example.com",
            "not-an-nsid",
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            bridge,
        )
        .is_err()
    );
}

#[test]
fn shared_identity_cache_avoids_repeated_plc_lookups_across_requests() {
    let owner_signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
    let owner_did = "did:plc:owner1234567890abcdef";
    let repo_did = "did:plc:privcache00000000000001";

    let bridge = Arc::new(MockHostBridge::default());
    bridge.insert_repo(sample_hosted_repo(repo_did, Visibility::Private));
    bridge.insert_plc_actor(owner_did, "alice.example.com", &owner_signer);

    let clock: Arc<dyn Clock> =
        Arc::new(BridgePorts::new(Arc::clone(&bridge) as Arc<dyn HostBridge>));
    let shared_cache = Arc::new(IdentityCache::new(
        url::Url::parse("https://plc.directory").unwrap(),
        clock,
    ));

    let jwt = mint_service_jwt(
        &owner_signer,
        owner_did,
        repo_did,
        "org.tangled.git.listRefs",
        "cache-jti-1",
        1_700_000_000,
        1_700_000_060,
    )
    .unwrap();
    let req_json = serde_json::to_string(&WasmHttpRequest {
        method: "GET".to_owned(),
        path: "/xrpc/org.tangled.git.listRefs".to_owned(),
        query: Some(format!("repo={repo_did}")),
        headers: vec![("authorization".to_owned(), format!("Bearer {jwt}"))],
    })
    .unwrap();

    futures::executor::block_on(async {
        let r1 = execute_http_with_identity_cache(
            &req_json,
            Vec::new(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
            Some(Arc::clone(&shared_cache)),
        )
        .await
        .unwrap();
        assert_eq!(r1.status, 200);

        let r2 = execute_http_with_identity_cache(
            &req_json,
            Vec::new(),
            &test_config_json(),
            TEST_SIGNING_KEY_HEX,
            Arc::clone(&bridge) as Arc<dyn HostBridge>,
            Some(Arc::clone(&shared_cache)),
        )
        .await
        .unwrap();
        assert_eq!(r2.status, 200);
    });

    assert_eq!(bridge.state.lock().unwrap().http_req_jsons.len(), 1);
}
