use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode};
use prusik_git::{
    CompactionPolicy, DEFAULT_INLINE_PACK_THRESHOLD_BYTES, should_compact, write_flush, write_str,
};
use prusik_ports::{
    Clock, CompactionRequest, ComputeOffload, GitMetaReader, HttpClient, HttpResponse,
    LocalForkRequest, ObjectStore, OffloadedCompactionResult, PackIndex, PortError, PushPack,
    RegistryStore, RemoteSyncRequest, RemoteSyncSummary, RepoMetaStore, portable_async_trait,
};
use prusik_reads::ReadBudgets;
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimits, RepoDid, StorageQuota};
use serde_json::json;

use super::harness::*;
use crate::CoreRequest;
use crate::domain::compute::{self, ComputeContext};

fn install_mock_git_v2_remote(
    http: &MockHttp,
    host: &'static str,
    format: ObjectFormat,
    commit_oid: Oid,
    pack: Bytes,
    fail_flag: Arc<AtomicBool>,
) {
    let format_str = match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    };
    http.set_handler(move |req| {
        if req.url.host_str() != Some(host) {
            return None;
        }
        if fail_flag.load(Ordering::SeqCst) {
            return Some(Ok(HttpResponse {
                status: StatusCode::BAD_GATEWAY,
                headers: HeaderMap::new(),
                body: Bytes::from_static(b"upstream down"),
            }));
        }
        if req.url.path().ends_with("/info/refs") {
            let mut body = Vec::new();
            write_str(&mut body, "# service=git-upload-pack\n").unwrap();
            write_flush(&mut body);
            write_str(&mut body, "version 2\n").unwrap();
            write_str(&mut body, "ls-refs=unborn\n").unwrap();
            write_str(&mut body, "fetch=shallow\n").unwrap();
            write_str(&mut body, &format!("object-format={format_str}\n")).unwrap();
            write_flush(&mut body);
            return Some(Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from(body),
            }));
        }
        if req.url.path().ends_with("/git-upload-pack") {
            let req_str = String::from_utf8_lossy(req.body.as_ref().unwrap());
            let mut body = Vec::new();
            if req_str.contains("command=ls-refs") {
                write_str(
                    &mut body,
                    &format!("{commit_oid} HEAD symref-target:refs/heads/main\n"),
                )
                .unwrap();
                write_str(&mut body, &format!("{commit_oid} refs/heads/main\n")).unwrap();
                write_flush(&mut body);
            } else {
                write_str(&mut body, "packfile\n").unwrap();
                prusik_git::write_band_chunks(&mut body, prusik_git::SidebandChannel::Data, &pack);
                write_flush(&mut body);
            }
            return Some(Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from(body),
            }));
        }
        None
    });
}

#[test]
fn local_fork_external_import_retry_and_import_status() {
    block_on(async {
        let h = Harness::new();
        let knot_id = h.service.knot_id.as_str().to_owned();

        let readme = b"hello from upstream\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, readme);
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_780_000_000, "initial\n");
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, readme.as_slice()),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Commit, commit.as_slice()),
            ],
        );

        // 1. Seed local public repo and fork it via `sourceTangled`
        let src_did = h.create_repo("upstream", false, "fk-src").await;
        assert_eq!(
            h.push_pack(
                &src_did,
                Oid::null(ObjectFormat::Sha1),
                commit_oid,
                "refs/heads/main",
                &pack,
                "fk-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        let fork_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "my-fork",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": src_did,
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "fk-bob",
            )
            .await;
        assert_eq!(
            fork_resp.status,
            StatusCode::OK,
            "body: {:?}",
            fork_resp.body
        );
        let fork_did = json_body(&fork_resp)["did"].as_str().unwrap().to_owned();

        let status_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={fork_did}")),
            )
            .await;
        assert_eq!(status_resp.status, StatusCode::OK);
        assert_eq!(json_body(&status_resp)["status"], "present");

        let blob_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={fork_did}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(blob_resp.status, StatusCode::OK);
        assert_eq!(body_bytes(&blob_resp), readme);

        // 2. Private local fork into public -> 400 InvalidRequest
        let priv_src = h.create_repo("priv-src", true, "fk-priv-src").await;
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "leaked-fork",
                    "private": false,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": priv_src,
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "fk-priv-bad",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        // 3. External source validation: reject query/fragment, ':' in Basic
        //    user, creds into public
        for (idx, bad_uri, priv_flag) in [
            ("1", "https://git.example.com/org/repo.git?foo=1", false),
            ("2", "https://git.example.com/org/repo.git#frag", false),
            (
                "3",
                "https://user%3Acolon:pass@git.example.com/org/repo.git",
                true,
            ),
            ("4", "https://user:pass@git.example.com/org/repo.git", false),
        ] {
            let resp = h
                .post_xrpc_authed(
                    "org.tangled.repo.createRepo",
                    &json!({
                        "name": format!("bad-ext-{idx}"),
                        "private": priv_flag,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": bad_uri,
                        }
                    }),
                    &h.alice_signer,
                    &h.alice,
                    &knot_id,
                    &format!("ext-bad-{idx}"),
                )
                .await;
            assert_eq!(resp.status, StatusCode::BAD_REQUEST, "uri {bad_uri}");
        }

        // 4. Mock external Smart HTTP v2 remote: fail first, then retryImport!
        let fail_remote = Arc::new(AtomicBool::new(true));
        install_mock_git_v2_remote(
            &h.http,
            "git.remote.example",
            ObjectFormat::Sha1,
            commit_oid,
            pack,
            Arc::clone(&fail_remote),
        );

        let imp1 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "mirrored",
                    "private": true,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://gituser:secretpass@git.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "ext-imp-1",
            )
            .await;
        assert_eq!(imp1.status, StatusCode::OK);
        let imp_did = json_body(&imp1)["did"].as_str().unwrap().to_owned();

        let st_failed = h
            .get_xrpc_authed(
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={imp_did}")),
                &h.alice_signer,
                &h.alice,
                &imp_did,
                "st-1",
            )
            .await;
        assert_eq!(st_failed.status, StatusCode::OK);
        let st_val = json_body(&st_failed);
        assert_eq!(st_val["status"], "failed");
        assert!(st_val["reason"].as_str().is_some());
        let persisted = h
            .meta
            .get_import_state(&RepoDid::new(&imp_did).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(!persisted.source_url.contains("secretpass"));

        fail_remote.store(false, Ordering::SeqCst);
        let retried = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "mirrored",
                    "private": true,
                    "retryImport": true,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://gituser:freshpass@git.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "ext-imp-retry",
            )
            .await;
        assert_eq!(retried.status, StatusCode::OK);

        let st_ok = h
            .get_xrpc_authed(
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={imp_did}")),
                &h.alice_signer,
                &h.alice,
                &imp_did,
                "st-2",
            )
            .await;
        assert_eq!(json_body(&st_ok)["status"], "present");
    });
}

#[test]
fn sha256_external_import_local_fork_and_format_mismatch() {
    block_on(async {
        let h = Harness::new();
        let knot_id = h.service.knot_id.as_str().to_owned();
        assert_eq!(h.service.config.default_object_format, ObjectFormat::Sha1);

        let (_, c2_sha256, pack_sha256) = build_two_commit_pack(ObjectFormat::Sha256);
        let fail_remote = Arc::new(AtomicBool::new(false));
        install_mock_git_v2_remote(
            &h.http,
            "sha256.remote.example",
            ObjectFormat::Sha256,
            c2_sha256,
            pack_sha256,
            Arc::clone(&fail_remote),
        );

        let imp256 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "sha256-imported",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://sha256.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "audit3-imp256",
            )
            .await;
        assert_eq!(imp256.status, StatusCode::OK, "body: {:?}", imp256.body);
        let imp256_did_str = json_body(&imp256)["did"].as_str().unwrap().to_owned();
        let imp256_did = RepoDid::new(&imp256_did_str).unwrap();
        assert_eq!(
            h.registry
                .get_repo(&imp256_did)
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        let imp256_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={imp256_did_str}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(imp256_blob.status, StatusCode::OK);
        assert_eq!(body_bytes(&imp256_blob), b"# prusik\nhello tangled\n");

        // Local-fork the SHA-256 repo on the default SHA-1 knot -> inherits
        // ObjectFormat::Sha256!
        let fork256 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "sha256-forked",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": imp256_did_str,
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "audit3-fork256",
            )
            .await;
        assert_eq!(fork256.status, StatusCode::OK, "body: {:?}", fork256.body);
        let fork256_did_str = json_body(&fork256)["did"].as_str().unwrap().to_owned();
        assert_eq!(
            h.registry
                .get_repo(&RepoDid::new(&fork256_did_str).unwrap())
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        let fork256_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={fork256_did_str}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(fork256_blob.status, StatusCode::OK);
        assert_eq!(body_bytes(&fork256_blob), b"# prusik\nhello tangled\n");

        // Format mismatch on retryImport fails cleanly without corrupting a
        // SHA-1 destination repo.
        fail_remote.store(true, Ordering::SeqCst);
        let mm1 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "mismatch-target",
                    "private": true,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://u:p@sha256.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "audit3-mm-1",
            )
            .await;
        assert_eq!(mm1.status, StatusCode::OK);
        let mm_did = json_body(&mm1)["did"].as_str().unwrap().to_owned();

        fail_remote.store(false, Ordering::SeqCst);
        let mm2 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "mismatch-target",
                    "private": true,
                    "retryImport": true,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://u:p@sha256.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "audit3-mm-2",
            )
            .await;
        assert_eq!(mm2.status, StatusCode::OK);

        let mm_st = h
            .get_xrpc_authed(
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={mm_did}")),
                &h.alice_signer,
                &h.alice,
                &mm_did,
                "audit3-mm-st",
            )
            .await;
        let mm_val = json_body(&mm_st);
        assert_eq!(mm_val["status"], "failed");
        assert!(
            mm_val["reason"]
                .as_str()
                .unwrap()
                .contains("does not match")
        );
    });
}

struct StatelessComputeOffload {
    objects: Arc<MemObjects>,
    http: Arc<MockHttp>,
    clock: Arc<ManualClock>,
    remote_sync_calls: AtomicUsize,
    local_fork_calls: AtomicUsize,
}

impl StatelessComputeOffload {
    fn new(objects: Arc<MemObjects>, http: Arc<MockHttp>, clock: Arc<ManualClock>) -> Arc<Self> {
        Arc::new(Self {
            objects,
            http,
            clock,
            remote_sync_calls: AtomicUsize::new(0),
            local_fork_calls: AtomicUsize::new(0),
        })
    }

    fn context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            http: Arc::clone(&self.http) as Arc<dyn HttpClient>,
            clock: Arc::clone(&self.clock) as Arc<dyn Clock>,
            entropy: Arc::new(SeededEntropy::new(41)),
            pack_limits: PackLimits::native_default(),
        }
    }
}

#[portable_async_trait]
impl ComputeOffload for StatelessComputeOffload {
    async fn run_compaction(
        &self,
        req: CompactionRequest,
    ) -> Result<OffloadedCompactionResult, PortError> {
        compute::execute_compact(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))
    }

    async fn run_remote_sync(
        &self,
        req: RemoteSyncRequest,
    ) -> Result<RemoteSyncSummary, PortError> {
        self.remote_sync_calls.fetch_add(1, Ordering::SeqCst);
        compute::execute_remote_sync(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))
    }

    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        self.local_fork_calls.fetch_add(1, Ordering::SeqCst);
        compute::execute_local_fork(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))
    }
}

#[test]
fn wasm_profile_with_compute_offload_discovers_sha256_and_uses_worker_limits() {
    block_on(async {
        let now_secs = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let objects = Arc::new(MemObjects::new());
        let meta = Arc::new(
            MemMeta::with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&objects) as Arc<dyn ObjectStore>),
        );
        let registry = Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
        let worker_http = Arc::new(MockHttp::new());

        let (_, c2_sha256, pack_sha256) = build_two_commit_pack(ObjectFormat::Sha256);
        let fail_flag = Arc::new(AtomicBool::new(false));
        install_mock_git_v2_remote(
            &worker_http,
            "sha256.wasm.example",
            ObjectFormat::Sha256,
            c2_sha256,
            pack_sha256.clone(),
            Arc::clone(&fail_flag),
        );

        let offload = StatelessComputeOffload::new(
            Arc::clone(&objects),
            Arc::clone(&worker_http),
            Arc::clone(&clock),
        );
        let offload_clone = Arc::clone(&offload);
        let h = Harness::with_custom_stores(
            CustomStores {
                clock,
                now_secs,
                objects,
                object_store: Arc::clone(&offload.objects) as Arc<dyn ObjectStore>,
                meta: Arc::clone(&meta),
                meta_store: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
                registry,
            },
            move |cfg| {
                // Deliberately tiny control-plane pack limits (smaller than the
                // 6-object remote pack) so leaking control-plane limits into
                // `run_remote_sync` would fail ingestion!
                cfg.pack_limits = PackLimits {
                    max_objects: 1,
                    ..PackLimits::wasm_fast_path()
                };
                cfg.read_budgets = ReadBudgets::wasm_fast_path();
                cfg.compute_offload = Some(offload_clone);
            },
        );
        install_mock_git_v2_remote(
            &h.http,
            "sha256.wasm.example",
            ObjectFormat::Sha256,
            c2_sha256,
            pack_sha256,
            fail_flag,
        );

        let knot_id = h.service.knot_id.as_str().to_owned();
        let resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "wasm-sha256-import",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://sha256.wasm.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "wasm-imp-256",
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
        let did_str = json_body(&resp)["did"].as_str().unwrap().to_owned();
        let did = RepoDid::new(&did_str).unwrap();

        assert_eq!(
            h.registry
                .get_repo(&did)
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256,
            "resolve_source_object_format must probe remote SHA-256 even when compute_offload is configured"
        );
        assert_eq!(offload.remote_sync_calls.load(Ordering::SeqCst), 1);

        let status = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={did_str}")),
            )
            .await;
        assert_eq!(json_body(&status)["status"], "present");

        let blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={did_str}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(blob.status, StatusCode::OK);
        assert_eq!(body_bytes(&blob), b"# prusik\nhello tangled\n");
    });
}

#[test]
fn local_fork_offloads_when_exceeding_budget_and_stays_inline_when_small() {
    block_on(async {
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);

        // 1. Small source repo stays inline (0 `run_local_fork` calls).
        let now_secs = 1_780_309_900i64;
        let clock_small = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let objs_small = Arc::new(MemObjects::new());
        let meta_small = Arc::new(
            MemMeta::with_clock(Arc::clone(&clock_small) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&objs_small) as Arc<dyn ObjectStore>),
        );
        let reg_small = Arc::new(MemRegistry::with_clock(
            Arc::clone(&clock_small) as Arc<dyn Clock>
        ));
        let offload_small = StatelessComputeOffload::new(
            Arc::clone(&objs_small),
            Arc::new(MockHttp::new()),
            Arc::clone(&clock_small),
        );
        let offload_small_clone = Arc::clone(&offload_small);
        let h_small = Harness::with_custom_stores(
            CustomStores {
                clock: clock_small,
                now_secs,
                objects: Arc::clone(&objs_small),
                object_store: Arc::clone(&objs_small) as Arc<dyn ObjectStore>,
                meta: Arc::clone(&meta_small),
                meta_store: Arc::clone(&meta_small) as Arc<dyn RepoMetaStore>,
                registry: reg_small,
            },
            move |cfg| {
                cfg.compute_offload = Some(offload_small_clone);
                cfg.compute_offload_threshold_bytes = 8 * 1024 * 1024;
            },
        );
        let src_small = h_small.create_repo("src-small", false, "lf-sm-src").await;
        assert_eq!(
            h_small
                .push_pack(
                    &src_small,
                    Oid::null(ObjectFormat::Sha1),
                    c2,
                    "refs/heads/main",
                    &pack,
                    "lf-sm-push",
                )
                .await
                .status,
            StatusCode::OK
        );
        let fork_small = h_small
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "fork-small",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": src_small,
                    }
                }),
                &h_small.bob_signer,
                &h_small.bob,
                h_small.service.knot_id.as_str(),
                "lf-sm-fork",
            )
            .await;
        assert_eq!(fork_small.status, StatusCode::OK);
        assert_eq!(offload_small.local_fork_calls.load(Ordering::SeqCst), 0);

        // 2. Source repo exceeding threshold offloads via `run_local_fork` and
        //    cleans up the staged snapshot!
        let clock_big = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let objs_big = Arc::new(MemObjects::new());
        let meta_big = Arc::new(
            MemMeta::with_clock(Arc::clone(&clock_big) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&objs_big) as Arc<dyn ObjectStore>),
        );
        let reg_big = Arc::new(MemRegistry::with_clock(
            Arc::clone(&clock_big) as Arc<dyn Clock>
        ));
        let offload_big = StatelessComputeOffload::new(
            Arc::clone(&objs_big),
            Arc::new(MockHttp::new()),
            Arc::clone(&clock_big),
        );
        let offload_big_clone = Arc::clone(&offload_big);
        let h_big = Harness::with_custom_stores(
            CustomStores {
                clock: clock_big,
                now_secs,
                objects: Arc::clone(&objs_big),
                object_store: Arc::clone(&objs_big) as Arc<dyn ObjectStore>,
                meta: Arc::clone(&meta_big),
                meta_store: Arc::clone(&meta_big) as Arc<dyn RepoMetaStore>,
                registry: reg_big,
            },
            move |cfg| {
                cfg.compute_offload = Some(offload_big_clone);
                cfg.compute_offload_threshold_bytes = 1;
            },
        );
        let src_big = h_big.create_repo("src-big", false, "lf-bg-src").await;
        assert_eq!(
            h_big
                .push_pack(
                    &src_big,
                    Oid::null(ObjectFormat::Sha1),
                    c2,
                    "refs/heads/main",
                    &pack,
                    "lf-bg-push",
                )
                .await
                .status,
            StatusCode::OK
        );

        let fork_big = h_big
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "fork-big",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": src_big,
                    }
                }),
                &h_big.bob_signer,
                &h_big.bob,
                h_big.service.knot_id.as_str(),
                "lf-bg-fork",
            )
            .await;
        assert_eq!(fork_big.status, StatusCode::OK, "body: {:?}", fork_big.body);
        assert_eq!(offload_big.local_fork_calls.load(Ordering::SeqCst), 1);
        assert!(
            objs_big
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "offloaded local fork must always clean up staged snapshot"
        );
        let fork_big_did = json_body(&fork_big)["did"].as_str().unwrap().to_owned();
        let blob = h_big
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={fork_big_did}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(blob.status, StatusCode::OK);
        assert_eq!(body_bytes(&blob), b"# prusik\nhello tangled\n");

        // 3. Offloaded local fork failing storage quota cleans up uncommitted
        //    remote pack object!
        let clock_q = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let objs_q = Arc::new(MemObjects::new());
        let meta_q = Arc::new(
            MemMeta::with_clock(Arc::clone(&clock_q) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&objs_q) as Arc<dyn ObjectStore>),
        );
        let reg_q = Arc::new(MemRegistry::with_clock(
            Arc::clone(&clock_q) as Arc<dyn Clock>
        ));
        let offload_q = StatelessComputeOffload::new(
            Arc::clone(&objs_q),
            Arc::new(MockHttp::new()),
            Arc::clone(&clock_q),
        );
        let offload_q_clone = Arc::clone(&offload_q);
        let h_q = Harness::with_custom_stores(
            CustomStores {
                clock: clock_q,
                now_secs,
                objects: Arc::clone(&objs_q),
                object_store: Arc::clone(&objs_q) as Arc<dyn ObjectStore>,
                meta: Arc::clone(&meta_q),
                meta_store: Arc::clone(&meta_q) as Arc<dyn RepoMetaStore>,
                registry: reg_q,
            },
            move |cfg| {
                cfg.compute_offload = Some(offload_q_clone);
                cfg.compute_offload_threshold_bytes = 1;
                cfg.storage_quota = StorageQuota {
                    max_repo_bytes: Some(10),
                    max_owner_bytes: None,
                };
            },
        );
        let src_q = h_q.create_repo("src-quota", false, "lf-q-src").await;
        let src_q_did = RepoDid::new(&src_q).unwrap();
        let ingested = prusik_git::ingest_pack(
            pack.clone(),
            "seed-q",
            ObjectFormat::Sha1,
            PackLimits::native_default(),
            None,
            &[c2],
        )
        .await
        .unwrap();
        h_q.meta
            .commit_push(
                &src_q_did,
                prusik_ports::PushCommitTx {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: prusik_types::RefName::new("refs/heads/main").unwrap(),
                        transition: prusik_types::RefTransition::Create { new: c2 },
                    }],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: prusik_ports::PackMeta {
                            pack_id: "seed-q".into(),
                            level: 0,
                            byte_size: pack.len() as u64,
                            object_count: ingested.object_count,
                            inline_bytes: Some(pack),
                            state: prusik_ports::PackState::Active,
                            created_at_secs: now_secs,
                            clean: false,
                        },
                        index: PackIndex::Inline {
                            objects: ingested.objects,
                            commits: ingested.commits,
                        },
                    }),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();
        let fork_q = h_q
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "fork-over-quota",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": src_q,
                    }
                }),
                &h_q.bob_signer,
                &h_q.bob,
                h_q.service.knot_id.as_str(),
                "lf-q-fork",
            )
            .await;
        assert_eq!(fork_q.status, StatusCode::INSUFFICIENT_STORAGE);
        assert!(
            objs_q
                .list("packs/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "quota-rejected offloaded local fork must delete uncommitted pack"
        );
        assert!(
            objs_q
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );
    });
}

fn deterministic_incompressible_blob(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 32) as u8);
    }
    out
}

#[test]
fn initial_import_and_fork_install_l1_pack_so_tiny_followup_push_does_not_trigger_compaction() {
    block_on(async {
        let policy = CompactionPolicy {
            min_l0_packs: 2,
            max_l0_bytes: 32 * 1024,
            retire_grace_secs: 900,
        };
        let h = Harness::with_config(move |cfg| {
            cfg.compaction_policy = policy;
        });
        let knot_id = h.service.knot_id.as_str().to_owned();

        // Build an incompressible remote pack (> 64 KiB inline threshold and >
        // 32 KiB max_l0_bytes).
        let big_blob = deterministic_incompressible_blob(
            (DEFAULT_INLINE_PACK_THRESHOLD_BYTES as usize) + 8 * 1024,
        );
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &big_blob);
        let tree = make_tree(&[("100644", "payload.bin", blob_oid)]);
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
        let c1_bytes = make_commit(tree_oid, &[], 1_780_000_000, "initial import\n");
        let c1 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c1_bytes);
        let (big_pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, big_blob.as_slice()),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Commit, c1_bytes.as_slice()),
            ],
        );
        assert!(big_pack.len() as u64 > DEFAULT_INLINE_PACK_THRESHOLD_BYTES);

        let fail_flag = Arc::new(AtomicBool::new(false));
        install_mock_git_v2_remote(
            &h.http,
            "l1.remote.example",
            ObjectFormat::Sha1,
            c1,
            big_pack,
            fail_flag,
        );

        // 1. Remote external import creates a single level-1 clean pack.
        let imp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "l1-imported",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://l1.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "l1-imp-1",
            )
            .await;
        assert_eq!(imp.status, StatusCode::OK, "body: {:?}", imp.body);
        let imp_did_str = json_body(&imp)["did"].as_str().unwrap().to_owned();
        let imp_did = RepoDid::new(&imp_did_str).unwrap();

        let imp_packs = h.meta.list_packs(&imp_did).await.unwrap();
        assert_eq!(imp_packs.len(), 1);
        assert_eq!(imp_packs[0].level, 1);
        assert!(imp_packs[0].inline_bytes.is_none());
        assert!(imp_packs[0].clean);

        // 2. Local fork of that repo also creates a level-1 clean pack.
        let fork = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "l1-forked",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": imp_did_str,
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "l1-fork-1",
            )
            .await;
        assert_eq!(fork.status, StatusCode::OK, "body: {:?}", fork.body);
        let fork_did_str = json_body(&fork)["did"].as_str().unwrap().to_owned();
        let fork_did = RepoDid::new(&fork_did_str).unwrap();

        let fork_packs = h.meta.list_packs(&fork_did).await.unwrap();
        assert_eq!(fork_packs.len(), 1);
        assert_eq!(fork_packs[0].level, 1);
        assert!(fork_packs[0].inline_bytes.is_none());
        assert!(fork_packs[0].clean);

        // 3. Tiny follow-up push creates a small L0 pack alongside the large L1
        //    imported pack; `should_compact` stays false and no compaction is
        //    scheduled!
        let tiny_blob = b"tiny edit\n";
        let tiny_blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, tiny_blob);
        let tree2 = make_tree(&[
            ("100644", "README.md", tiny_blob_oid),
            ("100644", "payload.bin", blob_oid),
        ]);
        let tree2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree2);
        let c2_bytes = make_commit(tree2_oid, &[c1], 1_780_000_060, "tiny followup\n");
        let c2 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c2_bytes);
        let (tiny_pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, tiny_blob.as_slice()),
                (ObjectKind::Tree, tree2.as_slice()),
                (ObjectKind::Commit, c2_bytes.as_slice()),
            ],
        );
        assert!((tiny_pack.len() as u64) < policy.max_l0_bytes);

        let push_resp = h
            .push_pack(
                &imp_did_str,
                c1,
                c2,
                "refs/heads/main",
                &tiny_pack,
                "l1-followup-push",
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);

        let after_packs = h.meta.list_pack_headers(&imp_did).await.unwrap();
        assert_eq!(after_packs.len(), 2);
        assert!(!should_compact(&after_packs, &policy));
        assert_eq!(
            h.meta
                .with_repo_state(&imp_did, |s| s.compaction_scheduled)
                .unwrap(),
            0
        );
    });
}
