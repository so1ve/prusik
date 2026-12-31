use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_git::write_str;
use prusik_ports::{
    Clock, CompactionIndex, ComputeOffload, GitMetaReader, ObjectStore, OffloadedReceivePackResult,
    PackIndex, PackLocation, PreparedPackSummary, PutOptions, ReceivePackCaps, RefUpdate,
    RejectedRefCommand, RepoGitSnapshot, RepoMetaStore, ReportStatusMode,
    STAGED_INDEX_SPILL_THRESHOLD, decode_git_snapshot_ndjson_gz, encode_staged_pack_index_ndjson,
    staged_index_key,
};
use prusik_types::{ObjectFormat, ObjectKind, Oid, RefName, RefTransition, RepoDid};
use serde_json::json;

use crate::domain::compute;
use crate::tests::harness::{
    CustomStores, FaultMetaStore, FaultRepoTransport, Harness, LocalComputeOffload, ManualClock,
    MemObjects, MemRegistryTransport, MemRepoTransport, MockHttp, body_bytes,
    build_receive_pack_body, compute_object_oid, install_mock_git_v2_remote, json_body,
    make_commit, make_tree, write_pack_from_objects,
};
use crate::transport::transfer;
use crate::{ComputeStreamSpec, CoreBody, CoreRequest};

struct LargePackFixture {
    commit_oid: Oid,
    first_blob_oid: Oid,
    last_blob_oid: Oid,
    total_objects: usize,
    pack_bytes: Bytes,
}

fn build_large_pack_fixture(blob_count: usize) -> LargePackFixture {
    let format = ObjectFormat::Sha1;
    let mut blobs: Vec<(String, Vec<u8>, Oid)> = Vec::with_capacity(blob_count);
    for i in 0..blob_count {
        let name = format!("f{i:04}.txt");
        let content = format!("blob-{i:04}\n").into_bytes();
        let oid = compute_object_oid(format, ObjectKind::Blob, &content);
        blobs.push((name, content, oid));
    }

    let tree_entries: Vec<(&str, &str, Oid)> = blobs
        .iter()
        .map(|(name, _, oid)| ("100644", name.as_str(), *oid))
        .collect();
    let tree_bytes = make_tree(&tree_entries);
    let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree_bytes);

    let commit_bytes = make_commit(tree_oid, &[], 1_780_000_000, "large pack commit\n");
    let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit_bytes);

    let mut pack_entries: Vec<(ObjectKind, &[u8])> = Vec::with_capacity(blob_count + 2);
    for (_, content, _) in &blobs {
        pack_entries.push((ObjectKind::Blob, content.as_slice()));
    }
    pack_entries.push((ObjectKind::Tree, tree_bytes.as_slice()));
    pack_entries.push((ObjectKind::Commit, commit_bytes.as_slice()));

    let (pack_bytes, _) = write_pack_from_objects(format, &pack_entries);
    let first_blob_oid = blobs.first().unwrap().2;
    let last_blob_oid = blobs.last().unwrap().2;

    LargePackFixture {
        commit_oid,
        first_blob_oid,
        last_blob_oid,
        total_objects: blob_count + 2,
        pack_bytes,
    }
}

fn build_harness(
    worker_http: Arc<MockHttp>,
) -> (
    Harness,
    Arc<FaultMetaStore>,
    Arc<LocalComputeOffload>,
    Arc<MemObjects>,
) {
    let now_secs = 1_780_309_900i64;
    let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
    let objects = Arc::new(MemObjects::new());
    let inner_meta = Arc::new(
        MemRepoTransport::with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
            .with_objects(Arc::clone(&objects) as Arc<dyn ObjectStore>)
            .into_store(),
    );
    let meta_wrapper =
        FaultRepoTransport::with_objects(Arc::clone(&inner_meta), Some(Arc::clone(&objects)));
    let registry = Arc::new(
        MemRegistryTransport::with_clock(Arc::clone(&clock) as Arc<dyn Clock>).into_store(),
    );
    let offload = LocalComputeOffload::new(Arc::clone(&objects), worker_http, Arc::clone(&clock));
    let offload_for_cfg = Arc::clone(&offload);
    let h = Harness::with_custom_stores(
        CustomStores {
            clock,
            now_secs,
            objects: Arc::clone(&objects),
            object_store: Arc::clone(&objects) as Arc<dyn ObjectStore>,
            meta: inner_meta,
            meta_store: Arc::clone(&meta_wrapper) as Arc<dyn RepoMetaStore>,
            registry,
        },
        move |cfg| {
            cfg.compute_offload = Some(offload_for_cfg as Arc<dyn ComputeOffload>);
            cfg.compute_offload_threshold_bytes = 1;
        },
    );
    (h, meta_wrapper, offload, objects)
}

#[test]
fn stage_git_snapshot_writes_ndjson_gz_snapshot_and_rejects_plain_json() {
    block_on(async {
        let worker_http = Arc::new(MockHttp::new());
        let (h, meta_wrapper, _, objects) = build_harness(worker_http);
        let repo_did_str = h.create_repo("snap-direct", false, "sd-create").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let snap_key = compute::stage_git_snapshot(&h.service, &repo_did, true)
            .await
            .unwrap();
        assert!(snap_key.starts_with(&format!("staging/snapshots/{repo_did}/")));
        assert!(
            snap_key.ends_with(".ndjson.gz"),
            "snapshot key must use .ndjson.gz suffix: {snap_key}"
        );
        assert_eq!(meta_wrapper.stage_snapshot_calls.load(Ordering::SeqCst), 1);
        let snap_bytes = objects.get(&snap_key).await.unwrap().unwrap();
        let snap = decode_git_snapshot_ndjson_gz(&snap_bytes).unwrap();
        assert_eq!(snap.object_format, ObjectFormat::Sha1);

        // Legacy uncompressed JSON snapshots must be strictly rejected.
        let legacy_key = format!("staging/snapshots/{repo_did}/legacy.json");
        let legacy_json = serde_json::to_vec(&RepoGitSnapshot::default()).unwrap();
        objects
            .put(&legacy_key, Bytes::from(legacy_json), PutOptions::default())
            .await
            .unwrap();
        let err = compute::load_snapshot_reader(
            &h.compute_context(),
            &repo_did,
            &legacy_key,
            Some(ObjectFormat::Sha1),
        )
        .await
        .err()
        .expect("uncompressed JSON snapshot must be rejected");
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    });
}

#[test]
fn spilled_remote_sync_and_compaction_pass_staged_index_and_clean_up_on_success_and_error() {
    block_on(async {
        let fixture = build_large_pack_fixture(STAGED_INDEX_SPILL_THRESHOLD);
        assert!(fixture.total_objects > STAGED_INDEX_SPILL_THRESHOLD);

        let worker_http = Arc::new(MockHttp::new());
        install_mock_git_v2_remote(
            &worker_http,
            "large.staged.example",
            ObjectFormat::Sha1,
            fixture.commit_oid,
            fixture.pack_bytes.clone(),
            None,
        );
        let (h, meta_wrapper, offload, objects) = build_harness(Arc::clone(&worker_http));

        // 1. Remote sync spills > 2000 objects to R2 NDJSON, passes
        //    PackIndex::Staged straight through to `commit_push`, resolves
        //    objects/commits in the store, and cleans up `staging/indexes/`.
        let cr = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "large-staged-import",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://large.staged.example/org/big.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "staged-import-ok",
            )
            .await;
        assert_eq!(cr.status, StatusCode::OK);
        let repo_did_str = json_body(&cr)["did"].as_str().unwrap().to_owned();
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let expected_sync_key = offload
            .last_remote_sync_index_key
            .lock()
            .unwrap()
            .clone()
            .expect("execute_remote_sync must spill index_key above threshold");
        assert!(expected_sync_key.starts_with(&format!("staging/indexes/{repo_did}/")));

        let push_indexes = meta_wrapper.take_commit_push_indexes();
        assert_eq!(
            push_indexes,
            vec![Some(PackIndex::Staged {
                index_key: expected_sync_key,
            })]
        );

        let refs = h.meta.list_refs(&repo_did).await.unwrap();
        assert_eq!(
            refs.refs.get(&RefName::new("refs/heads/main").unwrap()),
            Some(&fixture.commit_oid)
        );
        let looked_up = h
            .meta
            .lookup_objects(
                &repo_did,
                &[
                    fixture.commit_oid,
                    fixture.first_blob_oid,
                    fixture.last_blob_oid,
                ],
                0,
            )
            .await
            .unwrap();
        assert_eq!(looked_up.len(), 3);
        assert!(
            h.meta
                .get_commit(&repo_did, fixture.commit_oid)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index must be cleaned up after remote-sync commit"
        );

        // 2. Stateless compaction spills > 2000 objects to R2 NDJSON, passes
        //    CompactionIndex::Staged straight through to `apply_compaction`,
        //    and cleans up `staging/indexes/`.
        let comp = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(comp.objects_kept as usize, fixture.total_objects);
        let expected_compact_key = offload
            .last_compact_index_key
            .lock()
            .unwrap()
            .clone()
            .expect("stateless execute_compact must spill index_key above threshold");
        assert!(expected_compact_key.starts_with(&format!("staging/indexes/{repo_did}/")));

        let compact_indexes = meta_wrapper.take_apply_compaction_indexes();
        assert_eq!(
            compact_indexes,
            vec![CompactionIndex::Staged {
                index_key: expected_compact_key,
            }]
        );
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index must be cleaned up after compaction"
        );

        // 3. Failure during compaction cleans up BOTH `staging/indexes/` AND
        //    the uncommitted L1 packfile.
        let packs_before_err = objects
            .list(&format!("packs/{repo_did}/"), None, 100)
            .await
            .unwrap()
            .objects
            .len();
        meta_wrapper.set_fail_apply_compaction(true);
        assert!(
            compute::run_compaction(&h.service, &repo_did)
                .await
                .is_err()
        );
        meta_wrapper.set_fail_apply_compaction(false);
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index must be cleaned up even when compaction fails"
        );
        assert_eq!(
            objects
                .list(&format!("packs/{repo_did}/"), None, 100)
                .await
                .unwrap()
                .objects
                .len(),
            packs_before_err,
            "failed compaction must delete uncommitted L1 pack"
        );

        // 4. Failure during remote-sync commit cleans up BOTH
        //    `staging/indexes/` AND the uncommitted imported packfile.
        meta_wrapper.set_fail_commit_push(true);
        let fail_cr = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "large-staged-import-fail",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://large.staged.example/org/big.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "staged-import-fail",
            )
            .await;
        assert_eq!(fail_cr.status, StatusCode::OK);
        let fail_did_str = json_body(&fail_cr)["did"].as_str().unwrap().to_owned();
        let fail_did = RepoDid::new(&fail_did_str).unwrap();
        let import_state = h.meta.get_import_state(&fail_did).await.unwrap().unwrap();
        assert_eq!(import_state.status.as_str(), "failed");
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index must be cleaned up after failed remote-sync"
        );
        assert!(
            objects
                .list(&format!("packs/{fail_did}/"), None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "uncommitted pack must be cleaned up after failed remote-sync"
        );
    });
}

#[test]
fn spilled_streaming_receive_pack_and_local_fork_pass_staged_index_and_clean_up() {
    block_on(async {
        let fixture = build_large_pack_fixture(STAGED_INDEX_SPILL_THRESHOLD);
        let worker_http = Arc::new(MockHttp::new());

        let (h, meta_wrapper, offload, objects) = build_harness(Arc::clone(&worker_http));
        let repo_did_str = h.create_repo("rp-staged", false, "rps-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "rps-push",
        );

        // 1. `execute_receive_pack` + `commit_streaming_receive_pack` spills
        //    PackIndex::Staged above threshold, passes it through to
        //    `commit_push`, indexes all objects, and cleans up
        //    `staging/indexes/`.
        let snap_key = compute::stage_git_snapshot(&h.service, &repo_did, false)
            .await
            .unwrap();
        let stream_body = build_receive_pack_body(
            Oid::null(ObjectFormat::Sha1),
            fixture.commit_oid,
            "refs/heads/main",
            "report-status",
            &fixture.pack_bytes,
        );
        let offloaded_res = compute::execute_receive_pack(
            &offload.context(),
            repo_did.clone(),
            ObjectFormat::Sha1,
            &snap_key,
            Bytes::from(stream_body),
        )
        .await
        .unwrap();
        let stream_idx_key = match offloaded_res.pack.as_ref() {
            Some(PreparedPackSummary {
                index: PackIndex::Staged { index_key },
                ..
            }) => index_key.clone(),
            other => panic!("expected PackIndex::Staged, got {other:?}"),
        };
        assert!(objects.head(&stream_idx_key).await.unwrap().is_some());

        let commit_resp = transfer::commit_streaming_receive_pack(
            &h.service,
            CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
            offloaded_res,
        )
        .await;
        assert_eq!(commit_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(body_bytes(&commit_resp)).contains("ok refs/heads/main"));
        assert_eq!(
            meta_wrapper.take_commit_push_indexes(),
            vec![Some(PackIndex::Staged {
                index_key: stream_idx_key,
            })]
        );
        assert_eq!(
            h.meta
                .lookup_objects(&repo_did, &[fixture.commit_oid, fixture.last_blob_oid], 0)
                .await
                .unwrap()
                .len(),
            2
        );
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "streaming receive-pack must clean up staging/indexes/ on success"
        );

        // 2. `execute_local_fork` also spills PackIndex::Staged and cleans up
        //    via `createRepo` fork workflow.
        let fork_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "rp-staged-fork",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": repo_did_str,
                    }
                }),
                &h.bob_signer,
                &h.bob,
                h.service.knot_id.as_str(),
                "rps-fork",
            )
            .await;
        assert_eq!(fork_resp.status, StatusCode::OK);
        let fork_did = RepoDid::new(json_body(&fork_resp)["did"].as_str().unwrap()).unwrap();
        assert!(
            offload
                .last_local_fork_index_key
                .lock()
                .unwrap()
                .as_ref()
                .is_some(),
            "execute_local_fork must spill PackIndex::Staged above threshold"
        );
        assert_eq!(
            h.meta
                .list_refs(&fork_did)
                .await
                .unwrap()
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&fixture.commit_oid)
        );
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "offloaded local fork must clean up staging/indexes/"
        );

        // 3. Atomic abort failure deletes BOTH the staged index AND the
        //    uncommitted remote pack!
        let abort_pack_id = "abort-spilled-p1";
        let abort_pack_key = format!("packs/{repo_did}/{abort_pack_id}.pack");
        let abort_idx_key = staged_index_key(&repo_did, abort_pack_id);
        let ndjson = encode_staged_pack_index_ndjson(
            &[PackLocation {
                oid: fixture.commit_oid,
                kind: ObjectKind::Commit,
                pack_id: abort_pack_id.into(),
                pack_offset: 12,
                compressed_len: 10,
                uncompressed_len: 20,
                delta_base: None,
            }],
            &[],
        )
        .unwrap();
        objects.insert(&abort_pack_key, b"ABORT-PACK".as_slice());
        objects
            .put(
                &abort_idx_key,
                ndjson,
                PutOptions {
                    content_type: Some("application/x-ndjson".to_owned()),
                    ..PutOptions::default()
                },
            )
            .await
            .unwrap();

        let abort_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "rps-abort",
        );
        let abort_resp = transfer::commit_streaming_receive_pack(
            &h.service,
            CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {abort_tok}")),
            OffloadedReceivePackResult {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Advance {
                        old: fixture.commit_oid,
                        new: fixture.first_blob_oid,
                    },
                }],
                rejected_commands: vec![RejectedRefCommand {
                    raw_ref: "refs/tngl/bad".into(),
                    reason: "ref namespace is reserved by knot".into(),
                }],
                caps: ReceivePackCaps {
                    report_status: ReportStatusMode::V1,
                    atomic: true,
                    ..ReceivePackCaps::default()
                },
                push_options: Vec::new(),
                pack: Some(PreparedPackSummary {
                    pack_id: abort_pack_id.into(),
                    byte_size: 10,
                    object_count: 1,
                    index: PackIndex::Staged {
                        index_key: abort_idx_key.clone(),
                    },
                }),
                unpack_error: None,
            },
        )
        .await;
        assert_eq!(abort_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(body_bytes(&abort_resp)).contains("atomic push failed"));
        assert!(
            objects.head(&abort_idx_key).await.unwrap().is_none(),
            "atomic abort must delete staged index object"
        );
        assert!(
            objects.head(&abort_pack_key).await.unwrap().is_none(),
            "atomic abort must delete uncommitted remote pack"
        );
    });
}

#[test]
fn snapshot_staging_omits_commits_for_receive_pack_and_archives_only() {
    block_on(async {
        let worker_http = Arc::new(MockHttp::new());
        let (h, meta_wrapper, offload, objects) = build_harness(worker_http);
        let repo_did_str = h.create_repo("snap-commits", false, "sc-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let (_, c2, pack) = crate::tests::harness::build_two_commit_pack(ObjectFormat::Sha1);
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "sc-push",
            )
            .await
            .status,
            StatusCode::OK
        );
        let _ = meta_wrapper.take_stage_snapshot_records();

        // 1. prepare_streaming_receive_pack stages WITHOUT commits.
        let recv_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "sc-recv-prep",
        );
        let plan = transfer::prepare_streaming_receive_pack(
            &h.service,
            CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {recv_tok}")),
        )
        .await
        .expect("prepare_streaming_receive_pack should succeed");
        assert_eq!(
            meta_wrapper.take_stage_snapshot_records(),
            vec![(false, 0)],
            "prepare_streaming_receive_pack must stage snapshot with include_commits=false"
        );
        let recv_snap =
            decode_git_snapshot_ndjson_gz(&objects.get(&plan.snapshot_key).await.unwrap().unwrap())
                .unwrap();
        assert!(recv_snap.commits.is_empty());

        // 2. Offloaded XRPC getArchive stages WITHOUT commits and still
        //    executes.
        let xrpc_arch = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getArchive").with_query(format!(
                    "repo={repo_did_str}&ref=main&prefix=sc&format=tar.gz"
                )),
            )
            .await;
        assert_eq!(xrpc_arch.status, StatusCode::OK);
        let CoreBody::ComputeStream(xrpc_spec) = xrpc_arch.body else {
            panic!("expected ComputeStream for offloaded getArchive");
        };
        let ComputeStreamSpec::Archive(xrpc_req) = *xrpc_spec else {
            panic!("expected Archive compute spec");
        };
        assert_eq!(
            meta_wrapper.take_stage_snapshot_records(),
            vec![(false, 0)],
            "offloaded getArchive must stage snapshot with include_commits=false"
        );
        let built_xrpc = compute::execute_archive(&offload.context(), &xrpc_req)
            .await
            .unwrap();
        assert_eq!(built_xrpc.commit, c2);

        // 3. Offloaded git-upload-archive stages WITHOUT commits and still
        //    executes.
        let mut git_arch_body = Vec::new();
        write_str(&mut git_arch_body, "argument --format=tar\n").unwrap();
        write_str(&mut git_arch_body, "argument --prefix=sc\n").unwrap();
        write_str(&mut git_arch_body, "argument main\n").unwrap();
        prusik_git::write_flush(&mut git_arch_body);
        let git_arch = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-archive"),
                git_arch_body,
            ))
            .await;
        assert_eq!(git_arch.status, StatusCode::OK);
        let CoreBody::ComputeStream(git_arch_spec) = git_arch.body else {
            panic!("expected ComputeStream for offloaded git-upload-archive");
        };
        let ComputeStreamSpec::Archive(git_arch_req) = *git_arch_spec else {
            panic!("expected Archive compute spec");
        };
        assert_eq!(
            meta_wrapper.take_stage_snapshot_records(),
            vec![(false, 0)],
            "offloaded git-upload-archive must stage snapshot with include_commits=false"
        );
        let built_git_arch = compute::execute_archive(&offload.context(), &git_arch_req)
            .await
            .unwrap();
        assert_eq!(built_git_arch.commit, c2);

        // 4. Offloaded git-upload-pack stages WITH commits.
        let mut fetch_body = Vec::new();
        write_str(&mut fetch_body, "command=fetch\n").unwrap();
        prusik_git::write_delim(&mut fetch_body);
        write_str(&mut fetch_body, &format!("want {c2}\n")).unwrap();
        write_str(&mut fetch_body, "done\n").unwrap();
        prusik_git::write_flush(&mut fetch_body);
        let up_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                fetch_body,
            ))
            .await;
        assert_eq!(up_resp.status, StatusCode::OK);
        assert!(matches!(up_resp.body, CoreBody::ComputeStream(_)));
        let up_records = meta_wrapper.take_stage_snapshot_records();
        assert_eq!(up_records.len(), 1);
        assert!(
            up_records[0].0,
            "upload-pack must pass include_commits=true"
        );
        assert_eq!(up_records[0].1, 2);

        // 5. Offloaded compaction stages WITH commits.
        compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        let compact_records = meta_wrapper.take_stage_snapshot_records();
        assert_eq!(compact_records.len(), 1);
        assert!(
            compact_records[0].0,
            "compaction must pass include_commits=true"
        );
        assert_eq!(compact_records[0].1, 2);

        // 6. Offloaded local fork stages WITH commits.
        let fork_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "snap-commits-fork",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": repo_did_str,
                    }
                }),
                &h.bob_signer,
                &h.bob,
                h.service.knot_id.as_str(),
                "sc-fork",
            )
            .await;
        assert_eq!(fork_resp.status, StatusCode::OK);
        let fork_records = meta_wrapper.take_stage_snapshot_records();
        assert_eq!(fork_records.len(), 1);
        assert!(
            fork_records[0].0,
            "local fork must pass include_commits=true"
        );
        assert_eq!(fork_records[0].1, 2);
    });
}

#[test]
fn offloaded_get_archive_forwards_multiline_if_match_and_compaction_sets_expected_refs_digest() {
    block_on(async {
        let worker_http = Arc::new(MockHttp::new());
        let (h, meta_wrapper, ..) = build_harness(worker_http);
        let repo_did_str = h.create_repo("if-match-compact", false, "imc-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let (c1, c2, pack) = crate::tests::harness::build_two_commit_pack(ObjectFormat::Sha1);
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "imc-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        // 1. Multi-line If-Match headers are joined and forwarded on
        //    ArchiveWireMode::Xrpc; absent If-Match stays None.
        let mut req = CoreRequest::get("/xrpc/org.tangled.git.getArchive").with_query(format!(
            "repo={repo_did_str}&ref=main&prefix=imc&format=tar.gz"
        ));
        req.headers.append(
            header::IF_MATCH,
            http::HeaderValue::from_static("\"etag-a\""),
        );
        req.headers.append(
            header::IF_MATCH,
            http::HeaderValue::from_static("\"etag-b\""),
        );
        let arch_with_im = h.service.handle_http(req).await;
        assert_eq!(arch_with_im.status, StatusCode::OK);
        let CoreBody::ComputeStream(spec) = arch_with_im.body else {
            panic!("expected ComputeStream for offloaded getArchive");
        };
        let ComputeStreamSpec::Archive(arch_req) = *spec else {
            panic!("expected Archive spec");
        };
        let prusik_ports::ArchiveWireMode::Xrpc { if_match, .. } = arch_req.wire else {
            panic!("expected ArchiveWireMode::Xrpc");
        };
        assert_eq!(if_match.as_deref(), Some("\"etag-a\", \"etag-b\""));

        let arch_no_im = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getArchive").with_query(format!(
                    "repo={repo_did_str}&ref=main&prefix=imc&format=tar.gz"
                )),
            )
            .await;
        let CoreBody::ComputeStream(spec_none) = arch_no_im.body else {
            panic!("expected ComputeStream");
        };
        let ComputeStreamSpec::Archive(arch_none_req) = *spec_none else {
            panic!("expected Archive spec");
        };
        let prusik_ports::ArchiveWireMode::Xrpc { if_match, .. } = arch_none_req.wire else {
            panic!("expected ArchiveWireMode::Xrpc");
        };
        assert_eq!(if_match, None);

        // 2. Both offloaded and local `run_compaction` populate
        //    `CompactionSwapTx::expected_refs_digest` from the snapshot's refs.
        let live_refs = h.meta.list_refs(&repo_did).await.unwrap();
        let expected_digest =
            prusik_ports::refs_snapshot_digest(live_refs.refs.iter().map(|(k, v)| (k.as_str(), v)));
        let _ = meta_wrapper.take_apply_compaction_txs();
        compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        let offloaded_txs = meta_wrapper.take_apply_compaction_txs();
        assert_eq!(offloaded_txs.len(), 1);
        assert_eq!(
            offloaded_txs[0].expected_refs_digest.as_deref(),
            Some(expected_digest.as_str())
        );

        let (h_local, local_meta) = Harness::with_fault_meta(|_| {});
        let local_did_str = h_local.create_repo("local-digest", false, "ld-cr").await;
        let local_did = RepoDid::new(&local_did_str).unwrap();
        assert_eq!(
            h_local
                .push_pack(
                    &local_did_str,
                    Oid::null(ObjectFormat::Sha1),
                    c1,
                    "refs/heads/main",
                    &pack,
                    "ld-push",
                )
                .await
                .status,
            StatusCode::OK
        );
        let local_refs = h_local.meta.list_refs(&local_did).await.unwrap();
        let local_expected_digest = prusik_ports::refs_snapshot_digest(
            local_refs.refs.iter().map(|(k, v)| (k.as_str(), v)),
        );
        compute::run_compaction(&h_local.service, &local_did)
            .await
            .unwrap();
        let local_txs = local_meta.take_apply_compaction_txs();
        assert_eq!(local_txs.len(), 1);
        assert_eq!(
            local_txs[0].expected_refs_digest.as_deref(),
            Some(local_expected_digest.as_str())
        );
    });
}
