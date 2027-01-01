use std::sync::atomic::Ordering;

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderValue, StatusCode, header};
use prusik_git::{write_delim, write_flush, write_str};
use prusik_ports::{
    ArchiveWireMode, CompactionIndex, GitMetaReader, ObjectStore, OffloadedReceivePackResult,
    PackIndex, PackLocation, PreparedPackSummary, PutOptions, ReceivePackCaps, RefUpdate,
    RejectedRefCommand, RepoGitSnapshot, RepoMetaStore, ReportStatusMode,
    STAGED_INDEX_SPILL_THRESHOLD, decode_git_snapshot_ndjson_gz, encode_staged_pack_index_ndjson,
    refs_snapshot_digest, staged_index_key,
};
use prusik_types::{ObjectFormat, ObjectKind, Oid, RefName, RefTransition, RepoDid};
use serde_json::json;

use super::harness::*;
use crate::domain::compute;
use crate::transport::transfer;
use crate::{ComputeStreamSpec, CoreBody, CoreRequest};

struct LargePack {
    commit_oid: Oid,
    first_blob_oid: Oid,
    last_blob_oid: Oid,
    total_objects: usize,
    pack_bytes: Bytes,
}

fn large_pack(blob_count: usize) -> LargePack {
    let blobs: Vec<(String, Vec<u8>, Oid)> = (0..blob_count)
        .map(|i| {
            let content = format!("blob-{i:04}\n").into_bytes();
            let oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &content);

            (format!("f{i:04}.txt"), content, oid)
        })
        .collect();
    let tree_entries: Vec<(&str, &str, Oid)> = blobs
        .iter()
        .map(|(n, _, o)| ("100644", n.as_str(), *o))
        .collect();
    let tree = make_tree(&tree_entries);
    let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
    let commit = make_commit(tree_oid, &[], 1_780_000_000, "large pack commit\n");
    let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);

    let mut entries: Vec<(ObjectKind, &[u8])> = blobs
        .iter()
        .map(|(_, c, _)| (ObjectKind::Blob, c.as_slice()))
        .collect();
    entries.push((ObjectKind::Tree, &tree));
    entries.push((ObjectKind::Commit, &commit));
    let (pack_bytes, _) = write_pack_from_objects(ObjectFormat::Sha1, &entries);

    LargePack {
        commit_oid,
        first_blob_oid: blobs[0].2,
        last_blob_oid: blobs.last().unwrap().2,
        total_objects: blob_count + 2,
        pack_bytes,
    }
}

#[test]
fn stage_git_snapshot_writes_ndjson_gz_and_rejects_plain_json() {
    block_on(async {
        let (h, _, meta, _) =
            Harness::with_local_offload(|cfg| cfg.compute_offload_threshold_bytes = 1);
        let repo_did = RepoDid::new(&h.create_repo("snap-direct", false).await).unwrap();

        let snap_key = compute::stage_git_snapshot(&h.service, &repo_did, true)
            .await
            .unwrap();
        assert!(
            snap_key.starts_with(&format!("staging/snapshots/{repo_did}/"))
                && snap_key.ends_with(".ndjson.gz")
        );
        assert_eq!(meta.stage_snapshot_calls.load(Ordering::SeqCst), 1);

        let snap = decode_git_snapshot_ndjson_gz(&h.objects.get(&snap_key).await.unwrap().unwrap())
            .unwrap();
        assert_eq!(snap.object_format, ObjectFormat::Sha1);

        let legacy_key = format!("staging/snapshots/{repo_did}/legacy.json");
        let legacy_bytes = Bytes::from(serde_json::to_vec(&RepoGitSnapshot::default()).unwrap());
        h.objects
            .put(&legacy_key, legacy_bytes, PutOptions::default())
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
        .unwrap();

        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    });
}

#[test]
fn spilled_remote_sync_and_compaction_pass_staged_index_and_clean_up() {
    block_on(async {
        let fx = large_pack(STAGED_INDEX_SPILL_THRESHOLD);
        let (h, offload, meta, worker_http) =
            Harness::with_local_offload(|cfg| cfg.compute_offload_threshold_bytes = 1);
        install_mock_git_v2_remote(
            &worker_http,
            "large.staged.example",
            ObjectFormat::Sha1,
            fx.commit_oid,
            fx.pack_bytes.clone(),
            None,
        );

        // 1. Remote sync spills PackIndex::Staged, indexes all objects, cleans
        //    up staging/indexes/.
        let src = json!({ "$type": "org.tangled.repo.defs#sourceExternal", "uri": "https://large.staged.example/org/big.git" });
        let cr = ok_json(
            &h.alice_post(
                h.knot(),
                "org.tangled.repo.createRepo",
                &json!({ "name": "large-staged-import", "source": src }),
            )
            .await,
        );
        let repo_did = RepoDid::new(cr["did"].as_str().unwrap()).unwrap();

        let sync_key = offload
            .last_remote_sync_index_key
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert!(sync_key.starts_with(&format!("staging/indexes/{repo_did}/")));
        assert_eq!(
            meta.take_commit_push_indexes(),
            vec![Some(PackIndex::Staged {
                index_key: sync_key
            })]
        );

        let main_ref = RefName::new("refs/heads/main").unwrap();
        assert_eq!(
            h.meta
                .list_refs(&repo_did)
                .await
                .unwrap()
                .refs
                .get(&main_ref),
            Some(&fx.commit_oid)
        );

        let found = h
            .meta
            .lookup_objects(
                &repo_did,
                &[fx.commit_oid, fx.first_blob_oid, fx.last_blob_oid],
                0,
            )
            .await
            .unwrap();
        assert_eq!(found.len(), 3);
        assert!(
            h.meta
                .get_commit(&repo_did, fx.commit_oid)
                .await
                .unwrap()
                .is_some()
        );
        assert!(h.list_keys("staging/indexes/").await.is_empty());

        // 2. Compaction spills CompactionIndex::Staged & cleans up; error
        //    cleans up index + uncommitted L1 pack.
        let comp = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(comp.objects_kept as usize, fx.total_objects);

        let compact_key = offload
            .last_compact_index_key
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(
            meta.take_apply_compaction_indexes(),
            vec![CompactionIndex::Staged {
                index_key: compact_key
            }]
        );
        assert!(h.list_keys("staging/indexes/").await.is_empty());

        let packs_before = h.list_keys(&format!("packs/{repo_did}/")).await.len();
        meta.set_fail_apply_compaction(true);
        assert!(
            compute::run_compaction(&h.service, &repo_did)
                .await
                .is_err()
        );

        meta.set_fail_apply_compaction(false);
        assert!(h.list_keys("staging/indexes/").await.is_empty());
        assert_eq!(
            h.list_keys(&format!("packs/{repo_did}/")).await.len(),
            packs_before
        );

        // 3. Failed remote-sync commit cleans up both staged index and
        //    uncommitted pack.
        meta.set_fail_commit_push(true);

        let fail_cr = h
            .alice_post(
                h.knot(),
                "org.tangled.repo.createRepo",
                &json!({ "name": "large-staged-import-fail", "source": src }),
            )
            .await;
        let fail_did = RepoDid::new(json_body(&fail_cr)["did"].as_str().unwrap()).unwrap();
        assert_eq!(
            h.meta
                .get_import_state(&fail_did)
                .await
                .unwrap()
                .unwrap()
                .status
                .as_str(),
            "failed"
        );
        assert!(
            h.list_keys("staging/indexes/").await.is_empty()
                && h.list_keys(&format!("packs/{fail_did}/")).await.is_empty()
        );
    });
}

#[test]
fn spilled_streaming_receive_pack_and_local_fork_pass_staged_index_and_clean_up() {
    block_on(async {
        let fx = large_pack(STAGED_INDEX_SPILL_THRESHOLD);
        let (h, offload, meta, _) =
            Harness::with_local_offload(|cfg| cfg.compute_offload_threshold_bytes = 1);
        let did_str = h.create_repo("rp-staged", false).await;
        let repo_did = RepoDid::new(&did_str).unwrap();
        let rw = h.bearer(h.alice(), &did_str, "org.tangled.git.receivePack");
        let authed_req = || {
            CoreRequest::post(format!("/{did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &rw)
        };

        // 1. Streaming receive-pack spills PackIndex::Staged and cleans up.
        let snap_key = compute::stage_git_snapshot(&h.service, &repo_did, false)
            .await
            .unwrap();
        let body = build_receive_pack_body(
            Oid::null(ObjectFormat::Sha1),
            fx.commit_oid,
            "refs/heads/main",
            "report-status",
            &fx.pack_bytes,
        );
        let off = compute::execute_receive_pack(
            &offload.context(),
            repo_did.clone(),
            ObjectFormat::Sha1,
            &snap_key,
            Bytes::from(body),
        )
        .await
        .unwrap();
        let Some(PreparedPackSummary {
            index: PackIndex::Staged {
                index_key: stream_idx_key,
            },
            ..
        }) = off.pack.as_ref()
        else {
            panic!("expected PackIndex::Staged");
        };

        let stream_idx_key = stream_idx_key.clone();
        assert!(h.objects.head(&stream_idx_key).await.unwrap().is_some());

        let resp = transfer::commit_streaming_receive_pack(&h.service, authed_req(), off).await;
        assert_ok(&resp);
        assert!(String::from_utf8_lossy(body_bytes(&resp)).contains("ok refs/heads/main"));
        assert_eq!(
            meta.take_commit_push_indexes(),
            vec![Some(PackIndex::Staged {
                index_key: stream_idx_key
            })]
        );
        assert_eq!(
            h.meta
                .lookup_objects(&repo_did, &[fx.commit_oid, fx.last_blob_oid], 0)
                .await
                .unwrap()
                .len(),
            2
        );
        assert!(h.list_keys("staging/indexes/").await.is_empty());

        // 2. Offloaded local fork spills PackIndex::Staged and cleans up.
        let fork_body = json!({ "name": "rp-staged-fork", "source": { "$type": "org.tangled.repo.defs#sourceTangled", "did": did_str } });
        let fork = ok_json(
            &h.bob_post(h.knot(), "org.tangled.repo.createRepo", &fork_body)
                .await,
        );
        let fork_did = RepoDid::new(fork["did"].as_str().unwrap()).unwrap();
        assert!(offload.last_local_fork_index_key.lock().unwrap().is_some());

        let main_ref = RefName::new("refs/heads/main").unwrap();
        assert_eq!(
            h.meta
                .list_refs(&fork_did)
                .await
                .unwrap()
                .refs
                .get(&main_ref),
            Some(&fx.commit_oid)
        );
        assert!(h.list_keys("staging/indexes/").await.is_empty());

        // 3. Atomic abort deletes BOTH staged index AND uncommitted remote
        //    pack.
        let pid = "abort-spilled-p1";
        let pkey = format!("packs/{repo_did}/{pid}.pack");
        let ikey = staged_index_key(&repo_did, pid);
        let loc = PackLocation {
            oid: fx.commit_oid,
            kind: ObjectKind::Commit,
            pack_id: pid.into(),
            pack_offset: 12,
            compressed_len: 10,
            uncompressed_len: 20,
            delta_base: None,
        };
        let ndjson = encode_staged_pack_index_ndjson(&[loc], &[]).unwrap();
        h.objects.insert(&pkey, b"ABORT-PACK".as_slice());

        let opts = PutOptions {
            content_type: Some("application/x-ndjson".into()),
            ..Default::default()
        };
        h.objects.put(&ikey, ndjson, opts).await.unwrap();

        let off_abort = OffloadedReceivePackResult {
            ref_updates: vec![RefUpdate {
                name: main_ref,
                transition: RefTransition::Advance {
                    old: fx.commit_oid,
                    new: fx.first_blob_oid,
                },
            }],
            rejected_commands: vec![RejectedRefCommand {
                raw_ref: "refs/tngl/bad".into(),
                reason: "ref namespace is reserved by knot".into(),
            }],
            caps: ReceivePackCaps {
                report_status: ReportStatusMode::V1,
                atomic: true,
                ..Default::default()
            },
            push_options: Vec::new(),
            pack: Some(PreparedPackSummary {
                pack_id: pid.into(),
                byte_size: 10,
                object_count: 1,
                index: PackIndex::Staged {
                    index_key: ikey.clone(),
                },
            }),
            unpack_error: None,
        };

        let abort =
            transfer::commit_streaming_receive_pack(&h.service, authed_req(), off_abort).await;
        assert_ok(&abort);
        assert!(String::from_utf8_lossy(body_bytes(&abort)).contains("atomic push failed"));
        assert!(
            h.objects.head(&ikey).await.unwrap().is_none()
                && h.objects.head(&pkey).await.unwrap().is_none()
        );
    });
}

#[test]
fn snapshot_staging_commit_inclusion_if_match_forwarding_and_expected_refs_digest() {
    block_on(async {
        let (h, offload, meta, _) =
            Harness::with_local_offload(|cfg| cfg.compute_offload_threshold_bytes = 1);
        let did_str = h.create_repo("snap-commits", false).await;
        let repo_did = RepoDid::new(&did_str).unwrap();
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&did_str, c2, &pack).await);

        let _ = meta.take_stage_snapshot_records();

        // 1. receive-pack & archives omit commits (`(false, 0)`) and still
        //    execute.
        let rw = h.bearer(h.alice(), &did_str, "org.tangled.git.receivePack");
        let rp_req = CoreRequest::post(format!("/{did_str}/git-receive-pack"), Vec::new())
            .with_header(header::AUTHORIZATION, &rw);
        let plan = transfer::prepare_streaming_receive_pack(&h.service, rp_req)
            .await
            .unwrap();
        assert_eq!(meta.take_stage_snapshot_records(), vec![(false, 0)]);
        assert!(
            decode_git_snapshot_ndjson_gz(
                &h.objects.get(&plan.snapshot_key).await.unwrap().unwrap()
            )
            .unwrap()
            .commits
            .is_empty()
        );

        let arch_q = format!("repo={did_str}&ref=main&prefix=sc&format=tar.gz");
        let mut im_req = CoreRequest::get("/xrpc/org.tangled.git.getArchive").with_query(&arch_q);
        im_req
            .headers
            .append(header::IF_MATCH, HeaderValue::from_static("\"etag-a\""));
        im_req
            .headers
            .append(header::IF_MATCH, HeaderValue::from_static("\"etag-b\""));
        let CoreBody::ComputeStream(xrpc_spec) = h.send(im_req).await.body else {
            panic!("expected ComputeStream")
        };
        let ComputeStreamSpec::Archive(xrpc_req) = *xrpc_spec else {
            panic!("expected Archive")
        };

        assert_eq!(meta.take_stage_snapshot_records(), vec![(false, 0)]);
        assert!(
            matches!(xrpc_req.wire, ArchiveWireMode::Xrpc { if_match: Some(ref s), .. } if s == "\"etag-a\", \"etag-b\"")
        );
        assert_eq!(
            compute::execute_archive(&offload.context(), &xrpc_req)
                .await
                .unwrap()
                .commit,
            c2
        );

        let CoreBody::ComputeStream(no_im_spec) = h
            .get("/xrpc/org.tangled.git.getArchive", Some(&arch_q))
            .await
            .body
        else {
            panic!()
        };

        let ComputeStreamSpec::Archive(no_im_req) = *no_im_spec else {
            panic!()
        };

        assert!(matches!(
            no_im_req.wire,
            ArchiveWireMode::Xrpc { if_match: None, .. }
        ));

        let _ = meta.take_stage_snapshot_records();

        let mut git_arch = Vec::new();
        for l in [
            "argument --format=tar\n",
            "argument --prefix=sc\n",
            "argument main\n",
        ] {
            write_str(&mut git_arch, l).unwrap();
        }

        write_flush(&mut git_arch);

        let CoreBody::ComputeStream(ga_spec) = h
            .post_raw(&format!("/{did_str}/git-upload-archive"), git_arch, None)
            .await
            .body
        else {
            panic!()
        };

        let ComputeStreamSpec::Archive(ga_req) = *ga_spec else {
            panic!()
        };

        assert_eq!(meta.take_stage_snapshot_records(), vec![(false, 0)]);
        assert_eq!(
            compute::execute_archive(&offload.context(), &ga_req)
                .await
                .unwrap()
                .commit,
            c2
        );

        // 2. upload-pack, compaction, and local fork include commits (`(true,
        //    2)`).
        let mut fetch_body = Vec::new();
        write_str(&mut fetch_body, "command=fetch\n").unwrap();
        write_delim(&mut fetch_body);
        write_str(&mut fetch_body, &format!("want {c2}\n")).unwrap();
        write_str(&mut fetch_body, "done\n").unwrap();
        write_flush(&mut fetch_body);
        assert!(matches!(
            h.post_raw(&format!("/{did_str}/git-upload-pack"), fetch_body, None)
                .await
                .body,
            CoreBody::ComputeStream(_)
        ));
        assert_eq!(meta.take_stage_snapshot_records(), vec![(true, 2)]);

        let live_refs = h.meta.list_refs(&repo_did).await.unwrap();
        let expected_digest =
            refs_snapshot_digest(live_refs.refs.iter().map(|(k, v)| (k.as_str(), v)));
        let _ = meta.take_apply_compaction_txs();

        compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(meta.take_stage_snapshot_records(), vec![(true, 2)]);
        assert_eq!(
            meta.take_apply_compaction_txs()[0]
                .expected_refs_digest
                .as_deref(),
            Some(expected_digest.as_str())
        );

        let fork_body = json!({ "name": "snap-commits-fork", "source": { "$type": "org.tangled.repo.defs#sourceTangled", "did": did_str } });
        assert_ok(
            &h.bob_post(h.knot(), "org.tangled.repo.createRepo", &fork_body)
                .await,
        );
        assert_eq!(meta.take_stage_snapshot_records(), vec![(true, 2)]);

        // 3. Local compaction also populates `expected_refs_digest`.
        let (h_local, local_meta) = Harness::with_fault_meta(|_| {});
        let local_str = h_local.create_repo("local-digest", false).await;
        let local_did = RepoDid::new(&local_str).unwrap();
        assert_ok(&h_local.push_main(&local_str, c1, &pack).await);

        let local_refs = h_local.meta.list_refs(&local_did).await.unwrap();
        let local_digest =
            refs_snapshot_digest(local_refs.refs.iter().map(|(k, v)| (k.as_str(), v)));

        compute::run_compaction(&h_local.service, &local_did)
            .await
            .unwrap();
        assert_eq!(
            local_meta.take_apply_compaction_txs()[0]
                .expected_refs_digest
                .as_deref(),
            Some(local_digest.as_str())
        );
    });
}
