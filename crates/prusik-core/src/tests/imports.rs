use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::executor::block_on;
use http::StatusCode;
use prusik_git::{CompactionPolicy, DEFAULT_INLINE_PACK_THRESHOLD_BYTES, should_compact};
use prusik_ports::{GitMetaReader, RegistryStore, RepoMetaStore};
use prusik_reads::ReadBudgets;
use prusik_types::{ObjectFormat, ObjectKind, PackLimits, RepoDid, StorageQuota};
use serde_json::{Value, json};

use super::harness::*;

fn ext_src(uri: &str) -> Value {
    json!({ "$type": "org.tangled.repo.defs#sourceExternal", "uri": uri })
}

fn tangled_src(did: &str) -> Value {
    json!({ "$type": "org.tangled.repo.defs#sourceTangled", "did": did })
}

async fn get_readme(h: &Harness, repo: &str) -> Vec<u8> {
    let q = format!("repo={repo}&ref=main&path=README.md");
    body_bytes(&h.get("/xrpc/org.tangled.git.getBlob", Some(&q)).await).to_vec()
}

#[test]
fn local_fork_external_import_retry_and_import_status() {
    block_on(async {
        let h = Harness::new();
        let (c_oid, pack) =
            make_single_file_commit("README.md", b"hello from upstream\n", "initial");

        // 1. Local public fork via sourceTangled.
        let src_did = h.create_repo("upstream", false).await;
        assert_ok(&h.push_main(&src_did, c_oid, &pack).await);

        let fork_body = json!({ "name": "my-fork", "source": tangled_src(&src_did) });
        let fork_did = ok_json(
            &h.bob_post(h.knot(), "org.tangled.repo.createRepo", &fork_body)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let st = ok_json(
            &h.get(
                "/xrpc/org.tangled.repo.getImportStatus",
                Some(&format!("repo={fork_did}")),
            )
            .await,
        );
        assert_eq!(st["status"], "present");
        assert_eq!(get_readme(&h, &fork_did).await, b"hello from upstream\n");

        // 2. Private fork into public & invalid external URIs rejected (400).
        let priv_src = h.create_repo("priv-src", true).await;
        let leaked =
            json!({ "name": "leaked-fork", "private": false, "source": tangled_src(&priv_src) });
        assert_status(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &leaked)
                .await,
            StatusCode::BAD_REQUEST,
        );

        for (i, uri, priv_flag) in [
            (1, "https://git.example.com/org/repo.git?foo=1", false),
            (2, "https://git.example.com/org/repo.git#frag", false),
            (
                3,
                "https://user%3Acolon:pass@git.example.com/org/repo.git",
                true,
            ),
            (4, "https://user:pass@git.example.com/org/repo.git", false),
        ] {
            let body = json!({ "name": format!("bad-ext-{i}"), "private": priv_flag, "source": ext_src(uri) });
            assert_status(
                &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &body)
                    .await,
                StatusCode::BAD_REQUEST,
            );
        }

        // 3. External Smart HTTP v2 import: fail first (credentials stripped),
        //    then retryImport succeeds.
        let fail_remote = Arc::new(AtomicBool::new(true));
        install_mock_git_v2_remote(
            &h.http,
            "git.remote.example",
            ObjectFormat::Sha1,
            c_oid,
            pack,
            Some(Arc::clone(&fail_remote)),
        );

        let imp_body = json!({ "name": "mirrored", "private": true, "source": ext_src("https://gituser:secretpass@git.remote.example/org/repo.git") });
        let imp_did = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &imp_body)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let st_fail = ok_json(
            &h.alice_get(
                &imp_did,
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={imp_did}")),
            )
            .await,
        );
        assert_eq!(st_fail["status"], "failed");
        assert!(st_fail["reason"].as_str().is_some());

        let state = h
            .meta
            .get_import_state(&RepoDid::new(&imp_did).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(!state.source_url.contains("secretpass"));

        fail_remote.store(false, Ordering::SeqCst);
        let retry_body = json!({ "name": "mirrored", "private": true, "retryImport": true, "source": ext_src("https://gituser:freshpass@git.remote.example/org/repo.git") });
        assert_ok(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &retry_body)
                .await,
        );

        let st_ok = ok_json(
            &h.alice_get(
                &imp_did,
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={imp_did}")),
            )
            .await,
        );
        assert_eq!(st_ok["status"], "present");

        // 4. retryImport rejects existing public repo with authenticated source
        //    without mutating it.
        let pub_target = h.create_repo("pub-retry-target", false).await;
        let pub_typed = RepoDid::new(&pub_target).unwrap();
        let bad_retry_body = json!({ "name": "pub-retry-target", "private": true, "retryImport": true, "source": ext_src("https://user:secret@git.remote.example/org/repo.git") });

        assert_err(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &bad_retry_body)
                .await,
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
        );
        assert!(h.meta.list_refs(&pub_typed).await.unwrap().refs.is_empty());
        assert!(
            h.meta
                .list_pack_headers(&pub_typed)
                .await
                .unwrap()
                .is_empty()
        );
    });
}

#[test]
fn sha256_external_import_local_fork_format_mismatch_and_wasm_worker_limits() {
    block_on(async {
        let (_, c2_256, pack_256) = build_two_commit_pack(ObjectFormat::Sha256);

        // 1. Default SHA-1 knot imports SHA-256 remote, forks it preserving
        //    SHA-256, and catches format mismatch on retryImport.
        let h = Harness::new();
        let fail = Arc::new(AtomicBool::new(false));
        install_mock_git_v2_remote(
            &h.http,
            "sha256.remote.example",
            ObjectFormat::Sha256,
            c2_256,
            pack_256.clone(),
            Some(Arc::clone(&fail)),
        );

        let imp_body = json!({ "name": "sha256-imported", "source": ext_src("https://sha256.remote.example/org/repo.git") });
        let imp_str = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &imp_body)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let imp_did = RepoDid::new(&imp_str).unwrap();
        assert_eq!(
            h.registry
                .get_repo(&imp_did)
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        assert_eq!(get_readme(&h, &imp_str).await, b"# prusik\nhello tangled\n");

        let fork_body = json!({ "name": "sha256-forked", "source": tangled_src(&imp_str) });
        let fork_str = ok_json(
            &h.bob_post(h.knot(), "org.tangled.repo.createRepo", &fork_body)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let fork_did = RepoDid::new(&fork_str).unwrap();
        assert_eq!(
            h.registry
                .get_repo(&fork_did)
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        assert_eq!(
            get_readme(&h, &fork_str).await,
            b"# prusik\nhello tangled\n"
        );

        fail.store(true, Ordering::SeqCst);
        let mm_src = ext_src("https://u:p@sha256.remote.example/org/repo.git");
        let mm1 = ok_json(
            &h.alice_post(
                h.knot(),
                "org.tangled.repo.createRepo",
                &json!({ "name": "mismatch-target", "private": true, "source": mm_src }),
            )
            .await,
        );
        let mm_did = mm1["did"].as_str().unwrap().to_owned();
        fail.store(false, Ordering::SeqCst);
        let mm_retry = json!({ "name": "mismatch-target", "private": true, "retryImport": true, "source": mm_src });
        assert_ok(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &mm_retry)
                .await,
        );

        let mm_st = ok_json(
            &h.alice_get(
                &mm_did,
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={mm_did}")),
            )
            .await,
        );
        assert!(
            mm_st["status"] == "failed"
                && mm_st["reason"].as_str().unwrap().contains("does not match")
        );

        // 2. WASM profile with compute offload still discovers SHA-256 and uses
        //    worker PackLimits (not tiny control-plane max_objects=1).
        let (hw, offload, _, worker_http) = Harness::with_local_offload(|cfg| {
            cfg.pack_limits = PackLimits {
                max_objects: 1,
                ..PackLimits::wasm_fast_path()
            };
            cfg.read_budgets = ReadBudgets::wasm_fast_path();
        });
        install_mock_git_v2_remote(
            &worker_http,
            "sha256.wasm.example",
            ObjectFormat::Sha256,
            c2_256,
            pack_256.clone(),
            None,
        );
        install_mock_git_v2_remote(
            &hw.http,
            "sha256.wasm.example",
            ObjectFormat::Sha256,
            c2_256,
            pack_256,
            None,
        );

        let w_body = json!({ "name": "wasm-sha256-import", "source": ext_src("https://sha256.wasm.example/org/repo.git") });
        let w_str = ok_json(
            &hw.alice_post(hw.knot(), "org.tangled.repo.createRepo", &w_body)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();

        assert_eq!(
            hw.registry
                .get_repo(&RepoDid::new(&w_str).unwrap())
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        assert_eq!(offload.remote_sync_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            ok_json(
                &hw.get(
                    "/xrpc/org.tangled.repo.getImportStatus",
                    Some(&format!("repo={w_str}"))
                )
                .await
            )["status"],
            "present"
        );
        assert_eq!(get_readme(&hw, &w_str).await, b"# prusik\nhello tangled\n");
    });
}

#[test]
fn local_fork_offloads_when_exceeding_budget_stays_inline_when_small_and_cleans_up_on_quota() {
    block_on(async {
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);

        for (threshold, expected_calls) in [(8 * 1024 * 1024, 0usize), (1, 1usize)] {
            let (h, offload, ..) =
                Harness::with_local_offload(|cfg| cfg.compute_offload_threshold_bytes = threshold);
            let src = h.create_repo("src", false).await;
            assert_ok(&h.push_main(&src, c2, &pack).await);

            let fork_body = json!({ "name": "fork", "source": tangled_src(&src) });
            let fork_did = ok_json(
                &h.bob_post(h.knot(), "org.tangled.repo.createRepo", &fork_body)
                    .await,
            )["did"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(
                offload.local_fork_calls.load(Ordering::SeqCst),
                expected_calls
            );
            assert!(h.list_keys("staging/snapshots/").await.is_empty());
            assert_eq!(
                get_readme(&h, &fork_did).await,
                b"# prusik\nhello tangled\n"
            );
        }

        // Quota-rejected offloaded local fork cleans up uncommitted remote pack
        // & snapshot.
        let (hq, ..) = Harness::with_local_offload(|cfg| {
            cfg.compute_offload_threshold_bytes = 1;
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(10),
                max_owner_bytes: None,
            };
        });
        let src_q = hq.create_repo("src-quota", false).await;
        hq.seed_pack(
            &RepoDid::new(&src_q).unwrap(),
            "seed-q",
            "refs/heads/main",
            c2,
            pack,
            true,
        )
        .await;
        let fork_q = json!({ "name": "fork-over-quota", "source": tangled_src(&src_q) });

        assert_status(
            &hq.bob_post(hq.knot(), "org.tangled.repo.createRepo", &fork_q)
                .await,
            StatusCode::INSUFFICIENT_STORAGE,
        );
        assert!(
            hq.list_keys("packs/").await.is_empty()
                && hq.list_keys("staging/snapshots/").await.is_empty()
        );
    });
}

#[test]
fn initial_import_and_fork_install_l1_pack_so_tiny_followup_push_does_not_trigger_compaction() {
    block_on(async {
        let policy = CompactionPolicy {
            min_l0_packs: 2,
            max_l0_bytes: 32 * 1024,
            retire_grace_secs: 900,
        };
        let h = Harness::with_config(move |cfg| cfg.compaction_policy = policy);

        let big_blob = pseudo_random_bytes(
            0x9e37_79b9_7f4a_7c15,
            (DEFAULT_INLINE_PACK_THRESHOLD_BYTES as usize) + 8 * 1024,
        );
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &big_blob);
        let (c1, big_pack) = make_single_file_commit("payload.bin", &big_blob, "initial import");
        assert!(big_pack.len() as u64 > DEFAULT_INLINE_PACK_THRESHOLD_BYTES);

        install_mock_git_v2_remote(
            &h.http,
            "l1.remote.example",
            ObjectFormat::Sha1,
            c1,
            big_pack,
            None,
        );

        let imp_body = json!({ "name": "l1-imported", "source": ext_src("https://l1.remote.example/org/repo.git") });
        let imp_str = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &imp_body)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let imp_did = RepoDid::new(&imp_str).unwrap();

        let fork_body = json!({ "name": "l1-forked", "source": tangled_src(&imp_str) });
        let fork_did = RepoDid::new(
            ok_json(
                &h.bob_post(h.knot(), "org.tangled.repo.createRepo", &fork_body)
                    .await,
            )["did"]
                .as_str()
                .unwrap(),
        )
        .unwrap();

        for did in [&imp_did, &fork_did] {
            let packs = h.meta.list_packs(did).await.unwrap();
            assert_eq!(packs.len(), 1);
            assert!(packs[0].level == 1 && packs[0].inline_bytes.is_none() && packs[0].clean);
        }

        // Tiny follow-up push creates a small L0 pack alongside L1;
        // should_compact stays false.
        let tiny = b"tiny edit\n";
        let tiny_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, tiny);
        let tree2 = make_tree(&[
            ("100644", "README.md", tiny_oid),
            ("100644", "payload.bin", blob_oid),
        ]);
        let tree2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree2);
        let c2_raw = make_commit(tree2_oid, &[c1], 1_780_000_060, "tiny followup\n");
        let c2 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c2_raw);
        let objs = [
            (ObjectKind::Blob, tiny.as_slice()),
            (ObjectKind::Tree, tree2.as_slice()),
            (ObjectKind::Commit, c2_raw.as_slice()),
        ];
        let (tiny_pack, _) = write_pack_from_objects(ObjectFormat::Sha1, &objs);
        assert!((tiny_pack.len() as u64) < policy.max_l0_bytes);

        assert_ok(
            &h.push_pack(&imp_str, c1, c2, "refs/heads/main", &tiny_pack)
                .await,
        );

        let after = h.meta.list_pack_headers(&imp_did).await.unwrap();
        assert_eq!(after.len(), 2);
        assert!(!should_compact(&after, &policy));
        assert_eq!(h.meta.compaction_scheduled_count(&imp_did), 0);
    });
}
