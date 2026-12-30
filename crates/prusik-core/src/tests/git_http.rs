use std::io::Write as _;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures::executor::block_on;
use http::{Method, StatusCode, header};
use prusik_atrepo::decode_car;
use prusik_git::{write_flush, write_pack_from_objects, write_str};
use prusik_ports::{
    BoxFuture, ByteStream, CommitGraphQuery, CommitRow, CompactionRequest, CompactionSummary,
    CompactionSwapTx, ComputeOffload, GitMetaReader, HeavyIngestRequest, HeavyReadKind,
    HeavyReadRequest, ObjectStore, OffloadedReceivePackResult, PackLocation, PackMeta, PackState,
    PortError, PreparedPackSummary, PushCommitTx, PutOptions, ReceivePackCaps, RegistryStore,
    RejectedRefCommand, RepoGitSnapshot, RepoMetaStore, SeededEntropy,
};
use prusik_types::{
    ObjectFormat, ObjectKind, Oid, RefName, RefTransition, RepoDid, StorageQuota, UnixSeconds,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::harness::*;
use crate::{CoreBody, CoreRequest, KnotPorts, KnotService, RuntimeProfile, compute};

#[test]
fn identity_health_cors_and_single_use_jti_replay() {
    block_on(async {
        let h = Harness::new();

        // OPTIONS /xrpc/* -> 204 preflight
        let preflight = h
            .service
            .handle_http(CoreRequest::new(
                Method::OPTIONS,
                "/xrpc/org.tangled.git.getTree",
            ))
            .await;
        assert_eq!(preflight.status, StatusCode::NO_CONTENT);
        assert_eq!(
            preflight.header_str(&header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some("*")
        );
        assert_eq!(
            preflight.header_str(&header::ACCESS_CONTROL_MAX_AGE),
            Some("86400")
        );

        // /.well-known/did.json
        let did_resp = h
            .service
            .handle_http(CoreRequest::get("/.well-known/did.json"))
            .await;
        assert_eq!(did_resp.status, StatusCode::OK);
        let doc: Value = serde_json::from_slice(body_bytes(&did_resp)).unwrap();
        assert_eq!(doc["id"], "did:web:knot.example.com");

        // _health, describeKnot, describeServer, resolveHandle
        let health = h
            .service
            .handle_http(CoreRequest::get("/xrpc/_health"))
            .await;
        assert_eq!(health.status, StatusCode::OK);

        let desc = h
            .service
            .handle_http(CoreRequest::get("/xrpc/org.tangled.knot.describeKnot"))
            .await;
        assert_eq!(desc.status, StatusCode::OK);
        let desc_json: Value = serde_json::from_slice(body_bytes(&desc)).unwrap();
        assert_eq!(desc_json["contact"]["email"], "ops@example.com");
        assert!(
            desc_json["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "tangled1.0")
        );

        let ok_handle = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.identity.resolveHandle")
                    .with_query("handle=knot.example.com"),
            )
            .await;
        assert_eq!(ok_handle.status, StatusCode::OK);

        let bad_handle = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.identity.resolveHandle")
                    .with_query("handle=other.example"),
            )
            .await;
        assert_eq!(bad_handle.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&bad_handle)).unwrap()["error"],
            "HandleNotFound"
        );

        // SingleUse JTI replay rejected on createRepo
        let token = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "replay-jti-1",
        );
        let body = serde_json::to_vec(&json!({ "name": "alpha" })).unwrap();
        let req1 = CoreRequest::post("/xrpc/org.tangled.repo.createRepo", body.clone())
            .with_header(header::AUTHORIZATION, &format!("Bearer {token}"));
        assert_eq!(h.service.handle_http(req1).await.status, StatusCode::OK);

        let req2 = CoreRequest::post(
            "/xrpc/org.tangled.repo.createRepo",
            serde_json::to_vec(&json!({ "name": "beta" })).unwrap(),
        )
        .with_header(header::AUTHORIZATION, &format!("Bearer {token}"));
        assert_eq!(
            h.service.handle_http(req2).await.status,
            StatusCode::UNAUTHORIZED
        );
    });
}

#[test]
fn end_to_end_git_push_fetch_reads_social_submit_patch_and_delete() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("prusik", false, "create-1").await;

        // Public repo onboarding emitted #identity, #account, #commit, #sync
        let types = h.firehose.event_types();
        assert!(types.contains(&"#identity".to_owned()));
        assert!(types.contains(&"#account".to_owned()));
        assert!(types.contains(&"#commit".to_owned()));
        assert!(types.contains(&"#sync".to_owned()));

        // Homepage returns minimal plain-text banner
        let home = h.service.handle_http(CoreRequest::get("/")).await;
        assert_eq!(home.status, StatusCode::OK);
        assert_eq!(
            home.header_str(&header::CONTENT_TYPE),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            std::str::from_utf8(body_bytes(&home)).unwrap(),
            concat!(
                "     │\n",
                "   ╭─┼─╮   prusik v0.1.0\n",
                "   │═╪═│   Tangled 1.0 Knot\n",
                "   │═╪═│\n",
                "   ╰─┼─╯   did:web:knot.example.com\n",
                "     │     https://tangled.org/so1ve.dev/prusik\n",
            )
        );

        // Missing auth on git-receive-pack info/refs -> 401 + WWW-Authenticate
        let unauth_recv = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/refs"))
                    .with_query("service=git-receive-pack"),
            )
            .await;
        assert_eq!(unauth_recv.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth_recv.header_str(&header::WWW_AUTHENTICATE),
            Some("Basic realm=\"knot\"")
        );

        // Repo DID audience is FORBIDDEN on /{owner}/{name} route per #4 §2
        let repo_aud_jwt = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "git-reusable-1",
        );
        let named_with_repo_aud = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{}/prusik.git/info/refs", h.alice))
                    .with_query("service=git-receive-pack")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {repo_aud_jwt}")),
            )
            .await;
        assert_eq!(named_with_repo_aud.status, StatusCode::UNAUTHORIZED);

        // Same reusable JWT works via Basic auth on /{did}/info/refs AND on
        // /{did}/git-receive-pack!
        let basic_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("git:{repo_aud_jwt}"))
        );
        let did_advert = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/refs"))
                    .with_query("service=git-receive-pack")
                    .with_header(header::AUTHORIZATION, &basic_auth),
            )
            .await;
        assert_eq!(did_advert.status, StatusCode::OK);

        // Push 2 commits to refs/heads/main AND attempt forbidden
        // refs/tngl/evil
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c2} refs/heads/main\0report-status side-band-64k\n"),
        )
        .unwrap();
        write_str(&mut push_body, &format!("{null_oid} {c2} refs/tngl/evil\n")).unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);

        let push_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &basic_auth),
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);
        let report_str = String::from_utf8_lossy(body_bytes(&push_resp));
        assert!(report_str.contains("unpack ok"), "report: {report_str}");
        assert!(
            report_str.contains("ok refs/heads/main"),
            "report: {report_str}"
        );
        assert!(
            report_str.contains("ng refs/tngl/evil"),
            "report: {report_str}"
        );
        assert!(
            h.firehose
                .event_types()
                .contains(&"org.tangled.git.pushEvent".to_owned())
        );

        // Git upload-pack v2 ls-refs + fetch
        let mut ls_body = Vec::new();
        write_str(&mut ls_body, "command=ls-refs\n").unwrap();
        prusik_git::write_delim(&mut ls_body);
        write_str(&mut ls_body, "symrefs\n").unwrap();
        write_flush(&mut ls_body);
        let ls_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                ls_body,
            ))
            .await;
        assert_eq!(ls_resp.status, StatusCode::OK);
        assert!(
            String::from_utf8_lossy(body_bytes(&ls_resp))
                .contains(&format!("{c2} refs/heads/main"))
        );

        // Git Reads XRPC: getTree, getBlob (+ 304 ETag), getDiff, getBlame,
        // getArchive (+ Range), listLanguages
        let tree_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={repo_did}&ref=main")),
            )
            .await;
        assert_eq!(tree_resp.status, StatusCode::OK);
        let tree_json: Value = serde_json::from_slice(body_bytes(&tree_resp)).unwrap();
        assert_eq!(tree_json["entries"].as_array().unwrap().len(), 2);

        let blob_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={repo_did}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(blob_resp.status, StatusCode::OK);
        assert_eq!(body_bytes(&blob_resp), b"# prusik\nhello tangled\n");
        let etag = blob_resp.header_str(&header::ETAG).unwrap().to_owned();
        let not_mod = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={repo_did}&ref=main&path=README.md"))
                    .with_header(header::IF_NONE_MATCH, &etag),
            )
            .await;
        assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED);

        let diff_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getDiff")
                    .with_query(format!("repo={repo_did}&base={c1}&head={c2}")),
            )
            .await;
        assert_eq!(diff_resp.status, StatusCode::OK);
        let diff_json: Value = serde_json::from_slice(body_bytes(&diff_resp)).unwrap();
        assert_eq!(diff_json["stats"]["filesChanged"], 2);

        let arch_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getArchive")
                    .with_query(format!("repo={repo_did}&ref=main&prefix=prusik-main"))
                    .with_header(header::RANGE, "bytes=0-3"),
            )
            .await;
        assert_eq!(arch_resp.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body_bytes(&arch_resp).len(), 4);

        let lang_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.listLanguages")
                    .with_query(format!("repo={repo_did}&ref=main")),
            )
            .await;
        assert_eq!(lang_resp.status, StatusCode::OK);
        let lang_json: Value = serde_json::from_slice(body_bytes(&lang_resp)).unwrap();
        assert_eq!(lang_json["languages"][0]["name"], "Rust");

        // Social: uploadBlob + createRecord (ticket) + submitPatch (pins
        // refs/tngl/keep/*)
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRtest".to_vec();
        let upload_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.uploadBlob",
            "up-1",
        );
        let up_resp = h
            .service
            .handle_http(
                CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", png.clone())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {upload_tok}")),
            )
            .await;
        assert_eq!(up_resp.status, StatusCode::OK);
        let blob_cid =
            serde_json::from_slice::<Value>(body_bytes(&up_resp)).unwrap()["blob"]["ref"]["$link"]
                .as_str()
                .unwrap()
                .to_owned();

        let get_blob_sync = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={repo_did}&cid={blob_cid}")),
            )
            .await;
        assert_eq!(get_blob_sync.status, StatusCode::OK);
        assert_eq!(
            get_blob_sync.header_str(&header::CONTENT_TYPE),
            Some("image/png")
        );
        assert!(matches!(
            &get_blob_sync.body,
            CoreBody::ObjectRange {
                offset: None,
                length: None,
                ..
            }
        ));
        assert_eq!(
            h.resolve_body(&get_blob_sync.body).await.as_ref(),
            png.as_slice()
        );

        // Create ticket as bob (ContributionPolicy::Anyone)
        let ticket_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.createRecord",
            "ticket-1",
        );
        let ticket_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Add lib.rs",
                            "state": "open",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ticket_tok}")),
            )
            .await;
        assert_eq!(
            ticket_resp.status,
            StatusCode::OK,
            "body: {:?}",
            ticket_resp.body
        );
        let ticket_uri = serde_json::from_slice::<Value>(body_bytes(&ticket_resp)).unwrap()["uri"]
            .as_str()
            .unwrap()
            .to_owned();
        let ticket_rkey = ticket_uri.rsplit('/').next().unwrap().to_owned();

        // submitPatch pinning BOTH base (c1) & head (c2) under refs/tngl/keep/*
        let patch_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "org.tangled.review.submitPatch",
            "patch-1",
        );
        let patch_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.review.submitPatch",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "patch": {
                            "ticket": ticket_rkey,
                            "base": { "oid": c1.to_hex() },
                            "head": { "oid": c2.to_hex() },
                            "sourceRepo": repo_did,
                            "sourceBranch": "main",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {patch_tok}")),
            )
            .await;
        assert_eq!(
            patch_resp.status,
            StatusCode::OK,
            "body: {:?}",
            patch_resp.body
        );

        // Verify keep-refs were pinned in RepoMetaStore AND stay hidden from
        // listRefs!
        let did_typed = RepoDid::new(&repo_did).unwrap();
        let snap = h.meta.list_refs(&did_typed).await.unwrap();
        let keep_count = snap.refs.keys().filter(|r| r.is_keep()).count();
        assert_eq!(
            keep_count, 2,
            "both base and head must be pinned as keep refs"
        );

        let public_refs = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.listRefs")
                    .with_query(format!("repo={repo_did}")),
            )
            .await;
        let refs_json: Value = serde_json::from_slice(body_bytes(&public_refs)).unwrap();
        assert!(
            refs_json["refs"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| !r["ref"].as_str().unwrap().starts_with("refs/tngl/"))
        );

        // Verify CAR sync export decodes cleanly
        let car_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(car_resp.status, StatusCode::OK);
        assert!(!decode_car(body_bytes(&car_resp)).unwrap().blocks.is_empty());

        // Delete repo (owner) -> tombstone + #account deleted + idempotent 2nd
        // delete
        let del_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.deleteRepo",
            "del-1",
        );
        let del1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.deleteRepo",
                    serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_tok1}")),
            )
            .await;
        assert_eq!(del1.status, StatusCode::OK);

        let status = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepoStatus")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(status.status, StatusCode::OK);
        let status_json: Value = serde_json::from_slice(body_bytes(&status)).unwrap();
        assert_eq!(status_json["active"], false);
        assert_eq!(status_json["status"], "deleted");

        // Idempotent second deleteRepo with knot-scoped audience returns 200 {}
        // after the per-repo metadata store has been removed.
        let del_tok2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.deleteRepo",
            "del-2",
        );
        let del2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.deleteRepo",
                    serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_tok2}")),
            )
            .await;
        assert_eq!(del2.status, StatusCode::OK);
    });
}

#[test]
fn git_lfs_batch_upload_and_range_download_flow() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("lfs-repo", false, "lfs-create").await;

        let payload = b"0123456789abcdef-lfs-payload".to_vec();
        let oid = prusik_types::lowercase_hex(&Sha256::digest(&payload));

        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "lfs-reusable",
        );

        // Batch upload -> fallback knot href MUST omit `authenticated`
        let batch_up = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "transfers": ["basic"],
                        "objects": [{ "oid": oid, "size": payload.len() }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await;
        assert_eq!(batch_up.status, StatusCode::OK);
        assert_eq!(
            batch_up.header_str(&header::CONTENT_TYPE),
            Some(prusik_lfs::BATCH_MEDIA_TYPE)
        );
        let batch_json: Value = serde_json::from_slice(body_bytes(&batch_up)).unwrap();
        assert!(batch_json["objects"][0].get("authenticated").is_none());

        // PUT object with Content-Length
        let put_resp = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{repo_did}/info/lfs/objects/{oid}"),
                    payload.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok}"))
                .with_header(header::CONTENT_LENGTH, &payload.len().to_string()),
            )
            .await;
        assert_eq!(put_resp.status, StatusCode::OK);

        // GET object with Range -> 206 Partial Content (CoreBody::ObjectRange)
        let get_range = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/lfs/objects/{oid}"))
                    .with_header(header::RANGE, "bytes=0-9"),
            )
            .await;
        assert_eq!(get_range.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(get_range.header_str(&header::CONTENT_LENGTH), Some("10"));
        assert_eq!(
            get_range.header_str(&header::CONTENT_RANGE),
            Some(&format!("bytes 0-9/{}", payload.len()) as &str)
        );
        assert_eq!(
            get_range.body,
            CoreBody::ObjectRange {
                key: format!("lfs/{repo_did}/{oid}"),
                offset: Some(0),
                length: Some(10),
            }
        );
        assert_eq!(
            h.resolve_body(&get_range.body).await.as_ref(),
            b"0123456789"
        );

        // Full GET -> 200 OK with unbounded ObjectRange; HEAD -> 200 OK with
        // empty body
        let get_full = h
            .service
            .handle_http(CoreRequest::get(format!(
                "/{repo_did}/info/lfs/objects/{oid}"
            )))
            .await;
        assert_eq!(get_full.status, StatusCode::OK);
        assert_eq!(
            get_full.body,
            CoreBody::ObjectRange {
                key: format!("lfs/{repo_did}/{oid}"),
                offset: None,
                length: None,
            }
        );
        assert_eq!(
            h.resolve_body(&get_full.body).await.as_ref(),
            payload.as_slice()
        );
        let etag = get_full.header_str(&header::ETAG).unwrap().to_owned();

        let head_resp = h
            .service
            .handle_http(CoreRequest::new(
                Method::HEAD,
                format!("/{repo_did}/info/lfs/objects/{oid}"),
            ))
            .await;
        assert_eq!(head_resp.status, StatusCode::OK);
        assert!(head_resp.body.is_empty());
        assert_eq!(
            head_resp.header_str(&header::CONTENT_LENGTH),
            Some(payload.len().to_string().as_str())
        );

        let not_mod = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/lfs/objects/{oid}"))
                    .with_header(header::IF_NONE_MATCH, &etag),
            )
            .await;
        assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED);
        assert!(not_mod.body.is_empty());

        let unsat = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/lfs/objects/{oid}"))
                    .with_header(header::RANGE, "bytes=99999-100000"),
            )
            .await;
        assert_eq!(unsat.status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert!(unsat.body.is_empty());
    });
}

#[test]
fn set_default_branch_delete_branch_and_git_auth_probes() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("branch-ops", false, "br-create").await;

        // Push two branches: main and dev
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c1} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_str(&mut push_body, &format!("{null_oid} {c2} refs/heads/dev\n")).unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);

        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "br-push",
        );
        let push_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);

        // Cannot delete current default branch `main` -> 400 InvalidRequest
        let del_main_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.deleteBranch",
            "del-main-1",
        );
        let del_main = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.deleteBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "main" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_main_tok}")),
            )
            .await;
        assert_eq!(del_main.status, StatusCode::BAD_REQUEST);

        // Non-owner cannot setDefaultBranch -> 403 Forbidden
        let bob_def_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "org.tangled.git.setDefaultBranch",
            "bob-def",
        );
        let bob_def = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.setDefaultBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "dev" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_def_tok}")),
            )
            .await;
        assert_eq!(bob_def.status, StatusCode::FORBIDDEN);

        // Missing branch in setDefaultBranch when branches exist -> 404
        // NotFound
        let miss_def_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.setDefaultBranch",
            "miss-def",
        );
        let miss_def = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.setDefaultBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "nope" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {miss_def_tok}")),
            )
            .await;
        assert_eq!(miss_def.status, StatusCode::NOT_FOUND);

        // Owner sets default branch to `dev` (aud = repo only)
        let set_dev_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.setDefaultBranch",
            "set-dev",
        );
        let set_dev = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.setDefaultBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "dev" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {set_dev_tok}")),
            )
            .await;
        assert_eq!(set_dev.status, StatusCode::OK);
        let set_dev_json: Value = serde_json::from_slice(body_bytes(&set_dev)).unwrap();
        assert_eq!(
            set_dev_json["uri"],
            format!("at://{repo_did}/org.tangled.git.refs/self")
        );

        // Now `main` can be deleted -> 200 {}
        let del_main2_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.deleteBranch",
            "del-main-2",
        );
        let del_main2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.deleteBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "main" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_main2_tok}")),
            )
            .await;
        assert_eq!(del_main2.status, StatusCode::OK);

        // Deleting already-absent branch -> 404 NotFound
        let del_main3_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.deleteBranch",
            "del-main-3",
        );
        let del_main3 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.deleteBranch",
                    serde_json::to_vec(&json!({ "repo": repo_did, "branch": "main" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_main3_tok}")),
            )
            .await;
        assert_eq!(del_main3.status, StatusCode::NOT_FOUND);

        // Auth probes: POST /xrpc/org.tangled.git.{receivePack,uploadPack}
        // (`SingleUse` JWT)
        let probe_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "probe-1",
        );
        let probe_req = CoreRequest::post(
            "/xrpc/org.tangled.git.receivePack",
            serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
        )
        .with_header(header::AUTHORIZATION, &format!("Bearer {probe_tok}"));
        assert_eq!(
            h.service.handle_http(probe_req.clone()).await.status,
            StatusCode::OK
        );
        assert_eq!(
            h.service.handle_http(probe_req).await.status,
            StatusCode::UNAUTHORIZED,
            "SingleUse JTI replay on auth probe must be rejected"
        );

        let bob_probe_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "org.tangled.git.receivePack",
            "probe-bob",
        );
        let bob_probe = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.receivePack",
                    serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_probe_tok}")),
            )
            .await;
        assert_eq!(bob_probe.status, StatusCode::FORBIDDEN);

        let up_probe_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "org.tangled.git.uploadPack",
            "probe-up-bob",
        );
        let up_probe = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.git.uploadPack",
                    serde_json::to_vec(&json!({ "repo": repo_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {up_probe_tok}")),
            )
            .await;
        assert_eq!(up_probe.status, StatusCode::OK);
    });
}

#[test]
fn git_upload_pack_v2_fetch_object_info_gzip_and_upload_archive() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("fetch-ops", false, "fetch-create").await;
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();

        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c2} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "fetch-push",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // v2 fetch with gzip-encoded request body
        let mut fetch_req = Vec::new();
        write_str(&mut fetch_req, "command=fetch\n").unwrap();
        write_str(&mut fetch_req, "agent=test/1\n").unwrap();
        fetch_req.extend_from_slice(b"0001");
        write_str(&mut fetch_req, &format!("want {c2}\n")).unwrap();
        write_str(&mut fetch_req, "done\n").unwrap();
        write_flush(&mut fetch_req);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&fetch_req).unwrap();
        let gz_body = gz.finish().unwrap();

        let fetch_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-upload-pack"), gz_body)
                    .with_header(header::CONTENT_ENCODING, "gzip")
                    .with_header(http::HeaderName::from_static("git-protocol"), "version=2"),
            )
            .await;
        assert_eq!(fetch_resp.status, StatusCode::OK);
        assert!(
            body_bytes(&fetch_resp).windows(4).any(|w| w == b"PACK"),
            "v2 fetch response must stream a PACK payload"
        );

        // v2 object-info
        let mut info_req = Vec::new();
        write_str(&mut info_req, "command=object-info\n").unwrap();
        info_req.extend_from_slice(b"0001");
        write_str(&mut info_req, "size\n").unwrap();
        write_str(&mut info_req, &format!("oid {c2}\n")).unwrap();
        write_flush(&mut info_req);
        let info_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                info_req,
            ))
            .await;
        assert_eq!(info_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(body_bytes(&info_resp)).contains(&c2.to_hex()));

        // git-upload-archive
        let mut arch_req = Vec::new();
        write_str(&mut arch_req, "argument --format=tar.gz\n").unwrap();
        write_str(&mut arch_req, "argument --prefix=snap/\n").unwrap();
        write_str(&mut arch_req, "argument main\n").unwrap();
        write_flush(&mut arch_req);
        let arch_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-archive"),
                arch_req,
            ))
            .await;
        assert_eq!(arch_resp.status, StatusCode::OK);
        assert_eq!(
            arch_resp.header_str(&header::CONTENT_TYPE),
            Some("application/x-git-upload-archive-result")
        );
        assert!(body_bytes(&arch_resp).starts_with(b"0008ACK\n0000"));
    });
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn native_futures_and_service_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send_fut<F: std::future::Future + Send>(_: F) {}

    assert_send_sync::<KnotService>();
    let h = Harness::new();
    let did = RepoDid::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert_send_fut(h.service.handle_http(CoreRequest::get("/xrpc/_health")));
    assert_send_fut(h.service.flush_outbox(&did));
    assert_send_fut(h.service.subscribe_replay_frames(Some(0), 10));
}

#[test]
fn git_and_lfs_hide_private_vs_missing_repo_existence_oracle() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-priv", true, "oracle-create").await;
        let missing_did = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz";
        let oid = prusik_types::lowercase_hex(&Sha256::digest(b"oracle-obj"));

        // 1. Anonymous requests to missing vs private repo BOTH return 401 +
        //    Basic realm="knot"
        for did in [priv_did.as_str(), missing_did] {
            let git_info = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{did}/info/refs"))
                        .with_query("service=git-upload-pack"),
                )
                .await;
            assert_eq!(git_info.status, StatusCode::UNAUTHORIZED);
            assert_eq!(
                git_info.header_str(&header::WWW_AUTHENTICATE),
                Some("Basic realm=\"knot\"")
            );

            let lfs_batch = h
                .service
                .handle_http(CoreRequest::post(
                    format!("/{did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "download",
                        "transfers": ["basic"],
                        "objects": [{ "oid": oid, "size": 10 }],
                    }))
                    .unwrap(),
                ))
                .await;
            assert_eq!(lfs_batch.status, StatusCode::UNAUTHORIZED);
            assert_eq!(
                lfs_batch.header_str(&header::WWW_AUTHENTICATE),
                Some("Basic realm=\"knot\"")
            );

            let lfs_get = h
                .service
                .handle_http(CoreRequest::get(format!("/{did}/info/lfs/objects/{oid}")))
                .await;
            assert_eq!(lfs_get.status, StatusCode::UNAUTHORIZED);
            assert_eq!(
                lfs_get.header_str(&header::WWW_AUTHENTICATE),
                Some("Basic realm=\"knot\"")
            );
        }

        // 2. Authenticated stranger (Bob) gets 404 on BOTH missing and private
        //    repo read/write!
        for did in [priv_did.as_str(), missing_did] {
            let up_tok = h.jwt(
                &h.bob_signer,
                &h.bob,
                did,
                "org.tangled.git.uploadPack",
                &format!("oracle-up-{did}"),
            );
            let git_info = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{did}/info/refs"))
                        .with_query("service=git-upload-pack")
                        .with_header(header::AUTHORIZATION, &format!("Bearer {up_tok}")),
                )
                .await;
            assert_eq!(git_info.status, StatusCode::NOT_FOUND);

            let lfs_batch = h
                .service
                .handle_http(
                    CoreRequest::post(
                        format!("/{did}/info/lfs/objects/batch"),
                        serde_json::to_vec(&json!({
                            "operation": "download",
                            "transfers": ["basic"],
                            "objects": [{ "oid": oid, "size": 10 }],
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {up_tok}")),
                )
                .await;
            assert_eq!(lfs_batch.status, StatusCode::NOT_FOUND);

            let recv_tok = h.jwt(
                &h.bob_signer,
                &h.bob,
                did,
                "org.tangled.git.receivePack",
                &format!("oracle-recv-{did}"),
            );
            let git_recv_info = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{did}/info/refs"))
                        .with_query("service=git-receive-pack")
                        .with_header(header::AUTHORIZATION, &format!("Bearer {recv_tok}")),
                )
                .await;
            assert_eq!(git_recv_info.status, StatusCode::NOT_FOUND);

            let lfs_up = h
                .service
                .handle_http(
                    CoreRequest::post(
                        format!("/{did}/info/lfs/objects/batch"),
                        serde_json::to_vec(&json!({
                            "operation": "upload",
                            "transfers": ["basic"],
                            "objects": [{ "oid": oid, "size": 10 }],
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {recv_tok}")),
                )
                .await;
            assert_eq!(lfs_up.status, StatusCode::NOT_FOUND);
        }
    });
}

#[test]
fn git_upload_pack_v1_no_done_waits_for_common_haves_before_sending_pack() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("v1-neg", false, "v1-create").await;
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();

        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c2} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "v1-push",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Round 1: !done + multi_ack_detailed + no-done + NO common haves ->
        // MUST be acks-only (NAK), NO PACK!
        let mut round1 = Vec::new();
        write_str(
            &mut round1,
            &format!("want {c2} multi_ack_detailed no-done side-band-64k\n"),
        )
        .unwrap();
        write_flush(&mut round1);
        let r1_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                round1,
            ))
            .await;
        assert_eq!(r1_resp.status, StatusCode::OK);
        assert_eq!(body_bytes(&r1_resp), b"0008NAK\n");
        assert!(!body_bytes(&r1_resp).windows(4).any(|w| w == b"PACK"));

        // Round 2: !done + multi_ack_detailed + no-done + common `have c1` ->
        // short-circuits with PACK!
        let mut round2 = Vec::new();
        write_str(
            &mut round2,
            &format!("want {c2} multi_ack_detailed no-done side-band-64k\n"),
        )
        .unwrap();
        write_flush(&mut round2);
        write_str(&mut round2, &format!("have {c1}\n")).unwrap();
        write_flush(&mut round2);
        let r2_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                round2,
            ))
            .await;
        assert_eq!(r2_resp.status, StatusCode::OK);
        assert!(
            body_bytes(&r2_resp).windows(4).any(|w| w == b"PACK"),
            "v1 multi_ack_detailed + no-done with common haves must short-circuit to PACK"
        );
    });
}

struct MockOffload {
    ingest_calls: AtomicI64,
    compact_calls: AtomicI64,
    saw_ingest_snapshot_key: Mutex<Option<String>>,
    saw_ingest_inline_snapshot: Mutex<bool>,
    saw_ingest_staging_key: Mutex<bool>,
    saw_compact_snapshot_key: Mutex<Option<String>>,
    saw_compact_inline_snapshot: Mutex<bool>,
    expected_oid: Oid,
}

impl ComputeOffload for MockOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        self.ingest_calls.fetch_add(1, Ordering::SeqCst);
        *self.saw_ingest_snapshot_key.lock().unwrap() = req.snapshot_key.clone();
        *self.saw_ingest_inline_snapshot.lock().unwrap() = req.git_snapshot.is_some();
        *self.saw_ingest_staging_key.lock().unwrap() = req.staging_key.is_some();
        let byte_size = req
            .pack_bytes
            .as_ref()
            .map(|b| b.len() as u64)
            .unwrap_or(128);
        let oid = self.expected_oid;
        let repo_did = req.repo_did;
        Box::pin(async move {
            Ok(PreparedPackSummary {
                pack_id: "offload-pack-1".into(),
                byte_size,
                object_count: 1,
                pack_key: Some(format!("packs/{repo_did}/offload-pack-1.pack")),
                objects: vec![PackLocation {
                    oid,
                    kind: ObjectKind::Commit,
                    pack_id: "offload-pack-1".into(),
                    pack_offset: 12,
                    compressed_len: 10,
                    uncompressed_len: 20,
                    delta_base: None,
                }],
                commits: Vec::new(),
            })
        })
    }

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        self.compact_calls.fetch_add(1, Ordering::SeqCst);
        *self.saw_compact_snapshot_key.lock().unwrap() = req.snapshot_key.clone();
        *self.saw_compact_inline_snapshot.lock().unwrap() = req.git_snapshot.is_some();
        let oid = self.expected_oid;
        Box::pin(async move {
            Ok(CompactionSummary {
                new_pack_id: Some("offload-l1".into()),
                packs_merged: 1,
                packs_retired: 1,
                objects_kept: 1,
                objects_pruned: 0,
                bytes_written: 1024,
                bytes_reclaimed: 0,
                swap_tx: Some(CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "offload-l1".into(),
                        level: 1,
                        byte_size: 1024,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 1_780_000_000,
                    },
                    new_objects: vec![PackLocation {
                        oid,
                        kind: ObjectKind::Commit,
                        pack_id: "offload-l1".into(),
                        pack_offset: 12,
                        compressed_len: 10,
                        uncompressed_len: 20,
                        delta_base: None,
                    }],
                    retire_pack_ids: vec!["offload-pack-1".into()],
                    retiring_at: UnixSeconds::new(1_780_000_900),
                }),
            })
        })
    }

    fn run_heavy_read<'a>(
        &'a self,
        _req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("unused".into())) })
    }
}

struct ExpandingOffload {
    oid: Oid,
    reported_bytes: u64,
    objects: Arc<MemObjects>,
}

impl ComputeOffload for ExpandingOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        let oid = self.oid;
        let byte_size = self.reported_bytes;
        let pack_key = format!("packs/{}/expanded-p1.pack", req.repo_did);
        let objects = Arc::clone(&self.objects);
        Box::pin(async move {
            objects
                .put(
                    &pack_key,
                    Bytes::from_static(b"EXPANDED-PACK"),
                    PutOptions::default(),
                )
                .await?;
            Ok(PreparedPackSummary {
                pack_id: "expanded-p1".into(),
                byte_size,
                object_count: 1,
                pack_key: Some(pack_key),
                objects: vec![PackLocation {
                    oid,
                    kind: ObjectKind::Commit,
                    pack_id: "expanded-p1".into(),
                    pack_offset: 12,
                    compressed_len: 10,
                    uncompressed_len: 20,
                    delta_base: None,
                }],
                commits: Vec::new(),
            })
        })
    }

    fn run_compaction<'a>(
        &'a self,
        _req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("unused".into())) })
    }

    fn run_heavy_read<'a>(
        &'a self,
        _req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async { Err(PortError::Unsupported("unused".into())) })
    }
}

fn make_single_file_commit(filename: &str, content: &[u8], msg: &str) -> (Oid, Bytes) {
    let b_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, content);
    let tree = make_tree(&[("100644", filename, b_oid)]);
    let t_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
    let commit = make_commit(t_oid, &[], 1_780_000_000, &format!("{msg}\n"));
    let c_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
    let (pack, _) = write_pack_from_objects(
        ObjectFormat::Sha1,
        &[
            (ObjectKind::Blob, content),
            (ObjectKind::Tree, &tree),
            (ObjectKind::Commit, &commit),
        ],
    )
    .unwrap();
    (c_oid, pack)
}

fn new_mock_offload(expected_oid: Oid) -> Arc<MockOffload> {
    Arc::new(MockOffload {
        ingest_calls: AtomicI64::new(0),
        compact_calls: AtomicI64::new(0),
        saw_ingest_snapshot_key: Mutex::new(None),
        saw_ingest_inline_snapshot: Mutex::new(true),
        saw_ingest_staging_key: Mutex::new(false),
        saw_compact_snapshot_key: Mutex::new(None),
        saw_compact_inline_snapshot: Mutex::new(true),
        expected_oid,
    })
}

#[test]
fn inline_lsm_compaction_schedules_and_preserves_keep_refs() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.compaction_policy = prusik_git::CompactionPolicy {
                min_l0_packs: 2,
                max_l0_bytes: 32 * 1024 * 1024,
                retire_grace_secs: 900,
            };
        });
        let repo_did_str = h.create_repo("compact-repo", false, "cmp-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let (c2, pack2) = make_single_file_commit("b.txt", b"v2", "c2");
        let (keep_c, pack_keep) =
            make_single_file_commit("keep.txt", b"pinned-by-keep-ref", "keep");

        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "cmp-push",
        );

        // Push 1 (main -> c1), then Push 2 (force-replace main c1 -> c2 so c1
        // becomes an unreachable orphan).
        let body1 = build_receive_pack_body(
            Oid::null_sha1(),
            c1,
            "refs/heads/main",
            "report-status",
            &pack1,
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), body1)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        let body2 = build_receive_pack_body(c1, c2, "refs/heads/main", "report-status", &pack2);
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), body2)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Verify min_l0_packs=2 scheduled compaction automatically after push
        // 2.
        assert!(
            h.meta
                .repos
                .lock()
                .unwrap()
                .get(&repo_did)
                .unwrap()
                .compaction_scheduled
                >= 1
        );

        // Pin `keep_c` ONLY under `refs/tngl/keep/patch-1`.
        let keep_ingested = prusik_git::ingest_pack(
            &pack_keep,
            "keep-l0",
            ObjectFormat::Sha1,
            h.service.config().pack_limits,
            None,
            &[keep_c],
        )
        .await
        .unwrap();
        h.meta
            .commit_push(
                &repo_did,
                PushCommitTx {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/tngl/keep/patch-1").unwrap(),
                        transition: RefTransition::Create { new: keep_c },
                    }],
                    new_default_branch: None,
                    pack: Some(PackMeta {
                        pack_id: "keep-l0".into(),
                        level: 0,
                        byte_size: keep_ingested.pack_bytes.len() as u64,
                        object_count: keep_ingested.object_count,
                        inline_bytes: Some(keep_ingested.pack_bytes),
                        state: PackState::Active,
                        created_at_secs: h.now_secs,
                    }),
                    objects: keep_ingested.objects,
                    commits: keep_ingested.commits,
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();

        let summary = h.service.run_compaction(&repo_did).await.unwrap();
        assert!(summary.new_pack_id.is_some());
        assert_eq!(summary.packs_retired, 3);
        assert!(
            summary.objects_pruned >= 3,
            "orphan c1 tree/blob/commit must be pruned"
        );
        assert_eq!(
            summary.objects_kept, 6,
            "c2 (3 objs) + keep_c (3 objs) must survive"
        );

        let hosted = h.registry.get_repo(&repo_did).await.unwrap().unwrap();
        let reader = h.service.pack_reader(&hosted);
        assert!(reader.read(&keep_c, 1024 * 1024).await.unwrap().is_some());
        let keep_blob_oid =
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"pinned-by-keep-ref");
        let (kind, bytes) = reader
            .read(&keep_blob_oid, 1024 * 1024)
            .await
            .unwrap()
            .expect("keep blob must survive compaction");
        assert_eq!(kind, ObjectKind::Blob);
        assert_eq!(bytes.as_ref(), b"pinned-by-keep-ref");
        assert!(
            reader.read(&c1, 1024 * 1024).await.unwrap().is_none(),
            "unreachable orphan commit must be pruned"
        );

        let main_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={repo_did_str}&ref=main&path=b.txt")),
            )
            .await;
        assert_eq!(main_blob.status, StatusCode::OK);
        assert_eq!(body_bytes(&main_blob), b"v2");
    });
}

#[test]
fn compute_offload_delegates_heavy_ingest_and_compaction_via_staged_snapshots() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let offload = new_mock_offload(c1);
        let offload_clone = Arc::clone(&offload);
        let h_off = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload_clone);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let off_did_str = h_off.create_repo("heavy-repo", false, "off-cr").await;
        let off_did = RepoDid::new(&off_did_str).unwrap();
        let off_tok = h_off.jwt(
            &h_off.alice_signer,
            &h_off.alice,
            &off_did_str,
            "org.tangled.git.receivePack",
            "off-push",
        );

        let off_body = build_receive_pack_body(
            Oid::null_sha1(),
            c1,
            "refs/heads/main",
            "report-status",
            &pack1,
        );
        let off_push = h_off
            .service
            .handle_http(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), off_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
            )
            .await;
        assert_eq!(off_push.status, StatusCode::OK);
        assert_eq!(offload.ingest_calls.load(Ordering::SeqCst), 1);
        assert!(
            !*offload.saw_ingest_inline_snapshot.lock().unwrap(),
            "offloaded ingest_heavy_pack must stage snapshot via R2 instead of inlining git_snapshot"
        );
        assert!(
            offload
                .saw_ingest_snapshot_key
                .lock()
                .unwrap()
                .as_deref()
                .is_some_and(|k| k.starts_with("staging/snapshots/"))
        );
        assert!(*offload.saw_ingest_staging_key.lock().unwrap());
        assert!(
            h_off
                .service
                .objects
                .list("staging/packs/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );
        assert!(
            h_off
                .service
                .objects
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );

        let off_cmp = h_off.service.run_compaction(&off_did).await.unwrap();
        assert_eq!(offload.compact_calls.load(Ordering::SeqCst), 1);
        assert!(
            !*offload.saw_compact_inline_snapshot.lock().unwrap(),
            "offloaded run_compaction must stage snapshot via R2 instead of inlining git_snapshot"
        );
        assert!(
            offload
                .saw_compact_snapshot_key
                .lock()
                .unwrap()
                .as_deref()
                .is_some_and(|k| k.starts_with("staging/snapshots/"))
        );
        assert!(
            h_off
                .service
                .objects
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged compaction snapshot must be cleaned up after offload completes"
        );
        assert_eq!(off_cmp.new_pack_id.as_deref(), Some("offload-l1"));
        assert!(
            off_cmp.swap_tx.is_none(),
            "swap_tx must be applied and consumed by run_compaction"
        );
        let off_packs = h_off.meta.list_packs(&off_did).await.unwrap();
        assert!(
            off_packs
                .iter()
                .any(|p| p.pack_id == "offload-l1" && p.state == PackState::Active),
            "apply_compaction must install offload-l1 into authoritative meta"
        );
        assert!(
            off_packs
                .iter()
                .any(|p| p.pack_id == "offload-pack-1" && p.state != PackState::Active),
            "apply_compaction must retire old L0 pack"
        );
    });
}

#[test]
fn streaming_receive_pack_enforces_auth_reserved_refs_and_cas() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let (c2, _pack2) = make_single_file_commit("b.txt", b"v2", "c2");
        let offload = new_mock_offload(c1);
        let h_off = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let off_did_str = h_off.create_repo("stream-repo", false, "str-cr").await;
        let off_did = RepoDid::new(&off_did_str).unwrap();
        let off_tok = h_off.jwt(
            &h_off.alice_signer,
            &h_off.alice,
            &off_did_str,
            "org.tangled.git.receivePack",
            "str-push",
        );

        // Seed `refs/heads/main -> c1`.
        let seed_body = build_receive_pack_body(
            Oid::null_sha1(),
            c1,
            "refs/heads/main",
            "report-status",
            &pack1,
        );
        assert_eq!(
            h_off
                .service
                .handle_http(
                    CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), seed_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Unauthorized prepare rejects without staging any snapshot.
        let unauth_err = h_off
            .service
            .prepare_streaming_receive_pack(CoreRequest::post(
                format!("/{off_did_str}/git-receive-pack"),
                Vec::new(),
            ))
            .await
            .unwrap_err();
        assert_eq!(unauth_err.status, StatusCode::UNAUTHORIZED);
        assert!(
            h_off
                .service
                .objects
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "unauthorized prepare must never stage a snapshot in ObjectStore"
        );

        // Authorized prepare stages consistent snapshot containing
        // `refs/heads/main -> c1`.
        let plan = h_off
            .service
            .prepare_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
            )
            .await
            .unwrap();
        assert_eq!(plan.repo_did, off_did);
        assert!(
            plan.snapshot_key
                .starts_with(&format!("staging/snapshots/{off_did}/"))
        );
        let staged_json = h_off
            .service
            .objects
            .get(&plan.snapshot_key)
            .await
            .unwrap()
            .expect("snapshot written to ObjectStore");
        let staged_snap: RepoGitSnapshot = serde_json::from_slice(&staged_json).unwrap();
        assert_eq!(
            staged_snap
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&c1)
        );

        // Unpack error reports unpack failure without mutating refs.
        let unpack_err_resp = h_off
            .service
            .commit_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                OffloadedReceivePackResult {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Advance { old: c1, new: c2 },
                    }],
                    rejected_commands: Vec::new(),
                    caps: ReceivePackCaps {
                        report_status: true,
                        ..ReceivePackCaps::default()
                    },
                    push_options: Vec::new(),
                    pack: None,
                    unpack_error: Some("missing delta base".into()),
                },
            )
            .await;
        assert_eq!(unpack_err_resp.status, StatusCode::OK);
        let unpack_err_text = String::from_utf8_lossy(body_bytes(&unpack_err_resp));
        assert!(unpack_err_text.contains("unpack missing delta base"));
        assert!(unpack_err_text.contains("ng refs/heads/main unpack failed"));

        // Reserved ref ACL enforcement + successful non-atomic commit.
        let commit_resp = h_off
            .service
            .commit_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                OffloadedReceivePackResult {
                    ref_updates: vec![
                        prusik_ports::RefUpdate {
                            name: RefName::new("refs/tngl/forged").unwrap(),
                            transition: RefTransition::Create { new: c2 },
                        },
                        prusik_ports::RefUpdate {
                            name: RefName::new("refs/heads/main").unwrap(),
                            transition: RefTransition::Advance { old: c1, new: c2 },
                        },
                    ],
                    rejected_commands: vec![RejectedRefCommand {
                        raw_ref: "refs/heads/bad..name".into(),
                        reason: "invalid ref name".into(),
                    }],
                    caps: ReceivePackCaps {
                        report_status: true,
                        ..ReceivePackCaps::default()
                    },
                    push_options: vec!["ci.skip".into()],
                    pack: Some(PreparedPackSummary {
                        pack_id: "stream-p1".into(),
                        byte_size: 256,
                        object_count: 1,
                        pack_key: Some(format!("packs/{off_did}/stream-p1.pack")),
                        objects: vec![PackLocation {
                            oid: c2,
                            kind: ObjectKind::Commit,
                            pack_id: "stream-p1".into(),
                            pack_offset: 12,
                            compressed_len: 20,
                            uncompressed_len: 40,
                            delta_base: None,
                        }],
                        commits: Vec::new(),
                    }),
                    unpack_error: None,
                },
            )
            .await;
        assert_eq!(commit_resp.status, StatusCode::OK);
        let commit_text = String::from_utf8_lossy(body_bytes(&commit_resp));
        assert!(commit_text.contains("unpack ok"));
        assert!(commit_text.contains("ng refs/tngl/forged ref namespace is reserved by knot"));
        assert!(commit_text.contains("ng refs/heads/bad..name invalid ref name"));
        assert!(commit_text.contains("ok refs/heads/main"));
        assert_eq!(
            h_off
                .meta
                .list_refs(&off_did)
                .await
                .unwrap()
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&c2)
        );
        assert!(
            !h_off
                .meta
                .list_refs(&off_did)
                .await
                .unwrap()
                .refs
                .contains_key(&RefName::new("refs/tngl/forged").unwrap())
        );

        // Stale CAS commit fails cleanly and reports ng.
        let cas_resp = h_off
            .service
            .commit_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                OffloadedReceivePackResult {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Advance { old: c1, new: c2 },
                    }],
                    rejected_commands: Vec::new(),
                    caps: ReceivePackCaps {
                        report_status: true,
                        ..ReceivePackCaps::default()
                    },
                    push_options: Vec::new(),
                    pack: None,
                    unpack_error: None,
                },
            )
            .await;
        assert_eq!(cas_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(body_bytes(&cas_resp)).contains("ng refs/heads/main"));
    });
}

#[test]
fn wasm_profile_caps_receive_pack_gzip_decompression_at_64_mib() {
    block_on(async {
        let (c1, _pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let wasm_offload = new_mock_offload(c1);
        let h_wasm = Harness::with_config(move |cfg| {
            cfg.runtime_profile = RuntimeProfile::Wasm;
            cfg.pack_limits = prusik_types::PackLimits {
                max_objects: 1_500,
                ..prusik_types::PackLimits::wasm_fast_path()
            };
            cfg.compute_offload = Some(wasm_offload);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let wasm_did_str = h_wasm.create_repo("wasm-gzip-cap", false, "wgz-cr").await;
        let wasm_tok = h_wasm.jwt(
            &h_wasm.alice_signer,
            &h_wasm.alice,
            &wasm_did_str,
            "org.tangled.git.receivePack",
            "wgz-push",
        );

        let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::fast());
        let zero_chunk = vec![0u8; 1024 * 1024];
        for _ in 0..65 {
            gz_bomb.write_all(&zero_chunk).unwrap();
        }
        let gz_bomb_bytes = gz_bomb.finish().unwrap();
        assert!(gz_bomb_bytes.len() < 1024 * 1024);

        let bomb_resp = h_wasm
            .service
            .handle_http(
                CoreRequest::post(format!("/{wasm_did_str}/git-receive-pack"), gz_bomb_bytes)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {wasm_tok}"))
                    .with_header(header::CONTENT_ENCODING, "gzip"),
            )
            .await;
        assert_eq!(bomb_resp.status, StatusCode::PAYLOAD_TOO_LARGE);
    });
}

#[test]
fn post_ingest_quota_rejects_expanded_offload_pack_and_cleans_up_r2() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        assert!(pack1.len() < 2048);

        let quota_objects = Arc::new(MemObjects::new());
        let expanding = Arc::new(ExpandingOffload {
            oid: c1,
            reported_bytes: 4096,
            objects: Arc::clone(&quota_objects),
        });
        let h_quota = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(expanding);
            cfg.compute_offload_threshold_bytes = 1;
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(2048),
                max_owner_bytes: None,
            };
        });
        let quota_service = KnotService::new(
            h_quota.service.config().clone(),
            KnotPorts {
                objects: Arc::clone(&quota_objects) as Arc<dyn ObjectStore>,
                meta: Arc::clone(&h_quota.meta) as Arc<dyn RepoMetaStore>,
                registry: Arc::clone(&h_quota.registry) as Arc<dyn RegistryStore>,
                firehose: Arc::clone(&h_quota.firehose) as Arc<dyn prusik_ports::FirehoseHub>,
                http: Arc::clone(&h_quota.http) as Arc<dyn prusik_ports::HttpClient>,
                clock: Arc::clone(&h_quota.service.clock),
                entropy: Arc::new(SeededEntropy::new(99)),
                signer: Arc::clone(&h_quota.knot_signer) as Arc<dyn prusik_ports::Signer>,
            },
        )
        .unwrap();

        let q_create_tok = h_quota.jwt(
            &h_quota.alice_signer,
            &h_quota.alice,
            quota_service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "qexp-cr",
        );
        let q_create = quota_service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "quota-expand" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {q_create_tok}")),
            )
            .await;
        assert_eq!(q_create.status, StatusCode::OK);
        let q_did = serde_json::from_slice::<Value>(body_bytes(&q_create)).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        let q_push_tok = h_quota.jwt(
            &h_quota.alice_signer,
            &h_quota.alice,
            &q_did,
            "org.tangled.git.receivePack",
            "qexp-push",
        );
        let q_body = build_receive_pack_body(
            Oid::null_sha1(),
            c1,
            "refs/heads/main",
            "report-status",
            &pack1,
        );
        let q_push = quota_service
            .handle_http(
                CoreRequest::post(format!("/{q_did}/git-receive-pack"), q_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {q_push_tok}")),
            )
            .await;
        assert_eq!(q_push.status, StatusCode::INSUFFICIENT_STORAGE);
        assert!(
            quota_objects
                .head(&format!("packs/{q_did}/expanded-p1.pack"))
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn compute_snapshot_reader_stateless_compaction_and_heavy_read() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.compaction_policy = prusik_git::CompactionPolicy {
                min_l0_packs: 2,
                max_l0_bytes: u64::MAX,
                retire_grace_secs: 600,
            };
        });
        let did_str = h.create_repo("compute-direct", false, "cmp-cr").await;
        let repo_did = RepoDid::new(&did_str).unwrap();

        let (c1, c2, pack1) = build_two_commit_pack(ObjectFormat::Sha1);
        let tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &did_str,
            "org.tangled.git.receivePack",
            "cmp-p1",
        );
        let mut body1 = Vec::new();
        write_str(
            &mut body1,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                c2
            ),
        )
        .unwrap();
        write_flush(&mut body1);
        body1.extend_from_slice(&pack1);
        let r1 = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{did_str}/git-receive-pack"), body1)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok1}")),
            )
            .await;
        assert_eq!(r1.status, StatusCode::OK);

        // Push a second L0 pack on a second branch so compaction merges 2 L0
        // packs.
        let blob3 = b"extra\n".to_vec();
        let blob3_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &blob3);
        let mut tree3 = Vec::new();
        tree3.extend_from_slice(b"100644 extra.txt\0");
        tree3.extend_from_slice(blob3_oid.as_bytes());
        let tree3_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree3);
        let c3 = format!(
            "tree {tree3_oid}\nparent {c2}\nauthor alice <alice@example.com> 1780309920 +0000\ncommitter alice <alice@example.com> 1780309920 +0000\n\nthird commit\n"
        )
        .into_bytes();
        let c3_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c3);
        let (pack2, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, &blob3),
                (ObjectKind::Tree, &tree3),
                (ObjectKind::Commit, &c3),
            ],
        )
        .unwrap();
        let tok2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &did_str,
            "org.tangled.git.receivePack",
            "cmp-p2",
        );
        let mut body2 = Vec::new();
        write_str(
            &mut body2,
            &format!("{c2} {c3_oid} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_flush(&mut body2);
        body2.extend_from_slice(&pack2);
        let r2 = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{did_str}/git-receive-pack"), body2)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok2}")),
            )
            .await;
        assert_eq!(r2.status, StatusCode::OK);

        // Export a RepoGitSnapshot and verify SnapshotGitMetaReader implements
        // all 5 GitMetaReader methods including tip-ordered commit pagination.
        let snapshot = h.meta.export_git_snapshot(&repo_did).await.unwrap();
        let snap_reader = compute::SnapshotGitMetaReader::new(repo_did.clone(), snapshot.clone());
        let refs = snap_reader.list_refs(&repo_did).await.unwrap();
        assert_eq!(
            refs.refs.get(&RefName::new("refs/heads/main").unwrap()),
            Some(&c3_oid)
        );
        assert_eq!(snap_reader.list_packs(&repo_did).await.unwrap().len(), 2);
        let page1 = snap_reader
            .query_commits(
                &repo_did,
                CommitGraphQuery {
                    tip: Some(c3_oid),
                    cursor: None,
                    limit: 2,
                },
            )
            .await
            .unwrap();
        let page1_oids: Vec<Oid> = page1.commits.iter().map(|c| c.oid).collect();
        assert_eq!(page1_oids, vec![c3_oid, c2]);
        assert_eq!(page1.next_cursor, Some(c2));
        let page2 = snap_reader
            .query_commits(
                &repo_did,
                CommitGraphQuery {
                    tip: Some(c3_oid),
                    cursor: page1.next_cursor,
                    limit: 2,
                },
            )
            .await
            .unwrap();
        let page2_oids: Vec<Oid> = page2.commits.iter().map(|c| c.oid).collect();
        assert_eq!(page2_oids, vec![c1]);
        assert_eq!(page2.next_cursor, None);

        // Run stateless compute::execute_compact against a completely empty
        // RepoMetaStore (no HostedRepo row!) — proving it relies solely on
        // CompactionRequest.git_snapshot / object_format and returns a
        // populated swap_tx with consistent packs_merged == packs_retired.
        let mut ctx = h.service.compute_context();
        ctx.meta = Arc::new(MemMeta::default());
        ctx.registry = Arc::new(MemRegistry::default());
        let summary = compute::execute_compact(
            &ctx,
            CompactionRequest {
                repo_did: repo_did.clone(),
                object_format: Some(ObjectFormat::Sha1),
                extra_roots: Vec::new(),
                inline_threshold_bytes: None,
                retire_grace_secs: None,
                git_snapshot: Some(snapshot.clone()),
                snapshot_key: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(summary.packs_retired, 2);
        assert_eq!(summary.packs_merged, summary.packs_retired);
        assert!(summary.new_pack_id.is_some());
        let swap_tx = summary
            .swap_tx
            .expect("stateless execute_compact must return swap_tx");
        assert_eq!(swap_tx.retire_pack_ids.len(), 2);

        // Run stateless compute::execute_heavy_read (Archive tar.gz) using
        // SnapshotGitMetaReader + PackObjectReader directly (no
        // PackReaderAdapter).
        let (content_type, archive_bytes) = compute::execute_heavy_read(
            &ctx,
            HeavyReadRequest {
                repo_did: repo_did.clone(),
                object_format: ObjectFormat::Sha1,
                kind: HeavyReadKind::Archive {
                    commit: c3_oid,
                    format: "tar.gz".into(),
                    prefix: Some("compute-direct".into()),
                },
                max_response_bytes: None,
                git_snapshot: Some(snapshot.clone()),
                snapshot_key: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(content_type, "application/gzip");
        assert!(
            archive_bytes.len() > 2 && archive_bytes[0] == 0x1f && archive_bytes[1] == 0x8b,
            "stateless Archive heavy read must return valid gzip bytes"
        );

        // Oversized Archive heavy read must preserve `413 ArchiveTooLarge`.
        let too_large_err = compute::execute_heavy_read(
            &ctx,
            HeavyReadRequest {
                repo_did: repo_did.clone(),
                object_format: ObjectFormat::Sha1,
                kind: HeavyReadKind::Archive {
                    commit: c3_oid,
                    format: "tar.gz".into(),
                    prefix: Some("compute-direct".into()),
                },
                max_response_bytes: Some(8),
                git_snapshot: Some(snapshot),
                snapshot_key: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(too_large_err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(too_large_err.error.as_ref(), "ArchiveTooLarge");

        // Also ensure CommitRow lookup works on SnapshotGitMetaReader.
        let got_c1: Option<CommitRow> = snap_reader.get_commit(&repo_did, c1).await.unwrap();
        assert_eq!(got_c1.map(|c| c.oid), Some(c1));
    });
}
