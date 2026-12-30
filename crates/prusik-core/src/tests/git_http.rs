use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures::executor::block_on;
use http::{Method, StatusCode, header};
use prusik_atrepo::{Ipld, decode as decode_cbor, decode_car};
use prusik_git::{write_flush, write_str};
use prusik_ports::{
    BoxFuture, CompactionRequest, CompactionSummary, CompactionSwapTx, ComputeOffload,
    GitMetaReader, HeavyIngestRequest, ObjectStore, OffloadedReceivePackResult, PackLocation,
    PackMeta, PackState, PortError, PreparedPackSummary, PresignMethod, PresignedUrl, PushCommitTx,
    PutOptions, ReceivePackCaps, RegistryStore, RejectedRefCommand, RemoteSyncRequest,
    RemoteSyncSummary, RepoGitSnapshot, RepoMetaStore,
};
use prusik_types::{
    ObjectFormat, ObjectKind, Oid, RefName, RefTransition, RepoDid, StorageQuota, UnixSeconds,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use super::harness::*;
use crate::{CoreBody, CoreRequest, compute, lfs};

#[test]
fn identity_health_cors_and_single_use_jti_replay() {
    block_on(async {
        let h = Harness::new();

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

        let did_resp = h
            .service
            .handle_http(CoreRequest::get("/.well-known/did.json"))
            .await;
        assert_eq!(did_resp.status, StatusCode::OK);
        assert_eq!(json_body(&did_resp)["id"], "did:web:knot.example.com");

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
        let desc_json = json_body(&desc);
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
        assert_eq!(json_body(&bad_handle)["error"], "HandleNotFound");

        // SingleUse JTI replay rejected on createRepo
        let token = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "replay-jti-1",
        );
        let req1 = CoreRequest::post(
            "/xrpc/org.tangled.repo.createRepo",
            serde_json::to_vec(&json!({ "name": "alpha" })).unwrap(),
        )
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
fn end_to_end_git_push_fetch_reads_submit_patch_car_refs_and_delete() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("prusik", false, "create-1").await;

        let types = h.firehose.event_types();
        assert!(types.contains(&"#identity".to_owned()));
        assert!(types.contains(&"#account".to_owned()));
        assert!(types.contains(&"#commit".to_owned()));
        assert!(types.contains(&"#sync".to_owned()));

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

        // Repo DID audience is FORBIDDEN on /{owner}/{name} route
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

        // Same reusable JWT works via Basic auth on /{did}/info/refs AND push
        let basic_auth = basic_header("git", &repo_aud_jwt);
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
        let null_oid = Oid::null(ObjectFormat::Sha1);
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
        assert!(report_str.contains("ok refs/heads/main"));
        assert!(report_str.contains("ng refs/tngl/evil"));
        assert!(
            h.firehose
                .event_types()
                .contains(&"org.tangled.git.pushEvent".to_owned())
        );

        // Git upload-pack v2 ls-refs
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

        // Git Reads XRPC smoke (getTree, getBlob + 304, getArchive + Range)
        let tree_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={repo_did}&ref=main")),
            )
            .await;
        assert_eq!(tree_resp.status, StatusCode::OK);
        assert_eq!(
            json_body(&tree_resp)["entries"].as_array().unwrap().len(),
            2
        );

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

        // Create ticket + submitPatch pinning BOTH base (c1) & head (c2) under
        // refs/tngl/keep/* (hidden from public listRefs)
        let ticket_resp = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": "Add lib.rs",
                        "state": "open",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "ticket-1",
            )
            .await;
        assert_eq!(ticket_resp.status, StatusCode::OK);
        let ticket_rkey = json_body(&ticket_resp)["uri"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();

        let patch_resp = h
            .post_xrpc_authed(
                "org.tangled.review.submitPatch",
                &json!({
                    "repo": repo_did,
                    "patch": {
                        "ticket": ticket_rkey,
                        "base": { "oid": c1.to_hex() },
                        "head": { "oid": c2.to_hex() },
                        "sourceRepo": repo_did,
                        "sourceBranch": "main",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "patch-1",
            )
            .await;
        assert_eq!(
            patch_resp.status,
            StatusCode::OK,
            "body: {:?}",
            patch_resp.body
        );

        let did_typed = RepoDid::new(&repo_did).unwrap();
        let snap = h.meta.list_refs(&did_typed).await.unwrap();
        assert_eq!(
            snap.refs
                .keys()
                .filter(|r| r.as_str().starts_with("refs/tngl/keep/"))
                .count(),
            2,
            "both base and head must be pinned as keep refs"
        );

        let public_refs = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.listRefs")
                    .with_query(format!("repo={repo_did}")),
            )
            .await;
        assert!(
            json_body(&public_refs)["refs"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| !r["ref"].as_str().unwrap().starts_with("refs/tngl/"))
        );

        // CAR sync export decodes cleanly and includes
        // `org.tangled.git.refs/self` with pushed `refs/heads/main`.
        let car_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(car_resp.status, StatusCode::OK);
        let car = decode_car(body_bytes(&car_resp)).unwrap();
        let has_refs_record = car.blocks.iter().any(|(_, raw)| {
            decode_cbor(raw)
                .ok()
                .and_then(|ipld| match ipld {
                    Ipld::Map(m) => {
                        let is_refs =
                            m.get("$type") == Some(&Ipld::String("org.tangled.git.refs".into()));
                        let has_main = matches!(
                            m.get("refs"),
                            Some(Ipld::Bytes(b))
                                if std::str::from_utf8(b)
                                    .is_ok_and(|s| s.contains(&format!("{} refs/heads/main", c2.to_hex())))
                        );
                        Some(is_refs && has_main)
                    }
                    _ => None,
                })
                .unwrap_or(false)
        });
        assert!(
            has_refs_record,
            "sync.getRepo CAR must contain org.tangled.git.refs/self with pushed main ref"
        );

        // Delete repo (owner) -> tombstone + idempotent 2nd delete
        let del1 = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": repo_did }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "del-1",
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
        let status_json = json_body(&status);
        assert_eq!(status_json["active"], false);
        assert_eq!(status_json["status"], "deleted");

        let del2 = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": repo_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id().as_str(),
                "del-2",
            )
            .await;
        assert_eq!(del2.status, StatusCode::OK);
    });
}

#[test]
fn git_lfs_batch_presigned_fallback_and_validation_limits() {
    block_on(async {
        let payload = b"0123456789abcdef-lfs-payload".to_vec();
        let oid = prusik_types::lowercase_hex(&Sha256::digest(&payload));
        let missing_oid = prusik_types::lowercase_hex(&Sha256::digest(b"never-uploaded"));

        // 1. Fallback knot-hosted batch: omits `authenticated` on upload &
        //    private download, sets `authenticated: true` on public download.
        let h = Harness::new();
        let pub_did = h.create_repo("lfs-pub", false, "lfs-pub-cr").await;
        let priv_did = h.create_repo("lfs-priv", true, "lfs-priv-cr").await;

        let pub_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did,
            "org.tangled.git.receivePack",
            "lfs-pub-rw",
        );
        let priv_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.receivePack",
            "lfs-priv-rw",
        );
        let priv_ro_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.uploadPack",
            "lfs-priv-ro",
        );

        let batch_up = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "transfers": ["basic"],
                        "objects": [
                            { "oid": oid, "size": payload.len() },
                            { "oid": missing_oid, "size": lfs::DEFAULT_MAX_OBJECT_BYTES + 1 }
                        ],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {pub_tok}")),
            )
            .await;
        assert_eq!(batch_up.status, StatusCode::OK);
        assert_eq!(
            batch_up.header_str(&header::CONTENT_TYPE),
            Some(lfs::BATCH_MEDIA_TYPE)
        );
        let bu_json = json_body(&batch_up);
        assert!(bu_json["objects"][0].get("authenticated").is_none());
        assert!(
            bu_json["objects"][0]["actions"]["upload"]["href"]
                .as_str()
                .is_some()
        );
        assert_eq!(bu_json["objects"][1]["error"]["code"], 413);

        // Upload to both public and private repos.
        for (did, tok) in [(&pub_did, &pub_tok), (&priv_did, &priv_tok)] {
            let put = h
                .service
                .handle_http(
                    CoreRequest::put(format!("/{did}/info/lfs/objects/{oid}"), payload.clone())
                        .with_header(header::AUTHORIZATION, &format!("Bearer {tok}"))
                        .with_header(header::CONTENT_LENGTH, &payload.len().to_string()),
                )
                .await;
            assert_eq!(put.status, StatusCode::OK);
        }

        // Re-requesting upload batch for an already-present object omits
        // actions.
        let batch_dup = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [{ "oid": oid, "size": payload.len() }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {pub_tok}")),
            )
            .await;
        assert_eq!(batch_dup.status, StatusCode::OK);
        assert!(json_body(&batch_dup)["objects"][0].get("actions").is_none());

        // Public download batch sets `authenticated: true` and returns
        // per-object 404.
        let pub_dl = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{pub_did}/info/lfs/objects/batch"),
                serde_json::to_vec(&json!({
                    "operation": "download",
                    "objects": [
                        { "oid": oid, "size": payload.len() },
                        { "oid": missing_oid, "size": 10 }
                    ],
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(pub_dl.status, StatusCode::OK);
        let pub_dl_json = json_body(&pub_dl);
        assert_eq!(pub_dl_json["objects"][0]["authenticated"], true);
        assert_eq!(pub_dl_json["objects"][1]["error"]["code"], 404);

        // Private download batch via fallback knot URL MUST omit
        // `authenticated`.
        let priv_dl = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{priv_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "download",
                        "objects": [{ "oid": oid, "size": payload.len() }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {priv_ro_tok}")),
            )
            .await;
        assert_eq!(priv_dl.status, StatusCode::OK);
        assert!(
            json_body(&priv_dl)["objects"][0]
                .get("authenticated")
                .is_none()
        );

        // Empty objects array is valid per Git LFS Batch spec -> 200 [].
        let empty_batch = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{pub_did}/info/lfs/objects/batch"),
                serde_json::to_vec(&json!({ "operation": "download", "objects": [] })).unwrap(),
            ))
            .await;
        assert_eq!(empty_batch.status, StatusCode::OK);
        assert!(
            json_body(&empty_batch)["objects"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Batch validation errors: unsupported transfer (422), hash_algo (409),
        // bad OID (422), >MAX_BATCH_OBJECTS (422), >1 MiB body (413).
        let bad_cases: &[(Value, StatusCode)] = &[
            (
                json!({ "operation": "download", "transfers": ["tus"], "objects": [{ "oid": oid, "size": 1 }] }),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                json!({ "operation": "download", "hash_algo": "sha512", "objects": [{ "oid": oid, "size": 1 }] }),
                StatusCode::CONFLICT,
            ),
            (
                json!({ "operation": "download", "objects": [{ "oid": "not-hex", "size": 1 }] }),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ];
        for (body, expected) in bad_cases {
            let resp = h
                .service
                .handle_http(CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(body).unwrap(),
                ))
                .await;
            assert_eq!(resp.status, *expected, "body: {body}");
            assert_eq!(
                resp.header_str(&header::CONTENT_TYPE),
                Some(lfs::BATCH_MEDIA_TYPE)
            );
        }

        let too_many_objs: Vec<Value> = (0..=lfs::MAX_BATCH_OBJECTS)
            .map(|_| json!({ "oid": oid, "size": 1 }))
            .collect();
        let over_limit = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{pub_did}/info/lfs/objects/batch"),
                serde_json::to_vec(&json!({ "operation": "download", "objects": too_many_objs }))
                    .unwrap(),
            ))
            .await;
        assert_eq!(over_limit.status, StatusCode::UNPROCESSABLE_ENTITY);

        let huge_batch = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{pub_did}/info/lfs/objects/batch"),
                vec![b' '; 1024 * 1024 + 1],
            ))
            .await;
        assert_eq!(huge_batch.status, StatusCode::PAYLOAD_TOO_LARGE);

        // 2. Presigned ObjectStore sets `authenticated: true`, presigned href,
        //    headers, and `expires_in` for BOTH private upload and download.
        let presigned_objects = Arc::new(MemObjects::new().with_presigner(|req| {
            let verb = match req.method {
                PresignMethod::Get => "get",
                PresignMethod::Put => "put",
            };
            Ok(Some(PresignedUrl {
                url: Url::parse(&format!("https://r2.example.com/{verb}/{}", req.key)).unwrap(),
                headers: vec![("x-presigned-sig".into(), "sig123".into())],
                expires_at_secs: 1_780_309_900 + req.expires_secs as i64,
            }))
        }));
        let hp = Harness::with_objects_and_config(presigned_objects, |_| {});
        let p_did = hp.create_repo("lfs-presign", true, "lfs-ps-cr").await;
        let p_tok = hp.jwt(
            &hp.alice_signer,
            &hp.alice,
            &p_did,
            "org.tangled.git.receivePack",
            "lfs-ps-rw",
        );

        let ps_up = hp
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{p_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [{ "oid": oid, "size": payload.len() }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {p_tok}")),
            )
            .await;
        assert_eq!(ps_up.status, StatusCode::OK);
        let ps_up_json = json_body(&ps_up);
        assert_eq!(ps_up_json["objects"][0]["authenticated"], true);
        let up_action = &ps_up_json["objects"][0]["actions"]["upload"];
        assert!(
            up_action["href"]
                .as_str()
                .unwrap()
                .starts_with("https://r2.example.com/put/lfs/")
        );
        assert_eq!(up_action["header"]["x-presigned-sig"], "sig123");
        assert!(up_action["expires_in"].as_u64().unwrap() > 0);
    });
}

#[test]
fn git_lfs_put_integrity_and_get_conditional_range_responses() {
    block_on(async {
        let h = Harness::new();
        let pub_did = h.create_repo("lfs-io-pub", false, "lfs-io-1").await;
        let priv_did = h.create_repo("lfs-io-priv", true, "lfs-io-2").await;

        let payload = b"0123456789abcdef-lfs-payload".to_vec();
        let oid = prusik_types::lowercase_hex(&Sha256::digest(&payload));
        let wrong_oid = prusik_types::lowercase_hex(&Sha256::digest(b"different-bytes"));

        let pub_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did,
            "org.tangled.git.receivePack",
            "lfs-io-pub-rw",
        );
        let priv_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.receivePack",
            "lfs-io-priv-rw",
        );
        let priv_ro = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.uploadPack",
            "lfs-io-priv-ro",
        );

        // PUT validation failures: missing Content-Length (411), oversized
        // (413), size mismatch (422), hash mismatch (422), malformed OID (404).
        let no_cl = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{pub_did}/info/lfs/objects/{oid}"),
                    payload.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {pub_tok}")),
            )
            .await;
        assert_eq!(no_cl.status, StatusCode::LENGTH_REQUIRED);

        let too_big = h
            .service
            .handle_http(
                CoreRequest::put(format!("/{pub_did}/info/lfs/objects/{oid}"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {pub_tok}"))
                    .with_header(
                        header::CONTENT_LENGTH,
                        &(lfs::DEFAULT_MAX_OBJECT_BYTES + 1).to_string(),
                    ),
            )
            .await;
        assert_eq!(too_big.status, StatusCode::PAYLOAD_TOO_LARGE);

        let size_mismatch = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{pub_did}/info/lfs/objects/{oid}"),
                    payload.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {pub_tok}"))
                .with_header(header::CONTENT_LENGTH, &(payload.len() + 5).to_string()),
            )
            .await;
        assert_eq!(size_mismatch.status, StatusCode::UNPROCESSABLE_ENTITY);

        let hash_mismatch = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{pub_did}/info/lfs/objects/{wrong_oid}"),
                    payload.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {pub_tok}"))
                .with_header(header::CONTENT_LENGTH, &payload.len().to_string()),
            )
            .await;
        assert_eq!(hash_mismatch.status, StatusCode::UNPROCESSABLE_ENTITY);

        let bad_oid_put = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{pub_did}/info/lfs/objects/not-a-sha256"),
                    payload.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {pub_tok}"))
                .with_header(header::CONTENT_LENGTH, &payload.len().to_string()),
            )
            .await;
        assert_eq!(bad_oid_put.status, StatusCode::NOT_FOUND);

        // Valid PUT + idempotent re-PUT both return 200 OK.
        for _ in 0..2 {
            let put = h
                .service
                .handle_http(
                    CoreRequest::put(
                        format!("/{pub_did}/info/lfs/objects/{oid}"),
                        payload.clone(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {pub_tok}"))
                    .with_header(header::CONTENT_LENGTH, &payload.len().to_string()),
                )
                .await;
            assert_eq!(put.status, StatusCode::OK);
        }

        // Upload to private repo too so we can compare Cache-Control.
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::put(
                        format!("/{priv_did}/info/lfs/objects/{oid}"),
                        payload.clone(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {priv_tok}"))
                    .with_header(header::CONTENT_LENGTH, &payload.len().to_string()),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Full GET + Cache-Control (public immutable vs private no-store) +
        // HEAD
        let get_full = h
            .service
            .handle_http(CoreRequest::get(format!(
                "/{pub_did}/info/lfs/objects/{oid}"
            )))
            .await;
        assert_eq!(get_full.status, StatusCode::OK);
        assert_eq!(
            get_full.header_str(&header::CACHE_CONTROL),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(
            get_full.body,
            CoreBody::ObjectRange {
                key: format!("lfs/{pub_did}/{oid}"),
                offset: None,
                length: None,
            }
        );
        assert_eq!(
            h.resolve_body(&get_full.body).await.as_ref(),
            payload.as_slice()
        );
        let etag = get_full.header_str(&header::ETAG).unwrap().to_owned();

        let priv_get = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{priv_did}/info/lfs/objects/{oid}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {priv_ro}")),
            )
            .await;
        assert_eq!(priv_get.status, StatusCode::OK);
        assert_eq!(
            priv_get.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );

        let head_resp = h
            .service
            .handle_http(CoreRequest::new(
                Method::HEAD,
                format!("/{pub_did}/info/lfs/objects/{oid}"),
            ))
            .await;
        assert_eq!(head_resp.status, StatusCode::OK);
        assert!(head_resp.body.is_empty());
        assert_eq!(
            head_resp.header_str(&header::CONTENT_LENGTH),
            Some(payload.len().to_string().as_str())
        );

        // 304 Not Modified on exact, weak, list, and wildcard If-None-Match.
        for inm in [
            etag.clone(),
            format!("W/{etag}"),
            format!("\"other\", {etag}"),
            "*".to_owned(),
        ] {
            let not_mod = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{pub_did}/info/lfs/objects/{oid}"))
                        .with_header(header::IF_NONE_MATCH, &inm),
                )
                .await;
            assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED, "INM: {inm}");
            assert!(not_mod.body.is_empty());
        }

        // 206 Partial Content: explicit range & suffix range; 416
        // unsatisfiable.
        let get_range = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{pub_did}/info/lfs/objects/{oid}"))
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
            h.resolve_body(&get_range.body).await.as_ref(),
            b"0123456789"
        );

        let suffix = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{pub_did}/info/lfs/objects/{oid}"))
                    .with_header(header::RANGE, "bytes=-7"),
            )
            .await;
        assert_eq!(suffix.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(h.resolve_body(&suffix.body).await.as_ref(), b"payload");

        let unsat = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{pub_did}/info/lfs/objects/{oid}"))
                    .with_header(header::RANGE, "bytes=99999-100000"),
            )
            .await;
        assert_eq!(unsat.status, StatusCode::RANGE_NOT_SATISFIABLE);

        // If-Range: matching strong ETag -> 206; weak/mismatched ETag -> 200
        // full; HTTP-date newer -> 206, older -> 200 full.
        let ir_match = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{pub_did}/info/lfs/objects/{oid}"))
                    .with_header(header::RANGE, "bytes=0-3")
                    .with_header(header::IF_RANGE, &etag),
            )
            .await;
        assert_eq!(ir_match.status, StatusCode::PARTIAL_CONTENT);

        for ir_reject in [format!("W/{etag}"), "\"mismatch\"".to_owned()] {
            let full = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{pub_did}/info/lfs/objects/{oid}"))
                        .with_header(header::RANGE, "bytes=0-3")
                        .with_header(header::IF_RANGE, &ir_reject),
                )
                .await;
            assert_eq!(full.status, StatusCode::OK, "If-Range: {ir_reject}");
        }

        let ir_exact_date = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{pub_did}/info/lfs/objects/{oid}"))
                    .with_header(header::RANGE, "bytes=0-3")
                    .with_header(header::IF_RANGE, "Tue, 14 Nov 2023 22:13:20 GMT"),
            )
            .await;
        assert_eq!(ir_exact_date.status, StatusCode::PARTIAL_CONTENT);

        let ir_old_date = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{pub_did}/info/lfs/objects/{oid}"))
                    .with_header(header::RANGE, "bytes=0-3")
                    .with_header(header::IF_RANGE, "Thu, 01 Jan 1970 00:00:00 GMT"),
            )
            .await;
        assert_eq!(ir_old_date.status, StatusCode::OK);
    });
}

#[test]
fn set_default_branch_delete_branch_and_git_auth_probes() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("branch-ops", false, "br-create").await;

        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = Oid::null(ObjectFormat::Sha1);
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

        // Cannot delete default branch `main` -> 400
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.git.deleteBranch",
                &json!({ "repo": repo_did, "branch": "main" }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "del-main-1",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        // Non-owner cannot setDefaultBranch -> 403; missing branch -> 404
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.git.setDefaultBranch",
                &json!({ "repo": repo_did, "branch": "dev" }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "bob-def",
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.git.setDefaultBranch",
                &json!({ "repo": repo_did, "branch": "nope" }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "miss-def",
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );

        // Owner sets default branch to `dev`, then deletes `main` (200), then
        // deleting `main` again -> 404
        let set_dev = h
            .post_xrpc_authed(
                "org.tangled.git.setDefaultBranch",
                &json!({ "repo": repo_did, "branch": "dev" }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "set-dev",
            )
            .await;
        assert_eq!(set_dev.status, StatusCode::OK);
        assert_eq!(
            json_body(&set_dev)["uri"],
            format!("at://{repo_did}/org.tangled.git.refs/self")
        );

        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.git.deleteBranch",
                &json!({ "repo": repo_did, "branch": "main" }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "del-main-2",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.git.deleteBranch",
                &json!({ "repo": repo_did, "branch": "main" }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "del-main-3",
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );

        // Auth probes: SingleUse JTI replay rejected, non-writer 403, reader
        // 200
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
            StatusCode::UNAUTHORIZED
        );

        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.git.receivePack",
                &json!({ "repo": repo_did }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "probe-bob",
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.git.uploadPack",
                &json!({ "repo": repo_did }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "probe-up-bob",
            )
            .await
            .status,
            StatusCode::OK
        );
    });
}

#[test]
fn git_upload_pack_v2_fetch_object_info_gzip_and_upload_archive() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("fetch-ops", false, "fetch-create").await;
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);

        assert_eq!(
            h.push_pack(
                &repo_did,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                "report-status",
                &pack,
                "fetch-push",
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
        assert!(body_bytes(&fetch_resp).windows(4).any(|w| w == b"PACK"));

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

#[test]
fn git_and_lfs_hide_private_vs_missing_repo_existence_oracle() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-priv", true, "oracle-create").await;
        let missing_did = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz";
        let oid = prusik_types::lowercase_hex(&Sha256::digest(b"oracle-obj"));

        // 1. Anonymous requests to missing vs private repo BOTH return 401 +
        //    Basic
        for did in [priv_did.as_str(), missing_did] {
            for req in [
                CoreRequest::get(format!("/{did}/info/refs")).with_query("service=git-upload-pack"),
                CoreRequest::post(
                    format!("/{did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "download",
                        "transfers": ["basic"],
                        "objects": [{ "oid": oid, "size": 10 }],
                    }))
                    .unwrap(),
                ),
                CoreRequest::get(format!("/{did}/info/lfs/objects/{oid}")),
            ] {
                let resp = h.service.handle_http(req).await;
                assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
                assert_eq!(
                    resp.header_str(&header::WWW_AUTHENTICATE),
                    Some("Basic realm=\"knot\"")
                );
            }
        }

        // 2. Authenticated stranger (Bob) gets 404 on BOTH missing and private
        for did in [priv_did.as_str(), missing_did] {
            let up_tok = h.jwt(
                &h.bob_signer,
                &h.bob,
                did,
                "org.tangled.git.uploadPack",
                &format!("oracle-up-{did}"),
            );
            let recv_tok = h.jwt(
                &h.bob_signer,
                &h.bob,
                did,
                "org.tangled.git.receivePack",
                &format!("oracle-recv-{did}"),
            );
            for (req, tok) in [
                (
                    CoreRequest::get(format!("/{did}/info/refs"))
                        .with_query("service=git-upload-pack"),
                    &up_tok,
                ),
                (
                    CoreRequest::post(
                        format!("/{did}/info/lfs/objects/batch"),
                        serde_json::to_vec(&json!({
                            "operation": "download",
                            "objects": [{ "oid": oid, "size": 10 }],
                        }))
                        .unwrap(),
                    ),
                    &up_tok,
                ),
                (
                    CoreRequest::get(format!("/{did}/info/refs"))
                        .with_query("service=git-receive-pack"),
                    &recv_tok,
                ),
                (
                    CoreRequest::post(
                        format!("/{did}/info/lfs/objects/batch"),
                        serde_json::to_vec(&json!({
                            "operation": "upload",
                            "objects": [{ "oid": oid, "size": 10 }],
                        }))
                        .unwrap(),
                    ),
                    &recv_tok,
                ),
            ] {
                let resp = h
                    .service
                    .handle_http(req.with_header(header::AUTHORIZATION, &format!("Bearer {tok}")))
                    .await;
                assert_eq!(resp.status, StatusCode::NOT_FOUND);
            }
        }
    });
}

#[test]
fn git_upload_pack_v1_no_done_waits_for_common_haves_before_sending_pack() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h.create_repo("v1-neg", false, "v1-create").await;
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);

        assert_eq!(
            h.push_pack(
                &repo_did,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                "report-status",
                &pack,
                "v1-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        // Round 1: !done + multi_ack_detailed + no-done + NO common haves ->
        // NAK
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

        // Round 2: !done + multi_ack_detailed + no-done + common `have c1` ->
        // PACK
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
        assert!(body_bytes(&r2_resp).windows(4).any(|w| w == b"PACK"));
    });
}

struct StubOffload {
    ingest_calls: AtomicI64,
    compact_calls: AtomicI64,
    expected_oid: Oid,
    reported_bytes: u64,
    write_pack_to: Option<Arc<MemObjects>>,
}

impl StubOffload {
    fn new(expected_oid: Oid) -> Arc<Self> {
        Arc::new(Self {
            ingest_calls: AtomicI64::new(0),
            compact_calls: AtomicI64::new(0),
            expected_oid,
            reported_bytes: 128,
            write_pack_to: None,
        })
    }

    fn expanding(expected_oid: Oid, reported_bytes: u64, objects: Arc<MemObjects>) -> Arc<Self> {
        Arc::new(Self {
            ingest_calls: AtomicI64::new(0),
            compact_calls: AtomicI64::new(0),
            expected_oid,
            reported_bytes,
            write_pack_to: Some(objects),
        })
    }
}

impl ComputeOffload for StubOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        self.ingest_calls.fetch_add(1, Ordering::SeqCst);
        let oid = self.expected_oid;
        let byte_size = self.reported_bytes;
        let pack_key = format!("packs/{}/offload-pack-1.pack", req.repo_did);
        let objects = self.write_pack_to.clone();
        Box::pin(async move {
            if let Some(store) = objects {
                store
                    .put(
                        &pack_key,
                        Bytes::from_static(b"OFFLOAD-PACK"),
                        PutOptions::default(),
                    )
                    .await?;
            }
            Ok(PreparedPackSummary {
                pack_id: "offload-pack-1".into(),
                byte_size,
                object_count: 1,
                pack_key: Some(pack_key),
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
        _req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        self.compact_calls.fetch_add(1, Ordering::SeqCst);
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

    fn run_remote_sync<'a>(
        &'a self,
        _req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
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
    );
    (c_oid, pack)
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

        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c1,
                "refs/heads/main",
                "report-status",
                &pack1,
                "cmp-push-1",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                c1,
                c2,
                "refs/heads/main",
                "report-status",
                &pack2,
                "cmp-push-2",
            )
            .await
            .status,
            StatusCode::OK
        );

        assert!(
            h.meta
                .with_repo_state(&repo_did, |s| s.compaction_scheduled)
                .unwrap()
                >= 1
        );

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
                        byte_size: pack_keep.len() as u64,
                        object_count: keep_ingested.object_count,
                        inline_bytes: Some(pack_keep),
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
        assert!(summary.objects_pruned >= 3);
        assert_eq!(summary.objects_kept, 6);

        let hosted = h.registry.get_repo(&repo_did).await.unwrap().unwrap();
        let reader = h.service.pack_reader(&hosted);
        let keep_blob_oid =
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"pinned-by-keep-ref");
        let (kind, bytes) = reader
            .read(&keep_blob_oid, 1024 * 1024)
            .await
            .unwrap()
            .expect("keep blob must survive compaction");
        assert_eq!(kind, ObjectKind::Blob);
        assert_eq!(bytes.as_ref(), b"pinned-by-keep-ref");
        assert!(reader.read(&c1, 1024 * 1024).await.unwrap().is_none());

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
fn compute_offload_delegates_ingest_compaction_and_cleans_staging() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let offload = StubOffload::new(c1);
        let offload_clone = Arc::clone(&offload);
        let h_off = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload_clone);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let off_did_str = h_off.create_repo("heavy-repo", false, "off-cr").await;
        let off_did = RepoDid::new(&off_did_str).unwrap();

        let off_push = h_off
            .push_pack(
                &off_did_str,
                Oid::null(ObjectFormat::Sha1),
                c1,
                "refs/heads/main",
                "report-status",
                &pack1,
                "off-push",
            )
            .await;
        assert_eq!(off_push.status, StatusCode::OK);
        assert_eq!(offload.ingest_calls.load(Ordering::SeqCst), 1);
        assert!(
            h_off
                .objects
                .list("staging/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );

        let off_cmp = h_off.service.run_compaction(&off_did).await.unwrap();
        assert_eq!(offload.compact_calls.load(Ordering::SeqCst), 1);
        assert!(
            h_off
                .objects
                .list("staging/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );
        assert_eq!(off_cmp.new_pack_id.as_deref(), Some("offload-l1"));
        assert!(off_cmp.swap_tx.is_none());

        let off_packs = h_off.meta.list_packs(&off_did).await.unwrap();
        assert!(
            off_packs
                .iter()
                .any(|p| p.pack_id == "offload-l1" && p.state == PackState::Active)
        );
        assert!(
            off_packs
                .iter()
                .any(|p| p.pack_id == "offload-pack-1" && p.state != PackState::Active)
        );
    });
}

#[test]
fn streaming_receive_pack_enforces_auth_reserved_refs_cas_and_atomic_rollback() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let (c2, _pack2) = make_single_file_commit("b.txt", b"v2", "c2");
        let offload = StubOffload::new(c1);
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

        assert_eq!(
            h_off
                .push_pack(
                    &off_did_str,
                    Oid::null(ObjectFormat::Sha1),
                    c1,
                    "refs/heads/main",
                    "report-status",
                    &pack1,
                    "str-seed",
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
                .objects
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );

        // Authorized prepare stages consistent snapshot.
        let plan = h_off
            .service
            .prepare_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
            )
            .await
            .unwrap();
        assert_eq!(plan.repo_did, off_did);
        let staged_json = h_off
            .objects
            .get(&plan.snapshot_key)
            .await
            .unwrap()
            .unwrap();
        let staged_snap: RepoGitSnapshot = serde_json::from_slice(&staged_json).unwrap();
        assert_eq!(
            staged_snap
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&c1)
        );

        // Atomic rollback: one rejected command (`refs/tngl/forged`) in an
        // atomic push rejects ALL commands AND deletes the staged R2 pack!
        let atomic_pack_key = format!("packs/{off_did}/atomic-abort-p1.pack");
        h_off
            .objects
            .put(
                &atomic_pack_key,
                Bytes::from_static(b"STAGED-PACK"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        let atomic_resp = h_off
            .service
            .commit_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                OffloadedReceivePackResult {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Advance { old: c1, new: c2 },
                    }],
                    rejected_commands: vec![RejectedRefCommand {
                        raw_ref: "refs/tngl/forged".into(),
                        reason: "ref namespace is reserved by knot".into(),
                    }],
                    caps: ReceivePackCaps {
                        report_status: true,
                        atomic: true,
                        ..ReceivePackCaps::default()
                    },
                    push_options: Vec::new(),
                    pack: Some(PreparedPackSummary {
                        pack_id: "atomic-abort-p1".into(),
                        byte_size: 11,
                        object_count: 1,
                        pack_key: Some(atomic_pack_key.clone()),
                        objects: vec![PackLocation {
                            oid: c2,
                            kind: ObjectKind::Commit,
                            pack_id: "atomic-abort-p1".into(),
                            pack_offset: 12,
                            compressed_len: 10,
                            uncompressed_len: 20,
                            delta_base: None,
                        }],
                        commits: Vec::new(),
                    }),
                    unpack_error: None,
                },
            )
            .await;
        assert_eq!(atomic_resp.status, StatusCode::OK);
        let atomic_text = String::from_utf8_lossy(body_bytes(&atomic_resp));
        assert!(atomic_text.contains("ng refs/tngl/forged ref namespace is reserved by knot"));
        assert!(atomic_text.contains("ng refs/heads/main atomic push failed"));
        assert_eq!(
            h_off
                .meta
                .list_refs(&off_did)
                .await
                .unwrap()
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&c1),
            "atomic rollback must leave refs/heads/main untouched"
        );
        assert!(
            h_off
                .objects
                .head(&atomic_pack_key)
                .await
                .unwrap()
                .is_none(),
            "atomic rollback must delete staged R2 pack"
        );

        // Unpack error reports failure without mutating refs.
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
        let unpack_err_text = String::from_utf8_lossy(body_bytes(&unpack_err_resp));
        assert!(unpack_err_text.contains("unpack missing delta base"));
        assert!(unpack_err_text.contains("ng refs/heads/main unpack failed"));

        // Non-atomic commit: reports rejected commands while applying valid
        // ref.
        let commit_resp = h_off
            .service
            .commit_streaming_receive_pack(
                CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
                OffloadedReceivePackResult {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Advance { old: c1, new: c2 },
                    }],
                    rejected_commands: vec![
                        RejectedRefCommand {
                            raw_ref: "refs/tngl/forged".into(),
                            reason: "ref namespace is reserved by knot".into(),
                        },
                        RejectedRefCommand {
                            raw_ref: "refs/heads/bad..name".into(),
                            reason: "invalid ref name".into(),
                        },
                    ],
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
        let commit_text = String::from_utf8_lossy(body_bytes(&commit_resp));
        assert!(commit_text.contains("unpack ok"));
        assert!(commit_text.contains("ng refs/tngl/forged ref namespace is reserved by knot"));
        assert!(commit_text.contains("ng refs/heads/bad..name invalid ref name"));
        assert!(commit_text.contains("ok refs/heads/main"));

        // Stale CAS commit reports ng.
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
        assert!(String::from_utf8_lossy(body_bytes(&cas_resp)).contains("ng refs/heads/main"));
    });
}

#[test]
fn post_ingest_quota_rejects_expanded_offload_pack_and_cleans_up_r2() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        assert!(pack1.len() < 2048);

        let quota_objects = Arc::new(MemObjects::new());
        let expanding = StubOffload::expanding(c1, 4096, Arc::clone(&quota_objects));
        let h_quota = Harness::with_objects_and_config(Arc::clone(&quota_objects), move |cfg| {
            cfg.compute_offload = Some(expanding);
            cfg.compute_offload_threshold_bytes = 1;
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(2048),
                max_owner_bytes: None,
            };
        });

        let q_did = h_quota.create_repo("quota-expand", false, "qexp-cr").await;
        let q_push = h_quota
            .push_pack(
                &q_did,
                Oid::null(ObjectFormat::Sha1),
                c1,
                "refs/heads/main",
                "report-status",
                &pack1,
                "qexp-push",
            )
            .await;
        assert_eq!(q_push.status, StatusCode::INSUFFICIENT_STORAGE);
        assert!(
            quota_objects
                .head(&format!("packs/{q_did}/offload-pack-1.pack"))
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn stateless_compute_compact_requires_snapshot_and_returns_swap_tx() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.compaction_policy = prusik_git::CompactionPolicy {
                min_l0_packs: 2,
                max_l0_bytes: u64::MAX,
                retire_grace_secs: 600,
            };
        });
        let did_str = h.create_repo("compute-stateless", false, "cs-cr").await;
        let repo_did = RepoDid::new(&did_str).unwrap();

        let (c1, pack1) = make_single_file_commit("a.txt", b"one", "c1");
        let (c2, pack2) = make_single_file_commit("b.txt", b"two", "c2");
        assert_eq!(
            h.push_pack(
                &did_str,
                Oid::null(ObjectFormat::Sha1),
                c1,
                "refs/heads/main",
                "report-status",
                &pack1,
                "cs-p1",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.push_pack(
                &did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/dev",
                "report-status",
                &pack2,
                "cs-p2",
            )
            .await
            .status,
            StatusCode::OK
        );

        let mut stateless_ctx = h.service.compute_context();
        stateless_ctx.meta = None;
        stateless_ctx.registry = None;

        // Without local meta AND without snapshot_key -> fails fast with 400.
        let missing_err = compute::execute_compact(
            &stateless_ctx,
            CompactionRequest {
                repo_did: repo_did.clone(),
                object_format: Some(ObjectFormat::Sha1),
                retire_grace_secs: None,
                snapshot_key: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(missing_err.status(), StatusCode::BAD_REQUEST);

        // Stage snapshot in ObjectStore -> stateless compaction succeeds and
        // returns populated swap_tx.
        let snap_key = h.service.stage_git_snapshot(&repo_did).await.unwrap();
        let summary = compute::execute_compact(
            &stateless_ctx,
            CompactionRequest {
                repo_did: repo_did.clone(),
                object_format: Some(ObjectFormat::Sha1),
                retire_grace_secs: None,
                snapshot_key: Some(snap_key),
            },
        )
        .await
        .unwrap();
        assert_eq!(summary.packs_retired, 2);
        assert_eq!(summary.packs_merged, 2);
        let swap_tx = summary
            .swap_tx
            .expect("stateless execute_compact must return swap_tx");
        assert_eq!(swap_tx.retire_pack_ids.len(), 2);

        // Verify SnapshotGitMetaReader returns Err(NotFound) on repo mismatch.
        let snapshot = h.meta.export_git_snapshot(&repo_did).await.unwrap();
        let reader = compute::SnapshotGitMetaReader::new(repo_did.clone(), snapshot);
        let other = RepoDid::new("did:plc:otherrepo000000000000000").unwrap();
        assert!(matches!(
            reader.get_commit(&other, c1).await,
            Err(PortError::NotFound(_))
        ));
    });
}
