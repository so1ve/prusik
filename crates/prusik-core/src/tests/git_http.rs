use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures::StreamExt;
use futures::executor::block_on;
use http::{Method, StatusCode, header};
use prusik_atproto::repo::decode_car;
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, MAX_SIDEBAND_DATA, PktLine, SideBandMode, SidebandChannel,
    V1UploadCaps, V2FetchResponseOpts, format_v1_upload_pack_response, format_v2_fetch_response,
    pack_object_key, parse_pkt_lines, parse_sideband, write_delim, write_flush, write_str,
};
use prusik_ports::{
    ArchiveWireMode, ByteStream, Clock, CompactionRequest, GitMetaReader, ObjectStore,
    OffloadedReceivePackResult, PackIndex, PackLocation, PackMeta, PackState, PortError,
    PreparedPackSummary, PresignMethod, PresignRequest, PresignedUrl, PushCommitTx, PushPack,
    PutOptions, ReceivePackCaps, RegistryStore, RejectedRefCommand, RepoMetaStore,
    ReportStatusMode, decode_git_snapshot_ndjson_gz,
};
use prusik_protocol::lfs::{self, LfsSweepOutcome};
use prusik_types::{
    ObjectFormat, ObjectKind, Oid, RefName, RefTransition, RepoDid, Sha256Digest, StorageQuota,
    UnixSeconds,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use super::harness::*;
use crate::domain::{compute, lfs as domain_lfs};
use crate::transport::transfer;
use crate::{
    ComputeStreamSpec, CoreBody, CoreRequest, GitPackStreamFraming, GitPackStreamSpec,
    frame_git_pack_stream,
};

#[derive(Deserialize)]
struct RefsRecordBlock {
    #[serde(rename = "$type")]
    kind: String,
    refs: Bytes,
}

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
        assert!(
            json_body(&health)["version"]
                .as_str()
                .unwrap()
                .starts_with("prusik ")
        );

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
            h.service.knot_id.as_str(),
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
            serde_ipld_dagcbor::from_slice::<RefsRecordBlock>(raw)
                .ok()
                .is_some_and(|block| {
                    block.kind == "org.tangled.git.refs"
                        && std::str::from_utf8(&block.refs)
                            .is_ok_and(|s| s.contains(&format!("{} refs/heads/main", c2.to_hex())))
                })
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
                h.service.knot_id.as_str(),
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
        assert_eq!(lfs::MAX_BATCH_OBJECTS, 100);
        assert_eq!(lfs::DEFAULT_PRESIGN_EXPIRES_SECS, 900);
        assert_eq!(bu_json["objects"][0].get("authenticated"), None);
        assert!(
            bu_json["objects"][0]["actions"]["upload"]["href"]
                .as_str()
                .is_some()
        );
        assert!(bu_json["objects"][0]["actions"].get("verify").is_none());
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
        assert_eq!(
            up_action["expires_in"].as_u64(),
            Some(lfs::DEFAULT_PRESIGN_EXPIRES_SECS)
        );
        let verify_action = &ps_up_json["objects"][0]["actions"]["verify"];
        assert_eq!(
            verify_action["href"].as_str(),
            Some(format!("https://knot.example.com/{p_did}/info/lfs/objects/verify").as_str())
        );
        let verify_auth = verify_action["header"]["Authorization"]
            .as_str()
            .expect("presigned upload verify action must carry Authorization header");
        assert!(verify_auth.starts_with("PrusikLfsVerify "));
        assert_ne!(verify_auth, format!("Bearer {p_tok}"));
        assert_eq!(
            verify_action["expires_in"].as_u64(),
            Some(lfs::VERIFY_TOKEN_EXPIRES_SECS)
        );
        assert_eq!(lfs::VERIFY_TOKEN_EXPIRES_SECS, 1800);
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
                &pack2,
                "cmp-push-2",
            )
            .await
            .status,
            StatusCode::OK
        );

        assert!(h.meta.compaction_scheduled_count(&repo_did) >= 1);

        let keep_ingested = prusik_git::ingest_pack(
            pack_keep.clone(),
            "keep-l0",
            ObjectFormat::Sha1,
            h.service.config.pack_limits,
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
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: "keep-l0".into(),
                            level: 0,
                            byte_size: pack_keep.len() as u64,
                            object_count: keep_ingested.object_count,
                            inline_bytes: Some(pack_keep),
                            state: PackState::Active,
                            created_at_secs: UnixSeconds::new(h.now_secs),
                            clean: false,
                        },
                        index: PackIndex::Inline {
                            objects: keep_ingested.objects,
                            commits: keep_ingested.commits,
                        },
                    }),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                    reflog: None,
                },
            )
            .await
            .unwrap();

        let summary = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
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
fn compute_offload_delegates_compaction_and_cleans_staging() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let offload = StubCompactionOffload::new(c1);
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
                &pack1,
                "off-push",
            )
            .await;
        assert_eq!(off_push.status, StatusCode::OK);
        let pushed_pack_id = h_off
            .meta
            .list_pack_headers(&off_did)
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .pack_id;
        offload.set_retire_pack_id(pushed_pack_id.clone());

        let off_cmp = compute::run_compaction(&h_off.service, &off_did)
            .await
            .unwrap();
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

        let off_packs = h_off.meta.list_packs(&off_did).await.unwrap();
        assert!(
            off_packs
                .iter()
                .any(|p| p.pack_id == "offload-l1" && p.state == PackState::Active)
        );
        assert!(
            off_packs
                .iter()
                .any(|p| p.pack_id == pushed_pack_id && p.state != PackState::Active)
        );
    });
}

#[test]
fn streaming_receive_pack_enforces_auth_reserved_refs_cas_and_atomic_rollback() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let (c2, _pack2) = make_single_file_commit("b.txt", b"v2", "c2");
        let offload = StubCompactionOffload::new(c1);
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
                    &pack1,
                    "str-seed",
                )
                .await
                .status,
            StatusCode::OK
        );

        // Unauthorized prepare rejects without staging any snapshot.
        let unauth_err = transfer::prepare_streaming_receive_pack(
            &h_off.service,
            CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new()),
        )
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
        let plan = transfer::prepare_streaming_receive_pack(
            &h_off.service,
            CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
        )
        .await
        .unwrap();
        assert_eq!(plan.repo_did, off_did);
        assert!(plan.snapshot_key.ends_with(".ndjson.gz"));
        let staged_bytes = h_off
            .objects
            .get(&plan.snapshot_key)
            .await
            .unwrap()
            .unwrap();
        let staged_snap = decode_git_snapshot_ndjson_gz(&staged_bytes).unwrap();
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
        let atomic_resp = transfer::commit_streaming_receive_pack(
            &h_off.service,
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
                    report_status: ReportStatusMode::V1,
                    atomic: true,
                    ..ReceivePackCaps::default()
                },
                push_options: Vec::new(),
                pack: Some(PreparedPackSummary {
                    pack_id: "atomic-abort-p1".into(),
                    byte_size: 11,
                    object_count: 1,
                    index: PackIndex::Inline {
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
                    },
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
        let unpack_err_resp = transfer::commit_streaming_receive_pack(
            &h_off.service,
            CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
            OffloadedReceivePackResult {
                ref_updates: vec![prusik_ports::RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Advance { old: c1, new: c2 },
                }],
                rejected_commands: Vec::new(),
                caps: ReceivePackCaps {
                    report_status: ReportStatusMode::V1,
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
        let commit_resp = transfer::commit_streaming_receive_pack(
            &h_off.service,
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
                    report_status: ReportStatusMode::V1,
                    ..ReceivePackCaps::default()
                },
                push_options: vec!["ci.skip".into()],
                pack: Some(PreparedPackSummary {
                    pack_id: "stream-p1".into(),
                    byte_size: 256,
                    object_count: 1,
                    index: PackIndex::Inline {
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
                    },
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
        let cas_resp = transfer::commit_streaming_receive_pack(
            &h_off.service,
            CoreRequest::post(format!("/{off_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {off_tok}")),
            OffloadedReceivePackResult {
                ref_updates: vec![prusik_ports::RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Advance { old: c1, new: c2 },
                }],
                rejected_commands: Vec::new(),
                caps: ReceivePackCaps {
                    report_status: ReportStatusMode::V1,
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
fn streaming_receive_pack_quota_rejects_oversized_pack_and_cleans_up_r2() {
    block_on(async {
        let (c1, _pack1) = make_single_file_commit("a.txt", b"v1", "c1");

        let quota_objects = Arc::new(MemObjects::new());
        let h_quota = Harness::with_objects_and_config(Arc::clone(&quota_objects), |cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(2048),
                max_owner_bytes: None,
            };
        });

        let q_did = h_quota.create_repo("quota-expand", false, "qexp-cr").await;
        let q_tok = h_quota.jwt(
            &h_quota.alice_signer,
            &h_quota.alice,
            &q_did,
            "org.tangled.git.receivePack",
            "qexp-push",
        );
        let pack_key = format!("packs/{q_did}/offload-pack-1.pack");
        quota_objects
            .put(
                &pack_key,
                Bytes::from_static(b"OFFLOAD-PACK"),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let q_push = transfer::commit_streaming_receive_pack(
            &h_quota.service,
            CoreRequest::post(format!("/{q_did}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {q_tok}")),
            OffloadedReceivePackResult {
                ref_updates: vec![prusik_ports::RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: c1 },
                }],
                rejected_commands: Vec::new(),
                caps: ReceivePackCaps {
                    report_status: ReportStatusMode::V1,
                    ..ReceivePackCaps::default()
                },
                push_options: Vec::new(),
                pack: Some(PreparedPackSummary {
                    pack_id: "offload-pack-1".into(),
                    byte_size: 4096,
                    object_count: 1,
                    index: PackIndex::Inline {
                        objects: vec![PackLocation {
                            oid: c1,
                            kind: ObjectKind::Commit,
                            pack_id: "offload-pack-1".into(),
                            pack_offset: 12,
                            compressed_len: 10,
                            uncompressed_len: 20,
                            delta_base: None,
                        }],
                        commits: Vec::new(),
                    },
                }),
                unpack_error: None,
            },
        )
        .await;
        assert_eq!(q_push.status, StatusCode::INSUFFICIENT_STORAGE);
        assert!(quota_objects.head(&pack_key).await.unwrap().is_none());
    });
}

#[test]
fn stateless_compute_compact_reads_snapshot_and_returns_plan() {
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
                &pack2,
                "cs-p2",
            )
            .await
            .status,
            StatusCode::OK
        );

        let stateless_ctx = h.compute_context();

        // Missing snapshot object -> fails fast with 404.
        let missing_err = compute::execute_compact(
            &stateless_ctx,
            CompactionRequest {
                repo_did: repo_did.clone(),
                object_format: ObjectFormat::Sha1,
                snapshot_key: "staging/snapshots/missing.ndjson.gz".into(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(missing_err.status(), StatusCode::NOT_FOUND);

        // Stage snapshot in ObjectStore -> stateless compaction succeeds and
        // returns populated CompactionPlan.
        let snap_key = compute::stage_git_snapshot(&h.service, &repo_did, true)
            .await
            .unwrap();
        assert!(snap_key.ends_with(".ndjson.gz"));
        let res = compute::execute_compact(
            &stateless_ctx,
            CompactionRequest {
                repo_did: repo_did.clone(),
                object_format: ObjectFormat::Sha1,
                snapshot_key: snap_key.clone(),
            },
        )
        .await
        .unwrap();
        assert_eq!(res.summary.packs_retired, 2);
        let plan = res
            .plan
            .expect("stateless execute_compact must return CompactionPlan");
        assert_eq!(plan.retire_pack_ids.len(), 2);

        // Verify SnapshotGitMetaReader count_reachable_commits and NotFound on
        // repo mismatch.
        let snap_bytes = h.objects.get(&snap_key).await.unwrap().unwrap();
        let snapshot = decode_git_snapshot_ndjson_gz(&snap_bytes).unwrap();
        let reader = compute::SnapshotGitMetaReader::new(repo_did.clone(), snapshot);
        assert_eq!(
            reader.count_reachable_commits(&repo_did, c1).await.unwrap(),
            1
        );
        assert_eq!(
            reader
                .count_reachable_commits(&repo_did, Oid::null(ObjectFormat::Sha1))
                .await
                .unwrap(),
            0
        );
        let other = RepoDid::new("did:plc:otherrepo000000000000000").unwrap();
        assert!(matches!(
            reader.get_commit(&other, c1).await,
            Err(PortError::NotFound(_))
        ));
        assert!(matches!(
            reader.count_reachable_commits(&other, c1).await,
            Err(PortError::NotFound(_))
        ));
    });
}

#[test]
fn git_lfs_presigned_upload_binds_sigv4_constraints_verify_action_and_batch_quota() {
    block_on(async {
        let captured: Arc<Mutex<Vec<PresignRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);
        let objects = Arc::new(MemObjects::new().with_presigner(move |req| {
            captured_clone.lock().unwrap().push(req.clone());
            let mut headers = Vec::new();
            if let Some(ct) = req.content_type {
                headers.push(("content-type".to_owned(), ct));
            }
            if let Some(sum) = req.checksum_sha256_b64 {
                headers.push(("x-amz-checksum-sha256".to_owned(), sum));
            }
            if req.if_none_match_star {
                headers.push(("if-none-match".to_owned(), "*".to_owned()));
            }
            Ok(Some(PresignedUrl {
                url: Url::parse(&format!("https://r2.example.com/put/{}", req.key)).unwrap(),
                headers,
            }))
        }));

        let h = Harness::with_objects_and_config(objects, |cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(1000),
                max_owner_bytes: None,
            };
        });
        let repo_did = h.create_repo("lfs-quota", false, "lfs-q-cr").await;
        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "lfs-q-rw",
        );

        let d1 = Sha256Digest::hash(b"object-one");
        let d2 = Sha256Digest::hash(b"object-two");
        let d3 = Sha256Digest::hash(b"object-three");

        let resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [
                            { "oid": d1.to_hex(), "size": 600 },
                            { "oid": d1.to_hex(), "size": 600 },
                            { "oid": d1.to_hex(), "size": 700 },
                            { "oid": d2.to_hex(), "size": 400 },
                            { "oid": d3.to_hex(), "size": 1 }
                        ],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let body = json_body(&resp);
        let objs = body["objects"].as_array().unwrap();
        assert_eq!(objs.len(), 5);

        // Object 0 (600B) + duplicate Object 1 (600B): deduplicated in quota,
        // both get upload + verify with knot-signed PrusikLfsVerify token (NOT
        // echoed Bearer JWT).
        for idx in [0, 1] {
            assert_eq!(objs[idx]["authenticated"], true);
            assert_eq!(
                objs[idx]["actions"]["upload"]["expires_in"].as_u64(),
                Some(lfs::DEFAULT_PRESIGN_EXPIRES_SECS)
            );
            assert_eq!(
                objs[idx]["actions"]["verify"]["href"].as_str(),
                Some(
                    format!("https://knot.example.com/{repo_did}/info/lfs/objects/verify").as_str()
                )
            );
            let verify_auth = objs[idx]["actions"]["verify"]["header"]["Authorization"]
                .as_str()
                .expect("presigned verify action must carry PrusikLfsVerify Authorization");
            assert!(verify_auth.starts_with("PrusikLfsVerify "));
            assert_ne!(verify_auth, format!("Bearer {tok}"));
            assert_eq!(
                objs[idx]["actions"]["verify"]["expires_in"].as_u64(),
                Some(lfs::VERIFY_TOKEN_EXPIRES_SECS)
            );
        }
        // Object 2: duplicate OID with conflicting size -> 422.
        assert_eq!(objs[2]["error"]["code"], 422);
        assert!(objs[2].get("actions").is_none());

        // Object 3 (400B): cumulative 600 + 400 == 1000 fits quota -> allowed.
        assert_eq!(objs[3]["authenticated"], true);
        assert!(objs[3]["actions"]["upload"]["href"].as_str().is_some());
        assert!(objs[3]["actions"]["verify"]["href"].as_str().is_some());
        assert!(
            objs[3]["actions"]["verify"]["header"]["Authorization"]
                .as_str()
                .is_some_and(|v| v.starts_with("PrusikLfsVerify "))
        );
        assert_eq!(
            objs[3]["actions"]["verify"]["expires_in"].as_u64(),
            Some(lfs::VERIFY_TOKEN_EXPIRES_SECS)
        );

        // Object 4 (1B): cumulative 1001 > 1000 -> 507, NO upload/verify URLs!
        assert_eq!(objs[4]["error"]["code"], 507);
        assert!(objs[4].get("actions").is_none());

        // Presign was called ONLY for d1 (once) and d2 (never for duplicate or
        // quota-rejected d3) with all SigV4 integrity/size/conditional fields.
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].method, PresignMethod::Put);
        assert_eq!(reqs[0].expires_secs, 900);
        assert_eq!(
            reqs[0].content_type.as_deref(),
            Some("application/octet-stream")
        );
        assert_eq!(reqs[0].content_length, Some(600));
        assert_eq!(
            reqs[0].checksum_sha256_b64.as_deref(),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(d1.bytes())
                    .as_str()
            )
        );
        assert!(reqs[0].if_none_match_star);

        assert_eq!(reqs[1].content_length, Some(400));
        assert_eq!(
            reqs[1].checksum_sha256_b64.as_deref(),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(d2.bytes())
                    .as_str()
            )
        );
        assert!(reqs[1].if_none_match_star);
    });
}

#[test]
fn git_lfs_verify_auth_validation_quota_commit_and_idempotency() {
    block_on(async {
        let raw_objects = Arc::new(MemObjects::new());
        let counting = SpyObjectStore::new(Arc::clone(&raw_objects));
        let h = Harness::with_object_store_and_config(
            Arc::clone(&raw_objects),
            Arc::clone(&counting) as Arc<dyn ObjectStore>,
            |cfg| {
                cfg.storage_quota = StorageQuota {
                    max_repo_bytes: Some(100),
                    max_owner_bytes: None,
                };
            },
        );

        let pub_did = h.create_repo("verify-pub", false, "ver-pub-cr").await;
        let priv_did = h.create_repo("verify-priv", true, "ver-priv-cr").await;
        let pub_repo = RepoDid::new(&pub_did).unwrap();

        let alice_rw = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did,
            "org.tangled.git.receivePack",
            "ver-alice-rw",
        );
        let alice_ro = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did,
            "org.tangled.git.uploadPack",
            "ver-alice-ro",
        );
        let bob_pub_rw = h.jwt(
            &h.bob_signer,
            &h.bob,
            &pub_did,
            "org.tangled.git.receivePack",
            "ver-bob-pub-rw",
        );
        let bob_priv_rw = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "org.tangled.git.receivePack",
            "ver-bob-priv-rw",
        );

        let ok_payload = vec![0xABu8; 40];
        let ok_digest = Sha256Digest::hash(&ok_payload);
        let ok_oid = ok_digest.to_hex();
        let ok_key = format!("lfs/{pub_did}/{ok_oid}");
        let valid_body = serde_json::to_vec(&json!({
            "oid": ok_oid,
            "size": ok_payload.len(),
        }))
        .unwrap();

        // Auth checks: anonymous -> 401, read-only token -> 401,
        // non-writer on public -> 403, stranger on private -> 404, GET -> 405.
        let anon = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{pub_did}/info/lfs/objects/verify"),
                valid_body.clone(),
            ))
            .await;
        assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            anon.header_str(&header::WWW_AUTHENTICATE),
            Some("Basic realm=\"knot\"")
        );

        let ro_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_ro}")),
            )
            .await;
        assert_eq!(ro_resp.status, StatusCode::UNAUTHORIZED);

        let bob_pub_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_pub_rw}")),
            )
            .await;
        assert_eq!(bob_pub_resp.status, StatusCode::FORBIDDEN);

        let bob_priv_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{priv_did}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_priv_rw}")),
            )
            .await;
        assert_eq!(bob_priv_resp.status, StatusCode::NOT_FOUND);

        let wrong_method = h
            .service
            .handle_http(CoreRequest::get(format!(
                "/{pub_did}/info/lfs/objects/verify"
            )))
            .await;
        assert_eq!(wrong_method.status, StatusCode::METHOD_NOT_ALLOWED);

        // Body size & payload validation.
        let body_too_large = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    vec![b' '; 4097],
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(body_too_large.status, StatusCode::PAYLOAD_TOO_LARGE);

        let bad_oid = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    serde_json::to_vec(&json!({ "oid": "not-sha256", "size": 10 })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(bad_oid.status, StatusCode::UNPROCESSABLE_ENTITY);

        let huge_declared = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    serde_json::to_vec(&json!({
                        "oid": ok_oid,
                        "size": lfs::DEFAULT_MAX_OBJECT_BYTES + 1,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(huge_declared.status, StatusCode::PAYLOAD_TOO_LARGE);

        // Missing in object store -> 404.
        let missing = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);

        // Present with mismatched size -> 422.
        raw_objects.insert(&ok_key, ok_payload.clone());
        let size_mismatch = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    serde_json::to_vec(&json!({ "oid": ok_oid, "size": 41 })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(size_mismatch.status, StatusCode::UNPROCESSABLE_ENTITY);

        // Over-quota object (120 > 100) -> 507 + deletes unverified R2 object!
        let over_payload = vec![0xCDu8; 120];
        let over_digest = Sha256Digest::hash(&over_payload);
        let over_oid = over_digest.to_hex();
        let over_key = format!("lfs/{pub_did}/{over_oid}");
        raw_objects.insert(&over_key, over_payload.clone());

        let over_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    serde_json::to_vec(&json!({
                        "oid": over_oid,
                        "size": over_payload.len(),
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(over_resp.status, StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(
            over_resp.header_str(&header::CONTENT_TYPE),
            Some(lfs::BATCH_MEDIA_TYPE)
        );
        assert!(
            !raw_objects.contains(&over_key),
            "over-quota verify must delete unverified object from store"
        );
        assert!(
            h.meta
                .lookup_lfs_objects(&pub_repo, &[over_digest])
                .await
                .unwrap()
                .is_empty()
        );

        // Happy path: commits `lfs_objects` + syncs storage bytes.
        let ok_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(ok_resp.status, StatusCode::OK);
        assert_eq!(
            ok_resp.header_str(&header::CONTENT_TYPE),
            Some(lfs::BATCH_MEDIA_TYPE)
        );
        assert_eq!(
            h.meta
                .lookup_lfs_objects(&pub_repo, &[ok_digest])
                .await
                .unwrap()
                .get(&ok_digest),
            Some(&40)
        );
        assert_eq!(h.meta.storage_usage(&pub_repo).await.unwrap().lfs_bytes, 40);
        assert_eq!(
            h.registry.owner_storage_bytes(&h.alice).await.unwrap(),
            h.meta.storage_usage(&pub_repo).await.unwrap().total_bytes()
        );

        // Idempotent retry & recorded size-mismatch check make ZERO R2 heads.
        counting.reset_heads();
        let retry_ok = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{pub_did}/info/lfs/objects/verify"), valid_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(retry_ok.status, StatusCode::OK);
        assert_eq!(counting.head_count(), 0);

        let retry_bad_size = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{pub_did}/info/lfs/objects/verify"),
                    serde_json::to_vec(&json!({ "oid": ok_oid, "size": 99 })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_rw}")),
            )
            .await;
        assert_eq!(retry_bad_size.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(counting.head_count(), 0);
    });
}

#[test]
fn git_lfs_authoritative_index_zero_head_downloads_and_blocks_unverified() {
    block_on(async {
        let captured: Arc<Mutex<Vec<PresignRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);
        let raw_objects = Arc::new(MemObjects::new().with_presigner(move |req| {
            captured_clone.lock().unwrap().push(req.clone());
            Ok(Some(PresignedUrl {
                url: Url::parse(&format!("https://r2.example.com/get/{}", req.key)).unwrap(),
                headers: Vec::new(),
            }))
        }));
        let counting = SpyObjectStore::new(Arc::clone(&raw_objects));
        let h = Harness::with_object_store_and_config(
            Arc::clone(&raw_objects),
            Arc::clone(&counting) as Arc<dyn ObjectStore>,
            |_| {},
        );

        let repo_did = h.create_repo("lfs-index", false, "lfs-idx-cr").await;
        let repo_typed = RepoDid::new(&repo_did).unwrap();

        let verified_bytes = b"verified-lfs-content".to_vec();
        let verified_digest = Sha256Digest::hash(&verified_bytes);
        let verified_oid = verified_digest.to_hex();
        raw_objects.insert(
            format!("lfs/{repo_did}/{verified_oid}"),
            verified_bytes.clone(),
        );
        h.meta
            .record_lfs_object(&repo_typed, verified_digest, verified_bytes.len() as u64)
            .await
            .unwrap();

        // Present in R2, NOT recorded in `lfs_objects` (abandoned/unverified).
        let unverified_bytes = b"unverified-r2-blob".to_vec();
        let unverified_digest = Sha256Digest::hash(&unverified_bytes);
        let unverified_oid = unverified_digest.to_hex();
        raw_objects.insert(
            format!("lfs/{repo_did}/{unverified_oid}"),
            unverified_bytes.clone(),
        );

        counting.reset_heads();
        let dl_batch = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did}/info/lfs/objects/batch"),
                serde_json::to_vec(&json!({
                    "operation": "download",
                    "objects": [
                        { "oid": verified_oid, "size": verified_bytes.len() },
                        { "oid": verified_oid, "size": verified_bytes.len() + 1 },
                        { "oid": unverified_oid, "size": unverified_bytes.len() }
                    ],
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(dl_batch.status, StatusCode::OK);
        assert_eq!(
            counting.head_count(),
            0,
            "batch download must rely on lfs_objects with 0 R2 head calls"
        );

        let dl_json = json_body(&dl_batch);
        let objs = dl_json["objects"].as_array().unwrap();
        assert_eq!(objs[0]["authenticated"], true);
        assert_eq!(
            objs[0]["actions"]["download"]["expires_in"].as_u64(),
            Some(900)
        );
        assert_eq!(objs[1]["error"]["code"], 422);
        assert_eq!(objs[2]["error"]["code"], 404);

        {
            let reqs = captured.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert_eq!(reqs[0].method, PresignMethod::Get);
            assert_eq!(reqs[0].expires_secs, 900);
            assert_eq!(reqs[0].content_length, None);
            assert_eq!(reqs[0].checksum_sha256_b64, None);
            assert!(!reqs[0].if_none_match_star);
        }

        // Direct GET and HEAD block unverified R2 blobs with 0 R2 head calls.
        let unverified_get = h
            .service
            .handle_http(CoreRequest::get(format!(
                "/{repo_did}/info/lfs/objects/{unverified_oid}"
            )))
            .await;
        assert_eq!(unverified_get.status, StatusCode::NOT_FOUND);
        let unverified_head = h
            .service
            .handle_http(CoreRequest::new(
                Method::HEAD,
                format!("/{repo_did}/info/lfs/objects/{unverified_oid}"),
            ))
            .await;
        assert_eq!(unverified_head.status, StatusCode::NOT_FOUND);
        assert_eq!(counting.head_count(), 0);

        // Verified direct GET succeeds.
        let verified_get = h
            .service
            .handle_http(CoreRequest::get(format!(
                "/{repo_did}/info/lfs/objects/{verified_oid}"
            )))
            .await;
        assert_eq!(verified_get.status, StatusCode::OK);
        assert_eq!(
            h.resolve_body(&verified_get.body).await.as_ref(),
            verified_bytes.as_slice()
        );
    });
}

#[test]
fn git_lfs_batch_upload_reconciles_interrupted_presigned_upload() {
    block_on(async {
        let raw_objects = Arc::new(MemObjects::new().with_presigner(|req| {
            Ok(Some(PresignedUrl {
                url: Url::parse(&format!("https://r2.example.com/put/{}", req.key)).unwrap(),
                headers: Vec::new(),
            }))
        }));
        let counting = SpyObjectStore::new(Arc::clone(&raw_objects));
        let h = Harness::with_object_store_and_config(
            Arc::clone(&raw_objects),
            Arc::clone(&counting) as Arc<dyn ObjectStore>,
            |cfg| {
                cfg.storage_quota = StorageQuota {
                    max_repo_bytes: Some(100),
                    max_owner_bytes: None,
                };
            },
        );

        let repo_did = h.create_repo("lfs-recover", false, "lfs-rec-cr").await;
        let repo_typed = RepoDid::new(&repo_did).unwrap();
        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "lfs-rec-rw",
        );

        let ok_bytes = vec![1u8; 40];
        let ok_digest = Sha256Digest::hash(&ok_bytes);
        let ok_oid = ok_digest.to_hex();
        raw_objects.insert(format!("lfs/{repo_did}/{ok_oid}"), ok_bytes);

        let over_bytes = vec![2u8; 120];
        let over_digest = Sha256Digest::hash(&over_bytes);
        let over_oid = over_digest.to_hex();
        let over_key = format!("lfs/{repo_did}/{over_oid}");
        raw_objects.insert(&over_key, over_bytes);

        let stale_bytes = vec![3u8; 10];
        let corrupt_digest = Sha256Digest::hash(&[3u8; 30]);
        let corrupt_oid = corrupt_digest.to_hex();
        let corrupt_key = format!("lfs/{repo_did}/{corrupt_oid}");
        raw_objects.insert(&corrupt_key, stale_bytes);

        let resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [
                            { "oid": ok_oid, "size": 40 },
                            { "oid": over_oid, "size": 120 },
                            { "oid": corrupt_oid, "size": 30 }
                        ],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let body = json_body(&resp);
        let objs = body["objects"].as_array().unwrap();

        // 1. Interrupted upload with matching size reconciled & actions
        //    omitted.
        assert_eq!(objs[0]["authenticated"], true);
        assert!(objs[0].get("actions").is_none());
        assert_eq!(
            h.meta
                .lookup_lfs_objects(&repo_typed, &[ok_digest])
                .await
                .unwrap()
                .get(&ok_digest),
            Some(&40)
        );

        // 2. Interrupted upload exceeding quota -> 507 + R2 object cleaned up.
        assert_eq!(objs[1]["error"]["code"], 507);
        assert!(!raw_objects.contains(&over_key));

        // 3. Stale mismatched R2 blob deleted and fresh upload+verify issued.
        assert!(!raw_objects.contains(&corrupt_key));
        assert!(objs[2]["actions"]["upload"]["href"].as_str().is_some());
        assert!(objs[2]["actions"]["verify"]["href"].as_str().is_some());

        // Subsequent retry for reconciled object hits `lfs_objects` with 0
        // heads.
        counting.reset_heads();
        let retry = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [{ "oid": ok_oid, "size": 40 }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await;
        assert_eq!(retry.status, StatusCode::OK);
        assert!(json_body(&retry)["objects"][0].get("actions").is_none());
        assert_eq!(counting.head_count(), 0);
    });
}

#[test]
fn git_lfs_orphan_gc_sweeps_unverified_and_unreferenced_objects() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("lfs-gc", false, "lfs-gc-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "lfs-gc-rw",
        );

        // 1. sweep_unverified_lfs respects 1h grace & preserves verified
        //    objects.
        let verified_old_bytes = b"verified-old-object".to_vec();
        let verified_old_digest = Sha256Digest::hash(&verified_old_bytes);
        let verified_old_oid = verified_old_digest.to_hex();
        let verified_old_key = format!("lfs/{repo_did_str}/{verified_old_oid}");
        h.objects.insert_with_last_modified(
            &verified_old_key,
            verified_old_bytes.clone(),
            Some(UnixSeconds::new(
                h.now_secs - lfs::LFS_UNVERIFIED_GRACE_SECS - 100,
            )),
        );
        h.meta
            .record_lfs_object(
                &repo_did,
                verified_old_digest,
                verified_old_bytes.len() as u64,
            )
            .await
            .unwrap();

        let fresh_unverified_oid = Sha256Digest::hash(b"fresh-unverified").to_hex();
        let fresh_unverified_key = format!("lfs/{repo_did_str}/{fresh_unverified_oid}");
        h.objects.insert_with_last_modified(
            &fresh_unverified_key,
            b"fresh".as_slice(),
            Some(UnixSeconds::new(
                h.now_secs - lfs::LFS_UNVERIFIED_GRACE_SECS + 10,
            )),
        );

        let stale_unverified_oid = Sha256Digest::hash(b"stale-unverified").to_hex();
        let stale_unverified_key = format!("lfs/{repo_did_str}/{stale_unverified_oid}");
        h.objects.insert_with_last_modified(
            &stale_unverified_key,
            b"stale".as_slice(),
            Some(UnixSeconds::new(
                h.now_secs - lfs::LFS_UNVERIFIED_GRACE_SECS,
            )),
        );

        let no_ts_unverified_oid = Sha256Digest::hash(b"no-ts-unverified").to_hex();
        let no_ts_unverified_key = format!("lfs/{repo_did_str}/{no_ts_unverified_oid}");
        h.objects
            .insert_with_last_modified(&no_ts_unverified_key, b"nots".as_slice(), None);

        let swept_unverified = domain_lfs::sweep_unverified_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            swept_unverified,
            LfsSweepOutcome {
                deleted: 1,
                next_due_at: Some(UnixSeconds::new(h.now_secs + 10)),
            }
        );
        assert!(!h.objects.contains(&stale_unverified_key));
        assert!(h.objects.contains(&verified_old_key));
        assert!(h.objects.contains(&fresh_unverified_key));
        assert!(h.objects.contains(&no_ts_unverified_key));

        // 2. sweep_unreferenced_lfs & run_compaction integration:
        //    - live_main_oid referenced on refs/heads/main
        //    - live_keep_oid referenced on refs/tngl/keep/patch-lfs
        //    - verified_old_oid unreferenced (>= 24h after clock advance ->
        //      GC'd)
        //    - fresh_orphan_oid unreferenced (< 24h -> preserved)
        let live_main_bytes = b"live-main-lfs-binary".to_vec();
        let live_main_digest = Sha256Digest::hash(&live_main_bytes);
        let live_main_oid = live_main_digest.to_hex();

        let live_keep_bytes = b"live-keep-lfs-binary".to_vec();
        let live_keep_digest = Sha256Digest::hash(&live_keep_bytes);
        let live_keep_oid = live_keep_digest.to_hex();

        for (oid, bytes) in [
            (&live_main_oid, &live_main_bytes),
            (&live_keep_oid, &live_keep_bytes),
        ] {
            let put = h
                .service
                .handle_http(
                    CoreRequest::put(
                        format!("/{repo_did_str}/info/lfs/objects/{oid}"),
                        bytes.clone(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}"))
                    .with_header(header::CONTENT_LENGTH, &bytes.len().to_string()),
                )
                .await;
            assert_eq!(put.status, StatusCode::OK);
        }

        // Push main commit with a Git LFS pointer to `live_main_oid` AND a
        // large non-pointer blob (> 1024 bytes).
        let main_pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{live_main_oid}\nsize {}\n",
            live_main_bytes.len()
        );
        let big_blob = vec![b'X'; 2048];
        let ptr_oid = compute_object_oid(
            ObjectFormat::Sha1,
            ObjectKind::Blob,
            main_pointer.as_bytes(),
        );
        let big_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &big_blob);
        let tree_bytes = make_tree(&[
            ("100644", "asset.bin", ptr_oid),
            ("100644", "large.txt", big_oid),
        ]);
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree_bytes);
        let commit_bytes = make_commit(tree_oid, &[], h.now_secs, "add lfs asset\n");
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit_bytes);
        let (main_pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, main_pointer.as_bytes()),
                (ObjectKind::Blob, &big_blob),
                (ObjectKind::Tree, &tree_bytes),
                (ObjectKind::Commit, &commit_bytes),
            ],
        );
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                commit_oid,
                "refs/heads/main",
                &main_pack,
                "lfs-gc-push-main",
            )
            .await
            .status,
            StatusCode::OK
        );

        // Pin `live_keep_oid` under `refs/tngl/keep/patch-lfs`.
        let keep_pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{live_keep_oid}\nsize {}\n",
            live_keep_bytes.len()
        );
        let (keep_commit, keep_pack) =
            make_single_file_commit("keep.bin", keep_pointer.as_bytes(), "keep lfs");
        let keep_ingested = prusik_git::ingest_pack(
            keep_pack.clone(),
            "keep-lfs-l0",
            ObjectFormat::Sha1,
            h.service.config.pack_limits,
            None,
            &[keep_commit],
        )
        .await
        .unwrap();
        h.meta
            .commit_push(
                &repo_did,
                PushCommitTx {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/tngl/keep/patch-lfs").unwrap(),
                        transition: RefTransition::Create { new: keep_commit },
                    }],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: "keep-lfs-l0".into(),
                            level: 0,
                            byte_size: keep_pack.len() as u64,
                            object_count: keep_ingested.object_count,
                            inline_bytes: Some(keep_pack),
                            state: PackState::Active,
                            created_at_secs: UnixSeconds::new(h.now_secs),
                            clean: false,
                        },
                        index: PackIndex::Inline {
                            objects: keep_ingested.objects,
                            commits: keep_ingested.commits,
                        },
                    }),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                    reflog: None,
                },
            )
            .await
            .unwrap();

        // Advance just shy of 24h: nothing is eligible for unreferenced GC yet,
        // and `next_due_at` reports the exact eligibility timestamp.
        h.clock.advance_secs((lfs::LFS_GC_GRACE_SECS - 1) as u64);
        assert_eq!(
            domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
                .await
                .unwrap(),
            LfsSweepOutcome {
                deleted: 0,
                next_due_at: Some(UnixSeconds::new(h.now_secs + lfs::LFS_GC_GRACE_SECS)),
            }
        );
        assert!(h.objects.contains(&verified_old_key));

        // Record a fresh unreferenced object at t = 24h - 1s.
        let fresh_orphan_bytes = b"fresh-orphan-under-grace".to_vec();
        let fresh_orphan_digest = Sha256Digest::hash(&fresh_orphan_bytes);
        let fresh_orphan_oid = fresh_orphan_digest.to_hex();
        let fresh_orphan_key = format!("lfs/{repo_did_str}/{fresh_orphan_oid}");
        h.objects
            .insert(&fresh_orphan_key, fresh_orphan_bytes.clone());
        h.meta
            .record_lfs_object(
                &repo_did,
                fresh_orphan_digest,
                fresh_orphan_bytes.len() as u64,
            )
            .await
            .unwrap();

        // Advance 1 more second -> original objects cross 24h grace, while
        // `fresh_orphan` is 1s old. Also `fresh_unverified_key` is now > 1h
        // old!
        h.clock.advance_secs(1);

        // `run_compaction` is decoupled from LFS GC sweeps and leaves LFS
        // cleanup to dedicated callers (`RepoDO.alarm` / native maintenance).
        let summary = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(summary.new_pack_id.is_some());
        assert!(h.objects.contains(&fresh_unverified_key));
        assert!(h.objects.contains(&verified_old_key));

        let unverified_after = domain_lfs::sweep_unverified_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(unverified_after.deleted, 1);
        let unreferenced_after = domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(unreferenced_after.deleted, 1);

        // Stale unverified object swept:
        assert!(!h.objects.contains(&fresh_unverified_key));
        // Old unreferenced LFS object swept from both R2 and `lfs_objects`:
        assert!(!h.objects.contains(&verified_old_key));
        assert!(
            h.meta
                .lookup_lfs_objects(&repo_did, &[verified_old_digest])
                .await
                .unwrap()
                .is_empty()
        );
        // Live main, live keep-ref, and fresh (< 24h) unreferenced objects all
        // survived!
        for (digest, oid) in [
            (live_main_digest, &live_main_oid),
            (live_keep_digest, &live_keep_oid),
            (fresh_orphan_digest, &fresh_orphan_oid),
        ] {
            assert!(
                h.objects.contains(&format!("lfs/{repo_did_str}/{oid}")),
                "expected {oid} to survive GC"
            );
            assert!(
                h.meta
                    .lookup_lfs_objects(&repo_did, &[digest])
                    .await
                    .unwrap()
                    .contains_key(&digest)
            );
        }

        let usage = h.meta.storage_usage(&repo_did).await.unwrap();
        let expected_lfs_bytes =
            (live_main_bytes.len() + live_keep_bytes.len() + fresh_orphan_bytes.len()) as u64;
        assert_eq!(usage.lfs_bytes, expected_lfs_bytes);
        assert_eq!(
            h.registry.owner_storage_bytes(&h.alice).await.unwrap(),
            usage.total_bytes()
        );
    });
}

#[test]
fn git_lfs_presigned_verify_capability_token_roundtrip_and_rejections() {
    block_on(async {
        let objects = Arc::new(MemObjects::new().with_presigner(|req| {
            Ok(Some(PresignedUrl {
                url: Url::parse(&format!("https://r2.example.com/put/{}", req.key)).unwrap(),
                headers: Vec::new(),
            }))
        }));
        let h = Harness::with_objects_and_config(Arc::clone(&objects), |_| {});
        let repo_a = h.create_repo("verify-cap-a", true, "vcap-cr-a").await;
        let repo_b = h.create_repo("verify-cap-b", false, "vcap-cr-b").await;
        let repo_a_did = RepoDid::new(&repo_a).unwrap();

        let alice_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_a,
            "org.tangled.git.receivePack",
            "vcap-batch-a",
        );

        let payload = b"git-lfs-real-client-presigned-payload".to_vec();
        let digest = Sha256Digest::hash(&payload);
        let oid = digest.to_hex();
        let other_oid = Sha256Digest::hash(b"some-other-object").to_hex();

        let batch_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [{ "oid": oid, "size": payload.len() }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {alice_tok}")),
            )
            .await;
        assert_eq!(batch_resp.status, StatusCode::OK);
        let batch_json = json_body(&batch_resp);
        assert_eq!(batch_json["objects"][0]["authenticated"], true);
        let verify_action = &batch_json["objects"][0]["actions"]["verify"];
        assert_eq!(
            verify_action["href"].as_str(),
            Some(format!("https://knot.example.com/{repo_a}/info/lfs/objects/verify").as_str())
        );
        assert_eq!(
            verify_action["expires_in"].as_u64(),
            Some(lfs::VERIFY_TOKEN_EXPIRES_SECS)
        );
        let verify_auth = verify_action["header"]["Authorization"]
            .as_str()
            .expect("verify action must carry PrusikLfsVerify Authorization header")
            .to_owned();
        assert!(verify_auth.starts_with("PrusikLfsVerify "));

        // Validate compact wire token payload structure.
        let token_body = verify_auth.strip_prefix("PrusikLfsVerify ").unwrap();
        let (payload_b64, sig_b64) = token_body.split_once('.').unwrap();
        let decoded_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();
        let claims_json: Value = serde_json::from_slice(&decoded_payload).unwrap();
        assert_eq!(
            claims_json,
            json!({
                "r": repo_a,
                "o": oid,
                "s": payload.len(),
                "e": h.now_secs + lfs::VERIFY_TOKEN_EXPIRES_SECS as i64,
            })
        );

        // Simulate client PUT to R2 directly.
        objects.insert(format!("lfs/{repo_a}/{oid}"), payload.clone());
        objects.insert(format!("lfs/{repo_b}/{oid}"), payload.clone());
        let valid_body = serde_json::to_vec(&json!({
            "oid": oid,
            "size": payload.len(),
        }))
        .unwrap();

        // 1. Tampered signature -> 401.
        let mut sig_chars: Vec<char> = sig_b64.chars().collect();
        sig_chars[0] = if sig_chars[0] == 'A' { 'B' } else { 'A' };
        let tampered_sig = format!(
            "PrusikLfsVerify {payload_b64}.{}",
            sig_chars.into_iter().collect::<String>()
        );
        let resp_tampered_sig = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &tampered_sig),
            )
            .await;
        assert_eq!(resp_tampered_sig.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp_tampered_sig.header_str(&header::WWW_AUTHENTICATE),
            Some("Basic realm=\"knot\"")
        );

        // 2. Tampered payload -> 401.
        let forged_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "r": repo_b,
                "o": oid,
                "s": payload.len(),
                "e": h.now_secs + 1800,
            }))
            .unwrap(),
        );
        let resp_tampered_payload = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_b}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &format!("PrusikLfsVerify {forged_payload}.{sig_b64}"),
                ),
            )
            .await;
        assert_eq!(resp_tampered_payload.status, StatusCode::UNAUTHORIZED);

        // 3. Malformed PrusikLfsVerify headers -> 401.
        for bad_hdr in [
            "PrusikLfsVerify not-two-parts",
            "PrusikLfsVerify a.b.c",
            "PrusikLfsVerify .sig",
        ] {
            let resp = h
                .service
                .handle_http(
                    CoreRequest::post(
                        format!("/{repo_a}/info/lfs/objects/verify"),
                        valid_body.clone(),
                    )
                    .with_header(header::AUTHORIZATION, bad_hdr),
                )
                .await;
            assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "hdr: {bad_hdr}");
        }

        // 4. Wrong OID in body -> 401.
        let resp_wrong_oid = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/verify"),
                    serde_json::to_vec(&json!({
                        "oid": other_oid,
                        "size": payload.len(),
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &verify_auth),
            )
            .await;
        assert_eq!(resp_wrong_oid.status, StatusCode::UNAUTHORIZED);

        // 5. Wrong size in body -> 401.
        let resp_wrong_size = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/verify"),
                    serde_json::to_vec(&json!({
                        "oid": oid,
                        "size": payload.len() + 1,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &verify_auth),
            )
            .await;
        assert_eq!(resp_wrong_size.status, StatusCode::UNAUTHORIZED);

        // 6. Wrong repo DID (replaying repo_a token against repo_b) -> 401.
        let resp_wrong_repo = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_b}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &verify_auth),
            )
            .await;
        assert_eq!(resp_wrong_repo.status, StatusCode::UNAUTHORIZED);

        // 7. In-process SSH ignores raw HTTP PrusikLfsVerify header when actor
        //    is None -> 401.
        let resp_ssh_anon = h
            .service
            .handle_ssh_transfer(
                None,
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &verify_auth),
            )
            .await;
        assert_eq!(resp_ssh_anon.status, StatusCode::UNAUTHORIZED);

        // Still unrecorded after all rejected attempts.
        assert!(
            h.meta
                .lookup_lfs_objects(&repo_a_did, &[digest])
                .await
                .unwrap()
                .is_empty()
        );

        // 8. Private-repo masking remains intact for missing auth (401) and
        //    stranger Bearer JWT (404).
        let anon_priv = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_a}/info/lfs/objects/verify"),
                valid_body.clone(),
            ))
            .await;
        assert_eq!(anon_priv.status, StatusCode::UNAUTHORIZED);
        let bob_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_a,
            "org.tangled.git.receivePack",
            "vcap-bob-priv",
        );
        let stranger_priv = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_tok}")),
            )
            .await;
        assert_eq!(stranger_priv.status, StatusCode::NOT_FOUND);

        // 9. Real `git-lfs` CLI flow: advance past 15m presign TTL (to +900s)
        //    and POST verify with ONLY `actions.verify.header["Authorization"]`
        //    -> 200 OK and object committed!
        h.clock.advance_secs(lfs::DEFAULT_PRESIGN_EXPIRES_SECS);
        let ok_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &verify_auth),
            )
            .await;
        assert_eq!(ok_resp.status, StatusCode::OK);
        assert_eq!(ok_resp.header_str(&header::CACHE_CONTROL), Some("no-store"));
        assert_eq!(
            h.meta
                .lookup_lfs_objects(&repo_a_did, &[digest])
                .await
                .unwrap()
                .get(&digest),
            Some(&(payload.len() as u64))
        );

        // 10. Exact expiry boundary (`now == exp`) still accepted (200), `now
        //     == exp + 1` rejected (401).
        h.clock
            .advance_secs(lfs::VERIFY_TOKEN_EXPIRES_SECS - lfs::DEFAULT_PRESIGN_EXPIRES_SECS);
        let boundary_ok = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &verify_auth),
            )
            .await;
        assert_eq!(boundary_ok.status, StatusCode::OK);

        h.clock.advance_secs(1);
        let expired_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_a}/info/lfs/objects/verify"),
                    valid_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &verify_auth),
            )
            .await;
        assert_eq!(expired_resp.status, StatusCode::UNAUTHORIZED);

        // 11. Owner/name route (`/{owner}/{name}/...`) mints verify token bound
        //     to canonical repo DID and verifies cleanly via owner/name path.
        let named_payload = b"named-route-lfs-verify-payload".to_vec();
        let named_digest = Sha256Digest::hash(&named_payload);
        let named_oid = named_digest.to_hex();
        let knot_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id.as_str(),
            "org.tangled.git.receivePack",
            "vcap-named-batch",
        );
        let named_batch = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{}/verify-cap-a.git/info/lfs/objects/batch", h.alice),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [{ "oid": named_oid, "size": named_payload.len() }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {knot_tok}")),
            )
            .await;
        assert_eq!(named_batch.status, StatusCode::OK);
        let named_verify = &json_body(&named_batch)["objects"][0]["actions"]["verify"];
        assert_eq!(
            named_verify["href"].as_str(),
            Some(
                format!(
                    "https://knot.example.com/{}/verify-cap-a.git/info/lfs/objects/verify",
                    h.alice
                )
                .as_str()
            )
        );
        let named_auth = named_verify["header"]["Authorization"].as_str().unwrap();
        objects.insert(format!("lfs/{repo_a}/{named_oid}"), named_payload.clone());

        let named_ok = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{}/verify-cap-a.git/info/lfs/objects/verify", h.alice),
                    serde_json::to_vec(&json!({
                        "oid": named_oid,
                        "size": named_payload.len(),
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, named_auth),
            )
            .await;
        assert_eq!(named_ok.status, StatusCode::OK);
        assert_eq!(
            h.meta
                .lookup_lfs_objects(&repo_a_did, &[named_digest])
                .await
                .unwrap()
                .get(&named_digest),
            Some(&(named_payload.len() as u64))
        );
    });
}

#[test]
fn git_lfs_sweep_outcomes_report_exact_next_due_at_and_truncation() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("lfs-sweep-due", false, "lfs-due-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // 1. Empty repo returns zero deleted and `next_due_at: None` for both
        //    sweeps.
        assert_eq!(
            domain_lfs::sweep_unverified_lfs(&h.service, &repo_did)
                .await
                .unwrap(),
            LfsSweepOutcome {
                deleted: 0,
                next_due_at: None,
            }
        );
        assert_eq!(
            domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
                .await
                .unwrap(),
            LfsSweepOutcome {
                deleted: 0,
                next_due_at: None,
            }
        );

        // 2. sweep_unverified_lfs folds earliest eligibility timestamp across
        //    multiple fresh blobs and clears `next_due_at` once none remain.
        let t0 = h.clock.now_unix_seconds();
        let ts_stale = t0 - lfs::LFS_UNVERIFIED_GRACE_SECS;
        let ts_earlier = t0 - 500;
        let ts_later = t0 - 100;

        let stale_key = format!(
            "lfs/{repo_did_str}/{}",
            Sha256Digest::hash(b"due-stale").to_hex()
        );
        let earlier_key = format!(
            "lfs/{repo_did_str}/{}",
            Sha256Digest::hash(b"due-earlier").to_hex()
        );
        let later_key = format!(
            "lfs/{repo_did_str}/{}",
            Sha256Digest::hash(b"due-later").to_hex()
        );
        h.objects.insert_with_last_modified(
            &stale_key,
            b"s".as_slice(),
            Some(UnixSeconds::new(ts_stale)),
        );
        h.objects.insert_with_last_modified(
            &earlier_key,
            b"e".as_slice(),
            Some(UnixSeconds::new(ts_earlier)),
        );
        h.objects.insert_with_last_modified(
            &later_key,
            b"l".as_slice(),
            Some(UnixSeconds::new(ts_later)),
        );

        let pass1 = domain_lfs::sweep_unverified_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            pass1,
            LfsSweepOutcome {
                deleted: 1,
                next_due_at: Some(UnixSeconds::new(
                    ts_earlier + lfs::LFS_UNVERIFIED_GRACE_SECS
                )),
            }
        );

        // Advance to exact eligibility of `earlier_key`.
        h.clock.advance_secs(
            (ts_earlier + lfs::LFS_UNVERIFIED_GRACE_SECS - h.clock.now_unix_seconds()) as u64,
        );
        let pass2 = domain_lfs::sweep_unverified_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            pass2,
            LfsSweepOutcome {
                deleted: 1,
                next_due_at: Some(UnixSeconds::new(ts_later + lfs::LFS_UNVERIFIED_GRACE_SECS)),
            }
        );

        // Advance to exact eligibility of `later_key` -> nothing remains under
        // grace.
        h.clock.advance_secs(
            (ts_later + lfs::LFS_UNVERIFIED_GRACE_SECS - h.clock.now_unix_seconds()) as u64,
        );
        let pass3 = domain_lfs::sweep_unverified_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            pass3,
            LfsSweepOutcome {
                deleted: 1,
                next_due_at: None,
            }
        );

        // 3. Per-pass deletion cap (512): 515 stale unverified objects truncate
        //    at 512 with `next_due_at = now + 60`, then finish cleanly with
        //    `next_due_at = None`.
        let cap_now = h.clock.now_unix_seconds();
        for i in 0u32..515 {
            let oid = Sha256Digest::hash(format!("cap-stale-{i}").as_bytes()).to_hex();
            h.objects.insert_with_last_modified(
                format!("lfs/{repo_did_str}/{oid}"),
                b"x".as_slice(),
                Some(UnixSeconds::new(
                    cap_now - lfs::LFS_UNVERIFIED_GRACE_SECS - 1,
                )),
            );
        }
        let capped = domain_lfs::sweep_unverified_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            capped,
            LfsSweepOutcome {
                deleted: 512,
                next_due_at: Some(UnixSeconds::new(cap_now + 60)),
            }
        );
        let drained = domain_lfs::sweep_unverified_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            drained,
            LfsSweepOutcome {
                deleted: 3,
                next_due_at: None,
            }
        );

        // 4. sweep_unreferenced_lfs returns exact `next_due_at` when fresh
        //    objects exist (with 0 Git reads if none eligible) and clears
        //    `next_due_at` once all objects cross grace.
        let gc_t0 = h.clock.now_unix_seconds();
        let d_first = Sha256Digest::hash(b"gc-first");
        let d_second = Sha256Digest::hash(b"gc-second");
        let d_ref = Sha256Digest::hash(b"gc-referenced");

        h.objects.insert(
            format!("lfs/{repo_did_str}/{}", d_first.to_hex()),
            b"first".as_slice(),
        );
        h.meta
            .record_lfs_object(&repo_did, d_first, 5)
            .await
            .unwrap();

        h.objects.insert(
            format!("lfs/{repo_did_str}/{}", d_ref.to_hex()),
            b"ref".as_slice(),
        );
        h.meta.record_lfs_object(&repo_did, d_ref, 3).await.unwrap();

        // Push a commit referencing `d_ref`.
        let pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 3\n",
            d_ref.to_hex()
        );
        let (c_ref, pack_ref) =
            make_single_file_commit("ref.bin", pointer.as_bytes(), "pin ref lfs");
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c_ref,
                "refs/heads/main",
                &pack_ref,
                "lfs-due-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        h.clock.advance_secs(120);
        let gc_t1 = h.clock.now_unix_seconds();
        assert_eq!(gc_t1, gc_t0 + 120);
        h.objects.insert(
            format!("lfs/{repo_did_str}/{}", d_second.to_hex()),
            b"second".as_slice(),
        );
        h.meta
            .record_lfs_object(&repo_did, d_second, 6)
            .await
            .unwrap();

        // Before `gc_t0 + 24h`: 0 eligible, `next_due_at = gc_t0 + 24h`.
        h.clock.advance_secs(80);
        assert_eq!(
            domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
                .await
                .unwrap(),
            LfsSweepOutcome {
                deleted: 0,
                next_due_at: Some(UnixSeconds::new(gc_t0 + lfs::LFS_GC_GRACE_SECS)),
            }
        );

        // At `gc_t0 + 24h`: `d_first` is deleted, `d_ref` survives, and
        // `d_second` still has 120s of grace -> `next_due_at = gc_t1 + 24h`.
        h.clock
            .advance_secs((gc_t0 + lfs::LFS_GC_GRACE_SECS - h.clock.now_unix_seconds()) as u64);
        assert_eq!(
            domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
                .await
                .unwrap(),
            LfsSweepOutcome {
                deleted: 1,
                next_due_at: Some(UnixSeconds::new(gc_t1 + lfs::LFS_GC_GRACE_SECS)),
            }
        );

        // Before `gc_t1 + 24h`: `d_ref` is eligible (and referenced -> 0
        // deleted), while `d_second` is still under grace -> preserves
        // `next_due_at = gc_t1 + 24h`.
        assert_eq!(
            domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
                .await
                .unwrap(),
            LfsSweepOutcome {
                deleted: 0,
                next_due_at: Some(UnixSeconds::new(gc_t1 + lfs::LFS_GC_GRACE_SECS)),
            }
        );

        // At `gc_t1 + 24h`: `d_second` is deleted, only referenced `d_ref`
        // (past grace) remains -> `next_due_at: None`.
        h.clock
            .advance_secs((gc_t1 + lfs::LFS_GC_GRACE_SECS - h.clock.now_unix_seconds()) as u64);
        assert_eq!(
            domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
                .await
                .unwrap(),
            LfsSweepOutcome {
                deleted: 1,
                next_due_at: None,
            }
        );

        // Subsequent sweep with only old referenced object -> `deleted: 0,
        // next_due_at: None`.
        assert_eq!(
            domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
                .await
                .unwrap(),
            LfsSweepOutcome {
                deleted: 0,
                next_due_at: None,
            }
        );
    });
}

#[test]
fn run_compaction_stateless_offload_stamps_control_plane_retiring_at() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let offload = StubCompactionOffload::new(c1);
        let offload_clone = Arc::clone(&offload);
        let grace_secs = 4321i64;
        let h = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload_clone);
            cfg.compute_offload_threshold_bytes = 1;
            cfg.compaction_policy.retire_grace_secs = grace_secs;
        });
        let did_str = h.create_repo("compact-grace", false, "cg-cr").await;
        let repo_did = RepoDid::new(&did_str).unwrap();

        assert_eq!(
            h.push_pack(
                &did_str,
                Oid::null(ObjectFormat::Sha1),
                c1,
                "refs/heads/main",
                &pack1,
                "cg-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        let pushed_pack_id = h
            .meta
            .list_pack_headers(&repo_did)
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .pack_id;
        offload.set_retire_pack_id(pushed_pack_id.clone());

        let expected_retiring_at = h.clock.now_unix_seconds() + grace_secs;
        let summary = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(summary.new_pack_id.as_deref(), Some("offload-l1"));

        let packs = h.meta.list_pack_headers(&repo_did).await.unwrap();
        let retired = packs
            .iter()
            .find(|p| p.pack_id == pushed_pack_id)
            .expect("retired pack must exist");
        assert_eq!(
            retired.state,
            PackState::Retiring {
                retiring_at_secs: UnixSeconds::new(expected_retiring_at),
            },
            "control-plane run_compaction must stamp retiring_at from compaction_policy.retire_grace_secs"
        );
    });
}

#[test]
fn large_repo_upload_pack_and_archive_return_compute_stream_and_execute_statelessly() {
    block_on(async {
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);

        // 1. Small repo stays on the fast local path (CoreBody::Bytes) even
        //    when compute_offload is configured.
        let offload_small = StubCompactionOffload::new(c2);
        let h_small = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload_small);
            cfg.compute_offload_threshold_bytes = 8 * 1024 * 1024;
        });
        let small_did = h_small.create_repo("stream-small", false, "ss-cr").await;
        assert_eq!(
            h_small
                .push_pack(
                    &small_did,
                    Oid::null(ObjectFormat::Sha1),
                    c2,
                    "refs/heads/main",
                    &pack,
                    "ss-push",
                )
                .await
                .status,
            StatusCode::OK
        );

        let mut fetch_body = Vec::new();
        write_str(&mut fetch_body, "command=fetch\n").unwrap();
        prusik_git::write_delim(&mut fetch_body);
        write_str(&mut fetch_body, &format!("want {c2}\n")).unwrap();
        write_str(&mut fetch_body, "done\n").unwrap();
        write_flush(&mut fetch_body);

        let local_fetch = h_small
            .service
            .handle_http(CoreRequest::post(
                format!("/{small_did}/git-upload-pack"),
                fetch_body.clone(),
            ))
            .await;
        assert_eq!(local_fetch.status, StatusCode::OK);
        assert!(matches!(local_fetch.body, CoreBody::Bytes(_)));
        assert!(body_bytes(&local_fetch).windows(4).any(|w| w == b"PACK"));

        let local_archive = h_small
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getArchive")
                    .with_query(format!("repo={small_did}&ref=main&prefix=small")),
            )
            .await;
        assert_eq!(local_archive.status, StatusCode::OK);
        assert!(matches!(local_archive.body, CoreBody::Bytes(_)));

        // 2. Repo exceeding threshold returns CoreBody::ComputeStream for
        //    git-upload-pack fetch, XRPC getArchive, and git-upload-archive,
        //    while keeping v2 ls-refs local!
        let offload_big = StubCompactionOffload::new(c2);
        let h_big = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload_big);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let big_did_str = h_big.create_repo("stream-big", false, "sb-cr").await;
        let big_did = RepoDid::new(&big_did_str).unwrap();
        // Seed pack directly via `meta.commit_push` so it has real objects for
        // stateless `execute_upload_pack` / `execute_archive`.
        let ingested = prusik_git::ingest_pack(
            pack.clone(),
            "big-p1",
            ObjectFormat::Sha1,
            h_big.service.config.pack_limits,
            None,
            &[c2],
        )
        .await
        .unwrap();
        h_big
            .meta
            .commit_push(
                &big_did,
                PushCommitTx {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: c2 },
                    }],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: "big-p1".into(),
                            level: 0,
                            byte_size: pack.len() as u64,
                            object_count: ingested.object_count,
                            inline_bytes: Some(pack.clone()),
                            state: PackState::Active,
                            created_at_secs: UnixSeconds::new(h_big.now_secs),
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
                    reflog: None,
                },
            )
            .await
            .unwrap();

        // v2 ls-refs stays local with zero snapshot staged!
        let mut ls_body = Vec::new();
        write_str(&mut ls_body, "command=ls-refs\n").unwrap();
        prusik_git::write_delim(&mut ls_body);
        write_flush(&mut ls_body);
        let ls_resp = h_big
            .service
            .handle_http(CoreRequest::post(
                format!("/{big_did_str}/git-upload-pack"),
                ls_body,
            ))
            .await;
        assert_eq!(ls_resp.status, StatusCode::OK);
        assert!(matches!(ls_resp.body, CoreBody::Bytes(_)));
        assert!(
            h_big
                .objects
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );

        let stateless_ctx = h_big.compute_context();

        // v2 fetch returns ComputeStreamSpec::UploadPack and executes
        // statelessly!
        let up_resp = h_big
            .service
            .handle_http(CoreRequest::post(
                format!("/{big_did_str}/git-upload-pack"),
                fetch_body.clone(),
            ))
            .await;
        assert_eq!(up_resp.status, StatusCode::OK);
        assert_eq!(
            up_resp.header_str(&header::CONTENT_TYPE),
            Some("application/x-git-upload-pack-result")
        );
        let CoreBody::ComputeStream(up_spec) = up_resp.body else {
            panic!(
                "expected CoreBody::ComputeStream(UploadPack), got {:?}",
                up_resp.body
            );
        };
        let ComputeStreamSpec::UploadPack {
            repo_did: up_repo,
            object_format: up_fmt,
            snapshot_key: up_snap,
            request_body_b64,
        } = *up_spec
        else {
            panic!("expected UploadPack spec, got {up_spec:?}");
        };
        assert_eq!(up_repo, big_did);
        assert_eq!(up_fmt, ObjectFormat::Sha1);
        let decoded_req = base64::engine::general_purpose::STANDARD
            .decode(&request_body_b64)
            .unwrap();
        assert_eq!(decoded_req, fetch_body);
        let wire_reply =
            compute::execute_upload_pack(&stateless_ctx, up_repo, up_fmt, &up_snap, &decoded_req)
                .await
                .unwrap();
        assert!(wire_reply.windows(4).any(|w| w == b"PACK"));

        // XRPC getArchive returns ComputeStreamSpec::Archive (Xrpc) and
        // executes statelessly via compute::execute_archive!
        let xrpc_arch = h_big
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getArchive")
                    .with_query(format!(
                        "repo={big_did_str}&ref=main&prefix=big-main&format=tar.gz"
                    ))
                    .with_header(header::RANGE, "bytes=0-15"),
            )
            .await;
        assert_eq!(xrpc_arch.status, StatusCode::OK);
        let CoreBody::ComputeStream(ar_spec) = xrpc_arch.body else {
            panic!(
                "expected CoreBody::ComputeStream(Archive), got {:?}",
                xrpc_arch.body
            );
        };
        let ComputeStreamSpec::Archive(ar_req) = *ar_spec else {
            panic!("expected Archive spec, got {ar_spec:?}");
        };
        assert_eq!(ar_req.repo_did, big_did);
        assert_eq!(ar_req.object_format, ObjectFormat::Sha1);
        assert_eq!(ar_req.refspec, "main");
        assert_eq!(ar_req.prefix, "big-main");
        assert_eq!(ar_req.format, "tar.gz");
        assert!(matches!(
            ar_req.wire,
            ArchiveWireMode::Xrpc {
                range: Some(ref r),
                ..
            } if r == "bytes=0-15"
        ));
        let built_archive = compute::execute_archive(&stateless_ctx, &ar_req)
            .await
            .unwrap();
        assert!(!built_archive.bytes.is_empty());
        assert_eq!(built_archive.commit, c2);

        // git-upload-archive returns ComputeStreamSpec::Archive
        // (GitUploadArchive) and executes statelessly too!
        let mut git_arch_body = Vec::new();
        write_str(&mut git_arch_body, "argument --format=tar\n").unwrap();
        write_str(&mut git_arch_body, "argument --prefix=wire-root\n").unwrap();
        write_str(&mut git_arch_body, "argument main\n").unwrap();
        write_flush(&mut git_arch_body);
        let git_arch = h_big
            .service
            .handle_http(CoreRequest::post(
                format!("/{big_did_str}/git-upload-archive"),
                git_arch_body,
            ))
            .await;
        assert_eq!(git_arch.status, StatusCode::OK);
        let CoreBody::ComputeStream(git_ar_spec) = git_arch.body else {
            panic!("expected ComputeStream(Archive), got {:?}", git_arch.body);
        };
        let ComputeStreamSpec::Archive(git_ar_req) = *git_ar_spec else {
            panic!("expected Archive spec, got {git_ar_spec:?}");
        };
        assert!(matches!(git_ar_req.wire, ArchiveWireMode::GitUploadArchive));
        let built_git_archive = compute::execute_archive(&stateless_ctx, &git_ar_req)
            .await
            .unwrap();
        assert!(!built_git_archive.bytes.is_empty());
        assert_eq!(built_git_archive.commit, c2);
    });
}

#[test]
fn git_lfs_direct_upload_enforces_direct_cap_while_presigned_allows_5gib() {
    block_on(async {
        let oid = Sha256Digest::hash(b"large-object").to_hex();
        let over_direct = domain_lfs::DIRECT_UPLOAD_MAX_BYTES + 1;

        // 1. Without presigner (direct fallback): batch upload rejects > 256
        //    MiB with 413.
        let h_direct = Harness::new();
        let direct_did = h_direct
            .create_repo("lfs-direct-cap", false, "ldc-cr")
            .await;
        let direct_tok = h_direct.jwt(
            &h_direct.alice_signer,
            &h_direct.alice,
            &direct_did,
            "org.tangled.git.receivePack",
            "ldc-rw",
        );
        let direct_batch = h_direct
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{direct_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [{ "oid": oid, "size": over_direct }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {direct_tok}")),
            )
            .await;
        assert_eq!(direct_batch.status, StatusCode::OK);
        let direct_json = json_body(&direct_batch);
        assert_eq!(direct_json["objects"][0]["error"]["code"], 413);
        assert!(direct_json["objects"][0].get("actions").is_none());

        // 2. With presigner: batch upload STILL permits > 256 MiB (up to 5
        //    GiB).
        let presigned_objects = Arc::new(MemObjects::new().with_presigner(|req| {
            Ok(Some(PresignedUrl {
                url: Url::parse(&format!("https://r2.example.com/put/{}", req.key)).unwrap(),
                headers: Vec::new(),
            }))
        }));
        let h_presign = Harness::with_objects_and_config(presigned_objects, |_| {});
        let presign_did = h_presign
            .create_repo("lfs-presign-cap", false, "lpc-cr")
            .await;
        let presign_tok = h_presign.jwt(
            &h_presign.alice_signer,
            &h_presign.alice,
            &presign_did,
            "org.tangled.git.receivePack",
            "lpc-rw",
        );
        let presign_batch = h_presign
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{presign_did}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "objects": [{ "oid": oid, "size": over_direct }],
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {presign_tok}")),
            )
            .await;
        assert_eq!(presign_batch.status, StatusCode::OK);
        let presign_json = json_body(&presign_batch);
        assert!(presign_json["objects"][0].get("error").is_none());
        assert!(
            presign_json["objects"][0]["actions"]["upload"]["href"]
                .as_str()
                .is_some()
        );
    });
}

fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 32) as u8);
    }
    out
}

async fn collect_stream_bytes(mut stream: ByteStream) -> Result<Vec<u8>, PortError> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

#[test]
fn clean_pack_upload_pack_passthrough_streams_v2_and_v1_with_exact_parity_and_fallbacks() {
    block_on(async {
        // Build a two-commit pack larger than both
        // DEFAULT_INLINE_PACK_THRESHOLD_BYTES (64 KiB) and MAX_SIDEBAND_DATA
        // (65_515 B) so compaction produces a single clean remote L1 pack and
        // `frame_git_pack_stream` exercises multi-packet sideband framing.
        let blob1 = pseudo_random_bytes(0x1111_2222_3333_4444, 70 * 1024);
        let blob1_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &blob1);
        let tree1 = make_tree(&[("100644", "big.bin", blob1_oid)]);
        let tree1_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree1);
        let c1_bytes = make_commit(tree1_oid, &[], 1_780_000_000, "c1\n");
        let c1 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c1_bytes);

        let blob2 = b"second commit note\n";
        let blob2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob2);
        let tree2 = make_tree(&[
            ("100644", "README.md", blob2_oid),
            ("100644", "big.bin", blob1_oid),
        ]);
        let tree2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree2);
        let c2_bytes = make_commit(tree2_oid, &[c1], 1_780_000_060, "c2\n");
        let c2 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c2_bytes);

        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, blob1.as_slice()),
                (ObjectKind::Tree, tree1.as_slice()),
                (ObjectKind::Commit, c1_bytes.as_slice()),
                (ObjectKind::Blob, blob2.as_slice()),
                (ObjectKind::Tree, tree2.as_slice()),
                (ObjectKind::Commit, c2_bytes.as_slice()),
            ],
        );
        assert!(pack.len() as u64 > DEFAULT_INLINE_PACK_THRESHOLD_BYTES);
        assert!(pack.len() > MAX_SIDEBAND_DATA);

        // Configure compute offload with a 1-byte threshold so any
        // non-passthrough full fetch would immediately offload
        // (CoreBody::ComputeStream) and stage a snapshot.
        let offload = StubCompactionOffload::new(c2);
        let offload_for_cfg = Arc::clone(&offload);
        let h = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload_for_cfg);
            cfg.compute_offload_threshold_bytes = 1;
        });

        let repo_did_str = h.create_repo("passthrough-repo", false, "pt-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // Push `refs/heads/main` -> c2 and `refs/heads/base` -> c1, plus a tag
        // `refs/tags/v1` -> c2 (duplicate tip OID).
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "pt-push-main",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c1,
                "refs/heads/base",
                &[],
                "pt-push-base",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/tags/v1",
                &[],
                "pt-push-tag",
            )
            .await
            .status,
            StatusCode::OK
        );

        // Before compaction, the single pack from git-receive-pack is dirty
        // (`clean == false`), so a full v2 clone MUST fall back (not
        // passthrough).
        let build_v2_fetch = |extra: &[&str], wants: &[Oid], done: bool| {
            let mut body = Vec::new();
            write_str(&mut body, "command=fetch\n").unwrap();
            write_delim(&mut body);
            for line in extra {
                write_str(&mut body, &format!("{line}\n")).unwrap();
            }
            for oid in wants {
                write_str(&mut body, &format!("want {oid}\n")).unwrap();
            }
            if done {
                write_str(&mut body, "done\n").unwrap();
            }
            write_flush(&mut body);
            body
        };

        let dirty_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                build_v2_fetch(&["ofs-delta"], &[c1, c2], true),
            ))
            .await;
        assert_eq!(dirty_resp.status, StatusCode::OK);
        assert!(
            matches!(dirty_resp.body, CoreBody::ComputeStream(_)),
            "dirty single pack must fall back to compute offload"
        );
        // Clean up staged snapshots before verifying 0 snapshots on
        // passthrough.
        let staged_keys: Vec<String> = h
            .objects
            .list("staging/snapshots/", None, 100)
            .await
            .unwrap()
            .objects
            .into_iter()
            .map(|o| o.key)
            .collect();
        h.objects.delete_batch(&staged_keys).await.unwrap();

        // Compact locally (bypassing StubOffload via `compact_packs` +
        // `apply_compaction`) to install a real single clean remote L1 pack!
        let hosted = h.registry.get_repo(&repo_did).await.unwrap().unwrap();
        let reader = h.service.pack_reader(&hosted);
        let compacted = prusik_git::compact_packs(&reader, "l1-clean-pt", &[])
            .await
            .unwrap();
        assert!(compacted.clean);
        assert!(compacted.byte_size > DEFAULT_INLINE_PACK_THRESHOLD_BYTES);
        let clean_pack_key = pack_object_key(&repo_did, "l1-clean-pt");
        h.objects
            .put(
                &clean_pack_key,
                compacted.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await
            .unwrap();
        let raw_clean_pack = compacted.pack_bytes.clone();
        let swap_tx = compacted.into_swap_tx(
            UnixSeconds::new(h.now_secs),
            UnixSeconds::new(h.now_secs + 900),
            DEFAULT_INLINE_PACK_THRESHOLD_BYTES,
        );
        h.meta.apply_compaction(&repo_did, swap_tx).await.unwrap();

        let headers_after = h.meta.list_pack_headers(&repo_did).await.unwrap();
        let active_after: Vec<&PackMeta> = headers_after
            .iter()
            .filter(|p| p.state == PackState::Active)
            .collect();
        assert_eq!(active_after.len(), 1);
        assert!(active_after[0].clean);

        let offload_calls_before = offload.compact_calls.load(Ordering::SeqCst);

        // 1. V2Fetch (sideband_all: false) -> passthrough + exact byte parity.
        let v2_plain_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                build_v2_fetch(&["ofs-delta"], &[c1, c2], true),
            ))
            .await;
        assert_eq!(v2_plain_resp.status, StatusCode::OK);
        assert_eq!(
            v2_plain_resp.header_str(&header::CONTENT_TYPE),
            Some("application/x-git-upload-pack-result")
        );
        assert_eq!(
            v2_plain_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );
        assert_eq!(v2_plain_resp.header_str(&header::PRAGMA), Some("no-cache"));
        assert!(!v2_plain_resp.body.is_empty());
        assert!(v2_plain_resp.body.as_bytes().is_none());
        let CoreBody::GitPackStream(v2_plain_spec) = v2_plain_resp.body else {
            panic!("expected CoreBody::GitPackStream for v2 fetch");
        };
        assert_eq!(
            *v2_plain_spec,
            GitPackStreamSpec {
                key: clean_pack_key.clone(),
                framing: GitPackStreamFraming::V2Fetch {
                    sideband_all: false
                },
            }
        );
        let v2_plain_raw = h
            .objects
            .get_range_stream(&v2_plain_spec.key, 0, None)
            .await
            .unwrap()
            .unwrap();
        let v2_plain_wire =
            collect_stream_bytes(frame_git_pack_stream(v2_plain_raw, v2_plain_spec.framing))
                .await
                .unwrap();
        let v2_plain_expected = format_v2_fetch_response(
            &V2FetchResponseOpts {
                sideband_all: false,
                ..V2FetchResponseOpts::default()
            },
            &raw_clean_pack,
        );
        assert_eq!(v2_plain_wire, v2_plain_expected);

        // 2. V2Fetch (sideband_all: true) -> passthrough + exact byte parity.
        let v2_sb_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                build_v2_fetch(&["ofs-delta", "sideband-all"], &[c2, c1, c2], true),
            ))
            .await;
        assert_eq!(v2_sb_resp.status, StatusCode::OK);
        let CoreBody::GitPackStream(v2_sb_spec) = v2_sb_resp.body else {
            panic!("expected CoreBody::GitPackStream for v2 sideband-all fetch");
        };
        assert_eq!(
            v2_sb_spec.framing,
            GitPackStreamFraming::V2Fetch { sideband_all: true }
        );
        let v2_sb_raw = h
            .objects
            .get_range_stream(&v2_sb_spec.key, 0, None)
            .await
            .unwrap()
            .unwrap();
        let v2_sb_wire = collect_stream_bytes(frame_git_pack_stream(v2_sb_raw, v2_sb_spec.framing))
            .await
            .unwrap();
        let v2_sb_expected = format_v2_fetch_response(
            &V2FetchResponseOpts {
                sideband_all: true,
                ..V2FetchResponseOpts::default()
            },
            &raw_clean_pack,
        );
        assert_eq!(v2_sb_wire, v2_sb_expected);

        // 3. V1 (side-band-64k) -> passthrough + exact byte parity.
        let build_v1 = |caps: &str, wants: &[Oid], haves: &[Oid], done: bool| {
            let mut body = Vec::new();
            for (i, oid) in wants.iter().enumerate() {
                if i == 0 {
                    write_str(&mut body, &format!("want {oid} {caps}\n")).unwrap();
                } else {
                    write_str(&mut body, &format!("want {oid}\n")).unwrap();
                }
            }
            write_flush(&mut body);
            for oid in haves {
                write_str(&mut body, &format!("have {oid}\n")).unwrap();
            }
            if done {
                write_str(&mut body, "done\n").unwrap();
            }
            body
        };

        let v1_64k_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                build_v1("ofs-delta side-band-64k", &[c1, c2], &[], true),
            ))
            .await;
        assert_eq!(v1_64k_resp.status, StatusCode::OK);
        let CoreBody::GitPackStream(v1_64k_spec) = v1_64k_resp.body else {
            panic!("expected CoreBody::GitPackStream for v1 side-band-64k");
        };
        assert_eq!(
            v1_64k_spec.framing,
            GitPackStreamFraming::V1 { sideband_64k: true }
        );
        let v1_64k_raw = h
            .objects
            .get_range_stream(&v1_64k_spec.key, 0, None)
            .await
            .unwrap()
            .unwrap();
        let v1_64k_wire =
            collect_stream_bytes(frame_git_pack_stream(v1_64k_raw, v1_64k_spec.framing))
                .await
                .unwrap();
        let v1_64k_expected = format_v1_upload_pack_response(
            &V1UploadCaps {
                side_band: SideBandMode::Large64k,
                ..V1UploadCaps::default()
            },
            &[],
            true,
            &[],
            &[],
            &raw_clean_pack,
        );
        assert_eq!(v1_64k_wire, v1_64k_expected);

        // 4. V1 (standard side-band, 995-byte data chunks) -> passthrough.
        let v1_std_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                build_v1("ofs-delta side-band", &[c1, c2], &[], true),
            ))
            .await;
        assert_eq!(v1_std_resp.status, StatusCode::OK);
        let CoreBody::GitPackStream(v1_std_spec) = v1_std_resp.body else {
            panic!("expected CoreBody::GitPackStream for v1 side-band");
        };
        assert_eq!(
            v1_std_spec.framing,
            GitPackStreamFraming::V1 {
                sideband_64k: false
            }
        );
        let v1_std_raw = h
            .objects
            .get_range_stream(&v1_std_spec.key, 0, None)
            .await
            .unwrap()
            .unwrap();
        let v1_std_wire =
            collect_stream_bytes(frame_git_pack_stream(v1_std_raw, v1_std_spec.framing))
                .await
                .unwrap();
        assert!(v1_std_wire.starts_with(b"0008NAK\n"));
        let mut reassembled = Vec::new();
        let mut saw_flush = false;
        for frame in parse_pkt_lines(&v1_std_wire[8..], None) {
            match frame.unwrap().0 {
                PktLine::Data(payload) => {
                    let (ch, data) = parse_sideband(payload).unwrap();
                    assert_eq!(ch, SidebandChannel::Data);
                    assert!(data.len() <= 995);
                    reassembled.extend_from_slice(data);
                }
                PktLine::Flush => saw_flush = true,
                other => panic!("unexpected pkt-line in v1 sideband stream: {other:?}"),
            }
        }
        assert!(saw_flush);
        assert_eq!(reassembled.as_slice(), raw_clean_pack.as_ref());

        // Small pack V1 standard side-band also matches
        // format_v1_upload_pack_response byte-for-byte.
        let tiny_payload = Bytes::from_static(b"PACK-small-test-payload");
        let tiny_stream: ByteStream = Box::pin(futures::stream::iter([
            Ok(Bytes::new()),
            Ok(tiny_payload.clone()),
            Ok(Bytes::new()),
        ]));
        let tiny_framed = collect_stream_bytes(frame_git_pack_stream(
            tiny_stream,
            GitPackStreamFraming::V1 {
                sideband_64k: false,
            },
        ))
        .await
        .unwrap();
        let tiny_expected = format_v1_upload_pack_response(
            &V1UploadCaps {
                side_band: SideBandMode::Standard,
                ..V1UploadCaps::default()
            },
            &[],
            true,
            &[],
            &[],
            &tiny_payload,
        );
        assert_eq!(tiny_framed, tiny_expected);

        // Zero compute offload calls and zero staged snapshots across all 4
        // passthroughs!
        assert_eq!(
            offload.compact_calls.load(Ordering::SeqCst),
            offload_calls_before
        );
        assert!(
            h.objects
                .list("staging/snapshots/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "passthrough clones must stage 0 snapshots"
        );

        // 5. Fallback cases on the clean single-pack repo:
        //    - have
        //    - filter
        //    - deepen
        //    - subset wants
        //    - missing ofs-delta (v2 and v1)
        //    - v1 missing side-band
        //    - v2 without done
        let mut v2_with_have = build_v2_fetch(&["ofs-delta"], &[c1, c2], false);
        // Replace trailing flush with have + done + flush.
        v2_with_have.truncate(v2_with_have.len() - 4);
        write_str(&mut v2_with_have, &format!("have {c1}\n")).unwrap();
        write_str(&mut v2_with_have, "done\n").unwrap();
        write_flush(&mut v2_with_have);

        let fallback_bodies = [
            ("v2 have", v2_with_have),
            (
                "v1 have",
                build_v1("ofs-delta side-band-64k", &[c1, c2], &[c1], true),
            ),
            (
                "v2 filter",
                build_v2_fetch(&["ofs-delta", "filter blob:none"], &[c1, c2], true),
            ),
            (
                "v2 deepen",
                build_v2_fetch(&["ofs-delta", "deepen 1"], &[c1, c2], true),
            ),
            (
                "v2 subset wants",
                build_v2_fetch(&["ofs-delta"], &[c2], true),
            ),
            ("v2 missing ofs-delta", build_v2_fetch(&[], &[c1, c2], true)),
            (
                "v1 missing ofs-delta",
                build_v1("side-band-64k", &[c1, c2], &[], true),
            ),
            (
                "v1 missing side-band",
                build_v1("ofs-delta", &[c1, c2], &[], true),
            ),
            (
                "v2 without done",
                build_v2_fetch(&["ofs-delta"], &[c1, c2], false),
            ),
        ];
        for (label, body) in fallback_bodies {
            let resp = h
                .service
                .handle_http(CoreRequest::post(
                    format!("/{repo_did_str}/git-upload-pack"),
                    body,
                ))
                .await;
            assert_eq!(resp.status, StatusCode::OK, "fallback {label}");
            assert!(
                !matches!(resp.body, CoreBody::GitPackStream(_)),
                "case {label:?} must NOT use passthrough"
            );
        }

        // 6. Fallback when a non-public `refs/tngl/*` ref is present (even if
        //    we manually keep a clean flag or add a keep ref).
        let keep_push = PushCommitTx {
            ref_updates: vec![prusik_ports::RefUpdate {
                name: RefName::new("refs/tngl/keep/pr-1").unwrap(),
                transition: RefTransition::Create { new: c1 },
            }],
            new_default_branch: None,
            pack: None,
            record_writes: Vec::new(),
            at_commit: None,
            outbox: None,
            reflog: None,
        };
        h.meta.commit_push(&repo_did, keep_push).await.unwrap();
        let tngl_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                build_v2_fetch(&["ofs-delta"], &[c1, c2], true),
            ))
            .await;
        assert!(
            matches!(tngl_resp.body, CoreBody::ComputeStream(_)),
            "repo with refs/tngl/* must not use passthrough"
        );

        // 7. Fallback on multi-pack repo: create a second repo with 2 active
        //    packs.
        let multi_did_str = h
            .create_repo("passthrough-multi", false, "pt-multi-cr")
            .await;
        let multi_did = RepoDid::new(&multi_did_str).unwrap();
        let (mc1, mpack1) = make_single_file_commit("m1.txt", b"one", "m1");
        let (mc2, mpack2) = make_single_file_commit("m2.txt", b"two", "m2");
        assert_eq!(
            h.push_pack(
                &multi_did_str,
                Oid::null(ObjectFormat::Sha1),
                mc1,
                "refs/heads/main",
                &mpack1,
                "pt-m1",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.push_pack(
                &multi_did_str,
                Oid::null(ObjectFormat::Sha1),
                mc2,
                "refs/heads/other",
                &mpack2,
                "pt-m2",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(h.meta.list_pack_headers(&multi_did).await.unwrap().len(), 2);
        let multi_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{multi_did_str}/git-upload-pack"),
                build_v2_fetch(&["ofs-delta"], &[mc1, mc2], true),
            ))
            .await;
        assert!(
            matches!(multi_resp.body, CoreBody::ComputeStream(_)),
            "multi-pack repo must not use passthrough"
        );

        // 8. `frame_git_pack_stream` error propagation emits NO trailing flush,
        //    and serde round-trip for GitPackStreamFraming / GitPackStreamSpec.
        let err_stream: ByteStream = Box::pin(futures::stream::iter([
            Ok(Bytes::from_static(b"PACK")),
            Err(PortError::Unavailable("r2 stream reset".into())),
            Ok(Bytes::from_static(b"unreachable")),
        ]));
        let mut framed = frame_git_pack_stream(
            err_stream,
            GitPackStreamFraming::V2Fetch {
                sideband_all: false,
            },
        );
        let mut yielded = Vec::new();
        let mut saw_err = false;
        while let Some(item) = framed.next().await {
            match item {
                Ok(chunk) => yielded.push(chunk),
                Err(PortError::Unavailable(msg)) => {
                    assert_eq!(msg, "r2 stream reset");
                    saw_err = true;
                }
                Err(other) => panic!("unexpected error variant: {other:?}"),
            }
        }
        assert!(saw_err);
        assert_eq!(
            yielded,
            vec![
                Bytes::from_static(b"000dpackfile\n"),
                Bytes::from_static(b"0009\x01PACK"),
            ],
            "stream error must stop immediately with NO trailing 0000 flush"
        );
    });
}

#[test]
fn private_repo_existence_oracle_closed_on_malformed_info_refs_and_lfs_batch() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-secret", true, "orc-cr").await;
        let missing_did = "did:plc:missing00000000000000000";

        let bob_git_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "org.tangled.git.uploadPack",
            "orc-git-bob",
        );
        let bob_missing_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            missing_did,
            "org.tangled.git.uploadPack",
            "orc-git-miss",
        );

        // Missing `?service=` and invalid `?service=` must return identical
        // 400 InvalidRequest for both missing and existing private repos,
        // whether anonymous or authenticated as an outsider.
        for query in [None, Some("service=git-bogus-pack")] {
            for (did, tok) in [
                (priv_did.as_str(), None),
                (missing_did, None),
                (priv_did.as_str(), Some(bob_git_tok.as_str())),
                (missing_did, Some(bob_missing_tok.as_str())),
            ] {
                let mut req = CoreRequest::get(format!("/{did}/info/refs"));
                if let Some(q) = query {
                    req = req.with_query(q);
                }
                if let Some(t) = tok {
                    req = req.with_header(header::AUTHORIZATION, &format!("Bearer {t}"));
                }
                let resp = h.service.handle_http(req).await;
                assert_eq!(
                    resp.status,
                    StatusCode::BAD_REQUEST,
                    "did={did} query={query:?} authed={}",
                    tok.is_some()
                );
            }
        }

        // Malformed LFS batch JSON (`{}`) must return identical 422
        // InvalidBatch for both missing and existing private repos.
        for (did, tok) in [
            (priv_did.as_str(), None),
            (missing_did, None),
            (priv_did.as_str(), Some(bob_git_tok.as_str())),
            (missing_did, Some(bob_missing_tok.as_str())),
        ] {
            let mut req =
                CoreRequest::post(format!("/{did}/info/lfs/objects/batch"), b"{}".as_slice());
            if let Some(t) = tok {
                req = req.with_header(header::AUTHORIZATION, &format!("Bearer {t}"));
            }
            let resp = h.service.handle_http(req).await;
            assert_eq!(
                resp.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "LFS batch oracle did={did} authed={}",
                tok.is_some()
            );
        }
    });
}

#[test]
fn atomic_receive_pack_rejects_empty_ref_transition_on_both_local_and_offloaded_paths() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("atomic-empty-trans", false, "aet-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        let (c1, pack) = make_single_file_commit("a.txt", b"hello\n", "init");
        let null = Oid::null(ObjectFormat::Sha1);

        let mut body = Vec::new();
        write_str(
            &mut body,
            &format!("{null} {c1} refs/heads/ok-branch\0atomic report-status\n"),
        )
        .unwrap();
        write_str(
            &mut body,
            &format!("{null} {null} refs/heads/empty-trans\n"),
        )
        .unwrap();
        write_flush(&mut body);
        body.extend_from_slice(&pack);

        // 1. Local receive-pack rejects entire atomic push.
        let tok_local = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "aet-local",
        );
        let local_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), body.clone())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok_local}")),
            )
            .await;
        assert_eq!(local_resp.status, StatusCode::OK);
        let local_text = String::from_utf8_lossy(body_bytes(&local_resp));
        assert!(local_text.contains("ng refs/heads/ok-branch atomic push failed"));
        assert!(local_text.contains("ng refs/heads/empty-trans empty ref transition"));
        assert!(h.meta.list_refs(&repo_did).await.unwrap().refs.is_empty());

        // 2. Offloaded receive-pack matches local atomic rejection.
        let snap_key = compute::stage_git_snapshot(&h.service, &repo_did, false)
            .await
            .unwrap();
        let offloaded = compute::execute_receive_pack(
            &h.compute_context(),
            repo_did.clone(),
            ObjectFormat::Sha1,
            &snap_key,
            Bytes::from(body),
        )
        .await
        .unwrap();
        let tok_off = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "aet-off",
        );
        let off_resp = transfer::commit_streaming_receive_pack(
            &h.service,
            CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok_off}")),
            offloaded,
        )
        .await;
        assert_eq!(off_resp.status, StatusCode::OK);
        let off_text = String::from_utf8_lossy(body_bytes(&off_resp));
        assert!(off_text.contains("ng refs/heads/ok-branch atomic push failed"));
        assert!(off_text.contains("ng refs/heads/empty-trans empty ref transition"));
        assert!(h.meta.list_refs(&repo_did).await.unwrap().refs.is_empty());
    });
}

#[test]
fn sweep_unreferenced_lfs_deletes_meta_rows_before_object_store_blobs() {
    block_on(async {
        let now_secs = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let raw_objects = Arc::new(MemObjects::new());
        let spy_objects = SpyObjectStore::new(Arc::clone(&raw_objects));
        let inner_meta = Arc::new(
            MemRepoTransport::with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&spy_objects) as Arc<dyn ObjectStore>)
                .into_store(),
        );
        let spy_meta = FaultRepoTransport::new(Arc::clone(&inner_meta));
        let registry = Arc::new(
            MemRegistryTransport::with_clock(Arc::clone(&clock) as Arc<dyn Clock>).into_store(),
        );

        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        {
            let order = Arc::clone(&order);
            spy_meta.set_on_delete_lfs_objects(move |_, _| {
                order.lock().unwrap().push("meta");
            });
        }
        {
            let order = Arc::clone(&order);
            spy_objects.set_on_delete_batch(move |_| {
                order.lock().unwrap().push("objects");
            });
        }

        let h = Harness::with_custom_stores(
            CustomStores {
                clock,
                now_secs,
                objects: Arc::clone(&raw_objects),
                object_store: Arc::clone(&spy_objects) as Arc<dyn ObjectStore>,
                meta: Arc::clone(&inner_meta),
                meta_store: Arc::clone(&spy_meta) as Arc<dyn RepoMetaStore>,
                registry,
            },
            |_| {},
        );
        let repo_did_str = h.create_repo("lfs-del-order", false, "ldo-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let payload = b"orphan-lfs-payload";
        let digest = Sha256Digest::hash(payload);
        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "ldo-put",
        );
        let put = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{repo_did_str}/info/lfs/objects/{}", digest.to_hex()),
                    payload.as_slice(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok}"))
                .with_header(header::CONTENT_LENGTH, &payload.len().to_string()),
            )
            .await;
        assert_eq!(put.status, StatusCode::OK);

        h.clock.advance_secs((lfs::LFS_GC_GRACE_SECS + 1) as u64);
        let outcome = domain_lfs::sweep_unreferenced_lfs(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(outcome.deleted, 1);
        assert_eq!(*order.lock().unwrap(), vec!["meta", "objects"]);
    });
}

#[test]
fn local_upload_pack_with_compute_offload_runs_find_common_haves_only_once() {
    block_on(async {
        let (c1, pack) = make_single_file_commit("file.txt", b"hello\n", "init");
        let offload = StubCompactionOffload::new(c1);
        let (h, fault_meta) = Harness::with_fault_meta(|cfg| {
            cfg.compute_offload = Some(offload);
            // Large threshold so this tiny repo stays on the local path.
            cfg.compute_offload_threshold_bytes = 64 * 1024 * 1024;
        });
        let repo_did_str = h.create_repo("single-have-lookup", false, "shl-cr").await;
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c1,
                "refs/heads/main",
                &pack,
                "shl-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        let unknown_have = Oid::from_hex(&"4".repeat(40)).unwrap();
        let mut fetch_body = Vec::new();
        write_str(&mut fetch_body, "command=fetch\n").unwrap();
        write_delim(&mut fetch_body);
        write_str(&mut fetch_body, &format!("want {c1}\n")).unwrap();
        write_str(&mut fetch_body, &format!("have {unknown_have}\n")).unwrap();
        write_flush(&mut fetch_body);

        fault_meta.reset_lookup_objects_calls();
        let resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                fetch_body,
            ))
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(
            fault_meta.lookup_objects_calls(),
            1,
            "local upload-pack must not run find_common_haves twice when compute_offload is set"
        );
    });
}

#[test]
fn receive_pack_forbids_default_branch_deletion_and_enforces_ingress_fsck() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("fsck-default-guard", false, "fdg-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        let null = Oid::null(ObjectFormat::Sha1);

        let (c1, pack1) = make_single_file_commit("a.txt", b"hello\n", "init");
        assert_eq!(
            h.push_pack(&repo_did_str, null, c1, "refs/heads/main", &pack1, "fdg-p1")
                .await
                .status,
            StatusCode::OK
        );
        assert_eq!(
            h.push_pack(&repo_did_str, null, c1, "refs/heads/feat", &[], "fdg-p2")
                .await
                .status,
            StatusCode::OK
        );

        // 1. Direct deletion of default branch via receive-pack is rejected.
        let del_main = h
            .push_pack(
                &repo_did_str,
                c1,
                null,
                "refs/heads/main",
                &[],
                "fdg-del-main",
            )
            .await;
        assert_eq!(del_main.status, StatusCode::OK);
        let del_main_text = String::from_utf8_lossy(body_bytes(&del_main));
        assert!(
            del_main_text
                .contains("ng refs/heads/main cannot delete the repository's default branch")
        );
        assert!(
            h.meta
                .list_refs(&repo_did)
                .await
                .unwrap()
                .refs
                .contains_key(&RefName::new("refs/heads/main").unwrap())
        );

        // 2. Atomic push mixing valid non-default delete + default delete rolls
        //    back all refs.
        let mut atomic_body = Vec::new();
        write_str(
            &mut atomic_body,
            &format!("{c1} {null} refs/heads/feat\0atomic delete-refs report-status\n"),
        )
        .unwrap();
        write_str(&mut atomic_body, &format!("{c1} {null} refs/heads/main\n")).unwrap();
        write_flush(&mut atomic_body);

        let tok_atomic = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "fdg-atomic",
        );
        let atomic_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{repo_did_str}/git-receive-pack"),
                    atomic_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok_atomic}")),
            )
            .await;
        let atomic_text = String::from_utf8_lossy(body_bytes(&atomic_resp));
        assert!(atomic_text.contains("ng refs/heads/feat atomic push failed"));
        assert!(
            atomic_text
                .contains("ng refs/heads/main cannot delete the repository's default branch")
        );
        let refs_after = h.meta.list_refs(&repo_did).await.unwrap();
        assert!(
            refs_after
                .refs
                .contains_key(&RefName::new("refs/heads/feat").unwrap())
        );
        assert!(
            refs_after
                .refs
                .contains_key(&RefName::new("refs/heads/main").unwrap())
        );

        // 3. Offloaded receive-pack also rejects default branch deletion.
        let snap_key = compute::stage_git_snapshot(&h.service, &repo_did, false)
            .await
            .unwrap();
        let offloaded = compute::execute_receive_pack(
            &h.compute_context(),
            repo_did.clone(),
            ObjectFormat::Sha1,
            &snap_key,
            Bytes::from(atomic_body),
        )
        .await
        .unwrap();
        let tok_off = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "fdg-off",
        );
        let off_resp = transfer::commit_streaming_receive_pack(
            &h.service,
            CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {tok_off}")),
            offloaded,
        )
        .await;
        let off_text = String::from_utf8_lossy(body_bytes(&off_resp));
        assert!(off_text.contains("ng refs/heads/feat atomic push failed"));
        assert!(
            off_text.contains("ng refs/heads/main cannot delete the repository's default branch")
        );

        // 4. Non-default branch deletion still succeeds.
        let del_feat = h
            .push_pack(
                &repo_did_str,
                c1,
                null,
                "refs/heads/feat",
                &[],
                "fdg-del-feat",
            )
            .await;
        let del_feat_text = String::from_utf8_lossy(body_bytes(&del_feat));
        assert!(del_feat_text.contains("ok refs/heads/feat"));
        assert!(
            !h.meta
                .list_refs(&repo_did)
                .await
                .unwrap()
                .refs
                .contains_key(&RefName::new("refs/heads/feat").unwrap())
        );

        // 5. Ingress fsck rejects a malicious .gitmodules symlink push.
        let sym_blob = b".git/hooks".to_vec();
        let sym_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &sym_blob);
        let mut evil_tree = Vec::new();
        evil_tree.extend_from_slice(b"120000 .gitmodules\0");
        evil_tree.extend_from_slice(sym_oid.as_bytes());
        let evil_tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &evil_tree);
        let evil_commit = format!(
            "tree {evil_tree_oid}\nauthor Alice <alice@example.com> 1700000002 +0000\ncommitter Alice <alice@example.com> 1700000002 +0000\n\nevil\n"
        )
        .into_bytes();
        let evil_commit_oid =
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &evil_commit);
        let (evil_pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, sym_blob.as_slice()),
                (ObjectKind::Tree, evil_tree.as_slice()),
                (ObjectKind::Commit, evil_commit.as_slice()),
            ],
        );
        let evil_resp = h
            .push_pack(
                &repo_did_str,
                null,
                evil_commit_oid,
                "refs/heads/evil",
                &evil_pack,
                "fdg-evil",
            )
            .await;
        assert_eq!(evil_resp.status, StatusCode::OK);
        let evil_text = String::from_utf8_lossy(body_bytes(&evil_resp));
        assert!(evil_text.contains("unpack fsck error"), "got: {evil_text}");
        assert!(evil_text.contains("ng refs/heads/evil unpack failed"));
        assert!(
            !h.meta
                .list_refs(&repo_did)
                .await
                .unwrap()
                .refs
                .contains_key(&RefName::new("refs/heads/evil").unwrap())
        );
    });
}

#[test]
fn git_upload_pack_v2_want_ref_and_include_tag_work_end_to_end() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("want-ref-e2e", false, "wre-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        let null = Oid::null(ObjectFormat::Sha1);

        let (c1, pack1) = make_single_file_commit("a.txt", b"v1\n", "init");
        assert_eq!(
            h.push_pack(&repo_did_str, null, c1, "refs/heads/main", &pack1, "wre-p1")
                .await
                .status,
            StatusCode::OK
        );

        // Info/refs v2 advertises ref-in-want.
        let adv = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did_str}/info/refs"))
                    .with_query("service=git-upload-pack")
                    .with_header(http::HeaderName::from_static("git-protocol"), "version=2"),
            )
            .await;
        assert_eq!(adv.status, StatusCode::OK);
        let adv_text = String::from_utf8_lossy(body_bytes(&adv));
        assert!(adv_text.contains("ref-in-want"), "got: {adv_text}");

        // Fetch using `want-ref HEAD` + `want-ref refs/heads/main` without
        // `want <oid>`.
        let mut fetch_body = Vec::new();
        write_str(&mut fetch_body, "command=fetch\n").unwrap();
        write_delim(&mut fetch_body);
        write_str(&mut fetch_body, "want-ref HEAD\n").unwrap();
        write_str(&mut fetch_body, "want-ref refs/heads/main\n").unwrap();
        write_str(&mut fetch_body, "ofs-delta\n").unwrap();
        write_str(&mut fetch_body, "done\n").unwrap();
        write_flush(&mut fetch_body);

        let resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                fetch_body,
            ))
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let text = String::from_utf8_lossy(body_bytes(&resp));
        assert!(text.contains("wanted-refs\n"), "got: {text}");
        assert!(text.contains(&format!("{c1} HEAD\n")), "got: {text}");
        assert!(
            text.contains(&format!("{c1} refs/heads/main\n")),
            "got: {text}"
        );
        assert!(text.contains("packfile\n"), "got: {text}");

        // Unknown ref and reserved ref return v2 ERR packet.
        h.meta.set_ref(
            &repo_did,
            &RefName::new("refs/tngl/keep/secret").unwrap(),
            c1,
        );
        for bad_ref in ["refs/heads/missing", "refs/tngl/keep/secret"] {
            let mut bad_body = Vec::new();
            write_str(&mut bad_body, "command=fetch\n").unwrap();
            write_delim(&mut bad_body);
            write_str(&mut bad_body, &format!("want-ref {bad_ref}\n")).unwrap();
            write_str(&mut bad_body, "done\n").unwrap();
            write_flush(&mut bad_body);

            let bad_resp = h
                .service
                .handle_http(CoreRequest::post(
                    format!("/{repo_did_str}/git-upload-pack"),
                    bad_body,
                ))
                .await;
            assert_eq!(bad_resp.status, StatusCode::OK);
            let bad_text = String::from_utf8_lossy(body_bytes(&bad_resp));
            assert!(
                bad_text.contains(&format!("ERR unknown ref {bad_ref}")),
                "expected ERR for {bad_ref}, got: {bad_text}"
            );
        }
    });
}

#[test]
fn bundle_uri_advertises_presigned_r2_l1_bundle_and_cleans_up_on_retire() {
    block_on(async {
        let presigned_objects = Arc::new(MemObjects::new().with_presigner(|req| {
            Ok(Some(PresignedUrl {
                url: Url::parse(&format!("https://r2.example.com/{}?sig=ok", req.key)).unwrap(),
                headers: Vec::new(),
            }))
        }));
        let h = Harness::with_objects_and_config(Arc::clone(&presigned_objects), |_| {});
        let repo_did_str = h.create_repo("bundle-uri-r2", false, "bur-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        let null = Oid::null(ObjectFormat::Sha1);

        // Push a >64 KiB incompressible blob so L1 compaction uploads to
        // ObjectStore.
        let mut rng_state = 0x9e37_79b9_7f4a_7c15u64;
        let big_blob: Vec<u8> = (0..90_000)
            .map(|_| {
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                (rng_state >> 32) as u8
            })
            .collect();
        let (c1, pack1) = make_single_file_commit("big.bin", &big_blob, "init big");
        assert_eq!(
            h.push_pack(&repo_did_str, null, c1, "refs/heads/main", &pack1, "bur-p1")
                .await
                .status,
            StatusCode::OK
        );

        // Before compaction (L0 only), command=bundle-uri returns an empty
        // flush.
        let mut bundle_req = Vec::new();
        write_str(&mut bundle_req, "command=bundle-uri\n").unwrap();
        write_flush(&mut bundle_req);
        let empty_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                bundle_req.clone(),
            ))
            .await;
        assert_eq!(empty_resp.status, StatusCode::OK);
        assert_eq!(body_bytes(&empty_resp), b"0000");

        // Compact into clean remote L1 pack + bundle.
        let summary1 = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        let l1_id = summary1.new_pack_id.expect("expected L1 pack id");
        let bundle_key1 = prusik_git::bundle_object_key(&repo_did, &l1_id);
        let stored_bundle = presigned_objects
            .get(&bundle_key1)
            .await
            .unwrap()
            .expect("expected L1 bundle uploaded alongside clean remote L1 pack");
        assert!(stored_bundle.starts_with(b"# v2 git bundle\n"));

        // v2 info/refs advertises bundle-uri, and command=bundle-uri returns
        // presigned R2 URL.
        let adv = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did_str}/info/refs"))
                    .with_query("service=git-upload-pack")
                    .with_header(http::HeaderName::from_static("git-protocol"), "version=2"),
            )
            .await;
        assert!(String::from_utf8_lossy(body_bytes(&adv)).contains("bundle-uri\n"));

        let resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                bundle_req.clone(),
            ))
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let text = String::from_utf8_lossy(body_bytes(&resp));
        assert!(text.contains("bundle.version=1\n"), "got: {text}");
        assert!(text.contains("bundle.mode=all\n"), "got: {text}");
        assert!(
            text.contains("bundle.heuristic=creationToken\n"),
            "got: {text}"
        );
        assert!(
            text.contains(&format!(
                "bundle.base.uri=https://r2.example.com/{bundle_key1}?sig=ok\n"
            )),
            "got: {text}"
        );
        assert!(text.contains("bundle.base.creationToken="), "got: {text}");

        // Push a follow-up commit and compact again; after retire grace window,
        // maintenance deletes the retired L1 bundle alongside the retired L1
        // pack.
        let mut big_blob2 = big_blob.clone();
        big_blob2[0] ^= 0xff;
        let (c2, pack2) = make_single_file_commit("big.bin", &big_blob2, "update big");
        assert_eq!(
            h.push_pack(&repo_did_str, c1, c2, "refs/heads/main", &pack2, "bur-p2")
                .await
                .status,
            StatusCode::OK
        );
        // Even after a follow-up L0 push clears `clean` on the L1 pack,
        // bundle-uri keeps serving the prebuilt L1 base bundle for incremental
        // clones.
        let still_served = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                bundle_req.clone(),
            ))
            .await;
        assert!(
            String::from_utf8_lossy(body_bytes(&still_served)).contains(&bundle_key1),
            "expected L1 bundle to stay advertised after follow-up L0 push"
        );
        let summary2 = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        let l1_id2 = summary2.new_pack_id.expect("expected second L1 pack id");
        let bundle_key2 = prusik_git::bundle_object_key(&repo_did, &l1_id2);
        assert!(
            presigned_objects
                .head(&bundle_key2)
                .await
                .unwrap()
                .is_some()
        );

        h.clock
            .advance_secs((h.service.config.compaction_policy.retire_grace_secs + 10) as u64);
        let tick = crate::domain::maintenance::run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(tick.retired_packs_deleted >= 1);
        assert!(
            presigned_objects
                .head(&bundle_key1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            presigned_objects
                .head(&bundle_key2)
                .await
                .unwrap()
                .is_some()
        );

        // If a legacy L1 pack has no bundle object in storage, bundle-uri falls
        // back cleanly.
        presigned_objects
            .delete_batch(std::slice::from_ref(&bundle_key2))
            .await
            .unwrap();
        let fallback_resp = h
            .service
            .handle_http(CoreRequest::post(
                format!("/{repo_did_str}/git-upload-pack"),
                bundle_req,
            ))
            .await;
        assert_eq!(body_bytes(&fallback_resp), b"0000");
    });
}

#[test]
fn xrpc_list_commits_tree_and_tag_verify_ssh_and_gpg_signatures_against_pds_keys() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use prusik_ports::HttpRequest;
    use prusik_types::ObjectKind;
    use sha2::{Digest as _, Sha256};
    use ssh_key::private::{Ed25519Keypair, KeypairData};
    use ssh_key::{HashAlg as SshHashAlg, LineEnding, PrivateKey};

    fn encode_mpi(bytes: &[u8]) -> Vec<u8> {
        let trimmed = match bytes.iter().position(|&b| b != 0) {
            Some(i) => &bytes[i..],
            None => &[],
        };
        let bits = (trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize);
        let mut out = Vec::with_capacity(2 + trimmed.len());
        out.extend_from_slice(&(bits as u16).to_be_bytes());
        out.extend_from_slice(trimmed);
        out
    }

    fn encode_pgp_packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + body.len());
        out.push(0xc0 | (tag & 0x3f));
        if body.len() < 192 {
            out.push(body.len() as u8);
        } else {
            out.push(255);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn armor_pgp(label: &str, data: &[u8]) -> String {
        let b64 = BASE64_STANDARD.encode(data);
        format!("-----BEGIN {label}-----\n\n{b64}\n-----END {label}-----\n")
    }

    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("signed-repo", false, "sig-cr").await;

        // 1. Alice's signing SSH key + unknown SSH key + Alice's GPG Ed25519
        //    key.
        let alice_ssh = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0x51; 32])),
            "alice@tangled",
        )
        .unwrap();
        let unknown_ssh = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0x52; 32])),
            "stranger@example",
        )
        .unwrap();
        let alice_ssh_openssh = alice_ssh.public_key().to_openssh().unwrap();

        let gpg_sk = EdSigningKey::from_bytes(&[0x53; 32]);
        let oid_ed25519 = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
        let mut gpg_key_body = vec![4, 0x65, 0x00, 0x00, 0x00, 22, oid_ed25519.len() as u8];
        gpg_key_body.extend_from_slice(&oid_ed25519);
        let mut q = vec![0x40];
        q.extend_from_slice(&gpg_sk.verifying_key().to_bytes());
        gpg_key_body.extend_from_slice(&encode_mpi(&q));
        let gpg_key_armored =
            armor_pgp("PGP PUBLIC KEY BLOCK", &encode_pgp_packet(6, &gpg_key_body));
        let parsed_gpg = crate::domain::signature::parse_pgp_public_keys(&gpg_key_armored).unwrap();
        let gpg_fp = parsed_gpg[0].clone();
        let _ = gpg_fp;

        // Compute v4 GPG fingerprint for issuer subpacket.
        let mut sha1_h = <sha1::Sha1 as sha1::Digest>::new();
        sha1_h.update([0x99]);
        sha1_h.update((gpg_key_body.len() as u16).to_be_bytes());
        sha1_h.update(&gpg_key_body);
        let fp_bytes: [u8; 20] = sha1_h.finalize().into();

        // Register Alice's signing SSH key and GPG key on her PDS.
        let alice_ssh_line = alice_ssh_openssh.clone();
        let alice_gpg_block = gpg_key_armored.clone();
        let alice_did_str = h.alice.as_str().to_owned();
        h.http.set_handler(move |req: &HttpRequest| {
            let path = req.url.path();
            if !path.ends_with("/xrpc/com.atproto.repo.listRecords") {
                return None;
            }
            let pairs: std::collections::HashMap<String, String> = req
                .url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            if pairs.get("repo").map(String::as_str) != Some(alice_did_str.as_str()) {
                return Some(Ok(prusik_testutil::ok_json_response(
                    &json!({ "records": [] }),
                )));
            }
            let body = match pairs.get("collection").map(String::as_str) {
                Some("org.tangled.key.sshKey") => json!({
                    "records": [{
                        "value": {
                            "publicKey": alice_ssh_line,
                            "usages": ["sign"]
                        }
                    }]
                }),
                Some("org.tangled.key.gpgKey") => json!({
                    "records": [{
                        "value": {
                            "publicKey": alice_gpg_block
                        }
                    }]
                }),
                _ => json!({ "records": [] }),
            };
            Some(Ok(prusik_testutil::ok_json_response(&body)))
        });

        // 2. Build 3 commits (unsigned -> unknown-key SSH -> Alice-verified
        //    SSH) + Alice-verified GPG tag.
        let blob = b"signed repo content\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob);
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);

        let blob2 = b"signed repo content v2\n";
        let blob2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob2);
        let tree2 = make_tree(&[("100644", "README.md", blob2_oid)]);
        let tree2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree2);

        let c0_raw = make_commit(tree_oid, &[], 1_700_000_000, "unsigned root\n");
        let c0_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c0_raw);

        let make_ssh_signed_commit = |key: &PrivateKey,
                                      commit_tree: Oid,
                                      parent: Oid,
                                      ts: i64,
                                      msg: &str| {
            let unsigned = format!(
                "tree {commit_tree}\nparent {parent}\nauthor Alice <a@example.com> {ts} +0000\ncommitter Alice <a@example.com> {ts} +0000\n\n{msg}"
            );
            let sig_pem = key
                .sign("git", SshHashAlg::Sha512, unsigned.as_bytes())
                .unwrap()
                .to_pem(LineEnding::LF)
                .unwrap();
            let indented = sig_pem.trim_end().replace('\n', "\n ");
            let signed = format!(
                "tree {commit_tree}\nparent {parent}\nauthor Alice <a@example.com> {ts} +0000\ncommitter Alice <a@example.com> {ts} +0000\ngpgsig {indented}\n\n{msg}"
            );
            let oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, signed.as_bytes());
            (oid, signed.into_bytes())
        };

        let (c1_oid, c1_raw) = make_ssh_signed_commit(
            &unknown_ssh,
            tree_oid,
            c0_oid,
            1_700_000_010,
            "unknown key\n",
        );
        let (c2_oid, c2_raw) = make_ssh_signed_commit(
            &alice_ssh,
            tree2_oid,
            c1_oid,
            1_700_000_020,
            "verified ssh\n",
        );

        // Build GPG-signed annotated tag pointing to c2.
        let tag_header = format!(
            "object {c2_oid}\ntype commit\ntag v1.0\ntagger Alice <a@example.com> 1700000030 +0000\n\nRelease 1.0\n"
        );
        let mut hashed = vec![22, 33, 4];
        hashed.extend_from_slice(&fp_bytes);
        let hashed_len = hashed.len() as u16;
        let mut h_pgp = Sha256::new();
        h_pgp.update(tag_header.as_bytes());
        h_pgp.update([4, 0x00, 22, 8]);
        h_pgp.update(hashed_len.to_be_bytes());
        h_pgp.update(&hashed);
        h_pgp.update([4, 0xff]);
        h_pgp.update((u32::from(hashed_len) + 6).to_be_bytes());
        let digest = h_pgp.finalize();
        let ed_sig = gpg_sk.sign(&digest).to_bytes();
        let mut sig_body = vec![4, 0x00, 22, 8];
        sig_body.extend_from_slice(&hashed_len.to_be_bytes());
        sig_body.extend_from_slice(&hashed);
        sig_body.extend_from_slice(&0u16.to_be_bytes());
        sig_body.extend_from_slice(&digest[..2]);
        sig_body.extend_from_slice(&encode_mpi(&ed_sig[..32]));
        sig_body.extend_from_slice(&encode_mpi(&ed_sig[32..]));
        let tag_sig_armor = armor_pgp("PGP SIGNATURE", &encode_pgp_packet(2, &sig_body));
        let tag_raw = format!("{tag_header}{tag_sig_armor}").into_bytes();
        let tag_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tag, &tag_raw);

        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, blob.as_slice()),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Blob, blob2.as_slice()),
                (ObjectKind::Tree, tree2.as_slice()),
                (ObjectKind::Commit, c0_raw.as_slice()),
                (ObjectKind::Commit, c1_raw.as_slice()),
                (ObjectKind::Commit, c2_raw.as_slice()),
                (ObjectKind::Tag, tag_raw.as_slice()),
            ],
        );
        let null = Oid::null(ObjectFormat::Sha1);
        let mut push_body = Vec::new();
        prusik_git::write_str(
            &mut push_body,
            &format!("{null} {c2_oid} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        prusik_git::write_str(
            &mut push_body,
            &format!("{null} {tag_oid} refs/tags/v1.0\n"),
        )
        .unwrap();
        prusik_git::write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);

        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "sig-push",
        );
        let push_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);

        // 3. `listCommits` returns Verified (Alice SSH), Unverified (unknown
        //    SSH), and absent (unsigned).
        let list_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.listCommits")
                    .with_query(format!("repo={repo_did_str}&ref=main")),
            )
            .await;
        assert_eq!(list_resp.status, StatusCode::OK);
        let list_json: Value = serde_json::from_slice(body_bytes(&list_resp)).unwrap();
        let commits = list_json["commits"].as_array().unwrap();
        assert_eq!(commits.len(), 3);
        assert_eq!(commits[0]["signature"]["status"], "verified");
        assert_eq!(commits[0]["signature"]["format"], "ssh");
        assert_eq!(commits[0]["signature"]["signerDid"], h.alice.as_str());
        assert_eq!(commits[1]["signature"]["status"], "unverified");
        assert_eq!(commits[1]["signature"]["format"], "ssh");
        assert!(commits[2].get("signature").is_none());

        // 4. `getTree` also verifies top-level `lastCommit`.
        let tree_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={repo_did_str}&ref=main")),
            )
            .await;
        assert_eq!(tree_resp.status, StatusCode::OK);
        let tree_json: Value = serde_json::from_slice(body_bytes(&tree_resp)).unwrap();
        assert_eq!(tree_json["lastCommit"]["signature"]["status"], "verified");

        // 5. `getTag` strips raw PGP armor and reports Verified GPG signature.
        let tag_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTag")
                    .with_query(format!("repo={repo_did_str}&tag=v1.0")),
            )
            .await;
        assert_eq!(tag_resp.status, StatusCode::OK);
        let tag_json: Value = serde_json::from_slice(body_bytes(&tag_resp)).unwrap();
        assert_eq!(tag_json["annotation"]["message"], "Release 1.0");
        assert_eq!(tag_json["annotation"]["signature"]["status"], "verified");
        assert_eq!(tag_json["annotation"]["signature"]["format"], "gpg");
        assert_eq!(
            tag_json["annotation"]["signature"]["signerDid"],
            h.alice.as_str()
        );
    });
}
