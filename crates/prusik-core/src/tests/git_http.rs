use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures::StreamExt;
use futures::executor::block_on;
use http::{HeaderName, Method, StatusCode, header};
use prusik_atproto::repo::decode_car;
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, MAX_SIDEBAND_DATA, PktLine, SideBandMode, SidebandChannel,
    V1UploadCaps, V2FetchResponseOpts, format_v1_upload_pack_response, format_v2_fetch_response,
    pack_object_key, parse_pkt_lines, parse_sideband, write_delim, write_flush, write_str,
};
use prusik_ports::{
    ArchiveWireMode, ByteStream, Clock, CompactionRequest, GitMetaReader, HttpRequest, ObjectStore,
    OffloadedReceivePackResult, PackIndex, PackLocation, PackState, PortError, PreparedPackSummary,
    PresignMethod, PresignRequest, PresignedUrl, PushCommitTx, PutOptions, ReceivePackCaps,
    RefUpdate, RegistryStore, RejectedRefCommand, RepoMetaStore, ReportStatusMode,
    decode_git_snapshot_ndjson_gz,
};
use prusik_protocol::lfs::{self, LfsSweepOutcome};
use prusik_types::{
    ObjectFormat, ObjectKind, Oid, RefName, RefTransition, RepoDid, Sha256Digest, StorageQuota,
    UnixSeconds,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{HashAlg as SshHashAlg, LineEnding, PrivateKey};
use url::Url;

use super::harness::*;
use crate::domain::signature::test_helpers::build_test_pgp_ed25519_key_and_sig;
use crate::domain::{compute, lfs as domain_lfs};
use crate::transport::transfer;
use crate::{
    ComputeStreamSpec, CoreBody, CoreRequest, CoreResponse, GitPackStreamFraming,
    GitPackStreamSpec, frame_git_pack_stream,
};

#[derive(Deserialize)]
struct RefsRecordBlock {
    #[serde(rename = "$type")]
    kind: String,
    refs: Bytes,
}

fn pkt(lines: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for &line in lines {
        match line {
            "" => write_flush(&mut out),
            "DELIM" => write_delim(&mut out),
            s => write_str(&mut out, s).unwrap(),
        }
    }

    out
}

fn v2_fetch(extra: &[&str], wants: &[Oid], haves: &[Oid], done: bool) -> Vec<u8> {
    let mut out = Vec::new();
    write_str(&mut out, "command=fetch\n").unwrap();
    write_delim(&mut out);

    for l in extra {
        write_str(&mut out, &format!("{l}\n")).unwrap();
    }

    for o in wants {
        write_str(&mut out, &format!("want {o}\n")).unwrap();
    }

    for o in haves {
        write_str(&mut out, &format!("have {o}\n")).unwrap();
    }

    if done {
        write_str(&mut out, "done\n").unwrap();
    }
    write_flush(&mut out);

    out
}

fn v1_fetch(caps: &str, wants: &[Oid], haves: &[Oid], done: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, o) in wants.iter().enumerate() {
        let line = if i == 0 {
            format!("want {o} {caps}\n")
        } else {
            format!("want {o}\n")
        };
        write_str(&mut out, &line).unwrap();
    }

    write_flush(&mut out);

    for o in haves {
        write_str(&mut out, &format!("have {o}\n")).unwrap();
    }

    if !haves.is_empty() && !done {
        write_flush(&mut out);
    }
    if done {
        write_str(&mut out, "done\n").unwrap();
    }

    out
}

fn presigning_objects() -> Arc<MemObjects> {
    Arc::new(MemObjects::new().with_presigner(|req| {
        let (verb, headers) = match req.method {
            PresignMethod::Get => ("get", Vec::new()),
            PresignMethod::Put => ("put", vec![("x-presigned-sig".into(), "sig123".into())]),
        };
        let url = Url::parse(&format!("https://r2.example.com/{verb}/{}", req.key)).unwrap();

        Ok(Some(PresignedUrl { url, headers }))
    }))
}

async fn lfs_post(
    h: &Harness,
    repo: &str,
    suf: &str,
    body: Vec<u8>,
    auth: Option<&str>,
) -> CoreResponse {
    h.post_raw(&format!("/{repo}/info/lfs/objects/{suf}"), body, auth)
        .await
}

async fn lfs_batch(h: &Harness, repo: &str, body: &Value, auth: Option<&str>) -> CoreResponse {
    lfs_post(h, repo, "batch", serde_json::to_vec(body).unwrap(), auth).await
}

async fn lfs_ver(h: &Harness, repo: &str, oid: &str, sz: u64, auth: Option<&str>) -> CoreResponse {
    let body = serde_json::to_vec(&json!({ "oid": oid, "size": sz })).unwrap();
    lfs_post(h, repo, "verify", body, auth).await
}

async fn lfs_put(
    h: &Harness,
    repo: &str,
    oid: &str,
    body: Vec<u8>,
    cl: Option<u64>,
    auth: &str,
) -> CoreResponse {
    let mut r = CoreRequest::put(format!("/{repo}/info/lfs/objects/{oid}"), body)
        .with_header(header::AUTHORIZATION, auth);
    if let Some(len) = cl {
        r = r.with_header(header::CONTENT_LENGTH, &len.to_string());
    }

    h.send(r).await
}

async fn up_pack(h: &Harness, repo: &str, body: Vec<u8>) -> CoreResponse {
    h.post_raw(&format!("/{repo}/git-upload-pack"), body, None)
        .await
}

fn dummy_pack(pack_id: &str, byte_size: u64, oid: Oid) -> PreparedPackSummary {
    let loc = PackLocation {
        oid,
        kind: ObjectKind::Commit,
        pack_id: pack_id.into(),
        pack_offset: 12,
        compressed_len: 10,
        uncompressed_len: 20,
        delta_base: None,
    };

    PreparedPackSummary {
        pack_id: pack_id.into(),
        byte_size,
        object_count: 1,
        index: PackIndex::Inline {
            objects: vec![loc],
            commits: Vec::new(),
        },
    }
}

fn off_push(
    ref_updates: Vec<RefUpdate>,
    rejected_commands: Vec<RejectedRefCommand>,
    atomic: bool,
    pack: Option<PreparedPackSummary>,
    unpack_error: Option<&str>,
) -> OffloadedReceivePackResult {
    let caps = ReceivePackCaps {
        report_status: ReportStatusMode::V1,
        atomic,
        ..Default::default()
    };

    OffloadedReceivePackResult {
        ref_updates,
        rejected_commands,
        caps,
        push_options: Vec::new(),
        pack,
        unpack_error: unpack_error.map(str::to_owned),
    }
}

async fn collect_stream(mut stream: ByteStream) -> Result<Vec<u8>, PortError> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
    }

    Ok(out)
}

#[test]
fn identity_health_cors_and_single_use_jti_replay() {
    block_on(async {
        let h = Harness::new();

        let pre = h
            .req(
                Method::OPTIONS,
                "/xrpc/org.tangled.git.getTree",
                None,
                &[],
                Bytes::new(),
            )
            .await;
        assert_status(&pre, StatusCode::NO_CONTENT);
        assert_hdr(&pre, header::ACCESS_CONTROL_ALLOW_ORIGIN, Some("*"));
        assert_hdr(&pre, header::ACCESS_CONTROL_MAX_AGE, Some("86400"));

        assert_eq!(
            ok_json(&h.get("/.well-known/did.json", None).await)["id"],
            "did:web:knot.example.com"
        );
        assert!(
            ok_json(&h.get("/xrpc/_health", None).await)["version"]
                .as_str()
                .unwrap()
                .starts_with("prusik ")
        );

        let desc = ok_json(&h.get("/xrpc/org.tangled.knot.describeKnot", None).await);
        assert_eq!(desc["contact"]["email"], "ops@example.com");
        assert!(
            desc["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "tangled1.0")
        );

        let res = "/xrpc/com.atproto.identity.resolveHandle";
        assert_ok(&h.get(res, Some("handle=knot.example.com")).await);
        assert_err(
            &h.get(res, Some("handle=other.example")).await,
            StatusCode::BAD_REQUEST,
            "HandleNotFound",
        );

        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.knot(),
            "org.tangled.repo.createRepo",
            "replay-jti-1",
        );
        let auth = format!("Bearer {tok}");
        let cr = "/xrpc/org.tangled.repo.createRepo";
        let mk = |n: &str| serde_json::to_vec(&json!({ "name": n })).unwrap();

        assert_ok(&h.post_raw(cr, mk("alpha"), Some(&auth)).await);
        assert_status(
            &h.post_raw(cr, mk("beta"), Some(&auth)).await,
            StatusCode::UNAUTHORIZED,
        );
    });
}

#[test]
fn end_to_end_git_push_fetch_reads_submit_patch_car_refs_and_delete() {
    block_on(async {
        let h = Harness::new();
        let did = h.create_repo("prusik", false).await;

        let types = h.firehose.event_types();
        for ev in ["#identity", "#account", "#commit", "#sync"] {
            assert!(types.iter().any(|t| t == ev));
        }

        let info = format!("/{did}/info/refs");
        let unauth = h.get(&info, Some("service=git-receive-pack")).await;
        assert_status(&unauth, StatusCode::UNAUTHORIZED);
        assert_hdr(
            &unauth,
            header::WWW_AUTHENTICATE,
            Some("Basic realm=\"knot\""),
        );

        // Repo DID audience rejected on /{owner}/{name}; same reusable JWT
        // works on /{did} via Basic.
        let jwt = h.jwt(
            &h.alice_signer,
            &h.alice,
            &did,
            "org.tangled.git.receivePack",
            "git-reusable-1",
        );
        let bearer = format!("Bearer {jwt}");
        let named = format!("/{}/prusik.git/info/refs", h.alice);
        let q_rp = Some("service=git-receive-pack");
        assert_status(
            &h.get_hdrs(&named, q_rp, &[(header::AUTHORIZATION, &bearer)])
                .await,
            StatusCode::UNAUTHORIZED,
        );

        let basic = basic_header("git", &jwt);
        assert_ok(
            &h.get_hdrs(&info, q_rp, &[(header::AUTHORIZATION, &basic)])
                .await,
        );

        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null = Oid::null(ObjectFormat::Sha1);
        let mut pbody = pkt(&[
            &format!("{null} {c2} refs/heads/main\0report-status side-band-64k\n"),
            &format!("{null} {c2} refs/tngl/evil\n"),
            "",
        ]);
        pbody.extend_from_slice(&pack);
        let push = h
            .post_raw(&format!("/{did}/git-receive-pack"), pbody, Some(&basic))
            .await;
        let rep = String::from_utf8_lossy(body_bytes(&push));
        assert_ok(&push);
        assert!(
            rep.contains("unpack ok")
                && rep.contains("ok refs/heads/main")
                && rep.contains("ng refs/tngl/evil")
        );
        assert!(
            h.firehose
                .event_types()
                .iter()
                .any(|t| t == "org.tangled.git.pushEvent")
        );

        let ls = up_pack(
            &h,
            &did,
            pkt(&["command=ls-refs\n", "DELIM", "symrefs\n", ""]),
        )
        .await;
        assert_ok(&ls);
        assert!(
            String::from_utf8_lossy(body_bytes(&ls)).contains(&format!("{c2} refs/heads/main"))
        );

        // Git reads XRPC smoke: getTree, getBlob + 304, getArchive Range.
        let tq = format!("repo={did}&ref=main");
        assert_eq!(
            ok_json(&h.get("/xrpc/org.tangled.git.getTree", Some(&tq)).await)["entries"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let bq = format!("repo={did}&ref=main&path=README.md");
        let blob = h.get("/xrpc/org.tangled.git.getBlob", Some(&bq)).await;
        assert_ok(&blob);
        assert_eq!(body_bytes(&blob), b"# prusik\nhello tangled\n");

        let etag = blob.header_str(&header::ETAG).unwrap();
        let nm = h
            .get_hdrs(
                "/xrpc/org.tangled.git.getBlob",
                Some(&bq),
                &[(header::IF_NONE_MATCH, etag)],
            )
            .await;
        assert_status(&nm, StatusCode::NOT_MODIFIED);

        let aq = format!("repo={did}&ref=main&prefix=prusik-main");
        let arch = h
            .get_hdrs(
                "/xrpc/org.tangled.git.getArchive",
                Some(&aq),
                &[(header::RANGE, "bytes=0-3")],
            )
            .await;
        assert_status(&arch, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body_bytes(&arch).len(), 4);

        // Ticket + submitPatch pins base & head under refs/tngl/keep/* (hidden
        // from public listRefs).
        let ticket = ok_json(&h.create_ticket(h.bob(), &did, "Add lib.rs").await);
        let rkey = ticket["uri"].as_str().unwrap().rsplit('/').next().unwrap();
        let patch = json!({ "repo": did, "patch": { "ticket": rkey, "base": { "oid": c1.to_hex() }, "head": { "oid": c2.to_hex() }, "sourceRepo": did, "sourceBranch": "main" } });
        assert_ok(
            &h.bob_post(&did, "org.tangled.review.submitPatch", &patch)
                .await,
        );

        let did_t = RepoDid::new(&did).unwrap();
        let keeps = h
            .meta
            .list_refs(&did_t)
            .await
            .unwrap()
            .refs
            .keys()
            .filter(|r| r.as_str().starts_with("refs/tngl/keep/"))
            .count();
        assert_eq!(keeps, 2);

        let refs_j = ok_json(
            &h.get(
                "/xrpc/org.tangled.git.listRefs",
                Some(&format!("repo={did}")),
            )
            .await,
        );
        assert!(
            refs_j["refs"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| !r["ref"].as_str().unwrap().starts_with("refs/tngl/"))
        );

        // CAR sync export includes org.tangled.git.refs/self with pushed main.
        let car_r = h
            .get(
                "/xrpc/com.atproto.sync.getRepo",
                Some(&format!("did={did}")),
            )
            .await;
        let car = decode_car(body_bytes(&car_r)).unwrap();
        let needle = format!("{} refs/heads/main", c2.to_hex());
        assert!(car.blocks.iter().any(|(_, raw)| {
            serde_ipld_dagcbor::from_slice::<RefsRecordBlock>(raw)
                .ok()
                .is_some_and(|b| {
                    b.kind == "org.tangled.git.refs"
                        && std::str::from_utf8(&b.refs).is_ok_and(|s| s.contains(&needle))
                })
        }));

        // Delete repo -> tombstone + idempotent 2nd delete.
        assert_ok(&h.delete_repo(h.alice(), &did, false).await);

        let st = ok_json(
            &h.get(
                "/xrpc/com.atproto.sync.getRepoStatus",
                Some(&format!("did={did}")),
            )
            .await,
        );

        assert_eq!(
            (&st["active"], &st["status"]),
            (&json!(false), &json!("deleted"))
        );
        assert_ok(
            &h.alice_post(
                h.knot(),
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": did }),
            )
            .await,
        );
    });
}

#[test]
fn git_lfs_batch_presigned_fallback_direct_cap_and_validation_limits() {
    block_on(async {
        let payload = b"0123456789abcdef-lfs-payload".to_vec();
        let oid = prusik_types::lowercase_hex(&Sha256::digest(&payload));
        let miss = prusik_types::lowercase_hex(&Sha256::digest(b"never-uploaded"));
        let over_dir = domain_lfs::DIRECT_UPLOAD_MAX_BYTES + 1;
        let len = payload.len() as u64;

        let h = Harness::new();
        let pub_did = h.create_repo("lfs-pub", false).await;
        let priv_did = h.create_repo("lfs-priv", true).await;
        let pub_rw = h.bearer(h.alice(), &pub_did, "org.tangled.git.receivePack");
        let priv_rw = h.bearer(h.alice(), &priv_did, "org.tangled.git.receivePack");
        let priv_ro = h.bearer(h.alice(), &priv_did, "org.tangled.git.uploadPack");

        // Fallback batch: upload omits `authenticated` & verify, enforces >256
        // MiB direct cap & 5 GiB max.
        let req = json!({
            "operation": "upload",
            "transfers": ["basic"],
            "objects": [
                { "oid": oid, "size": len },
                { "oid": miss, "size": over_dir },
                { "oid": miss, "size": lfs::DEFAULT_MAX_OBJECT_BYTES + 1 }
            ],
        });

        let b_up = lfs_batch(&h, &pub_did, &req, Some(&pub_rw)).await;
        assert_ok(&b_up);
        assert_hdr(&b_up, header::CONTENT_TYPE, Some(lfs::BATCH_MEDIA_TYPE));

        let bu = json_body(&b_up);
        assert!(
            bu["objects"][0].get("authenticated").is_none()
                && bu["objects"][0]["actions"].get("verify").is_none()
        );
        assert!(
            bu["objects"][0]["actions"]["upload"]["href"]
                .as_str()
                .is_some()
        );
        assert_eq!(
            (
                bu["objects"][1]["error"]["code"].as_i64(),
                bu["objects"][2]["error"]["code"].as_i64()
            ),
            (Some(413), Some(413))
        );

        for (did, auth) in [(&pub_did, &pub_rw), (&priv_did, &priv_rw)] {
            assert_ok(&lfs_put(&h, did, &oid, payload.clone(), Some(len), auth).await);
        }

        // Duplicate upload omits actions; public download sets
        // authenticated=true; private fallback omits it; empty OK.
        let dup = ok_json(
            &lfs_batch(
                &h,
                &pub_did,
                &json!({ "operation": "upload", "objects": [{ "oid": oid, "size": len }] }),
                Some(&pub_rw),
            )
            .await,
        );
        assert!(dup["objects"][0].get("actions").is_none());

        let pub_dl = ok_json(&lfs_batch(&h, &pub_did, &json!({ "operation": "download", "objects": [{ "oid": oid, "size": len }, { "oid": miss, "size": 10 }] }), None).await);
        assert_eq!(
            (
                &pub_dl["objects"][0]["authenticated"],
                &pub_dl["objects"][1]["error"]["code"]
            ),
            (&json!(true), &json!(404))
        );

        let priv_dl = ok_json(
            &lfs_batch(
                &h,
                &priv_did,
                &json!({ "operation": "download", "objects": [{ "oid": oid, "size": len }] }),
                Some(&priv_ro),
            )
            .await,
        );
        assert!(priv_dl["objects"][0].get("authenticated").is_none());

        let empty = ok_json(
            &lfs_batch(
                &h,
                &pub_did,
                &json!({ "operation": "download", "objects": [] }),
                None,
            )
            .await,
        );
        assert!(empty["objects"].as_array().unwrap().is_empty());

        // Validation errors: unsupported transfer (422), hash_algo (409), bad
        // OID (422), >100 objs (422), >1 MiB body (413).
        let many: Vec<Value> = (0..=lfs::MAX_BATCH_OBJECTS)
            .map(|_| json!({ "oid": oid, "size": 1 }))
            .collect();

        for (body, st) in [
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
            (
                json!({ "operation": "download", "objects": many }),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let r = lfs_batch(&h, &pub_did, &body, None).await;
            assert_status(&r, st);
            assert_hdr(&r, header::CONTENT_TYPE, Some(lfs::BATCH_MEDIA_TYPE));
        }

        assert_status(
            &lfs_post(&h, &pub_did, "batch", vec![b' '; 1024 * 1024 + 1], None).await,
            StatusCode::PAYLOAD_TOO_LARGE,
        );

        // Presigned ObjectStore: sets authenticated=true, headers, expires_in,
        // PrusikLfsVerify, and allows >256 MiB up to 5 GiB.
        let hp = Harness::with_objects_and_config(presigning_objects(), |_| {});
        let p_did = hp.create_repo("lfs-presign", true).await;
        let p_rw = hp.bearer(hp.alice(), &p_did, "org.tangled.git.receivePack");
        let ps_req = json!({ "operation": "upload", "objects": [{ "oid": oid, "size": len }, { "oid": miss, "size": over_dir }] });
        let ps = ok_json(&lfs_batch(&hp, &p_did, &ps_req, Some(&p_rw)).await);
        assert_eq!(ps["objects"][0]["authenticated"], true);

        let up = &ps["objects"][0]["actions"]["upload"];
        assert!(
            up["href"]
                .as_str()
                .unwrap()
                .starts_with("https://r2.example.com/put/lfs/")
        );
        assert_eq!(up["header"]["x-presigned-sig"], "sig123");
        assert_eq!(
            up["expires_in"].as_u64(),
            Some(lfs::DEFAULT_PRESIGN_EXPIRES_SECS)
        );

        let ver = &ps["objects"][0]["actions"]["verify"];
        assert_eq!(
            ver["href"],
            format!("https://knot.example.com/{p_did}/info/lfs/objects/verify")
        );

        let va = ver["header"]["Authorization"].as_str().unwrap();
        assert!(va.starts_with("PrusikLfsVerify ") && va != p_rw);
        assert_eq!(
            ver["expires_in"].as_u64(),
            Some(lfs::VERIFY_TOKEN_EXPIRES_SECS)
        );
        assert!(
            ps["objects"][1].get("error").is_none()
                && ps["objects"][1]["actions"]["upload"]["href"]
                    .as_str()
                    .is_some()
        );
    });
}

#[test]
fn git_lfs_put_integrity_and_get_conditional_range_responses() {
    block_on(async {
        let h = Harness::new();
        let pub_did = h.create_repo("lfs-io-pub", false).await;
        let priv_did = h.create_repo("lfs-io-priv", true).await;
        let payload = b"0123456789abcdef-lfs-payload".to_vec();
        let len = payload.len() as u64;
        let oid = prusik_types::lowercase_hex(&Sha256::digest(&payload));
        let wrong = prusik_types::lowercase_hex(&Sha256::digest(b"different-bytes"));

        let pub_rw = h.bearer(h.alice(), &pub_did, "org.tangled.git.receivePack");
        let priv_rw = h.bearer(h.alice(), &priv_did, "org.tangled.git.receivePack");
        let priv_ro = h.bearer(h.alice(), &priv_did, "org.tangled.git.uploadPack");

        for (target, body, cl, st) in [
            (
                oid.as_str(),
                payload.clone(),
                None,
                StatusCode::LENGTH_REQUIRED,
            ),
            (
                oid.as_str(),
                Vec::new(),
                Some(lfs::DEFAULT_MAX_OBJECT_BYTES + 1),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                oid.as_str(),
                payload.clone(),
                Some(len + 5),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                wrong.as_str(),
                payload.clone(),
                Some(len),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                "not-a-sha256",
                payload.clone(),
                Some(len),
                StatusCode::NOT_FOUND,
            ),
        ] {
            assert_status(&lfs_put(&h, &pub_did, target, body, cl, &pub_rw).await, st);
        }

        // Valid PUT + idempotent re-PUT + private PUT.
        for _ in 0..2 {
            assert_ok(&lfs_put(&h, &pub_did, &oid, payload.clone(), Some(len), &pub_rw).await);
        }

        assert_ok(&lfs_put(&h, &priv_did, &oid, payload.clone(), Some(len), &priv_rw).await);

        let path = format!("/{pub_did}/info/lfs/objects/{oid}");
        let full = h.get(&path, None).await;
        assert_ok(&full);
        assert_hdr(
            &full,
            header::CACHE_CONTROL,
            Some("public, max-age=31536000, immutable"),
        );
        assert_eq!(
            full.body,
            CoreBody::ObjectRange {
                key: format!("lfs/{pub_did}/{oid}"),
                offset: None,
                length: None
            }
        );
        assert_eq!(
            h.resolve_body(&full.body).await.as_ref(),
            payload.as_slice()
        );

        let etag = full.header_str(&header::ETAG).unwrap().to_owned();

        let priv_path = format!("/{priv_did}/info/lfs/objects/{oid}");
        let priv_get = h
            .get_hdrs(&priv_path, None, &[(header::AUTHORIZATION, &priv_ro)])
            .await;
        assert_ok(&priv_get);
        assert_hdr(&priv_get, header::CACHE_CONTROL, Some("no-store"));

        let head = h.head_hdrs(&path, None, &[]).await;
        assert_ok(&head);
        assert!(head.body.is_empty());
        assert_hdr(&head, header::CONTENT_LENGTH, Some(&len.to_string()));

        for inm in [etag.clone(), format!("W/{etag}"), "*".to_owned()] {
            let r = h
                .get_hdrs(&path, None, &[(header::IF_NONE_MATCH, &inm)])
                .await;
            assert_status(&r, StatusCode::NOT_MODIFIED);
            assert!(r.body.is_empty(), "INM: {inm}");
        }

        let r_slice = h
            .get_hdrs(&path, None, &[(header::RANGE, "bytes=0-9")])
            .await;
        assert_status(&r_slice, StatusCode::PARTIAL_CONTENT);
        assert_hdr(&r_slice, header::CONTENT_LENGTH, Some("10"));
        assert_hdr(
            &r_slice,
            header::CONTENT_RANGE,
            Some(&format!("bytes 0-9/{len}")),
        );
        assert_eq!(h.resolve_body(&r_slice.body).await.as_ref(), b"0123456789");

        let r_suf = h
            .get_hdrs(&path, None, &[(header::RANGE, "bytes=-7")])
            .await;
        assert_status(&r_suf, StatusCode::PARTIAL_CONTENT);
        assert_eq!(h.resolve_body(&r_suf.body).await.as_ref(), b"payload");
        assert_status(
            &h.get_hdrs(&path, None, &[(header::RANGE, "bytes=99999-100000")])
                .await,
            StatusCode::RANGE_NOT_SATISFIABLE,
        );

        let weak = format!("W/{etag}");
        for (ir, st) in [
            (etag.as_str(), StatusCode::PARTIAL_CONTENT),
            (weak.as_str(), StatusCode::OK),
            ("\"mismatch\"", StatusCode::OK),
            ("Tue, 14 Nov 2023 22:13:20 GMT", StatusCode::PARTIAL_CONTENT),
            ("Thu, 01 Jan 1970 00:00:00 GMT", StatusCode::OK),
        ] {
            let hdrs = [(header::RANGE, "bytes=0-3"), (header::IF_RANGE, ir)];
            assert_eq!(
                h.get_hdrs(&path, None, &hdrs).await.status,
                st,
                "If-Range: {ir}"
            );
        }
    });
}

#[test]
fn set_default_branch_delete_branch_and_git_auth_probes() {
    block_on(async {
        let h = Harness::new();
        let did = h.create_repo("branch-ops", false).await;
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null = Oid::null(ObjectFormat::Sha1);
        let mut pbody = pkt(&[
            &format!("{null} {c1} refs/heads/main\0report-status\n"),
            &format!("{null} {c2} refs/heads/dev\n"),
            "",
        ]);
        pbody.extend_from_slice(&pack);
        let rw = h.bearer(h.alice(), &did, "org.tangled.git.receivePack");
        assert_ok(
            &h.post_raw(&format!("/{did}/git-receive-pack"), pbody, Some(&rw))
                .await,
        );

        let (del, set) = (
            "org.tangled.git.deleteBranch",
            "org.tangled.git.setDefaultBranch",
        );
        let br = |b: &str| json!({ "repo": did, "branch": b });
        assert_status(
            &h.alice_post(&did, del, &br("main")).await,
            StatusCode::BAD_REQUEST,
        );
        assert_status(
            &h.bob_post(&did, set, &br("dev")).await,
            StatusCode::FORBIDDEN,
        );
        assert_status(
            &h.alice_post(&did, set, &br("nope")).await,
            StatusCode::NOT_FOUND,
        );

        let set_dev = ok_json(&h.alice_post(&did, set, &br("dev")).await);
        assert_eq!(
            set_dev["uri"],
            format!("at://{did}/org.tangled.git.refs/self")
        );
        assert_ok(&h.alice_post(&did, del, &br("main")).await);
        assert_status(
            &h.alice_post(&did, del, &br("main")).await,
            StatusCode::NOT_FOUND,
        );

        // SingleUse JTI replay on auth probe; non-writer 403; reader 200.
        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &did,
            "org.tangled.git.receivePack",
            "probe-1",
        );
        let auth = format!("Bearer {tok}");
        let body = serde_json::to_vec(&json!({ "repo": did })).unwrap();
        let probe = "/xrpc/org.tangled.git.receivePack";

        assert_ok(&h.post_raw(probe, body.clone(), Some(&auth)).await);
        assert_status(
            &h.post_raw(probe, body, Some(&auth)).await,
            StatusCode::UNAUTHORIZED,
        );
        assert_status(
            &h.bob_post(&did, "org.tangled.git.receivePack", &json!({ "repo": did }))
                .await,
            StatusCode::FORBIDDEN,
        );
        assert_ok(
            &h.bob_post(&did, "org.tangled.git.uploadPack", &json!({ "repo": did }))
                .await,
        );
    });
}

#[test]
fn git_upload_pack_v2_fetch_object_info_gzip_v1_no_done_and_upload_archive() {
    block_on(async {
        let h = Harness::new();
        let did = h.create_repo("fetch-ops", false).await;
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&did, c2, &pack).await);

        // v2 fetch with gzip body.
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&v2_fetch(&[], &[c2], &[], true)).unwrap();

        let hdrs = [
            (header::CONTENT_ENCODING, "gzip"),
            (HeaderName::from_static("git-protocol"), "version=2"),
        ];
        let fetch = h
            .req(
                Method::POST,
                &format!("/{did}/git-upload-pack"),
                None,
                &hdrs,
                gz.finish().unwrap(),
            )
            .await;
        assert_ok(&fetch);
        assert!(body_bytes(&fetch).windows(4).any(|w| w == b"PACK"));

        // v2 object-info.
        let info = up_pack(
            &h,
            &did,
            pkt(&[
                "command=object-info\n",
                "DELIM",
                "size\n",
                &format!("oid {c2}\n"),
                "",
            ]),
        )
        .await;
        assert_ok(&info);
        assert!(String::from_utf8_lossy(body_bytes(&info)).contains(&c2.to_hex()));

        // v1 multi_ack_detailed no-done: round 1 without common haves -> NAK;
        // round 2 with have c1 -> PACK.
        let caps = "multi_ack_detailed no-done side-band-64k";
        let r1 = up_pack(&h, &did, v1_fetch(caps, &[c2], &[], false)).await;
        assert_ok(&r1);
        assert_eq!(body_bytes(&r1), b"0008NAK\n");

        let r2 = up_pack(&h, &did, v1_fetch(caps, &[c2], &[c1], false)).await;
        assert_ok(&r2);
        assert!(body_bytes(&r2).windows(4).any(|w| w == b"PACK"));

        // git-upload-archive.
        let abody = pkt(&[
            "argument --format=tar.gz\n",
            "argument --prefix=snap/\n",
            "argument main\n",
            "",
        ]);
        let arch = h
            .post_raw(&format!("/{did}/git-upload-archive"), abody, None)
            .await;
        assert_ok(&arch);
        assert_hdr(
            &arch,
            header::CONTENT_TYPE,
            Some("application/x-git-upload-archive-result"),
        );
        assert!(body_bytes(&arch).starts_with(b"0008ACK\n0000"));
    });
}

#[test]
fn git_and_lfs_hide_private_vs_missing_repo_existence_oracle() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-priv", true).await;
        let missing = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz";
        let oid = prusik_types::lowercase_hex(&Sha256::digest(b"oracle-obj"));
        let dl_b = json!({ "operation": "download", "transfers": ["basic"], "objects": [{ "oid": oid, "size": 10 }] });
        let up_b = json!({ "operation": "upload", "objects": [{ "oid": oid, "size": 10 }] });

        for did in [priv_did.as_str(), missing] {
            let info = format!("/{did}/info/refs");
            for r in [
                h.get(&info, Some("service=git-upload-pack")).await,
                lfs_batch(&h, did, &dl_b, None).await,
                h.get(format!("/{did}/info/lfs/objects/{oid}"), None).await,
            ] {
                assert_status(&r, StatusCode::UNAUTHORIZED);
                assert_hdr(&r, header::WWW_AUTHENTICATE, Some("Basic realm=\"knot\""));
            }

            let up = h.bearer(h.bob(), did, "org.tangled.git.uploadPack");
            let rw = h.bearer(h.bob(), did, "org.tangled.git.receivePack");
            let (ah_u, ah_w) = (
                [(header::AUTHORIZATION, up.as_str())],
                [(header::AUTHORIZATION, rw.as_str())],
            );
            assert_status(
                &h.get_hdrs(&info, Some("service=git-upload-pack"), &ah_u)
                    .await,
                StatusCode::NOT_FOUND,
            );
            assert_status(
                &lfs_batch(&h, did, &dl_b, Some(&up)).await,
                StatusCode::NOT_FOUND,
            );
            assert_status(
                &h.get_hdrs(&info, Some("service=git-receive-pack"), &ah_w)
                    .await,
                StatusCode::NOT_FOUND,
            );
            assert_status(
                &lfs_batch(&h, did, &up_b, Some(&rw)).await,
                StatusCode::NOT_FOUND,
            );

            for tok in [None, Some(up.as_str())] {
                let hdrs: Vec<_> = tok
                    .into_iter()
                    .map(|t| (header::AUTHORIZATION, t))
                    .collect();
                for q in [None, Some("service=git-bogus-pack")] {
                    assert_status(&h.get_hdrs(&info, q, &hdrs).await, StatusCode::BAD_REQUEST);
                }

                assert_status(
                    &lfs_post(&h, did, "batch", b"{}".to_vec(), tok).await,
                    StatusCode::UNPROCESSABLE_ENTITY,
                );
            }
        }
    });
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
        let did_str = h.create_repo("compact-repo", false).await;
        let did = RepoDid::new(&did_str).unwrap();

        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let (c2, pack2) = make_single_file_commit("b.txt", b"v2", "c2");
        let (keep_c, pack_keep) =
            make_single_file_commit("keep.txt", b"pinned-by-keep-ref", "keep");

        assert_ok(&h.push_main(&did_str, c1, &pack1).await);
        assert_ok(
            &h.push_pack(&did_str, c1, c2, "refs/heads/main", &pack2)
                .await,
        );
        assert!(h.meta.compaction_scheduled_count(&did) >= 1);

        h.seed_pack(
            &did,
            "keep-l0",
            "refs/tngl/keep/patch-1",
            keep_c,
            pack_keep,
            true,
        )
        .await;

        let sum = compute::run_compaction(&h.service, &did).await.unwrap();
        assert!(sum.new_pack_id.is_some() && sum.packs_retired == 3);
        assert!(sum.objects_pruned >= 3 && sum.objects_kept == 6);

        let hosted = h.registry.get_repo(&did).await.unwrap().unwrap();
        let reader = h.service.pack_reader(&hosted);
        let keep_oid =
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"pinned-by-keep-ref");
        let (kind, bytes) = reader.read(&keep_oid, 1024 * 1024).await.unwrap().unwrap();
        assert_eq!(
            (kind, bytes.as_ref()),
            (ObjectKind::Blob, &b"pinned-by-keep-ref"[..])
        );
        assert!(reader.read(&c1, 1024 * 1024).await.unwrap().is_none());

        let q = format!("repo={did_str}&ref=main&path=b.txt");
        let main_blob = h.get("/xrpc/org.tangled.git.getBlob", Some(&q)).await;
        assert_ok(&main_blob);
        assert_eq!(body_bytes(&main_blob), b"v2");
    });
}

#[test]
fn compute_offload_delegates_compaction_stamps_retiring_at_and_cleans_staging() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let offload = StubCompactionOffload::new(c1);
        let off_cfg = Arc::clone(&offload);
        let grace = 4321i64;
        let h = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(off_cfg);
            cfg.compute_offload_threshold_bytes = 1;
            cfg.compaction_policy.retire_grace_secs = grace;
        });
        let did_str = h.create_repo("heavy-repo", false).await;
        let did = RepoDid::new(&did_str).unwrap();
        assert_ok(&h.push_main(&did_str, c1, &pack1).await);

        let pushed_id = h.meta.list_pack_headers(&did).await.unwrap()[0]
            .pack_id
            .clone();
        offload.set_retire_pack_id(pushed_id.clone());

        let exp_ret = UnixSeconds::new(h.clock.now_unix_seconds() + grace);
        let cmp = compute::run_compaction(&h.service, &did).await.unwrap();
        assert_eq!(offload.compact_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cmp.new_pack_id.as_deref(), Some("offload-l1"));
        assert!(h.list_keys("staging/").await.is_empty());

        let packs = h.meta.list_packs(&did).await.unwrap();
        assert!(
            packs
                .iter()
                .any(|p| p.pack_id == "offload-l1" && p.state == PackState::Active)
        );

        let retired = packs.iter().find(|p| p.pack_id == pushed_id).unwrap();
        assert_eq!(
            retired.state,
            PackState::Retiring {
                retiring_at_secs: exp_ret
            }
        );
    });
}

#[test]
fn streaming_receive_pack_enforces_auth_reserved_refs_cas_atomic_rollback_and_quota() {
    block_on(async {
        let (c1, pack1) = make_single_file_commit("a.txt", b"v1", "c1");
        let (c2, _) = make_single_file_commit("b.txt", b"v2", "c2");
        let offload = StubCompactionOffload::new(c1);
        let h = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(offload);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let did_str = h.create_repo("stream-repo", false).await;
        let did = RepoDid::new(&did_str).unwrap();
        let rw = h.bearer(h.alice(), &did_str, "org.tangled.git.receivePack");
        let rp = format!("/{did_str}/git-receive-pack");
        assert_ok(&h.push_main(&did_str, c1, &pack1).await);

        // Unauthorized prepare rejects without staging snapshot.
        let unauth = transfer::prepare_streaming_receive_pack(
            &h.service,
            CoreRequest::post(&rp, Vec::new()),
        )
        .await;
        assert_status(&unauth.unwrap_err(), StatusCode::UNAUTHORIZED);
        assert!(h.list_keys("staging/snapshots/").await.is_empty());

        // Authorized prepare stages consistent snapshot.
        let authed = || CoreRequest::post(&rp, Vec::new()).with_header(header::AUTHORIZATION, &rw);
        let plan = transfer::prepare_streaming_receive_pack(&h.service, authed())
            .await
            .unwrap();
        assert_eq!(plan.repo_did, did);
        assert!(plan.snapshot_key.ends_with(".ndjson.gz"));

        let snap = decode_git_snapshot_ndjson_gz(
            &h.objects.get(&plan.snapshot_key).await.unwrap().unwrap(),
        )
        .unwrap();
        let main_r = RefName::new("refs/heads/main").unwrap();
        assert_eq!(snap.refs.get(&main_r), Some(&c1));

        let adv = || RefUpdate {
            name: main_r.clone(),
            transition: RefTransition::Advance { old: c1, new: c2 },
        };
        let rej = |r: &str, m: &str| RejectedRefCommand {
            raw_ref: r.into(),
            reason: m.into(),
        };
        let commit = |res| transfer::commit_streaming_receive_pack(&h.service, authed(), res);

        // Atomic rollback rejects all refs AND deletes staged R2 pack.
        let abort_key = format!("packs/{did}/atomic-abort-p1.pack");
        h.objects
            .put(
                &abort_key,
                Bytes::from_static(b"STAGED"),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let a_res = off_push(
            vec![adv()],
            vec![rej("refs/tngl/forged", "ref namespace is reserved by knot")],
            true,
            Some(dummy_pack("atomic-abort-p1", 6, c2)),
            None,
        );
        let a_txt = String::from_utf8_lossy(body_bytes(&commit(a_res).await)).into_owned();
        assert!(
            a_txt.contains("ng refs/tngl/forged ref namespace is reserved by knot")
                && a_txt.contains("ng refs/heads/main atomic push failed")
        );
        assert_eq!(
            h.meta.list_refs(&did).await.unwrap().refs.get(&main_r),
            Some(&c1)
        );
        assert!(h.objects.head(&abort_key).await.unwrap().is_none());

        // Unpack error reports failure without mutating refs.
        let u_res = off_push(vec![adv()], vec![], false, None, Some("missing delta base"));
        let u_txt = String::from_utf8_lossy(body_bytes(&commit(u_res).await)).into_owned();
        assert!(
            u_txt.contains("unpack missing delta base")
                && u_txt.contains("ng refs/heads/main unpack failed")
        );

        // Non-atomic commit applies valid ref alongside rejected commands;
        // stale CAS reports ng.
        let m_res = off_push(
            vec![adv()],
            vec![
                rej("refs/tngl/forged", "ref namespace is reserved by knot"),
                rej("refs/heads/bad..name", "invalid ref name"),
            ],
            false,
            Some(dummy_pack("stream-p1", 256, c2)),
            None,
        );

        let c_txt = String::from_utf8_lossy(body_bytes(&commit(m_res).await)).into_owned();
        assert!(
            c_txt.contains("unpack ok")
                && c_txt.contains("ng refs/tngl/forged")
                && c_txt.contains("ng refs/heads/bad..name invalid ref name")
                && c_txt.contains("ok refs/heads/main")
        );

        let cas_r = commit(off_push(vec![adv()], vec![], false, None, None)).await;
        assert!(String::from_utf8_lossy(body_bytes(&cas_r)).contains("ng refs/heads/main"));

        // Quota rejection deletes oversized staged R2 pack and returns 507.
        let hq = Harness::with_config(|cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(2048),
                max_owner_bytes: None,
            };
        });
        let q_did = hq.create_repo("quota-expand", false).await;
        let q_rw = hq.bearer(hq.alice(), &q_did, "org.tangled.git.receivePack");
        let q_key = format!("packs/{q_did}/offload-pack-1.pack");
        hq.objects
            .put(
                &q_key,
                Bytes::from_static(b"OFFLOAD"),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let q_req = CoreRequest::post(format!("/{q_did}/git-receive-pack"), Vec::new())
            .with_header(header::AUTHORIZATION, &q_rw);
        let q_upd = RefUpdate {
            name: main_r,
            transition: RefTransition::Create { new: c1 },
        };
        let q_push = off_push(
            vec![q_upd],
            vec![],
            false,
            Some(dummy_pack("offload-pack-1", 4096, c1)),
            None,
        );

        assert_status(
            &transfer::commit_streaming_receive_pack(&hq.service, q_req, q_push).await,
            StatusCode::INSUFFICIENT_STORAGE,
        );
        assert!(hq.objects.head(&q_key).await.unwrap().is_none());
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
        let did_str = h.create_repo("compute-stateless", false).await;
        let did = RepoDid::new(&did_str).unwrap();
        let (c1, pack1) = make_single_file_commit("a.txt", b"one", "c1");
        let (c2, pack2) = make_single_file_commit("b.txt", b"two", "c2");
        assert_ok(&h.push_main(&did_str, c1, &pack1).await);
        assert_ok(
            &h.push_pack(
                &did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/dev",
                &pack2,
            )
            .await,
        );

        let ctx = h.compute_context();
        let mk_req = |k: String| CompactionRequest {
            repo_did: did.clone(),
            object_format: ObjectFormat::Sha1,
            snapshot_key: k,
        };
        let err =
            compute::execute_compact(&ctx, mk_req("staging/snapshots/missing.ndjson.gz".into()))
                .await
                .unwrap_err();
        assert_eq!(err.status(), StatusCode::NOT_FOUND);

        let snap_key = compute::stage_git_snapshot(&h.service, &did, true)
            .await
            .unwrap();
        let res = compute::execute_compact(&ctx, mk_req(snap_key.clone()))
            .await
            .unwrap();
        assert_eq!(
            (
                res.summary.packs_retired,
                res.plan.unwrap().retire_pack_ids.len()
            ),
            (2, 2)
        );

        let snap = decode_git_snapshot_ndjson_gz(&h.objects.get(&snap_key).await.unwrap().unwrap())
            .unwrap();
        let reader = compute::SnapshotGitMetaReader::new(did.clone(), snap);
        assert_eq!(reader.count_reachable_commits(&did, c1).await.unwrap(), 1);
        assert_eq!(
            reader
                .count_reachable_commits(&did, Oid::null(ObjectFormat::Sha1))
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
        let cap = Arc::new(Mutex::new(Vec::<PresignRequest>::new()));
        let cc = Arc::clone(&cap);
        let objects = Arc::new(MemObjects::new().with_presigner(move |req| {
            cc.lock().unwrap().push(req.clone());
            let url = Url::parse(&format!("https://r2.example.com/put/{}", req.key)).unwrap();

            Ok(Some(PresignedUrl {
                url,
                headers: Vec::new(),
            }))
        }));
        let h = Harness::with_objects_and_config(objects, |cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(1000),
                max_owner_bytes: None,
            };
        });
        let did = h.create_repo("lfs-quota", false).await;
        let rw = h.bearer(h.alice(), &did, "org.tangled.git.receivePack");
        let [d1, d2, d3] =
            ["object-one", "object-two", "object-three"].map(|s| Sha256Digest::hash(s.as_bytes()));

        let body = json!({
            "operation": "upload",
            "objects": [
                { "oid": d1.to_hex(), "size": 600 },
                { "oid": d1.to_hex(), "size": 600 },
                { "oid": d1.to_hex(), "size": 700 },
                { "oid": d2.to_hex(), "size": 400 },
                { "oid": d3.to_hex(), "size": 1 }
            ],
        });

        let objs = ok_json(&lfs_batch(&h, &did, &body, Some(&rw)).await)["objects"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(objs.len(), 5);

        for i in [0, 1, 3] {
            assert_eq!(objs[i]["authenticated"], true);
            let va = objs[i]["actions"]["verify"]["header"]["Authorization"]
                .as_str()
                .unwrap();
            assert!(va.starts_with("PrusikLfsVerify ") && va != rw);
        }

        assert_eq!(objs[2]["error"]["code"].as_i64(), Some(422));
        assert!(objs[2].get("actions").is_none() && objs[4].get("actions").is_none());
        assert_eq!(objs[4]["error"]["code"].as_i64(), Some(507));

        let reqs = cap.lock().unwrap();
        assert_eq!(reqs.len(), 2);

        for (req, sz, d) in [(&reqs[0], 600, d1), (&reqs[1], 400, d2)] {
            assert_eq!(
                (req.method, req.expires_secs, req.content_length),
                (PresignMethod::Put, 900, Some(sz))
            );
            assert_eq!(
                req.content_type.as_deref(),
                Some("application/octet-stream")
            );
            assert!(req.if_none_match_star);

            let b64 = base64::engine::general_purpose::STANDARD.encode(d.bytes());
            assert_eq!(req.checksum_sha256_b64.as_deref(), Some(b64.as_str()));
        }
    });
}

#[test]
fn git_lfs_verify_auth_validation_quota_commit_and_idempotency() {
    block_on(async {
        let raw = Arc::new(MemObjects::new());
        let (h, spy, _) = Harness::with_spies(Arc::clone(&raw), |cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(100),
                max_owner_bytes: None,
            };
        });
        let pub_d = h.create_repo("verify-pub", false).await;
        let priv_d = h.create_repo("verify-priv", true).await;
        let pub_r = RepoDid::new(&pub_d).unwrap();

        let a_rw = h.bearer(h.alice(), &pub_d, "org.tangled.git.receivePack");
        let a_ro = h.bearer(h.alice(), &pub_d, "org.tangled.git.uploadPack");
        let b_pub = h.bearer(h.bob(), &pub_d, "org.tangled.git.receivePack");
        let b_priv = h.bearer(h.bob(), &priv_d, "org.tangled.git.receivePack");

        let ok_b = vec![0xABu8; 40];
        let ok_d = Sha256Digest::hash(&ok_b);
        let ok_o = ok_d.to_hex();
        let ok_k = format!("lfs/{pub_d}/{ok_o}");

        let anon = lfs_ver(&h, &pub_d, &ok_o, 40, None).await;
        assert_status(&anon, StatusCode::UNAUTHORIZED);
        assert_hdr(
            &anon,
            header::WWW_AUTHENTICATE,
            Some("Basic realm=\"knot\""),
        );

        for (repo, auth, st) in [
            (&pub_d, &a_ro, StatusCode::UNAUTHORIZED),
            (&pub_d, &b_pub, StatusCode::FORBIDDEN),
            (&priv_d, &b_priv, StatusCode::NOT_FOUND),
        ] {
            assert_status(&lfs_ver(&h, repo, &ok_o, 40, Some(auth)).await, st);
        }

        assert_status(
            &h.get(format!("/{pub_d}/info/lfs/objects/verify"), None)
                .await,
            StatusCode::METHOD_NOT_ALLOWED,
        );

        assert_status(
            &lfs_post(&h, &pub_d, "verify", vec![b' '; 4097], Some(&a_rw)).await,
            StatusCode::PAYLOAD_TOO_LARGE,
        );

        for (o, sz, st) in [
            ("not-sha256", 10, StatusCode::UNPROCESSABLE_ENTITY),
            (
                ok_o.as_str(),
                lfs::DEFAULT_MAX_OBJECT_BYTES + 1,
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (ok_o.as_str(), 40, StatusCode::NOT_FOUND),
        ] {
            assert_status(&lfs_ver(&h, &pub_d, o, sz, Some(&a_rw)).await, st);
        }

        raw.insert(&ok_k, ok_b);
        assert_status(
            &lfs_ver(&h, &pub_d, &ok_o, 41, Some(&a_rw)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
        );

        let over_b = vec![0xCDu8; 120];
        let over_d = Sha256Digest::hash(&over_b);
        let over_k = format!("lfs/{pub_d}/{}", over_d.to_hex());
        raw.insert(&over_k, over_b);
        let over = lfs_ver(&h, &pub_d, &over_d.to_hex(), 120, Some(&a_rw)).await;
        assert_status(&over, StatusCode::INSUFFICIENT_STORAGE);
        assert_hdr(&over, header::CONTENT_TYPE, Some(lfs::BATCH_MEDIA_TYPE));
        assert!(
            !raw.contains(&over_k)
                && h.meta
                    .lookup_lfs_objects(&pub_r, &[over_d])
                    .await
                    .unwrap()
                    .is_empty()
        );

        let ok = lfs_ver(&h, &pub_d, &ok_o, 40, Some(&a_rw)).await;
        assert_ok(&ok);
        assert_hdr(&ok, header::CONTENT_TYPE, Some(lfs::BATCH_MEDIA_TYPE));
        assert_eq!(
            h.meta
                .lookup_lfs_objects(&pub_r, &[ok_d])
                .await
                .unwrap()
                .get(&ok_d),
            Some(&40)
        );

        let u = h.meta.storage_usage(&pub_r).await.unwrap();
        assert_eq!(
            (
                u.lfs_bytes,
                h.registry.owner_storage_bytes(&h.alice).await.unwrap()
            ),
            (40, u.total_bytes())
        );

        spy.reset_heads();
        assert_ok(&lfs_ver(&h, &pub_d, &ok_o, 40, Some(&a_rw)).await);
        assert_status(
            &lfs_ver(&h, &pub_d, &ok_o, 99, Some(&a_rw)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
        );
        assert_eq!(spy.head_count(), 0);
    });
}

#[test]
fn git_lfs_authoritative_index_zero_head_downloads_and_reconciles_interrupted_uploads() {
    block_on(async {
        let cap = Arc::new(Mutex::new(Vec::<PresignRequest>::new()));
        let cc = Arc::clone(&cap);
        let raw = Arc::new(MemObjects::new().with_presigner(move |req| {
            cc.lock().unwrap().push(req.clone());
            let url = Url::parse(&format!("https://r2.example.com/{}", req.key)).unwrap();

            Ok(Some(PresignedUrl {
                url,
                headers: Vec::new(),
            }))
        }));
        let (h, spy, _) = Harness::with_spies(Arc::clone(&raw), |cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(150),
                max_owner_bytes: None,
            };
        });
        let did = h.create_repo("lfs-index", false).await;
        let did_t = RepoDid::new(&did).unwrap();
        let rw = h.bearer(h.alice(), &did, "org.tangled.git.receivePack");

        let ver_b = b"verified-lfs-content".to_vec();
        let ver_d = Sha256Digest::hash(&ver_b);
        raw.insert(format!("lfs/{did}/{}", ver_d.to_hex()), ver_b.clone());
        h.meta
            .record_lfs_object(&did_t, ver_d, ver_b.len() as u64)
            .await
            .unwrap();

        let unv_b = b"unverified-r2-blob".to_vec();
        let unv_d = Sha256Digest::hash(&unv_b);
        raw.insert(format!("lfs/{did}/{}", unv_d.to_hex()), unv_b.clone());

        // 1. Download batch & direct GET/HEAD block unverified blobs with 0 R2
        //    HEADs.
        spy.reset_heads();

        let dl_r = json!({
            "operation": "download",
            "objects": [
                { "oid": ver_d.to_hex(), "size": ver_b.len() },
                { "oid": ver_d.to_hex(), "size": ver_b.len() + 1 },
                { "oid": unv_d.to_hex(), "size": unv_b.len() }
            ],
        });
        let dl = ok_json(&lfs_batch(&h, &did, &dl_r, None).await);
        assert_eq!(spy.head_count(), 0);
        assert_eq!(dl["objects"][0]["authenticated"], true);
        assert_eq!(
            dl["objects"][0]["actions"]["download"]["expires_in"].as_u64(),
            Some(900)
        );
        assert_eq!(
            (
                dl["objects"][1]["error"]["code"].as_i64(),
                dl["objects"][2]["error"]["code"].as_i64()
            ),
            (Some(422), Some(404))
        );

        {
            let reqs = cap.lock().unwrap();
            assert_eq!(
                (
                    reqs.len(),
                    reqs[0].method,
                    reqs[0].content_length,
                    reqs[0].if_none_match_star
                ),
                (1, PresignMethod::Get, None, false)
            );
        }

        let unv_p = format!("/{did}/info/lfs/objects/{}", unv_d.to_hex());
        assert_status(&h.get(&unv_p, None).await, StatusCode::NOT_FOUND);
        assert_status(&h.head_hdrs(&unv_p, None, &[]).await, StatusCode::NOT_FOUND);
        assert_eq!(spy.head_count(), 0);

        let ver_g = h
            .get(format!("/{did}/info/lfs/objects/{}", ver_d.to_hex()), None)
            .await;
        assert_ok(&ver_g);
        assert_eq!(h.resolve_body(&ver_g.body).await.as_ref(), ver_b.as_slice());

        // 2. Upload batch reconciles interrupted matching upload, deletes
        //    over-quota (507) & corrupt blobs.
        let rec_d = Sha256Digest::hash(&[1u8; 40]);
        raw.insert(format!("lfs/{did}/{}", rec_d.to_hex()), vec![1u8; 40]);

        let over_d = Sha256Digest::hash(&[2u8; 120]);
        let over_k = format!("lfs/{did}/{}", over_d.to_hex());
        raw.insert(&over_k, vec![2u8; 120]);

        let bad_d = Sha256Digest::hash(&[3u8; 30]);
        let bad_k = format!("lfs/{did}/{}", bad_d.to_hex());
        raw.insert(&bad_k, vec![3u8; 10]);

        let up_r = json!({
            "operation": "upload",
            "objects": [{ "oid": rec_d.to_hex(), "size": 40 }, { "oid": over_d.to_hex(), "size": 120 }, { "oid": bad_d.to_hex(), "size": 30 }],
        });
        let up = ok_json(&lfs_batch(&h, &did, &up_r, Some(&rw)).await);
        assert_eq!(up["objects"][0]["authenticated"], true);
        assert!(up["objects"][0].get("actions").is_none());
        assert_eq!(
            h.meta
                .lookup_lfs_objects(&did_t, &[rec_d])
                .await
                .unwrap()
                .get(&rec_d),
            Some(&40)
        );
        assert_eq!(up["objects"][1]["error"]["code"].as_i64(), Some(507));
        assert!(!raw.contains(&over_k) && !raw.contains(&bad_k));
        assert!(
            up["objects"][2]["actions"]["upload"]["href"]
                .as_str()
                .is_some()
        );

        spy.reset_heads();
        let retry = ok_json(&lfs_batch(&h, &did, &json!({ "operation": "upload", "objects": [{ "oid": rec_d.to_hex(), "size": 40 }] }), Some(&rw)).await);
        assert!(retry["objects"][0].get("actions").is_none() && spy.head_count() == 0);
    });
}

#[test]
fn git_lfs_orphan_gc_grace_next_due_at_cap_and_delete_order() {
    block_on(async {
        let raw = Arc::new(MemObjects::new());
        let (h, spy_o, spy_m) = Harness::with_spies(Arc::clone(&raw), |_| {});
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let (o1, o2) = (Arc::clone(&order), Arc::clone(&order));
        spy_m.set_on_delete_lfs_objects(move |_, _| o1.lock().unwrap().push("meta"));
        spy_o.set_on_delete_batch(move |_| o2.lock().unwrap().push("objects"));

        let did_str = h.create_repo("lfs-gc", false).await;
        let did = RepoDid::new(&did_str).unwrap();
        let sw_unv = || domain_lfs::sweep_unverified_lfs(&h.service, &did);
        let sw_unref = || domain_lfs::sweep_unreferenced_lfs(&h.service, &did);
        let out = |deleted, due: Option<i64>| LfsSweepOutcome {
            deleted,
            next_due_at: due.map(UnixSeconds::new),
        };

        // 1. Empty repo -> deleted=0, next_due_at=None.
        assert_eq!(sw_unv().await.unwrap(), out(0, None));
        assert_eq!(sw_unref().await.unwrap(), out(0, None));

        // 2. Unverified sweep: preserves verified & no-ts, folds earliest
        //    next_due_at across staggered blobs.
        let t0 = h.clock.now_unix_seconds();
        let grace_u = lfs::LFS_UNVERIFIED_GRACE_SECS;
        let ver_old = b"verified-old-object".to_vec();
        let ver_d = Sha256Digest::hash(&ver_old);
        let ver_k = format!("lfs/{did_str}/{}", ver_d.to_hex());
        raw.insert_with_last_modified(
            &ver_k,
            ver_old.clone(),
            Some(UnixSeconds::new(t0 - grace_u - 100)),
        );
        h.meta
            .record_lfs_object(&did, ver_d, ver_old.len() as u64)
            .await
            .unwrap();

        let mk_unv = |tag: &str, ts: Option<i64>| {
            let k = format!(
                "lfs/{did_str}/{}",
                Sha256Digest::hash(tag.as_bytes()).to_hex()
            );
            raw.insert_with_last_modified(&k, tag.as_bytes().to_vec(), ts.map(UnixSeconds::new));

            k
        };
        let stale_k = mk_unv("stale", Some(t0 - grace_u));
        let early_k = mk_unv("earlier", Some(t0 - 500));
        let late_k = mk_unv("later", Some(t0 - 100));
        let nots_k = mk_unv("nots", None);

        assert_eq!(sw_unv().await.unwrap(), out(1, Some(t0 - 500 + grace_u)));
        assert!(
            !raw.contains(&stale_k)
                && raw.contains(&ver_k)
                && raw.contains(&early_k)
                && raw.contains(&nots_k)
        );

        // Per-pass cap (512): 515 stale blobs -> 512 with next_due_at = now +
        // 60, then 3.
        let cap_now = h.clock.now_unix_seconds();
        for i in 0u32..515 {
            mk_unv(&format!("cap-{i}"), Some(cap_now - grace_u - 1));
        }

        assert_eq!(sw_unv().await.unwrap(), out(512, Some(cap_now + 60)));
        assert_eq!(sw_unv().await.unwrap(), out(3, Some(t0 - 500 + grace_u)));

        // Advance past `earlier` and `later` -> both sweep cleanly, clearing
        // next_due_at.
        h.clock
            .advance_secs((t0 - 500 + grace_u - h.clock.now_unix_seconds()) as u64);
        assert_eq!(sw_unv().await.unwrap(), out(1, Some(t0 - 100 + grace_u)));

        h.clock.advance_secs(400);
        assert_eq!(sw_unv().await.unwrap(), out(1, None));
        assert!(!raw.contains(&early_k) && !raw.contains(&late_k));

        // 3. Unreferenced GC: pins main & keep-ref pointers, ignores >1024B
        //    non-pointer, respects 24h grace, is decoupled from compaction, and
        //    deletes meta rows BEFORE object-store blobs.
        let (live_m, live_k) = (
            b"live-main-lfs-binary".to_vec(),
            b"live-keep-lfs-binary".to_vec(),
        );
        let (live_md, live_kd) = (Sha256Digest::hash(&live_m), Sha256Digest::hash(&live_k));
        let rw = h.bearer(h.alice(), &did_str, "org.tangled.git.receivePack");

        for (d, b) in [(live_md, &live_m), (live_kd, &live_k)] {
            assert_ok(
                &lfs_put(
                    &h,
                    &did_str,
                    &d.to_hex(),
                    b.clone(),
                    Some(b.len() as u64),
                    &rw,
                )
                .await,
            );
        }

        let ptr = |d: Sha256Digest, n: usize| {
            format!(
                "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize {n}\n",
                d.to_hex()
            )
        };
        let main_ptr = ptr(live_md, live_m.len());
        let big = vec![b'X'; 2048];
        let ptr_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, main_ptr.as_bytes());
        let big_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &big);
        let tree = make_tree(&[
            ("100644", "asset.bin", ptr_oid),
            ("100644", "large.txt", big_oid),
        ]);
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], h.clock.now_unix_seconds(), "add lfs\n");
        let c_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
        let objs = [
            (ObjectKind::Blob, main_ptr.as_bytes()),
            (ObjectKind::Blob, big.as_slice()),
            (ObjectKind::Tree, tree.as_slice()),
            (ObjectKind::Commit, commit.as_slice()),
        ];
        let (main_pack, _) = write_pack_from_objects(ObjectFormat::Sha1, &objs);
        assert_ok(&h.push_main(&did_str, c_oid, &main_pack).await);

        let keep_ptr = ptr(live_kd, live_k.len());
        let (keep_c, keep_pack) =
            make_single_file_commit("keep.bin", keep_ptr.as_bytes(), "keep lfs");
        h.seed_pack(
            &did,
            "keep-lfs-l0",
            "refs/tngl/keep/patch-lfs",
            keep_c,
            keep_pack,
            true,
        )
        .await;

        let grace_g = lfs::LFS_GC_GRACE_SECS;
        h.clock
            .advance_secs((t0 + grace_g - 1 - h.clock.now_unix_seconds()) as u64);
        assert_eq!(sw_unref().await.unwrap(), out(0, Some(t0 + grace_g)));

        let fresh = b"fresh-orphan-under-grace".to_vec();
        let fresh_d = Sha256Digest::hash(&fresh);
        let fresh_ts = h.clock.now_unix_seconds();

        raw.insert(format!("lfs/{did_str}/{}", fresh_d.to_hex()), fresh.clone());
        h.meta
            .record_lfs_object(&did, fresh_d, fresh.len() as u64)
            .await
            .unwrap();

        // Cross 24h for ver_old: compaction does NOT sweep LFS; explicit sweep
        // deletes ver_old (meta before objects).
        h.clock.advance_secs(1);
        assert!(
            compute::run_compaction(&h.service, &did)
                .await
                .unwrap()
                .new_pack_id
                .is_some()
        );
        assert!(raw.contains(&ver_k));

        order.lock().unwrap().clear();
        let swept = sw_unref().await.unwrap();
        assert!(swept.deleted == 1 && swept.next_due_at.is_some());
        assert_eq!(*order.lock().unwrap(), vec!["meta", "objects"]);
        assert!(
            !raw.contains(&ver_k)
                && h.meta
                    .lookup_lfs_objects(&did, &[ver_d])
                    .await
                    .unwrap()
                    .is_empty()
        );

        for d in [live_md, live_kd, fresh_d] {
            assert!(raw.contains(&format!("lfs/{did_str}/{}", d.to_hex())));
            assert!(
                h.meta
                    .lookup_lfs_objects(&did, &[d])
                    .await
                    .unwrap()
                    .contains_key(&d)
            );
        }

        let u = h.meta.storage_usage(&did).await.unwrap();
        assert_eq!(
            u.lfs_bytes,
            (live_m.len() + live_k.len() + fresh.len()) as u64
        );
        assert_eq!(
            h.registry.owner_storage_bytes(&h.alice).await.unwrap(),
            u.total_bytes()
        );

        h.clock
            .advance_secs((fresh_ts + grace_g - h.clock.now_unix_seconds()) as u64);
        assert_eq!(sw_unref().await.unwrap(), out(1, None));
        assert_eq!(sw_unref().await.unwrap(), out(0, None));
    });
}

#[test]
fn git_lfs_presigned_verify_capability_token_roundtrip_and_rejections() {
    block_on(async {
        let objects = presigning_objects();
        let h = Harness::with_objects_and_config(Arc::clone(&objects), |_| {});
        let ra = h.create_repo("verify-cap-a", true).await;
        let rb = h.create_repo("verify-cap-b", false).await;
        let ra_did = RepoDid::new(&ra).unwrap();
        let a_rw = h.bearer(h.alice(), &ra, "org.tangled.git.receivePack");

        let payload = b"git-lfs-real-client-presigned-payload".to_vec();
        let len = payload.len() as u64;
        let digest = Sha256Digest::hash(&payload);
        let oid = digest.to_hex();
        let other = Sha256Digest::hash(b"other").to_hex();

        let b_req = json!({ "operation": "upload", "objects": [{ "oid": oid, "size": len }] });
        let batch = ok_json(&lfs_batch(&h, &ra, &b_req, Some(&a_rw)).await);
        let v_auth = batch["objects"][0]["actions"]["verify"]["header"]["Authorization"]
            .as_str()
            .unwrap()
            .to_owned();
        let (p_b64, s_b64) = v_auth
            .strip_prefix("PrusikLfsVerify ")
            .unwrap()
            .split_once('.')
            .unwrap();
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(p_b64)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            claims,
            json!({ "r": ra, "o": oid, "s": len, "e": h.now_secs + lfs::VERIFY_TOKEN_EXPIRES_SECS as i64 })
        );

        objects.insert(format!("lfs/{ra}/{oid}"), payload.clone());
        objects.insert(format!("lfs/{rb}/{oid}"), payload);

        let mut bad_sig: Vec<char> = s_b64.chars().collect();
        bad_sig[0] = if bad_sig[0] == 'A' { 'B' } else { 'A' };
        let tampered = format!(
            "PrusikLfsVerify {p_b64}.{}",
            bad_sig.into_iter().collect::<String>()
        );
        let f_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({ "r": rb, "o": oid, "s": len, "e": h.now_secs + 1800 }))
                .unwrap(),
        );
        let forged = format!("PrusikLfsVerify {f_b64}.{s_b64}");
        let b_rw = h.bearer(h.bob(), &ra, "org.tangled.git.receivePack");

        let unauth = StatusCode::UNAUTHORIZED;
        for (repo, o, sz, auth, st) in [
            (&ra, oid.as_str(), len, Some(tampered.as_str()), unauth),
            (&rb, oid.as_str(), len, Some(forged.as_str()), unauth),
            (
                &ra,
                oid.as_str(),
                len,
                Some("PrusikLfsVerify not-two-parts"),
                unauth,
            ),
            (
                &ra,
                oid.as_str(),
                len,
                Some("PrusikLfsVerify a.b.c"),
                unauth,
            ),
            (&ra, oid.as_str(), len, Some("PrusikLfsVerify .sig"), unauth),
            (&ra, other.as_str(), len, Some(v_auth.as_str()), unauth),
            (&ra, oid.as_str(), len + 1, Some(v_auth.as_str()), unauth),
            (&rb, oid.as_str(), len, Some(v_auth.as_str()), unauth),
            (&ra, oid.as_str(), len, None, unauth),
            (
                &ra,
                oid.as_str(),
                len,
                Some(b_rw.as_str()),
                StatusCode::NOT_FOUND,
            ),
        ] {
            assert_status(&lfs_ver(&h, repo, o, sz, auth).await, st);
        }

        let vbody = serde_json::to_vec(&json!({ "oid": oid, "size": len })).unwrap();
        let ssh_r = CoreRequest::post(format!("/{ra}/info/lfs/objects/verify"), vbody)
            .with_header(header::AUTHORIZATION, &v_auth);
        assert_status(&h.service.handle_ssh_transfer(None, ssh_r).await, unauth);
        assert!(
            h.meta
                .lookup_lfs_objects(&ra_did, &[digest])
                .await
                .unwrap()
                .is_empty()
        );

        // Real git-lfs flow past 15m presign TTL, exact expiry boundary (`now
        // == exp` 200, `now == exp + 1` 401).
        h.clock.advance_secs(lfs::DEFAULT_PRESIGN_EXPIRES_SECS);
        let ok = lfs_ver(&h, &ra, &oid, len, Some(&v_auth)).await;
        assert_ok(&ok);
        assert_hdr(&ok, header::CACHE_CONTROL, Some("no-store"));
        assert_eq!(
            h.meta
                .lookup_lfs_objects(&ra_did, &[digest])
                .await
                .unwrap()
                .get(&digest),
            Some(&len)
        );

        h.clock
            .advance_secs(lfs::VERIFY_TOKEN_EXPIRES_SECS - lfs::DEFAULT_PRESIGN_EXPIRES_SECS);
        assert_ok(&lfs_ver(&h, &ra, &oid, len, Some(&v_auth)).await);

        h.clock.advance_secs(1);
        assert_status(&lfs_ver(&h, &ra, &oid, len, Some(&v_auth)).await, unauth);

        // Owner/name route (`/{owner}/{name}.git/...`) round-trip.
        let named = b"named-route-lfs-verify".to_vec();
        let nd = Sha256Digest::hash(&named);
        let krw = h.bearer(h.alice(), h.knot(), "org.tangled.git.receivePack");
        let nroute = format!("{}/verify-cap-a.git", h.alice);
        let nreq = json!({ "operation": "upload", "objects": [{ "oid": nd.to_hex(), "size": named.len() }] });
        let nb = ok_json(&lfs_batch(&h, &nroute, &nreq, Some(&krw)).await);
        let nv = &nb["objects"][0]["actions"]["verify"];
        assert_eq!(
            nv["href"],
            format!("https://knot.example.com/{nroute}/info/lfs/objects/verify")
        );

        objects.insert(format!("lfs/{ra}/{}", nd.to_hex()), named.clone());
        let n_auth = nv["header"]["Authorization"].as_str().unwrap();
        assert_ok(&lfs_ver(&h, &nroute, &nd.to_hex(), named.len() as u64, Some(n_auth)).await);
    });
}

#[test]
fn upload_pack_and_archive_local_single_have_and_offloaded_compute_stream() {
    block_on(async {
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);

        // 1. Small repo stays local (`CoreBody::Bytes`) and runs
        //    find_common_haves only once.
        let off_s = StubCompactionOffload::new(c2);
        let (hs, fm) = Harness::with_fault_meta(move |cfg| {
            cfg.compute_offload = Some(off_s);
            cfg.compute_offload_threshold_bytes = 8 * 1024 * 1024;
        });
        let s_did = hs.create_repo("stream-small", false).await;
        assert_ok(&hs.push_main(&s_did, c2, &pack).await);

        let fbody = v2_fetch(&[], &[c2], &[], true);
        let lf = up_pack(&hs, &s_did, fbody.clone()).await;
        assert!(
            matches!(lf.body, CoreBody::Bytes(_))
                && body_bytes(&lf).windows(4).any(|w| w == b"PACK")
        );

        fm.reset_lookup_objects_calls();
        let unk = Oid::from_hex(&"4".repeat(40)).unwrap();
        assert_ok(&up_pack(&hs, &s_did, v2_fetch(&[], &[c2], &[unk], false)).await);
        assert_eq!(fm.lookup_objects_calls(), 1);

        let lq = format!("repo={s_did}&ref=main&prefix=small");
        let la = hs.get("/xrpc/org.tangled.git.getArchive", Some(&lq)).await;
        assert_ok(&la);
        assert!(matches!(la.body, CoreBody::Bytes(_)));

        // 2. Large repo returns ComputeStream for fetch, XRPC getArchive,
        //    git-upload-archive, while ls-refs stays local.
        let off_b = StubCompactionOffload::new(c2);
        let hb = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(off_b);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let b_str = hb.create_repo("stream-big", false).await;
        let b_did = RepoDid::new(&b_str).unwrap();
        hb.seed_pack(&b_did, "big-p1", "refs/heads/main", c2, pack, true)
            .await;

        let ls = up_pack(&hb, &b_str, pkt(&["command=ls-refs\n", "DELIM", ""])).await;
        assert_ok(&ls);
        assert!(
            matches!(ls.body, CoreBody::Bytes(_))
                && hb.list_keys("staging/snapshots/").await.is_empty()
        );

        let ctx = hb.compute_context();
        let up = up_pack(&hb, &b_str, fbody.clone()).await;
        assert_ok(&up);
        assert_hdr(
            &up,
            header::CONTENT_TYPE,
            Some("application/x-git-upload-pack-result"),
        );

        let CoreBody::ComputeStream(spec) = up.body else {
            panic!("ComputeStream")
        };

        let ComputeStreamSpec::UploadPack {
            repo_did,
            object_format,
            snapshot_key,
            request_body,
        } = *spec
        else {
            panic!("UploadPack")
        };

        assert_eq!(
            (&repo_did, object_format, request_body.as_ref()),
            (&b_did, ObjectFormat::Sha1, fbody.as_slice())
        );

        let up_b = compute::execute_upload_pack(
            &ctx,
            repo_did,
            object_format,
            &snapshot_key,
            &request_body,
        )
        .await
        .unwrap();
        assert!(up_b.windows(4).any(|w| w == b"PACK"));

        let aq = format!("repo={b_str}&ref=main&prefix=big-main&format=tar.gz");
        let xa = hb
            .get_hdrs(
                "/xrpc/org.tangled.git.getArchive",
                Some(&aq),
                &[(header::RANGE, "bytes=0-15")],
            )
            .await;
        let CoreBody::ComputeStream(aspec) = xa.body else {
            panic!("ComputeStream")
        };
        let ComputeStreamSpec::Archive(areq) = *aspec else {
            panic!("Archive")
        };

        assert!(
            matches!(areq.wire, ArchiveWireMode::Xrpc { range: Some(ref r), .. } if r == "bytes=0-15")
        );

        let built = compute::execute_archive(&ctx, &areq).await.unwrap();
        assert!(!built.bytes.is_empty() && built.commit == c2);

        let gab = pkt(&[
            "argument --format=tar\n",
            "argument --prefix=wire-root\n",
            "argument main\n",
            "",
        ]);
        let ga = hb
            .post_raw(&format!("/{b_str}/git-upload-archive"), gab, None)
            .await;
        let CoreBody::ComputeStream(gspec) = ga.body else {
            panic!("ComputeStream")
        };
        let ComputeStreamSpec::Archive(greq) = *gspec else {
            panic!("Archive")
        };

        assert!(matches!(greq.wire, ArchiveWireMode::GitUploadArchive));
        assert_eq!(
            compute::execute_archive(&ctx, &greq).await.unwrap().commit,
            c2
        );
    });
}

#[test]
fn clean_pack_upload_pack_passthrough_streams_v2_and_v1_with_exact_parity_and_fallbacks() {
    use GitPackStreamFraming as F;

    block_on(async {
        let blob1 = pseudo_random_bytes(0x1111_2222_3333_4444, 70 * 1024);
        let b1_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &blob1);
        let tree1 = make_tree(&[("100644", "big.bin", b1_oid)]);
        let t1_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree1);
        let c1_raw = make_commit(t1_oid, &[], 1_780_000_000, "c1\n");
        let c1 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c1_raw);

        let blob2 = b"second commit note\n";
        let b2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob2);
        let tree2 = make_tree(&[
            ("100644", "README.md", b2_oid),
            ("100644", "big.bin", b1_oid),
        ]);
        let t2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree2);
        let c2_raw = make_commit(t2_oid, &[c1], 1_780_000_060, "c2\n");
        let c2 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c2_raw);

        let objs = [
            (ObjectKind::Blob, blob1.as_slice()),
            (ObjectKind::Tree, tree1.as_slice()),
            (ObjectKind::Commit, c1_raw.as_slice()),
            (ObjectKind::Blob, blob2.as_slice()),
            (ObjectKind::Tree, tree2.as_slice()),
            (ObjectKind::Commit, c2_raw.as_slice()),
        ];
        let (pack, _) = write_pack_from_objects(ObjectFormat::Sha1, &objs);
        assert!(
            pack.len() as u64 > DEFAULT_INLINE_PACK_THRESHOLD_BYTES
                && pack.len() > MAX_SIDEBAND_DATA
        );

        let offload = StubCompactionOffload::new(c2);
        let off_cfg = Arc::clone(&offload);
        let h = Harness::with_config(move |cfg| {
            cfg.compute_offload = Some(off_cfg);
            cfg.compute_offload_threshold_bytes = 1;
        });
        let did_str = h.create_repo("passthrough-repo", false).await;
        let did = RepoDid::new(&did_str).unwrap();
        let null = Oid::null(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&did_str, c2, &pack).await);
        assert_ok(
            &h.push_pack(&did_str, null, c1, "refs/heads/base", &[])
                .await,
        );
        assert_ok(&h.push_pack(&did_str, null, c2, "refs/tags/v1", &[]).await);

        // Dirty pack falls back to ComputeStream.
        let dirty = up_pack(&h, &did_str, v2_fetch(&["ofs-delta"], &[c1, c2], &[], true)).await;
        assert!(matches!(dirty.body, CoreBody::ComputeStream(_)));

        h.objects
            .delete_batch(&h.list_keys("staging/snapshots/").await)
            .await
            .unwrap();

        // Install single clean remote L1 pack.
        let hosted = h.registry.get_repo(&did).await.unwrap().unwrap();
        let comp = prusik_git::compact_packs(&h.service.pack_reader(&hosted), "l1-clean-pt", &[])
            .await
            .unwrap();
        let clean_key = pack_object_key(&did, "l1-clean-pt");
        let raw_clean = comp.pack_bytes.clone();
        h.objects
            .put(&clean_key, raw_clean.clone(), PutOptions::default())
            .await
            .unwrap();

        let swap = comp.into_swap_tx(
            UnixSeconds::new(h.now_secs),
            UnixSeconds::new(h.now_secs + 900),
            DEFAULT_INLINE_PACK_THRESHOLD_BYTES,
        );
        h.meta.apply_compaction(&did, swap).await.unwrap();

        // 1. All 4 passthrough framings match exact wire parity with 0
        //    snapshots & 0 offload calls.
        let v2_sb = V2FetchResponseOpts {
            sideband_all: true,
            ..Default::default()
        };
        let v1_64 = V1UploadCaps {
            side_band: SideBandMode::Large64k,
            ..Default::default()
        };
        let w_v2 = format_v2_fetch_response(&V2FetchResponseOpts::default(), &raw_clean);
        let w_v2s = format_v2_fetch_response(&v2_sb, &raw_clean);
        let w_v1 = format_v1_upload_pack_response(&v1_64, &[], true, &[], &[], &raw_clean);

        for (req_b, framing, exact) in [
            (
                v2_fetch(&["ofs-delta"], &[c1, c2], &[], true),
                F::V2Fetch {
                    sideband_all: false,
                },
                Some(w_v2),
            ),
            (
                v2_fetch(&["ofs-delta", "sideband-all"], &[c2, c1, c2], &[], true),
                F::V2Fetch { sideband_all: true },
                Some(w_v2s),
            ),
            (
                v1_fetch("ofs-delta side-band-64k", &[c1, c2], &[], true),
                F::V1 { sideband_64k: true },
                Some(w_v1),
            ),
            (
                v1_fetch("ofs-delta side-band", &[c1, c2], &[], true),
                F::V1 {
                    sideband_64k: false,
                },
                None,
            ),
        ] {
            let r = up_pack(&h, &did_str, req_b).await;
            assert_ok(&r);
            assert_hdr(
                &r,
                header::CONTENT_TYPE,
                Some("application/x-git-upload-pack-result"),
            );
            assert_hdr(&r, header::CACHE_CONTROL, Some("no-store"));
            assert_hdr(&r, header::PRAGMA, Some("no-cache"));
            assert!(!r.body.is_empty() && r.body.as_bytes().is_none());

            let CoreBody::GitPackStream(spec) = r.body else {
                panic!("GitPackStream")
            };

            assert_eq!(
                *spec,
                GitPackStreamSpec {
                    key: clean_key.clone(),
                    framing
                }
            );

            let rs = h
                .objects
                .get_range_stream(&spec.key, 0, None)
                .await
                .unwrap()
                .unwrap();
            let wire = collect_stream(frame_git_pack_stream(rs, spec.framing))
                .await
                .unwrap();

            if let Some(exp) = exact {
                assert_eq!(wire, exp);
            } else {
                assert!(wire.starts_with(b"0008NAK\n"));

                let (mut buf, mut flush) = (Vec::new(), false);
                for frame in parse_pkt_lines(&wire[8..], None) {
                    match frame.unwrap().0 {
                        PktLine::Data(p) => {
                            let (ch, d) = parse_sideband(p).unwrap();
                            assert!(ch == SidebandChannel::Data && d.len() <= 995);
                            buf.extend_from_slice(d);
                        }
                        PktLine::Flush => flush = true,
                        other => panic!("unexpected pkt-line: {other:?}"),
                    }
                }

                assert!(flush && buf.as_slice() == raw_clean.as_ref());
            }
        }

        assert_eq!(offload.compact_calls.load(Ordering::SeqCst), 0);
        assert!(h.list_keys("staging/snapshots/").await.is_empty());

        // 2. All 9 request-level fallback cases avoid passthrough.
        for (lbl, body) in [
            ("v2 have", v2_fetch(&["ofs-delta"], &[c1, c2], &[c1], true)),
            (
                "v1 have",
                v1_fetch("ofs-delta side-band-64k", &[c1, c2], &[c1], true),
            ),
            (
                "v2 filter",
                v2_fetch(&["ofs-delta", "filter blob:none"], &[c1, c2], &[], true),
            ),
            (
                "v2 deepen",
                v2_fetch(&["ofs-delta", "deepen 1"], &[c1, c2], &[], true),
            ),
            ("v2 subset", v2_fetch(&["ofs-delta"], &[c2], &[], true)),
            ("v2 no ofs", v2_fetch(&[], &[c1, c2], &[], true)),
            ("v1 no ofs", v1_fetch("side-band-64k", &[c1, c2], &[], true)),
            ("v1 no sb", v1_fetch("ofs-delta", &[c1, c2], &[], true)),
            (
                "v2 no done",
                v2_fetch(&["ofs-delta"], &[c1, c2], &[], false),
            ),
        ] {
            let r = up_pack(&h, &did_str, body).await;
            assert!(
                r.status == StatusCode::OK && !matches!(r.body, CoreBody::GitPackStream(_)),
                "{lbl}"
            );
        }

        // 3. Fallback when refs/tngl/* exists AND when a 2nd pack is pushed.
        let keep_upd = RefUpdate {
            name: RefName::new("refs/tngl/keep/pr-1").unwrap(),
            transition: RefTransition::Create { new: c1 },
        };
        let keep_tx = PushCommitTx {
            ref_updates: vec![keep_upd],
            new_default_branch: None,
            pack: None,
            record_writes: Vec::new(),
            at_commit: None,
            outbox: None,
            reflog: None,
        };
        h.meta.commit_push(&did, keep_tx).await.unwrap();
        let tngl = up_pack(&h, &did_str, v2_fetch(&["ofs-delta"], &[c1, c2], &[], true)).await;
        assert!(matches!(tngl.body, CoreBody::ComputeStream(_)));

        let (c3, pack3) = make_single_file_commit("m2.txt", b"two", "m2");
        assert_ok(
            &h.push_pack(&did_str, null, c3, "refs/heads/other", &pack3)
                .await,
        );

        let multi = up_pack(
            &h,
            &did_str,
            v2_fetch(&["ofs-delta"], &[c1, c2, c3], &[], true),
        )
        .await;
        assert!(matches!(multi.body, CoreBody::ComputeStream(_)));

        // 4. `frame_git_pack_stream` error stops immediately with NO trailing
        //    flush.
        let err_s: ByteStream = Box::pin(futures::stream::iter([
            Ok(Bytes::from_static(b"PACK")),
            Err(PortError::Unavailable("r2 stream reset".into())),
            Ok(Bytes::from_static(b"unreachable")),
        ]));
        let mut framed = frame_git_pack_stream(
            err_s,
            F::V2Fetch {
                sideband_all: false,
            },
        );
        let (mut chunks, mut saw_err) = (Vec::new(), false);

        while let Some(item) = framed.next().await {
            match item {
                Ok(c) => chunks.push(c),
                Err(PortError::Unavailable(m)) => {
                    assert_eq!(m, "r2 stream reset");
                    saw_err = true;
                }
                Err(other) => panic!("unexpected err: {other:?}"),
            }
        }

        assert!(
            saw_err
                && chunks
                    == vec![
                        Bytes::from_static(b"000dpackfile\n"),
                        Bytes::from_static(b"0009\x01PACK")
                    ]
        );
    });
}

#[test]
fn receive_pack_atomic_empty_transition_default_branch_delete_and_ingress_fsck() {
    block_on(async {
        let h = Harness::new();
        let did_str = h.create_repo("recv-guards", false).await;
        let did = RepoDid::new(&did_str).unwrap();
        let null = Oid::null(ObjectFormat::Sha1);
        let (c1, pack1) = make_single_file_commit("a.txt", b"hello\n", "init");
        let rw = h.bearer(h.alice(), &did_str, "org.tangled.git.receivePack");
        let rp = format!("/{did_str}/git-receive-pack");

        let run_both = |body: Vec<u8>| {
            let (h, did, rp, rw) = (&h, &did, &rp, &rw);

            async move {
                let loc = h.post_raw(rp, body.clone(), Some(rw)).await;
                let snap = compute::stage_git_snapshot(&h.service, did, false)
                    .await
                    .unwrap();
                let off = compute::execute_receive_pack(
                    &h.compute_context(),
                    did.clone(),
                    ObjectFormat::Sha1,
                    &snap,
                    Bytes::from(body),
                )
                .await
                .unwrap();
                let oreq = CoreRequest::post(rp, Vec::new()).with_header(header::AUTHORIZATION, rw);

                (
                    loc,
                    transfer::commit_streaming_receive_pack(&h.service, oreq, off).await,
                )
            }
        };

        // 1. Atomic empty ref transition rejected identically on local &
        //    offloaded paths.
        let mut eb = pkt(&[
            &format!("{null} {c1} refs/heads/ok-branch\0atomic report-status\n"),
            &format!("{null} {null} refs/heads/empty-trans\n"),
            "",
        ]);
        eb.extend_from_slice(&pack1);
        let (loc, off) = run_both(eb).await;
        for r in [&loc, &off] {
            let t = String::from_utf8_lossy(body_bytes(r));
            assert!(
                t.contains("ng refs/heads/ok-branch atomic push failed")
                    && t.contains("ng refs/heads/empty-trans empty ref transition")
            );
        }

        assert!(h.meta.list_refs(&did).await.unwrap().refs.is_empty());

        // 2. Default branch deletion forbidden (direct, atomic local, and
        //    atomic offloaded); non-default delete succeeds.
        assert_ok(&h.push_main(&did_str, c1, &pack1).await);
        assert_ok(
            &h.push_pack(&did_str, null, c1, "refs/heads/feat", &[])
                .await,
        );

        let del_m = h
            .push_pack(&did_str, c1, null, "refs/heads/main", &[])
            .await;
        assert!(
            String::from_utf8_lossy(body_bytes(&del_m))
                .contains("ng refs/heads/main cannot delete the repository's default branch")
        );

        let adel = pkt(&[
            &format!("{c1} {null} refs/heads/feat\0atomic delete-refs report-status\n"),
            &format!("{c1} {null} refs/heads/main\n"),
            "",
        ]);
        let (ld, od) = run_both(adel).await;

        for r in [&ld, &od] {
            let t = String::from_utf8_lossy(body_bytes(r));
            assert!(
                t.contains("ng refs/heads/feat atomic push failed")
                    && t.contains(
                        "ng refs/heads/main cannot delete the repository's default branch"
                    )
            );
        }

        let feat_r = RefName::new("refs/heads/feat").unwrap();
        assert!(
            h.meta
                .list_refs(&did)
                .await
                .unwrap()
                .refs
                .contains_key(&feat_r)
        );

        let del_f = h
            .push_pack(&did_str, c1, null, "refs/heads/feat", &[])
            .await;
        assert!(String::from_utf8_lossy(body_bytes(&del_f)).contains("ok refs/heads/feat"));
        assert!(
            !h.meta
                .list_refs(&did)
                .await
                .unwrap()
                .refs
                .contains_key(&feat_r)
        );

        // 3. Ingress fsck rejects malicious .gitmodules symlink push.
        let sym = b".git/hooks";
        let sym_o = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, sym);
        let et = make_tree(&[("120000", ".gitmodules", sym_o)]);
        let ec = make_commit(
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &et),
            &[],
            1_700_000_002,
            "evil\n",
        );
        let eo = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &ec);
        let objs = [
            (ObjectKind::Blob, sym.as_slice()),
            (ObjectKind::Tree, et.as_slice()),
            (ObjectKind::Commit, ec.as_slice()),
        ];
        let (epack, _) = write_pack_from_objects(ObjectFormat::Sha1, &objs);
        let er = h
            .push_pack(&did_str, null, eo, "refs/heads/evil", &epack)
            .await;
        let etxt = String::from_utf8_lossy(body_bytes(&er));

        assert!(
            etxt.contains("unpack fsck error") && etxt.contains("ng refs/heads/evil unpack failed")
        );
        assert!(
            !h.meta
                .list_refs(&did)
                .await
                .unwrap()
                .refs
                .contains_key(&RefName::new("refs/heads/evil").unwrap())
        );
    });
}

#[test]
fn git_upload_pack_v2_want_ref_and_bundle_uri_lifecycle() {
    block_on(async {
        let presigned = presigning_objects();
        let h = Harness::with_objects_and_config(Arc::clone(&presigned), |_| {});
        let did_str = h.create_repo("v2-want-bundle", false).await;
        let did = RepoDid::new(&did_str).unwrap();

        let big = pseudo_random_bytes(0x9e37_79b9_7f4a_7c15, 90_000);
        let (c1, pack1) = make_single_file_commit("big.bin", &big, "init big");
        assert_ok(&h.push_main(&did_str, c1, &pack1).await);

        let v2_h = [(HeaderName::from_static("git-protocol"), "version=2")];
        let adv = h
            .get_hdrs(
                &format!("/{did_str}/info/refs"),
                Some("service=git-upload-pack"),
                &v2_h,
            )
            .await;
        let adv_t = String::from_utf8_lossy(body_bytes(&adv));
        assert!(adv_t.contains("ref-in-want") && adv_t.contains("bundle-uri\n"));

        let wr = v2_fetch(
            &["want-ref HEAD", "want-ref refs/heads/main", "ofs-delta"],
            &[],
            &[],
            true,
        );
        let resp = up_pack(&h, &did_str, wr).await;
        let txt = String::from_utf8_lossy(body_bytes(&resp));
        assert!(txt.contains("wanted-refs\n") && txt.contains(&format!("{c1} HEAD\n")));
        assert!(txt.contains(&format!("{c1} refs/heads/main\n")) && txt.contains("packfile\n"));

        // bundle-uri: empty before L1; presigned URL after L1; stays served
        // after L0 push; GC'd on retire; fallback if missing.
        let breq = pkt(&["command=bundle-uri\n", ""]);
        assert_eq!(
            body_bytes(&up_pack(&h, &did_str, breq.clone()).await),
            b"0000"
        );

        let l1 = compute::run_compaction(&h.service, &did)
            .await
            .unwrap()
            .new_pack_id
            .unwrap();
        let bk1 = prusik_git::bundle_object_key(&did, &l1);
        assert!(
            presigned
                .get(&bk1)
                .await
                .unwrap()
                .unwrap()
                .starts_with(b"# v2 git bundle\n")
        );

        let br = up_pack(&h, &did_str, breq.clone()).await;
        let bt = String::from_utf8_lossy(body_bytes(&br));
        assert!(
            bt.contains("bundle.version=1\n")
                && bt.contains("bundle.mode=all\n")
                && bt.contains("bundle.heuristic=creationToken\n")
        );
        assert!(
            bt.contains(&format!(
                "bundle.base.uri=https://r2.example.com/get/{bk1}\n"
            )) && bt.contains("bundle.base.creationToken=")
        );

        let mut big2 = big;
        big2[0] ^= 0xff;
        let (c2, pack2) = make_single_file_commit("big.bin", &big2, "update big");
        assert_ok(
            &h.push_pack(&did_str, c1, c2, "refs/heads/main", &pack2)
                .await,
        );
        assert!(
            String::from_utf8_lossy(body_bytes(&up_pack(&h, &did_str, breq.clone()).await))
                .contains(&bk1)
        );

        let l2 = compute::run_compaction(&h.service, &did)
            .await
            .unwrap()
            .new_pack_id
            .unwrap();
        let bk2 = prusik_git::bundle_object_key(&did, &l2);
        assert!(presigned.head(&bk2).await.unwrap().is_some());

        h.clock
            .advance_secs((h.service.config.compaction_policy.retire_grace_secs + 10) as u64);
        assert!(
            crate::domain::maintenance::run_repo_maintenance_tick(&h.service, &did)
                .await
                .unwrap()
                .retired_packs_deleted
                >= 1
        );
        assert!(
            presigned.head(&bk1).await.unwrap().is_none()
                && presigned.head(&bk2).await.unwrap().is_some()
        );

        presigned
            .delete_batch(std::slice::from_ref(&bk2))
            .await
            .unwrap();
        assert_eq!(body_bytes(&up_pack(&h, &did_str, breq).await), b"0000");

        h.meta
            .set_ref(&did, &RefName::new("refs/tngl/keep/secret").unwrap(), c1);

        for bad in ["refs/heads/missing", "refs/tngl/keep/secret"] {
            let r = up_pack(
                &h,
                &did_str,
                v2_fetch(&[&format!("want-ref {bad}")], &[], &[], true),
            )
            .await;
            assert!(
                String::from_utf8_lossy(body_bytes(&r)).contains(&format!("ERR unknown ref {bad}"))
            );
        }
    });
}

#[test]
fn xrpc_list_commits_tree_and_tag_verify_ssh_and_gpg_signatures_against_pds_keys() {
    block_on(async {
        let h = Harness::new();
        let did = h.create_repo("signed-repo", false).await;

        let a_ssh = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0x51; 32])),
            "alice@tangled",
        )
        .unwrap();
        let u_ssh = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0x52; 32])),
            "stranger@example",
        )
        .unwrap();
        let a_line = a_ssh.public_key().to_openssh().unwrap();

        let (b1, b2) = (b"signed repo content\n", b"signed repo content v2\n");
        let t1 = make_tree(&[(
            "100644",
            "README.md",
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b1),
        )]);
        let t2 = make_tree(&[(
            "100644",
            "README.md",
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b2),
        )]);
        let (t1_o, t2_o) = (
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &t1),
            compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &t2),
        );

        let c0_raw = make_commit(t1_o, &[], 1_700_000_000, "unsigned root\n");
        let c0_o = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c0_raw);

        let sign_ssh = |key: &PrivateKey, t: Oid, p: Oid, ts: i64, msg: &str| {
            let hdr = format!(
                "tree {t}\nparent {p}\nauthor Alice <a@example.com> {ts} +0000\ncommitter Alice <a@example.com> {ts} +0000"
            );
            let sig = key
                .sign(
                    "git",
                    SshHashAlg::Sha512,
                    format!("{hdr}\n\n{msg}").as_bytes(),
                )
                .unwrap()
                .to_pem(LineEnding::LF)
                .unwrap();
            let raw = format!(
                "{hdr}\ngpgsig {}\n\n{msg}",
                sig.trim_end().replace('\n', "\n ")
            );

            (
                compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, raw.as_bytes()),
                raw.into_bytes(),
            )
        };

        let (c1_o, c1_raw) = sign_ssh(&u_ssh, t1_o, c0_o, 1_700_000_010, "unknown key\n");
        let (c2_o, c2_raw) = sign_ssh(&a_ssh, t2_o, c1_o, 1_700_000_020, "verified ssh\n");

        let th = format!(
            "object {c2_o}\ntype commit\ntag v1.0\ntagger Alice <a@example.com> 1700000030 +0000\n\nRelease 1.0\n"
        );
        let (gpg_key, tag_sig, _) = build_test_pgp_ed25519_key_and_sig([0x53; 32], th.as_bytes());
        let tag_raw = format!("{th}{tag_sig}").into_bytes();
        let tag_o = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tag, &tag_raw);

        let a_did = h.alice.as_str().to_owned();
        h.http.set_handler(move |req: &HttpRequest| {
            if !req.url.path().ends_with("/xrpc/com.atproto.repo.listRecords") {
                return None;
            }

            let q: HashMap<String, String> = req.url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
            let body = if q.get("repo").map(String::as_str) != Some(a_did.as_str()) {
                json!({ "records": [] })
            } else {
                match q.get("collection").map(String::as_str) {
                    Some("org.tangled.key.sshKey") => json!({ "records": [{ "value": { "publicKey": a_line, "usages": ["sign"] } }] }),
                    Some("org.tangled.key.gpgKey") => json!({ "records": [{ "value": { "publicKey": gpg_key } }] }),
                    _ => json!({ "records": [] }),
                }
            };

            Some(Ok(prusik_testutil::ok_json_response(&body)))
        });

        let objs = [
            (ObjectKind::Blob, b1.as_slice()),
            (ObjectKind::Tree, t1.as_slice()),
            (ObjectKind::Blob, b2.as_slice()),
            (ObjectKind::Tree, t2.as_slice()),
            (ObjectKind::Commit, c0_raw.as_slice()),
            (ObjectKind::Commit, c1_raw.as_slice()),
            (ObjectKind::Commit, c2_raw.as_slice()),
            (ObjectKind::Tag, tag_raw.as_slice()),
        ];

        let (pack, _) = write_pack_from_objects(ObjectFormat::Sha1, &objs);
        let null = Oid::null(ObjectFormat::Sha1);
        let mut pbody = pkt(&[
            &format!("{null} {c2_o} refs/heads/main\0report-status\n"),
            &format!("{null} {tag_o} refs/tags/v1.0\n"),
            "",
        ]);
        pbody.extend_from_slice(&pack);
        let rw = h.bearer(h.alice(), &did, "org.tangled.git.receivePack");
        assert_ok(
            &h.post_raw(&format!("/{did}/git-receive-pack"), pbody, Some(&rw))
                .await,
        );

        let mq = format!("repo={did}&ref=main");
        let cs = ok_json(&h.get("/xrpc/org.tangled.git.listCommits", Some(&mq)).await)["commits"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(cs.len(), 3);
        assert_eq!(
            (
                &cs[0]["signature"]["status"],
                &cs[0]["signature"]["format"],
                &cs[0]["signature"]["signerDid"]
            ),
            (&json!("verified"), &json!("ssh"), &json!(h.alice.as_str()))
        );
        assert_eq!(
            (&cs[1]["signature"]["status"], &cs[1]["signature"]["format"]),
            (&json!("unverified"), &json!("ssh"))
        );
        assert!(cs[2].get("signature").is_none());

        let tj = ok_json(&h.get("/xrpc/org.tangled.git.getTree", Some(&mq)).await);
        assert_eq!(tj["lastCommit"]["signature"]["status"], "verified");

        let tag_j = ok_json(
            &h.get(
                "/xrpc/org.tangled.git.getTag",
                Some(&format!("repo={did}&tag=v1.0")),
            )
            .await,
        );

        assert_eq!(tag_j["annotation"]["message"], "Release 1.0");
        assert_eq!(
            (
                &tag_j["annotation"]["signature"]["status"],
                &tag_j["annotation"]["signature"]["format"],
                &tag_j["annotation"]["signature"]["signerDid"]
            ),
            (&json!("verified"), &json!("gpg"), &json!(h.alice.as_str()))
        );
    });
}
