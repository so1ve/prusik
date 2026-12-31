use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use futures::FutureExt;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use p256::ecdsa::signature::Signer;
use prusik_atproto::repo::decode as decode_cbor;
use prusik_atproto::{K256Signer, KeyCodec, encode_multikey};
use prusik_ports::{HttpResponse, PortError, RegistryStore, RepoMetaStore};
use prusik_types::{
    AccountDid, ContributionPolicy, ObjectFormat, Oid, RecordCollection, RecordRkey, RepoDid,
    ServiceDid, Tid,
};
use serde_json::{Value, json};

use super::harness::*;
use crate::CoreRequest;

fn mint_p256_service_jwt(
    key: &p256::ecdsa::SigningKey,
    iss: &str,
    aud: &str,
    lxm: &str,
    jti: &str,
    now_secs: i64,
) -> String {
    let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&json!({ "alg": "ES256", "typ": "JWT" })).unwrap());
    let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": iss,
            "aud": aud,
            "lxm": lxm,
            "jti": jti,
            "iat": now_secs,
            "exp": now_secs + 60,
        }))
        .unwrap(),
    );
    let input = format!("{header_b64}.{payload_b64}");
    let sig: p256::ecdsa::Signature = key.sign(input.as_bytes());
    format!(
        "{input}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes())
    )
}

#[test]
fn spaces_leases_list_repo_ops_and_notify_handshake() {
    block_on(async {
        let indexer_did = ServiceDid::new("did:web:indexer.example.com").unwrap();
        let indexer_acc = AccountDid::from(&indexer_did);
        let indexer_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![indexer_did.clone()];
        });
        h.register_indexer(indexer_acc.as_str(), &indexer_signer, true);

        let notify_writes = Arc::new(Mutex::new(Vec::<Value>::new()));
        let lease_notices = Arc::new(Mutex::new(Vec::<Value>::new()));
        let bad_challenge = Arc::new(AtomicBool::new(false));

        let nw_clone = Arc::clone(&notify_writes);
        let ln_clone = Arc::clone(&lease_notices);
        let bc_clone = Arc::clone(&bad_challenge);
        h.http.set_handler(move |req| {
            if req.url.path() == "/xrpc/org.tangled.space.confirmNotify" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                let challenge = if bc_clone.load(Ordering::SeqCst) {
                    "wrong-challenge".to_owned()
                } else {
                    body["challenge"].as_str().unwrap().to_owned()
                };
                return Some(Ok(prusik_testutil::ok_json_response(
                    &json!({ "challenge": challenge }),
                )));
            }
            if req.url.path() == "/xrpc/org.tangled.space.notifyWrite" {
                nw_clone
                    .lock()
                    .unwrap()
                    .push(serde_json::from_slice(req.body.as_ref().unwrap()).unwrap());
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            if req.url.path() == "/xrpc/org.tangled.knot.notifyLeaseChanged" {
                ln_clone
                    .lock()
                    .unwrap()
                    .push(serde_json::from_slice(req.body.as_ref().unwrap()).unwrap());
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            None
        });

        let knot_id = h.service.knot_id.as_str().to_owned();
        let priv_did = h.create_repo("secret-space", true, "m3-sp-1").await;
        let pub_did = h.create_repo("open-repo", false, "m3-sp-2").await;
        let pub_firehose_before = h.firehose.count();

        // 1. Member listSpaces returns private repo without
        //    version/leaseSeconds
        let resp = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "ls-1",
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let v = json_body(&resp);
        assert!(v.get("version").is_none());
        assert_eq!(v["spaces"].as_array().unwrap().len(), 1);
        assert_eq!(v["spaces"][0]["uri"], priv_did);
        assert!(v["spaces"][0].get("leaseSeconds").is_none());

        let mix = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                Some(&format!("spaces={priv_did}&limit=10")),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "ls-mix",
            )
            .await;
        assert_eq!(mix.status, StatusCode::BAD_REQUEST);

        // 2. registerNotify: unlisted Bob -> 403; bad challenge -> 400; valid
        //    confirm -> created: true, repeat -> created: false
        let notify_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 24]);
        let reg_payload = json!({
            "endpoint": "https://indexer.example.com",
            "token": notify_token,
        });
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.registerNotify",
                &reg_payload,
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "rn-bob",
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );

        bad_challenge.store(true, Ordering::SeqCst);
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.registerNotify",
                &reg_payload,
                &indexer_signer,
                &indexer_acc,
                &knot_id,
                "rn-bad",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        bad_challenge.store(false, Ordering::SeqCst);
        let ok1 = h
            .post_xrpc_authed(
                "org.tangled.space.registerNotify",
                &reg_payload,
                &indexer_signer,
                &indexer_acc,
                &knot_id,
                "rn-ok-1",
            )
            .await;
        assert_eq!(ok1.status, StatusCode::OK);
        assert_eq!(json_body(&ok1)["created"], true);

        let ok2 = h
            .post_xrpc_authed(
                "org.tangled.space.registerNotify",
                &reg_payload,
                &indexer_signer,
                &indexer_acc,
                &knot_id,
                "rn-ok-2",
            )
            .await;
        assert_eq!(ok2.status, StatusCode::OK);
        assert_eq!(json_body(&ok2)["created"], false);

        // 3. refreshLease: public -> 400; private -> 3d lease &
        //    notifyLeaseChanged
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": pub_did }),
                &h.alice_signer,
                &h.alice,
                &pub_did,
                "rl-pub",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        let rl_priv = h
            .post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": priv_did, "indexer": indexer_did.as_str() }),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "rl-priv",
            )
            .await;
        assert_eq!(rl_priv.status, StatusCode::OK);
        let rl_val = json_body(&rl_priv);
        assert_eq!(rl_val["leases"][0]["indexer"], indexer_did.as_str());
        assert_eq!(rl_val["leases"][0]["leaseSeconds"], 259_200);
        assert_eq!(lease_notices.lock().unwrap().len(), 1);

        let idx_ls = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &indexer_signer,
                &indexer_acc,
                &knot_id,
                "ls-idx",
            )
            .await;
        assert_eq!(idx_ls.status, StatusCode::OK);
        let idx_val = json_body(&idx_ls);
        assert!(idx_val["version"].as_u64().unwrap() >= h.clock.now_unix_micros());
        assert_eq!(idx_val["spaces"][0]["uri"], priv_did);
        assert_eq!(idx_val["spaces"][0]["leaseSeconds"], 259_200);

        // 4. Write a ticket on private repo -> triggers outbound notifyWrite,
        //    NEVER touches public firehose!
        let ticket_resp = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": priv_did,
                    "collection": "org.tangled.track.ticket",
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": "Private issue"
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "priv-ticket-1",
            )
            .await;
        assert_eq!(ticket_resp.status, StatusCode::OK);
        assert_eq!(h.firehose.count(), pub_firehose_before);
        assert_eq!(notify_writes.lock().unwrap().len(), 1);
        assert_eq!(notify_writes.lock().unwrap()[0]["space"], priv_did);

        // 5. Collaborator cascade removal on private repo ALSO delivers
        //    notifyWrite (via unified commit_records_and_notify)!
        h.add_collaborator(&priv_did, &h.bob, "sp-add-bob").await;
        let nw_before_ban = notify_writes.lock().unwrap().len();
        let ban_bob = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": knot_id,
                    "collection": "org.tangled.knot.block",
                    "rkey": h.bob.as_str(),
                    "record": { "reason": "cascade notify check" }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "sp-ban-bob",
            )
            .await;
        assert_eq!(ban_bob.status, StatusCode::OK);
        assert_eq!(
            notify_writes.lock().unwrap().len(),
            nw_before_ban + 1,
            "cascade_remove_collaborator must notify private space indexers"
        );
        assert_eq!(h.firehose.count(), pub_firehose_before);

        // 6. listRepoOps: leased indexer succeeds; unauthorized -> 400
        //    SpaceNotFound without leaking DID; truncated log -> SinceTooOld
        let idx_ops = h
            .get_xrpc_authed(
                "org.tangled.space.listRepoOps",
                Some(&format!("space={priv_did}")),
                &indexer_signer,
                &indexer_acc,
                &priv_did,
                "ops-idx",
            )
            .await;
        assert_eq!(idx_ops.status, StatusCode::OK);
        assert!(
            json_body(&idx_ops)["ops"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["collection"] == "org.tangled.track.ticket")
        );

        let anon_ops = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}")),
            )
            .await;
        assert_eq!(anon_ops.status, StatusCode::BAD_REQUEST);
        let anon_err = json_body(&anon_ops);
        assert_eq!(anon_err["error"], "SpaceNotFound");
        assert!(!anon_err["message"].as_str().unwrap().contains(&priv_did));

        let priv_repo_did = RepoDid::new(&priv_did).unwrap();
        h.meta.with_repo_session(&priv_repo_did, |s| {
            s.exec(
                "DELETE FROM outbox WHERE rev = (SELECT MIN(rev) FROM outbox)",
                &[],
            )
            .unwrap();
        });
        let very_old = Tid::from_parts(1, 0).unwrap();
        let old_ops = h
            .get_xrpc_authed(
                "org.tangled.space.listRepoOps",
                Some(&format!("space={priv_did}&since={very_old}")),
                &indexer_signer,
                &indexer_acc,
                &priv_did,
                "ops-old",
            )
            .await;
        assert_eq!(old_ops.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&old_ops)["error"], "SinceTooOld");

        // 7. Expired leases are revoked on listSpaces.
        assert_eq!(h.meta.list_leases(&priv_repo_did).await.unwrap().len(), 1);
        h.clock.advance_secs(259_201);
        let idx_ls_expired = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &indexer_signer,
                &indexer_acc,
                &knot_id,
                "ls-idx-expired",
            )
            .await;
        assert_eq!(idx_ls_expired.status, StatusCode::OK);
        assert!(
            json_body(&idx_ls_expired)["spaces"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(h.meta.list_leases(&priv_repo_did).await.unwrap().is_empty());
    });
}

#[test]
fn notify_retry_queue_enqueues_retryable_failures_only() {
    block_on(async {
        let indexer_did = ServiceDid::new("did:web:indexer.example.com").unwrap();
        let indexer_acc = AccountDid::from(&indexer_did);
        let indexer_signer = K256Signer::from_slice(&[35u8; 32]).unwrap();
        let retry_queue = Arc::new(MemNotifyRetryQueue::default());
        let retry_queue_cfg = Arc::clone(&retry_queue);

        let indexer_did_cfg = indexer_did.clone();
        let h = Harness::with_config(move |cfg| {
            cfg.trusted_indexers = vec![indexer_did_cfg];
            cfg.notify_retry = Some(retry_queue_cfg);
        });
        h.register_indexer(indexer_acc.as_str(), &indexer_signer, true);

        let mode = Arc::new(Mutex::new("ok"));
        let mode_clone = Arc::clone(&mode);
        h.http.set_handler(move |req| {
            if req.url.path() == "/xrpc/org.tangled.space.confirmNotify" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                return Some(Ok(prusik_testutil::ok_json_response(
                    &json!({ "challenge": body["challenge"] }),
                )));
            }
            if req.url.path() == "/xrpc/org.tangled.knot.notifyLeaseChanged" {
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            if req.url.path() == "/xrpc/org.tangled.space.notifyWrite" {
                return Some(match *mode_clone.lock().unwrap() {
                    "503" => Ok(HttpResponse {
                        status: StatusCode::SERVICE_UNAVAILABLE,
                        headers: HeaderMap::new(),
                        body: Bytes::new(),
                    }),
                    "429" => Ok(HttpResponse {
                        status: StatusCode::TOO_MANY_REQUESTS,
                        headers: HeaderMap::new(),
                        body: Bytes::new(),
                    }),
                    "network" => Err(PortError::Unavailable("connection reset".into())),
                    "400" => Ok(HttpResponse {
                        status: StatusCode::BAD_REQUEST,
                        headers: HeaderMap::new(),
                        body: Bytes::new(),
                    }),
                    "blocked" => Err(PortError::BlockedHost("private ip".into())),
                    _ => Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])),
                });
            }
            None
        });

        let knot_id = h.service.knot_id.as_str().to_owned();
        let notify_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([12u8; 24]);
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.registerNotify",
                &json!({
                    "endpoint": "https://indexer.example.com",
                    "token": notify_token,
                }),
                &indexer_signer,
                &indexer_acc,
                &knot_id,
                "rq-rn",
            )
            .await
            .status,
            StatusCode::OK
        );

        let priv_did = h.create_repo("retry-space", true, "rq-cr").await;
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": priv_did }),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "rq-rl",
            )
            .await
            .status,
            StatusCode::OK
        );

        // Retryable failures (503, 429, network) MUST enqueue NotifyRetryJob.
        for (idx, m) in ["503", "429", "network"].into_iter().enumerate() {
            retry_queue.clear();
            *mode.lock().unwrap() = m;
            let resp = h
                .post_xrpc_authed(
                    "com.atproto.repo.createRecord",
                    &json!({
                        "repo": priv_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": format!("retryable {m}"),
                        }
                    }),
                    &h.alice_signer,
                    &h.alice,
                    &priv_did,
                    &format!("rq-retry-{idx}"),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK);
            let jobs = retry_queue.jobs();
            assert_eq!(jobs.len(), 1, "mode {m} must enqueue 1 retry job");
            assert_eq!(
                jobs[0].url,
                "https://indexer.example.com/xrpc/org.tangled.space.notifyWrite"
            );
            assert_eq!(jobs[0].audience, indexer_did);
            assert_eq!(jobs[0].lxm, "org.tangled.space.notifyWrite");
            assert_eq!(jobs[0].repo_did.as_str(), priv_did.as_str());
            let payload: Value = serde_json::from_str(&jobs[0].body_json).unwrap();
            assert_eq!(payload["space"], priv_did);
        }

        // Permanent failures (400, BlockedHost) and 200 OK MUST NOT enqueue.
        for (idx, m) in ["400", "blocked", "ok"].into_iter().enumerate() {
            retry_queue.clear();
            *mode.lock().unwrap() = m;
            let resp = h
                .post_xrpc_authed(
                    "com.atproto.repo.createRecord",
                    &json!({
                        "repo": priv_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": format!("non-retry {m}"),
                        }
                    }),
                    &h.alice_signer,
                    &h.alice,
                    &priv_did,
                    &format!("rq-perm-{idx}"),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK);
            assert!(
                retry_queue.jobs().is_empty(),
                "mode {m} must NOT enqueue retry job"
            );
        }
    });
}

#[test]
fn private_repo_defaults_and_indexer_spindle_write_link_isolation() {
    block_on(async {
        let trusted_idx = ServiceDid::new("did:web:trusted-idx.example.com").unwrap();
        let trusted_acc = AccountDid::from(&trusted_idx);
        let trusted_signer = K256Signer::from_slice(&[41u8; 32]).unwrap();

        let narrow_idx = ServiceDid::new("did:web:narrow-idx.example.com").unwrap();
        let narrow_acc = AccountDid::from(&narrow_idx);
        let narrow_signer = K256Signer::from_slice(&[42u8; 32]).unwrap();

        let spindle_did = ServiceDid::new("did:web:spindle-ci.example.com").unwrap();
        let spindle_acc = AccountDid::from(&spindle_did);
        let spindle_signer = K256Signer::from_slice(&[43u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![trusted_idx.clone()];
        });
        h.register_indexer(trusted_acc.as_str(), &trusted_signer, true);
        h.register_indexer(narrow_acc.as_str(), &narrow_signer, true);
        h.register_actor(
            spindle_acc.as_str(),
            "spindle-ci.example.com",
            &spindle_signer,
        );

        let knot_id = h.service.knot_id.as_str().to_owned();
        let priv_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "priv-guarded",
                    "private": true,
                    "spindle": spindle_did.as_str(),
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "audit1-cr-priv",
            )
            .await;
        assert_eq!(priv_resp.status, StatusCode::OK);
        let priv_did_str = json_body(&priv_resp)["did"].as_str().unwrap().to_owned();
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        let pub_did_str = h.create_repo("pub-default", false, "audit1-cr-pub").await;
        let pub_did = RepoDid::new(&pub_did_str).unwrap();

        // 1. Private repos default to Collaborators; public repos default to
        //    Anyone.
        assert_eq!(
            h.registry
                .get_repo(&priv_did)
                .await
                .unwrap()
                .unwrap()
                .contribution_policy,
            ContributionPolicy::Collaborators
        );
        assert_eq!(
            h.registry
                .get_repo(&pub_did)
                .await
                .unwrap()
                .unwrap()
                .contribution_policy,
            ContributionPolicy::Anyone
        );
        let manifest_rec = h
            .meta
            .record(
                &priv_did,
                &RecordCollection::new("org.tangled.repo.manifest").unwrap(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        let manifest_json =
            prusik_atproto::repo::ipld_to_json(&decode_cbor(&manifest_rec.body).unwrap());
        assert_eq!(manifest_json["contributionPolicy"], "collaborators");

        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_eq!(
            h.push_pack(
                &priv_did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "audit1-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        // Install narrow allow record for `narrow_idx` permitting ONLY
        // listRepoOps.
        let allow_resp = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": narrow_idx.as_str(),
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": ["org.tangled.space.listRepoOps"],
                        "ttl": 86_400,
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "audit1-allow-narrow",
            )
            .await;
        assert_eq!(allow_resp.status, StatusCode::OK);

        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": priv_did_str }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "audit1-rl",
            )
            .await
            .status,
            StatusCode::OK
        );

        // 2. Neither leased trusted indexer nor named spindle may mint links,
        //    mint tokens, write social records, upload blobs, or submit
        //    patches.
        for (label, signer, actor) in [
            ("indexer", &trusted_signer, &trusted_acc),
            ("spindle", &spindle_signer, &spindle_acc),
        ] {
            let ml = h
                .post_xrpc_authed(
                    "org.tangled.repo.mintLink",
                    &json!({
                        "repo": priv_did_str,
                        "method": "org.tangled.git.getTree",
                        "params": { "repo": priv_did_str },
                    }),
                    signer,
                    actor,
                    &priv_did_str,
                    &format!("audit1-ml-{label}"),
                )
                .await;
            assert_eq!(ml.status, StatusCode::NOT_FOUND);

            let mt = h
                .post_xrpc_authed(
                    "org.tangled.repo.mintToken",
                    &json!({
                        "repo": priv_did_str,
                        "aud": spindle_did.as_str(),
                        "lxm": "org.tangled.ci.getPipeline",
                        "exp": h.now_secs + 30,
                    }),
                    signer,
                    actor,
                    &priv_did_str,
                    &format!("audit1-mt-{label}"),
                )
                .await;
            assert_eq!(mt.status, StatusCode::NOT_FOUND);

            let cr = h
                .post_xrpc_authed(
                    "com.atproto.repo.createRecord",
                    &json!({
                        "repo": priv_did_str,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Unauthorized write"
                        }
                    }),
                    signer,
                    actor,
                    &priv_did_str,
                    &format!("audit1-cr-{label}"),
                )
                .await;
            assert_eq!(cr.status, StatusCode::BAD_REQUEST);
            assert_eq!(json_body(&cr)["error"], "RepoNotFound");

            let up_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "com.atproto.repo.uploadBlob",
                &format!("audit1-up-{label}"),
            );
            let up = h
                .service
                .handle_http(
                    CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", b"nope".to_vec())
                        .with_header(header::AUTHORIZATION, &format!("Bearer {up_tok}"))
                        .with_header(header::CONTENT_TYPE, "text/plain"),
                )
                .await;
            assert_eq!(up.status, StatusCode::BAD_REQUEST);
            assert_eq!(json_body(&up)["error"], "RepoNotFound");

            let sp = h
                .post_xrpc_authed(
                    "org.tangled.review.submitPatch",
                    &json!({
                        "repo": priv_did_str,
                        "patch": {
                            "ticket": "3lubrptx57d22",
                            "base": { "oid": c1.to_hex() },
                            "head": { "oid": c2.to_hex() },
                            "sourceRepo": priv_did_str,
                            "sourceBranch": "main",
                        }
                    }),
                    signer,
                    actor,
                    &priv_did_str,
                    &format!("audit1-sp-{label}"),
                )
                .await;
            assert_eq!(sp.status, StatusCode::NOT_FOUND);
        }

        // 3. Per-repo `indexer.allow` `lxm` list is enforced on both indexers.
        assert_eq!(
            h.get_xrpc_authed(
                "org.tangled.space.listRepoOps",
                Some(&format!("space={priv_did_str}")),
                &narrow_signer,
                &narrow_acc,
                &priv_did_str,
                "audit1-n-ops",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.get_xrpc_authed(
                "org.tangled.git.getTree",
                Some(&format!("repo={priv_did_str}")),
                &narrow_signer,
                &narrow_acc,
                &priv_did_str,
                "audit1-n-tree",
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            h.get_xrpc_authed(
                "com.atproto.sync.getRepo",
                Some(&format!("did={priv_did_str}")),
                &narrow_signer,
                &narrow_acc,
                &priv_did_str,
                "audit1-n-sync",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            h.get_xrpc_authed(
                "com.atproto.sync.getRepo",
                Some(&format!("did={priv_did_str}")),
                &trusted_signer,
                &trusted_acc,
                &priv_did_str,
                "audit1-t-sync",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.get_xrpc_authed(
                "org.tangled.git.getTree",
                Some(&format!("repo={priv_did_str}")),
                &trusted_signer,
                &trusted_acc,
                &priv_did_str,
                "audit1-t-tree",
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
    });
}

#[test]
fn list_repo_ops_hides_private_vs_missing_existence_oracle() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-priv", true, "audit2-cr").await;
        let missing_did = "did:plc:missingrepo00000000000000";

        let bad_on_priv = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}"))
                    .with_header(header::AUTHORIZATION, "Bearer not.a.validjwt"),
            )
            .await;
        let bad_on_missing = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={missing_did}"))
                    .with_header(header::AUTHORIZATION, "Bearer not.a.validjwt"),
            )
            .await;
        assert_eq!(bad_on_priv.status, StatusCode::UNAUTHORIZED);
        assert_eq!(bad_on_missing.status, StatusCode::UNAUTHORIZED);
        assert_eq!(bad_on_priv.body, bad_on_missing.body);

        let unauth_priv = h
            .get_xrpc_authed(
                "org.tangled.space.listRepoOps",
                Some(&format!("space={priv_did}")),
                &h.bob_signer,
                &h.bob,
                &priv_did,
                "audit2-bob-1",
            )
            .await;
        let unauth_missing = h
            .get_xrpc_authed(
                "org.tangled.space.listRepoOps",
                Some(&format!("space={missing_did}")),
                &h.bob_signer,
                &h.bob,
                missing_did,
                "audit2-bob-2",
            )
            .await;
        assert_eq!(unauth_priv.status, StatusCode::BAD_REQUEST);
        assert_eq!(unauth_missing.status, StatusCode::BAD_REQUEST);
        assert_eq!(unauth_priv.body, unauth_missing.body);
        assert_eq!(json_body(&unauth_priv)["error"], "SpaceNotFound");
    });
}

#[test]
fn tangled_interop_service_dids_without_pds_spindle_reads_and_mirror_indexer() {
    block_on(async {
        let spindle_did = "did:web:spindle.tangled.network";
        let spindle_key = p256::ecdsa::SigningKey::from_slice(&[51u8; 32]).unwrap();
        let spindle_mk = encode_multikey(
            KeyCodec::P256,
            spindle_key.verifying_key().to_sec1_point(true).as_bytes(),
        );

        let mirror_did = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[52u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });
        h.http.register_did_doc(
            spindle_did,
            serde_json::to_vec(&json!({
                "id": spindle_did,
                "verificationMethod": [{
                    "id": format!("{spindle_did}#atproto"),
                    "type": "Multikey",
                    "controller": spindle_did,
                    "publicKeyMultibase": spindle_mk,
                }],
                "service": [{
                    "id": "#tangled_spindle",
                    "type": "TangledSpindle",
                    "serviceEndpoint": "https://spindle.tangled.network",
                }]
            }))
            .unwrap(),
        );
        h.register_indexer(mirror_did.as_str(), &mirror_signer, true);

        let knot_id = h.service.knot_id.as_str().to_owned();
        let create_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "prusik-private",
                    "private": true,
                    "spindle": spindle_did,
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "interop-cr-1",
            )
            .await;
        assert_eq!(create_resp.status, StatusCode::OK);
        let priv_did_str = json_body(&create_resp)["did"].as_str().unwrap().to_owned();
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        let (_c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_eq!(
            h.push_pack(
                &priv_did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "interop-push-1",
            )
            .await
            .status,
            StatusCode::OK
        );

        // Verify seeded blocks/self and allow/<mirror_did>.
        let seeded_blocks = h
            .meta
            .record(
                &priv_did,
                &crate::social::indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(
            crate::social::decode_indexer_blocks(&seeded_blocks.body)
                .unwrap()
                .is_empty()
        );
        let seeded_allow = h
            .meta
            .record(
                &priv_did,
                &crate::social::indexer_allow_collection(),
                &RecordRkey::new(mirror_did.as_str()).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let seeded_allow_json =
            prusik_atproto::repo::ipld_to_json(&decode_cbor(&seeded_allow.body).unwrap());
        let seeded_lxms: Vec<&str> = seeded_allow_json["lxm"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            seeded_lxms,
            prusik_protocol::xrpc::default_indexer_read_lxms().collect::<Vec<_>>()
        );

        // 1. P-256 Spindle (no #atproto_pds) succeeds on endpoints carrying
        //    `AccessFlags::SPINDLE_READ` + git upload-pack.
        for (idx, (path, query, lxm)) in [
            (
                "/xrpc/com.atproto.repo.getRecord",
                format!("repo={priv_did_str}&collection=org.tangled.repo.manifest&rkey=self"),
                "com.atproto.repo.getRecord",
            ),
            (
                "/xrpc/com.atproto.sync.getLatestCommit",
                format!("did={priv_did_str}"),
                "com.atproto.sync.getLatestCommit",
            ),
            (
                "/xrpc/org.tangled.git.getTree",
                format!("repo={priv_did_str}"),
                "org.tangled.git.getTree",
            ),
            (
                "/xrpc/org.tangled.space.listRepoOps",
                format!("space={priv_did_str}"),
                "org.tangled.space.listRepoOps",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let tok = mint_p256_service_jwt(
                &spindle_key,
                spindle_did,
                &priv_did_str,
                lxm,
                &format!("spindle-ok-{idx}"),
                h.now_secs,
            );
            let resp = h
                .service
                .handle_http(
                    CoreRequest::get(path)
                        .with_query(query)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK, "spindle allowed on {lxm}");
        }

        let spindle_git_tok = mint_p256_service_jwt(
            &spindle_key,
            spindle_did,
            &priv_did_str,
            "org.tangled.git.uploadPack",
            "spindle-git-1",
            h.now_secs,
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::get(format!("/{priv_did_str}/info/refs"))
                        .with_query("service=git-upload-pack")
                        .with_header(header::AUTHORIZATION, &format!("Bearer {spindle_git_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // 2. P-256 Spindle is REJECTED on endpoints without
        //    `AccessFlags::SPINDLE_READ`.
        for (idx, (path, query, lxm, expected)) in [
            (
                "/xrpc/com.atproto.sync.getRepo",
                format!("did={priv_did_str}"),
                "com.atproto.sync.getRepo",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/xrpc/org.tangled.repo.getImportStatus",
                format!("repo={priv_did_str}"),
                "org.tangled.repo.getImportStatus",
                StatusCode::NOT_FOUND,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let tok = mint_p256_service_jwt(
                &spindle_key,
                spindle_did,
                &priv_did_str,
                lxm,
                &format!("spindle-deny-{idx}"),
                h.now_secs,
            );
            let resp = h
                .service
                .handle_http(
                    CoreRequest::get(path)
                        .with_query(query)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
                )
                .await;
            assert_eq!(resp.status, expected);
        }

        // 3. Standard refreshLease (no `indexer`) grants lease to mirror
        //    indexer which authenticates without #atproto_pds and reads CAR.
        let rl = h
            .post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": priv_did_str }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "interop-rl-1",
            )
            .await;
        assert_eq!(rl.status, StatusCode::OK);
        assert_eq!(json_body(&rl)["leases"][0]["indexer"], mirror_did.as_str());

        let mirror_ls = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mirror-ls-1",
            )
            .await;
        assert_eq!(mirror_ls.status, StatusCode::OK);
        assert_eq!(json_body(&mirror_ls)["spaces"][0]["uri"], priv_did_str);

        let mirror_car = h
            .get_xrpc_authed(
                "com.atproto.sync.getRepo",
                Some(&format!("did={priv_did_str}")),
                &mirror_signer,
                &mirror_acc,
                &priv_did_str,
                "mirror-car-1",
            )
            .await;
        assert_eq!(mirror_car.status, StatusCode::OK);
    });
}

#[test]
fn tangled_interop_indexer_allow_blocks_and_require_listening() {
    block_on(async {
        let mirror_did = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[61u8; 32]).unwrap();

        let extra_did = ServiceDid::new("did:web:extra-idx.example.com").unwrap();
        let extra_acc = AccountDid::from(&extra_did);
        let extra_signer = K256Signer::from_slice(&[62u8; 32]).unwrap();

        let deaf_did = ServiceDid::new("did:web:not-an-indexer.example.com").unwrap();
        let deaf_signer = K256Signer::from_slice(&[63u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });
        h.register_indexer(mirror_did.as_str(), &mirror_signer, true);
        h.register_indexer(extra_did.as_str(), &extra_signer, true);
        h.register_indexer(deaf_did.as_str(), &deaf_signer, false);

        let knot_id = h.service.knot_id.as_str().to_owned();
        let priv_did_str = h.create_repo("idx-gov", true, "ig-cr-1").await;
        let priv_did = RepoDid::new(&priv_did_str).unwrap();
        h.add_collaborator(&priv_did_str, &h.bob, "ig-add-bob")
            .await;

        let list_version = |jti: &'static str| {
            let h = &h;
            let mirror_signer = &mirror_signer;
            let mirror_acc = &mirror_acc;
            let knot_id = &knot_id;
            async move {
                let resp = h
                    .get_xrpc_authed(
                        "org.tangled.space.listSpaces",
                        None,
                        mirror_signer,
                        mirror_acc,
                        knot_id,
                        jti,
                    )
                    .await;
                assert_eq!(resp.status, StatusCode::OK);
                json_body(&resp)["version"].as_u64().unwrap()
            }
        };

        // 1. require_listening rejects DID without #tangled_indexer -> 400.
        assert_eq!(
            h.post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": deaf_did.as_str(),
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": ["com.atproto.sync.getRepo"],
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &priv_did_str,
                "ig-deaf-create",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        let v_before_create = list_version("ig-ls-before-create").await;

        // 2. Collaborator creates allow for `extra_did` WITHOUT `listSpaces` ->
        //    advances lease_version; listSpaces hides repo until `listSpaces`
        //    is added via putRecord (which re-checks require_listening!).
        let extra_resp = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": extra_did.as_str(),
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": ["com.atproto.sync.getRepo"],
                        "ttl": 86_400,
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &priv_did_str,
                "ig-extra-create",
            )
            .await;
        assert_eq!(extra_resp.status, StatusCode::OK);
        let extra_cid = json_body(&extra_resp)["cid"].as_str().unwrap().to_owned();
        assert!(list_version("ig-ls-after-create").await > v_before_create);

        let rl1 = h
            .post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": priv_did_str }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "ig-rl-1",
            )
            .await;
        assert_eq!(json_body(&rl1)["leases"].as_array().unwrap().len(), 2);

        let extra_ls = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &extra_signer,
                &extra_acc,
                &knot_id,
                "ig-extra-ls",
            )
            .await;
        assert!(
            json_body(&extra_ls)["spaces"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Remove #tangled_indexer -> putRecord rejects with 400.
        h.register_indexer(extra_did.as_str(), &extra_signer, false);
        h.clock.advance_secs(301);
        assert_eq!(
            h.post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": extra_did.as_str(),
                    "swapRecord": extra_cid,
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": ["com.atproto.sync.getRepo", "org.tangled.space.listSpaces"],
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "ig-extra-put-deaf",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        let v_before_allow = list_version("ig-ls-before-allow").await;
        h.register_indexer(extra_did.as_str(), &extra_signer, true);
        assert_eq!(
            h.post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": extra_did.as_str(),
                    "swapRecord": extra_cid,
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": ["com.atproto.sync.getRepo", "org.tangled.space.listSpaces"],
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "ig-extra-put-ok",
            )
            .await
            .status,
            StatusCode::OK
        );
        let extra_ls2 = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &extra_signer,
                &extra_acc,
                &knot_id,
                "ig-extra-ls-2",
            )
            .await;
        assert_eq!(json_body(&extra_ls2)["spaces"][0]["uri"], priv_did_str);
        let v_after_allow = list_version("ig-ls-after-allow").await;
        assert!(v_after_allow > v_before_allow);

        // 3. Blocking `mirror_did` revokes reads, hides from listSpaces,
        //    advances lease_version, and rejects refreshLease.
        let blocks_rec = h
            .meta
            .record(
                &priv_did,
                &crate::social::indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            h.post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.blocks",
                    "rkey": "self",
                    "swapRecord": blocks_rec.cid.to_string(),
                    "record": {
                        "$type": "org.tangled.space.indexer.blocks",
                        "indexers": [mirror_did.as_str()],
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "ig-block-mirror",
            )
            .await
            .status,
            StatusCode::OK
        );

        let mirror_read = h
            .get_xrpc_authed(
                "com.atproto.sync.getRepo",
                Some(&format!("did={priv_did_str}")),
                &mirror_signer,
                &mirror_acc,
                &priv_did_str,
                "ig-mirror-blocked-read",
            )
            .await;
        assert_eq!(mirror_read.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&mirror_read)["error"], "RepoNotFound");

        let mirror_ls = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "ig-mirror-blocked-ls",
            )
            .await;
        let mirror_ls_json = json_body(&mirror_ls);
        assert!(mirror_ls_json["spaces"].as_array().unwrap().is_empty());
        assert!(mirror_ls_json["version"].as_u64().unwrap() > v_after_allow);

        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": priv_did_str, "indexer": mirror_did.as_str() }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "ig-rl-blocked",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        // 4. Legacy pre-seeding private repo fallback: removing seeded allow &
        //    blocks still permits `config.trusted_indexers`.
        let legacy_did_str = h.create_repo("legacy-priv", true, "ig-cr-legacy").await;
        let legacy_did = RepoDid::new(&legacy_did_str).unwrap();
        let blocks_col = crate::social::indexer_blocks_collection();
        let allow_col = crate::social::indexer_allow_collection();
        h.meta.with_repo_session(&legacy_did, |s| {
            s.exec(
                "DELETE FROM at_records WHERE collection = ? AND rkey = ?",
                &[
                    SqlParam::Text(blocks_col.as_str()),
                    SqlParam::Text(RecordRkey::self_key().as_str()),
                ],
            )
            .unwrap();
            s.exec(
                "DELETE FROM at_records WHERE collection = ? AND rkey = ?",
                &[
                    SqlParam::Text(allow_col.as_str()),
                    SqlParam::Text(mirror_did.as_str()),
                ],
            )
            .unwrap();
        });
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": legacy_did_str }),
                &h.alice_signer,
                &h.alice,
                &legacy_did_str,
                "ig-rl-legacy",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.get_xrpc_authed(
                "com.atproto.sync.getRepo",
                Some(&format!("did={legacy_did_str}")),
                &mirror_signer,
                &mirror_acc,
                &legacy_did_str,
                "ig-legacy-read",
            )
            .await
            .status,
            StatusCode::OK
        );
    });
}

#[test]
fn lease_version_monotonicity_across_repos_skewed_isolates_throttle_and_deletes() {
    block_on(async {
        let mirror_did = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[73u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });
        h.register_indexer(mirror_did.as_str(), &mirror_signer, true);

        let lease_notices = Arc::new(Mutex::new(Vec::<Value>::new()));
        let delete_notices = Arc::new(Mutex::new(Vec::<(Value, bool)>::new()));
        let ln_clone = Arc::clone(&lease_notices);
        let dn_clone = Arc::clone(&delete_notices);
        let registry_clone = Arc::clone(&h.registry);
        let meta_clone = Arc::clone(&h.meta);
        h.http.set_handler(move |req| {
            if req.url.path() == "/xrpc/org.tangled.space.confirmNotify" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                return Some(Ok(prusik_testutil::ok_json_response(
                    &json!({ "challenge": body["challenge"] }),
                )));
            }
            if req.url.path() == "/xrpc/org.tangled.knot.notifyLeaseChanged" {
                ln_clone
                    .lock()
                    .unwrap()
                    .push(serde_json::from_slice(req.body.as_ref().unwrap()).unwrap());
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            if req.url.path() == "/xrpc/org.tangled.space.notifySpaceDeleted" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                let deleted_did = RepoDid::new(body["space"].as_str().unwrap()).unwrap();
                let already_deleted = registry_clone
                    .get_repo(&deleted_did)
                    .now_or_never()
                    .unwrap()
                    .unwrap()
                    .is_none()
                    && !meta_clone.has_repo(&deleted_did);
                dn_clone.lock().unwrap().push((body, already_deleted));
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            None
        });

        let knot_id = h.service.knot_id.as_str().to_owned();

        // 1. Empty knot & absent targeted query both return version >=
        //    now_micros.
        let ls_empty = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mv-empty",
            )
            .await;
        assert!(json_body(&ls_empty)["version"].as_u64().unwrap() >= h.clock.now_unix_micros());

        let ls_absent = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                Some("spaces=did:plc:absentrepo000000000000001"),
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mv-absent",
            )
            .await;
        assert!(json_body(&ls_absent)["version"].as_u64().unwrap() >= h.clock.now_unix_micros());

        // 2. Register notify endpoint, create two private repos.
        let notify_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 24]);
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.registerNotify",
                &json!({
                    "endpoint": "https://mirror.tangled.network",
                    "token": notify_token,
                }),
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mv-rn",
            )
            .await
            .status,
            StatusCode::OK
        );

        let repo_a = h.create_repo("space-a", true, "mv-cr-a").await;
        let repo_b = h.create_repo("space-b", true, "mv-cr-b").await;
        let repo_b_did = RepoDid::new(&repo_b).unwrap();

        // Refresh repoA, check full scan version, then refresh repoB in same
        // clock tick -> targeted `?spaces=<repoB>` advances past v_full.
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": repo_a }),
                &h.alice_signer,
                &h.alice,
                &repo_a,
                "mv-rl-a",
            )
            .await
            .status,
            StatusCode::OK
        );
        let v_full = json_body(
            &h.get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mv-ls-full",
            )
            .await,
        )["version"]
            .as_u64()
            .unwrap();

        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": repo_b }),
                &h.alice_signer,
                &h.alice,
                &repo_b,
                "mv-rl-b-1",
            )
            .await
            .status,
            StatusCode::OK
        );
        let v_b1 = json_body(
            &h.get_xrpc_authed(
                "org.tangled.space.listSpaces",
                Some(&format!("spaces={repo_b}")),
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mv-ls-b1",
            )
            .await,
        )["version"]
            .as_u64()
            .unwrap();
        assert!(v_b1 > v_full);

        // 3. Steady-state reads do not churn version, even on a peer isolate
        //    with a skewed clock, AND duplicate refreshLease within 1 hour is
        //    throttled without churning version or re-firing
        //    notifyLeaseChanged.
        let notices_before_dup = lease_notices.lock().unwrap().len();
        h.clock.advance_secs(60);
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": repo_b }),
                &h.alice_signer,
                &h.alice,
                &repo_b,
                "mv-rl-b-dup",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(lease_notices.lock().unwrap().len(), notices_before_dup);

        let skewed_clock = Arc::new(ManualClock::new(
            h.clock.now_unix_micros().saturating_sub(5_000_000),
        ));
        let peer_service = crate::KnotService::new(
            h.service.config.clone(),
            crate::KnotPorts {
                objects: Arc::clone(&h.objects) as Arc<dyn prusik_ports::ObjectStore>,
                meta: Arc::clone(&h.meta) as Arc<dyn RepoMetaStore>,
                registry: Arc::clone(&h.registry) as Arc<dyn RegistryStore>,
                firehose: Arc::clone(&h.firehose) as Arc<dyn prusik_ports::FirehoseHub>,
                http: Arc::clone(&h.http) as Arc<dyn prusik_ports::HttpClient>,
                clock: skewed_clock,
                entropy: Arc::new(SeededEntropy::new(8)),
                signer: Arc::clone(&h.knot_signer) as Arc<dyn prusik_ports::Signer>,
            },
        )
        .unwrap();
        let peer_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            &knot_id,
            "org.tangled.space.listSpaces",
            "mv-ls-peer",
        );
        let ls_peer = peer_service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={repo_b}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {peer_tok}")),
            )
            .await;
        assert_eq!(json_body(&ls_peer)["version"].as_u64().unwrap(), v_b1);

        // After 1 hour elapses, refreshLease renews expires_at & lease_version.
        let exp_before = h.meta.list_leases(&repo_b_did).await.unwrap()[0].expires_at;
        h.clock.advance_secs(3_600);
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": repo_b }),
                &h.alice_signer,
                &h.alice,
                &repo_b,
                "mv-rl-b-2",
            )
            .await
            .status,
            StatusCode::OK
        );
        let lease_after_hour = &h.meta.list_leases(&repo_b_did).await.unwrap()[0];
        assert!(lease_after_hour.lease_version > v_b1);
        assert!(lease_after_hour.expires_at > exp_before);

        // 4. deleteRepo removes repo BEFORE delivering notifySpaceDeleted and
        //    bumps lease_version monotonically.
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": repo_b }),
                &h.alice_signer,
                &h.alice,
                &repo_b,
                "mv-del-b",
            )
            .await
            .status,
            StatusCode::OK
        );
        let delete_notice_version = {
            let notices = delete_notices.lock().unwrap();
            assert_eq!(notices.len(), 1);
            assert!(notices[0].1, "repo must be deleted before webhook fires");
            let v = notices[0].0["version"].as_u64().unwrap();
            assert!(v > lease_after_hour.lease_version);
            v
        };
        let ls_del = h
            .get_xrpc_authed(
                "org.tangled.space.listSpaces",
                Some(&format!("spaces={repo_b}")),
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mv-ls-after-del-b",
            )
            .await;
        let del_val = json_body(&ls_del);
        assert!(del_val["spaces"].as_array().unwrap().is_empty());
        let v_after_del_b = del_val["version"].as_u64().unwrap();
        assert!(v_after_del_b >= delete_notice_version);

        // 5. Private deleteRepo when ALL leases have expired MUST STILL advance
        //    knot-wide `lease_version` while emitting 0 `notifySpaceDeleted`
        //    webhooks!
        h.clock.advance_secs(259_201);
        delete_notices.lock().unwrap().clear();
        let v_before_expired_del = json_body(
            &h.get_xrpc_authed(
                "org.tangled.space.listSpaces",
                None,
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mv-ls-before-exp-del",
            )
            .await,
        )["version"]
            .as_u64()
            .unwrap();

        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": repo_a }),
                &h.alice_signer,
                &h.alice,
                &repo_a,
                "mv-del-a-expired",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert!(
            delete_notices.lock().unwrap().is_empty(),
            "expired-lease delete must not dispatch notifySpaceDeleted webhooks"
        );
        let v_after_expired_del = json_body(
            &h.get_xrpc_authed(
                "org.tangled.space.listSpaces",
                Some(&format!("spaces={repo_a}")),
                &mirror_signer,
                &mirror_acc,
                &knot_id,
                "mv-ls-after-exp-del",
            )
            .await,
        )["version"]
            .as_u64()
            .unwrap();
        assert!(
            v_after_expired_del > v_before_expired_del,
            "private deleteRepo with expired leases must still advance lease_version ({v_after_expired_del} <= {v_before_expired_del})"
        );
    });
}

#[test]
fn go_public_erases_indexer_records_notifies_indexers_and_onboards_without_rev_collision() {
    use std::collections::{BTreeMap, BTreeSet};

    use prusik_atproto::repo::{decode_car, decode_frame, read_tree};
    use prusik_ports::ListRecordsQuery;
    use prusik_types::Visibility;
    use serde::Deserialize;

    use crate::social::{indexer_allow_collection, indexer_blocks_collection};

    #[derive(Deserialize)]
    struct CommitDataRoot {
        data: cid::Cid,
    }

    #[derive(Deserialize)]
    struct SyncFrameBlocks {
        blocks: Bytes,
    }

    block_on(async {
        let mirror_did = ServiceDid::new("did:web:mirror.example.com").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[84u8; 32]).unwrap();

        let extra_did = ServiceDid::new("did:web:extra-pub.example.com").unwrap();
        let extra_acc = AccountDid::from(&extra_did);
        let extra_signer = K256Signer::from_slice(&[85u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });
        h.register_indexer(mirror_did.as_str(), &mirror_signer, true);
        h.register_indexer(extra_did.as_str(), &extra_signer, true);

        let lease_notices = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let ln_clone = Arc::clone(&lease_notices);
        h.http.set_handler(move |req| {
            if req.url.path() == "/xrpc/org.tangled.space.confirmNotify" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                return Some(Ok(prusik_testutil::ok_json_response(
                    &json!({ "challenge": body["challenge"] }),
                )));
            }
            if req.url.path() == "/xrpc/org.tangled.knot.notifyLeaseChanged" {
                ln_clone.lock().unwrap().push((
                    req.url.host_str().unwrap_or("").to_owned(),
                    serde_json::from_slice(req.body.as_ref().unwrap()).unwrap(),
                ));
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            if req.url.path() == "/xrpc/org.tangled.space.notifyWrite" {
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            None
        });

        let knot_id = h.service.knot_id.as_str().to_owned();
        let priv_did_str = h.create_repo("going-public", true, "gp-cr").await;
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        // Add an explicit allow record for extra_did so both mirror_did and
        // extra_did are listed indexers, then register notify endpoints for
        // both.
        assert_eq!(
            h.post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": extra_did.as_str(),
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": ["com.atproto.sync.getRepo", "org.tangled.space.listSpaces"],
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "gp-allow-extra",
            )
            .await
            .status,
            StatusCode::OK
        );

        let notify_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([21u8; 24]);
        for (idx, (host, signer, acc)) in [
            ("mirror.example.com", &mirror_signer, &mirror_acc),
            ("extra-pub.example.com", &extra_signer, &extra_acc),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                h.post_xrpc_authed(
                    "org.tangled.space.registerNotify",
                    &json!({
                        "endpoint": format!("https://{host}"),
                        "token": notify_token,
                    }),
                    signer,
                    acc,
                    &knot_id,
                    &format!("gp-rn-{idx}"),
                )
                .await
                .status,
                StatusCode::OK
            );
        }

        // Grant an active lease ONLY to mirror_did (extra_did stays unleased
        // with an indexer.allow record).
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": priv_did_str, "indexer": mirror_did.as_str() }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "gp-rl-mirror",
            )
            .await
            .status,
            StatusCode::OK
        );
        let prev_lease_ver = h.meta.list_leases(&priv_did).await.unwrap()[0].lease_version;

        // Create multiple private commits WITHOUT advancing the clock so the
        // repository's head rev is ahead of wall-clock `now`.
        for i in 0..3 {
            assert_eq!(
                h.post_xrpc_authed(
                    "com.atproto.repo.createRecord",
                    &json!({
                        "repo": priv_did_str,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": format!("Private ticket {i}"),
                        }
                    }),
                    &h.alice_signer,
                    &h.alice,
                    &priv_did_str,
                    &format!("gp-ticket-{i}"),
                )
                .await
                .status,
                StatusCode::OK
            );
        }
        assert_eq!(h.firehose.count(), 0);
        lease_notices.lock().unwrap().clear();

        // Publish the private repository (`go_public`).
        let manifest_rec = h
            .meta
            .record(
                &priv_did,
                &RecordCollection::new("org.tangled.repo.manifest").unwrap(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        let pub_resp = h
            .post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.repo.manifest",
                    "rkey": "self",
                    "swapRecord": manifest_rec.cid.to_string(),
                    "record": {
                        "$type": "org.tangled.repo.manifest",
                        "declaration": {
                            "$type": "org.tangled.repo.manifest#declaration",
                            "owner": h.alice.as_str(),
                            "name": "going-public",
                        },
                        "contributionPolicy": "anyone",
                        "visibility": "public",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "gp-go-public",
            )
            .await;
        assert_eq!(pub_resp.status, StatusCode::OK, "body: {:?}", pub_resp.body);
        assert_eq!(
            h.registry
                .get_repo(&priv_did)
                .await
                .unwrap()
                .unwrap()
                .visibility,
            Visibility::Public
        );

        // 1. All org.tangled.space.indexer.{allow,blocks} records are erased.
        let remaining_allows = h
            .meta
            .list_records(
                &priv_did,
                ListRecordsQuery {
                    collection: indexer_allow_collection(),
                    limit: 100,
                    cursor: None,
                    reverse: true,
                },
            )
            .await
            .unwrap();
        assert!(remaining_allows.is_empty());
        assert!(
            h.meta
                .record(
                    &priv_did,
                    &indexer_blocks_collection(),
                    &RecordRkey::self_key(),
                )
                .await
                .unwrap()
                .is_none()
        );

        // 2. Public MST exported via sync.getRepo contains zero indexer
        //    records.
        let car_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={priv_did_str}")),
            )
            .await;
        assert_eq!(car_resp.status, StatusCode::OK);
        let decoded_car = decode_car(body_bytes(&car_resp)).unwrap();
        let blocks_map: BTreeMap<cid::Cid, Vec<u8>> = decoded_car.blocks.into_iter().collect();
        let commit_bytes = blocks_map.get(&decoded_car.roots[0]).unwrap();
        let commit_root: CommitDataRoot = serde_ipld_dagcbor::from_slice(commit_bytes).unwrap();
        let tree_entries = read_tree(commit_root.data, &blocks_map).unwrap();
        assert!(
            !tree_entries
                .keys()
                .any(|k| k.starts_with("org.tangled.space.indexer.")),
            "public MST leaked private indexer records: {:?}",
            tree_entries.keys().collect::<Vec<_>>()
        );
        assert!(tree_entries.contains_key("org.tangled.repo.manifest/self"));

        // 3. Clean onboarding firehose frames without (repo, rev) collision,
        //    and #sync CAR also omits all indexer governance records.
        assert_eq!(
            h.firehose.event_types(),
            vec!["#identity", "#account", "#commit", "#sync"]
        );
        let frames = h.firehose.frames.lock().unwrap().clone();
        assert_eq!(frames.len(), 4);
        let unique_revs: BTreeSet<Tid> = frames.iter().map(|f| f.rev).collect();
        assert_eq!(
            unique_revs.len(),
            4,
            "all 4 onboarding frames must have distinct revs"
        );
        let sync_frame_bytes = &frames[3].bytes;
        assert_eq!(
            decode_frame(sync_frame_bytes)
                .unwrap()
                .event_type
                .as_deref(),
            Some("#sync")
        );
        let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(sync_frame_bytes);
        let _hdr = serde::de::IgnoredAny::deserialize(&mut de).unwrap();
        let sync_body = SyncFrameBlocks::deserialize(&mut de).unwrap();
        let sync_car = decode_car(&sync_body.blocks).unwrap();
        let sync_map: BTreeMap<cid::Cid, Vec<u8>> = sync_car.blocks.into_iter().collect();
        let sync_commit: CommitDataRoot =
            serde_ipld_dagcbor::from_slice(sync_map.get(&sync_car.roots[0]).unwrap()).unwrap();
        let sync_entries = read_tree(sync_commit.data, &sync_map).unwrap();
        assert!(
            !sync_entries
                .keys()
                .any(|k| k.starts_with("org.tangled.space.indexer.")),
            "#sync CAR leaked private indexer records: {:?}",
            sync_entries.keys().collect::<Vec<_>>()
        );

        // 4. Both actively leased mirror_did and erased indexer.allow extra_did
        //    received notifyLeaseChanged with version > prev_lease_ver.
        let notices = lease_notices.lock().unwrap();
        let notified_hosts: BTreeSet<&str> = notices.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(
            notified_hosts,
            BTreeSet::from(["mirror.example.com", "extra-pub.example.com"])
        );
        for (_, body) in notices.iter() {
            assert_eq!(body["spaces"], json!([priv_did_str]));
            assert!(body["version"].as_u64().unwrap() > prev_lease_ver);
        }
    });
}

#[test]
fn private_indexer_allow_and_blocks_mutations_push_notify_lease_changed() {
    use std::collections::BTreeSet;

    block_on(async {
        let mirror_did = ServiceDid::new("did:web:mirror-pol.example.com").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[86u8; 32]).unwrap();

        let extra_did = ServiceDid::new("did:web:extra-pol.example.com").unwrap();
        let extra_acc = AccountDid::from(&extra_did);
        let extra_signer = K256Signer::from_slice(&[87u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });
        h.register_indexer(mirror_did.as_str(), &mirror_signer, true);
        h.register_indexer(extra_did.as_str(), &extra_signer, true);

        let lease_notices = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let ln_clone = Arc::clone(&lease_notices);
        h.http.set_handler(move |req| {
            if req.url.path() == "/xrpc/org.tangled.space.confirmNotify" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                return Some(Ok(prusik_testutil::ok_json_response(
                    &json!({ "challenge": body["challenge"] }),
                )));
            }
            if req.url.path() == "/xrpc/org.tangled.knot.notifyLeaseChanged" {
                ln_clone.lock().unwrap().push((
                    req.url.host_str().unwrap_or("").to_owned(),
                    serde_json::from_slice(req.body.as_ref().unwrap()).unwrap(),
                ));
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            if req.url.path() == "/xrpc/org.tangled.space.notifyWrite" {
                return Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));
            }
            None
        });

        let knot_id = h.service.knot_id.as_str().to_owned();
        let priv_did_str = h.create_repo("policy-notify", true, "pn-cr").await;
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        // Allow extra_did on a separate helper private repo so it is a listed
        // indexer and can register its notify endpoint before mutating
        // priv_did.
        let helper_priv = h.create_repo("policy-helper", true, "pn-cr-helper").await;
        assert_eq!(
            h.post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": helper_priv,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": extra_did.as_str(),
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": ["com.atproto.sync.getRepo"],
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &helper_priv,
                "pn-helper-allow",
            )
            .await
            .status,
            StatusCode::OK
        );

        let notify_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([29u8; 24]);
        for (idx, (host, signer, acc)) in [
            ("mirror-pol.example.com", &mirror_signer, &mirror_acc),
            ("extra-pol.example.com", &extra_signer, &extra_acc),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                h.post_xrpc_authed(
                    "org.tangled.space.registerNotify",
                    &json!({
                        "endpoint": format!("https://{host}"),
                        "token": notify_token,
                    }),
                    signer,
                    acc,
                    &knot_id,
                    &format!("pn-rn-{idx}"),
                )
                .await
                .status,
                StatusCode::OK
            );
        }

        // Grant lease to mirror_did on priv_did.
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.space.refreshLease",
                &json!({ "repo": priv_did_str, "indexer": mirror_did.as_str() }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "pn-rl",
            )
            .await
            .status,
            StatusCode::OK
        );
        let mut last_ver = h.meta.list_leases(&priv_did).await.unwrap()[0].lease_version;

        // 1. Creating indexer.allow/<extra_did> pushes notifyLeaseChanged to
        //    both extra_did (rkey) and mirror_did (active lease).
        lease_notices.lock().unwrap().clear();
        let allow_create = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": extra_did.as_str(),
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": ["com.atproto.sync.getRepo", "org.tangled.space.listSpaces"],
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "pn-allow-cr",
            )
            .await;
        assert_eq!(allow_create.status, StatusCode::OK);
        let allow_cid = json_body(&allow_create)["cid"].as_str().unwrap().to_owned();
        {
            let notices = lease_notices.lock().unwrap();
            let hosts: BTreeSet<&str> = notices.iter().map(|(h, _)| h.as_str()).collect();
            assert_eq!(
                hosts,
                BTreeSet::from(["mirror-pol.example.com", "extra-pol.example.com"])
            );
            let v = notices[0].1["version"].as_u64().unwrap();
            assert!(v > last_ver);
            last_ver = v;
        }

        // 2. Updating indexer.allow/<extra_did> via putRecord pushes
        //    notifyLeaseChanged to extra_did and mirror_did.
        lease_notices.lock().unwrap().clear();
        assert_eq!(
            h.post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.allow",
                    "rkey": extra_did.as_str(),
                    "swapRecord": allow_cid,
                    "record": {
                        "$type": "org.tangled.space.indexer.allow",
                        "lxm": [
                            "com.atproto.sync.getRepo",
                            "org.tangled.space.listSpaces",
                            "org.tangled.space.listRepoOps"
                        ],
                        "ttl": 172_800,
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "pn-allow-put",
            )
            .await
            .status,
            StatusCode::OK
        );
        {
            let notices = lease_notices.lock().unwrap();
            let hosts: BTreeSet<&str> = notices.iter().map(|(h, _)| h.as_str()).collect();
            assert_eq!(
                hosts,
                BTreeSet::from(["mirror-pol.example.com", "extra-pol.example.com"])
            );
            let v = notices[0].1["version"].as_u64().unwrap();
            assert!(v > last_ver);
            last_ver = v;
        }

        // 3. Updating indexer.blocks/self to block extra_did pushes
        //    notifyLeaseChanged to mirror_did and newly blocked extra_did.
        let blocks_rec = h
            .meta
            .record(
                &priv_did,
                &crate::social::indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        lease_notices.lock().unwrap().clear();
        let block_put = h
            .post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.blocks",
                    "rkey": "self",
                    "swapRecord": blocks_rec.cid.to_string(),
                    "record": {
                        "$type": "org.tangled.space.indexer.blocks",
                        "indexers": [extra_did.as_str()],
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "pn-block-add",
            )
            .await;
        assert_eq!(block_put.status, StatusCode::OK);
        let blocks_cid2 = json_body(&block_put)["cid"].as_str().unwrap().to_owned();
        {
            let notices = lease_notices.lock().unwrap();
            let hosts: BTreeSet<&str> = notices.iter().map(|(h, _)| h.as_str()).collect();
            assert_eq!(
                hosts,
                BTreeSet::from(["mirror-pol.example.com", "extra-pol.example.com"])
            );
            let v = notices[0].1["version"].as_u64().unwrap();
            assert!(v > last_ver);
            last_ver = v;
        }

        // 4. Removing extra_did from indexer.blocks/self pushes
        //    notifyLeaseChanged to previously blocked extra_did and mirror_did.
        lease_notices.lock().unwrap().clear();
        assert_eq!(
            h.post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": priv_did_str,
                    "collection": "org.tangled.space.indexer.blocks",
                    "rkey": "self",
                    "swapRecord": blocks_cid2,
                    "record": {
                        "$type": "org.tangled.space.indexer.blocks",
                        "indexers": [],
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "pn-block-clear",
            )
            .await
            .status,
            StatusCode::OK
        );
        {
            let notices = lease_notices.lock().unwrap();
            let hosts: BTreeSet<&str> = notices.iter().map(|(h, _)| h.as_str()).collect();
            assert_eq!(
                hosts,
                BTreeSet::from(["mirror-pol.example.com", "extra-pol.example.com"])
            );
            let v = notices[0].1["version"].as_u64().unwrap();
            assert!(v > last_ver);
        }
    });
}

#[test]
fn list_repo_ops_pages_by_limit_and_propagates_retention_check_errors() {
    block_on(async {
        let (h, fault_meta) = Harness::with_fault_meta(|_| {});
        let priv_did = h.create_repo("paged-ops", true, "po-cr").await;

        for i in 0..5 {
            let resp = h
                .post_xrpc_authed(
                    "com.atproto.repo.createRecord",
                    &json!({
                        "repo": priv_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": format!("ticket-{i}"),
                        }
                    }),
                    &h.alice_signer,
                    &h.alice,
                    &priv_did,
                    &format!("po-t-{i}"),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK);
        }

        // Request limit=2 and walk all pages; `list_private_ops` must never
        // request the full 5,001-frame retention window.
        let _ = fault_meta.take_list_private_ops_limits();
        let mut cursor: Option<String> = None;
        let mut seen_tickets = 0usize;
        for page_idx in 0..10 {
            let query = match &cursor {
                Some(c) => format!("space={priv_did}&limit=2&cursor={c}"),
                None => format!("space={priv_did}&limit=2"),
            };
            let resp = h
                .get_xrpc_authed(
                    "org.tangled.space.listRepoOps",
                    Some(&query),
                    &h.alice_signer,
                    &h.alice,
                    &priv_did,
                    &format!("po-page-{page_idx}"),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
            let body = json_body(&resp);
            let ops = body["ops"].as_array().unwrap();
            seen_tickets += ops
                .iter()
                .filter(|op| op["collection"] == "org.tangled.track.ticket")
                .count();
            cursor = body["cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen_tickets, 5);
        let fetched_limits = fault_meta.take_list_private_ops_limits();
        assert!(!fetched_limits.is_empty());
        assert!(
            fetched_limits.iter().all(|&lim| lim <= 2),
            "expected paged list_private_ops limits <= 2, got {fetched_limits:?}"
        );

        // Storage errors on the retention earliest-frame check must propagate
        // (5xx) rather than being swallowed.
        fault_meta.set_fail_list_private_ops(true);
        let since = Tid::from_parts(1, 0).unwrap();
        let err_resp = h
            .get_xrpc_authed(
                "org.tangled.space.listRepoOps",
                Some(&format!("space={priv_did}&since={since}&limit=2")),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "po-err",
            )
            .await;
        assert!(
            err_resp.status.is_server_error(),
            "expected 5xx error propagation, got {}",
            err_resp.status
        );
    });
}

#[test]
fn private_repo_collaborator_read_short_circuits_before_lease_lookup() {
    block_on(async {
        let (h, fault_meta) = Harness::with_fault_meta(|_| {});
        let priv_did = h.create_repo("collab-fast-read", true, "cfr-cr").await;
        h.add_collaborator(&priv_did, &h.bob, "cfr-collab").await;

        fault_meta.reset_list_leases_calls();
        let resp = h
            .get_xrpc_authed(
                "org.tangled.git.listRefs",
                Some(&format!("repo={priv_did}")),
                &h.bob_signer,
                &h.bob,
                &priv_did,
                "cfr-read",
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
        assert_eq!(
            fault_meta.list_leases_calls(),
            0,
            "collaborator read must short-circuit before scanning leases"
        );
    });
}
