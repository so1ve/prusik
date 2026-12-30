use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use p256::ecdsa::signature::Signer as _;
use prusik_atproto::{K256Signer, KeyCodec, encode_multikey};
use prusik_atrepo::decode as decode_cbor;
use prusik_git::{write_flush, write_str};
use prusik_ports::{
    Clock, HttpResponse, RecordCommitTx, RecordWrite, RecordWriteKind, RegistryStore,
    RepoMetaStore, SwapCondition,
};
use prusik_types::{
    AccountDid, ContributionPolicy, ObjectFormat, Oid, RecordCollection, RecordRkey, RepoDid,
    ServiceDid, Tid, Visibility,
};
use serde_json::{Value, json};

use super::harness::*;
use crate::CoreRequest;

#[test]
fn m3_spaces_leases_list_repo_ops_and_notify_handshake() {
    block_on(async {
        let indexer_did = ServiceDid::new("did:web:indexer.example.com").unwrap();
        let indexer_acc = AccountDid::from(&indexer_did);
        let indexer_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![indexer_did.clone()];
        });
        h.http
            .register_actor(indexer_acc.as_str(), "indexer.example.com", &indexer_signer);

        let notify_writes = Arc::new(Mutex::new(Vec::<Value>::new()));
        let lease_notices = Arc::new(Mutex::new(Vec::<Value>::new()));
        let bad_challenge = Arc::new(AtomicBool::new(false));

        let nw_clone = Arc::clone(&notify_writes);
        let ln_clone = Arc::clone(&lease_notices);
        let bc_clone = Arc::clone(&bad_challenge);
        h.http.set_custom(move |req| {
            if req.url.path() == "/xrpc/org.tangled.space.confirmNotify" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                let challenge = if bc_clone.load(Ordering::SeqCst) {
                    "wrong-challenge".to_owned()
                } else {
                    body["challenge"].as_str().unwrap().to_owned()
                };
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({ "challenge": challenge })).unwrap(),
                    ),
                }));
            }
            if req.url.path() == "/xrpc/org.tangled.space.notifyWrite" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                nw_clone.lock().unwrap().push(body);
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                }));
            }
            if req.url.path() == "/xrpc/org.tangled.knot.notifyLeaseChanged" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                ln_clone.lock().unwrap().push(body);
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                }));
            }
            None
        });

        let priv_did = h.create_repo("secret-space", true, "m3-sp-1").await;
        let pub_did = h.create_repo("open-repo", false, "m3-sp-2").await;
        let pub_firehose_before = h.firehose.count();

        // 1. Member listSpaces returns private repo without
        //    version/leaseSeconds
        let owner_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ls-1",
        );
        let resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {owner_tok}")),
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let v: Value = serde_json::from_slice(body_bytes(&resp)).unwrap();
        assert!(v.get("version").is_none());
        assert_eq!(v["spaces"].as_array().unwrap().len(), 1);
        assert_eq!(v["spaces"][0]["uri"], priv_did);
        assert!(v["spaces"][0].get("leaseSeconds").is_none());

        // Mixing spaces + limit -> 400 InvalidRequest
        let mix = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={priv_did}&limit=10"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {owner_tok}")),
            )
            .await;
        assert_eq!(mix.status, StatusCode::BAD_REQUEST);

        // 2. registerNotify: unlisted Bob -> 403 Forbidden
        let notify_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 24]);
        let bob_reg_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "rn-bob",
        );
        let bob_reg = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.registerNotify",
                    serde_json::to_vec(&json!({
                        "endpoint": "https://indexer.example.com",
                        "token": notify_token,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_reg_tok}")),
            )
            .await;
        assert_eq!(bob_reg.status, StatusCode::FORBIDDEN);

        // Failed confirmNotify challenge -> 400 InvalidRequest
        bad_challenge.store(true, Ordering::SeqCst);
        let idx_reg_bad = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "rn-bad",
        );
        let bad_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.registerNotify",
                    serde_json::to_vec(&json!({
                        "endpoint": "https://indexer.example.com",
                        "token": notify_token,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {idx_reg_bad}")),
            )
            .await;
        assert_eq!(bad_resp.status, StatusCode::BAD_REQUEST);

        // Valid registerNotify confirm handshake -> created: true, repeat ->
        // created: false
        bad_challenge.store(false, Ordering::SeqCst);
        let idx_reg_1 = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "rn-ok-1",
        );
        let ok1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.registerNotify",
                    serde_json::to_vec(&json!({
                        "endpoint": "https://indexer.example.com",
                        "token": notify_token,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {idx_reg_1}")),
            )
            .await;
        assert_eq!(ok1.status, StatusCode::OK, "body: {:?}", ok1.body);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&ok1)).unwrap()["created"],
            true
        );

        let idx_reg_2 = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "rn-ok-2",
        );
        let ok2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.registerNotify",
                    serde_json::to_vec(&json!({
                        "endpoint": "https://indexer.example.com",
                        "token": notify_token,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {idx_reg_2}")),
            )
            .await;
        assert_eq!(ok2.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&ok2)).unwrap()["created"],
            false
        );

        // 3. refreshLease on public repo -> 400 InvalidRequest
        let ref_pub_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did,
            "org.tangled.space.refreshLease",
            "rl-pub",
        );
        let rl_pub = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({ "repo": pub_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ref_pub_tok}")),
            )
            .await;
        assert_eq!(rl_pub.status, StatusCode::BAD_REQUEST);

        // refreshLease on private repo -> 200 OK with 3d lease & fires
        // notifyLeaseChanged
        let ref_priv_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.space.refreshLease",
            "rl-priv",
        );
        let rl_priv = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({
                        "repo": priv_did,
                        "indexer": indexer_did.as_str(),
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ref_priv_tok}")),
            )
            .await;
        assert_eq!(rl_priv.status, StatusCode::OK, "body: {:?}", rl_priv.body);
        let rl_val: Value = serde_json::from_slice(body_bytes(&rl_priv)).unwrap();
        assert_eq!(rl_val["leases"][0]["indexer"], indexer_did.as_str());
        assert_eq!(rl_val["leases"][0]["leaseSeconds"], 259_200);
        assert_eq!(lease_notices.lock().unwrap().len(), 1);

        // Indexer listSpaces now returns leased space with version &
        // leaseSeconds
        let idx_ls_tok = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ls-idx",
        );
        let idx_ls = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {idx_ls_tok}")),
            )
            .await;
        assert_eq!(idx_ls.status, StatusCode::OK);
        let idx_val: Value = serde_json::from_slice(body_bytes(&idx_ls)).unwrap();
        assert!(
            idx_val["version"].as_u64().unwrap() >= h.clock.now_unix_micros(),
            "lease_version must be anchored to knot-wide wall-clock microseconds"
        );
        assert_eq!(idx_val["spaces"][0]["uri"], priv_did);
        assert_eq!(idx_val["spaces"][0]["leaseSeconds"], 259_200);

        // 4. Write a ticket on private repo -> triggers outbound notifyWrite,
        //    NEVER touches public firehose!
        let ticket_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "com.atproto.repo.createRecord",
            "priv-ticket-1",
        );
        let ticket_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Private issue"
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ticket_tok}")),
            )
            .await;
        assert_eq!(ticket_resp.status, StatusCode::OK);
        assert_eq!(
            h.firehose.count(),
            pub_firehose_before,
            "private repo writes must NEVER touch public FirehoseHub"
        );
        assert_eq!(notify_writes.lock().unwrap().len(), 1);
        assert_eq!(notify_writes.lock().unwrap()[0]["space"], priv_did);

        // 5. listRepoOps: leased indexer succeeds; unauthorized stranger gets
        //    400 SpaceNotFound (no DID in message)
        let idx_ops_tok = h.jwt(
            &indexer_signer,
            &indexer_acc,
            &priv_did,
            "org.tangled.space.listRepoOps",
            "ops-idx",
        );
        let idx_ops = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {idx_ops_tok}")),
            )
            .await;
        assert_eq!(idx_ops.status, StatusCode::OK, "body: {:?}", idx_ops.body);
        let ops_val: Value = serde_json::from_slice(body_bytes(&idx_ops)).unwrap();
        assert!(
            ops_val["ops"]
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
        let anon_err: Value = serde_json::from_slice(body_bytes(&anon_ops)).unwrap();
        assert_eq!(anon_err["error"], "SpaceNotFound");
        assert!(!anon_err["message"].as_str().unwrap().contains(&priv_did));

        // Truncated log (earliest op has prevData) + older `since` -> 400
        // SinceTooOld
        {
            let repo_did = RepoDid::new(&priv_did).unwrap();
            let mut guard = h.meta.repos.lock().unwrap();
            let state = guard.get_mut(&repo_did).unwrap();
            // Drop the genesis op so earliest retained op has `prevData`.
            state.outbox.remove(0);
        }
        let very_old = Tid::from_parts(1, 0).unwrap();
        let old_ops = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}&since={very_old}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {idx_ops_tok}")),
            )
            .await;
        assert_eq!(old_ops.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&old_ops)).unwrap()["error"],
            "SinceTooOld"
        );

        // 6. Expired leases are pruned via `revoke_expired_leases` on
        //    subsequent lease listing/maintenance without resetting
        //    `lease_version`.
        let priv_repo_did = RepoDid::new(&priv_did).unwrap();
        assert_eq!(h.meta.list_leases(&priv_repo_did).await.unwrap().len(), 1);
        h.clock.advance_secs(259_201);
        let idx_ls_after_expiry_tok = h.jwt(
            &indexer_signer,
            &indexer_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ls-idx-expired",
        );
        let idx_ls_expired = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces").with_header(
                    header::AUTHORIZATION,
                    &format!("Bearer {idx_ls_after_expiry_tok}"),
                ),
            )
            .await;
        assert_eq!(idx_ls_expired.status, StatusCode::OK);
        let exp_val: Value = serde_json::from_slice(body_bytes(&idx_ls_expired)).unwrap();
        assert!(exp_val["spaces"].as_array().unwrap().is_empty());
        assert!(
            h.meta.list_leases(&priv_repo_did).await.unwrap().is_empty(),
            "expired lease rows must be revoked during listSpaces"
        );
    });
}

#[test]
fn m3_audit_private_repo_defaults_and_indexer_spindle_write_link_isolation() {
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
        h.http.register_actor(
            trusted_acc.as_str(),
            "trusted-idx.example.com",
            &trusted_signer,
        );
        h.http.register_actor(
            narrow_acc.as_str(),
            "narrow-idx.example.com",
            &narrow_signer,
        );
        h.http.register_actor(
            spindle_acc.as_str(),
            "spindle-ci.example.com",
            &spindle_signer,
        );

        // Create private repo naming the spindle + a public repo for contrast
        let create_priv_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit1-cr-priv",
        );
        let priv_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "priv-guarded",
                        "private": true,
                        "spindle": spindle_did.as_str(),
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_priv_tok}")),
            )
            .await;
        assert_eq!(priv_resp.status, StatusCode::OK);
        let priv_did_str = serde_json::from_slice::<Value>(body_bytes(&priv_resp)).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        let pub_did_str = h.create_repo("pub-default", false, "audit1-cr-pub").await;
        let pub_did = RepoDid::new(&pub_did_str).unwrap();

        // 1. Private repos MUST default to ContributionPolicy::Collaborators
        //    (public repos default to Anyone).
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
        let manifest_json = prusik_atrepo::ipld_to_json(&decode_cbor(&manifest_rec.body).unwrap());
        assert_eq!(manifest_json["contributionPolicy"], "collaborators");

        // Push a commit so getTree / submitPatch have real git objects
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                c2
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.git.receivePack",
            "audit1-push",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{priv_did_str}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Install a per-repo `org.tangled.space.indexer.allow` record for
        // `narrow_idx` permitting ONLY `org.tangled.space.listRepoOps`.
        let allow_ipld = prusik_atrepo::json_to_ipld(&json!({
            "$type": "org.tangled.space.indexer.allow",
            "lxm": ["org.tangled.space.listRepoOps"],
            "ttl": 86_400,
        }))
        .unwrap();
        let allow_cbor = prusik_atrepo::encode(&allow_ipld).unwrap();
        let allow_body = prusik_types::RecordBody::new(allow_cbor).unwrap();
        let allow_cid = allow_body.cid();
        let allow_write = RecordWrite {
            collection: RecordCollection::new("org.tangled.space.indexer.allow").unwrap(),
            rkey: RecordRkey::new(narrow_idx.as_str()).unwrap(),
            swap: SwapCondition::Any,
            kind: RecordWriteKind::Put {
                cid: allow_cid,
                body: Bytes::from(allow_body.into_bytes()),
            },
            social: None,
        };
        let prepared = h
            .service
            .prepare_at_commit(
                &priv_did,
                Visibility::Private,
                std::slice::from_ref(&allow_write),
            )
            .await
            .unwrap();
        h.meta
            .commit_records(
                &priv_did,
                RecordCommitTx {
                    writes: vec![allow_write],
                    at_commit: prepared.signed,
                    outbox: prepared.notify.outbox,
                },
            )
            .await
            .unwrap();

        // Grant active leases for both trusted & narrow indexers
        let rl_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.space.refreshLease",
            "audit1-rl",
        );
        let rl_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({ "repo": priv_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {rl_tok}")),
            )
            .await;
        assert_eq!(rl_resp.status, StatusCode::OK, "body: {:?}", rl_resp.body);

        // 2. Neither leased trusted indexer nor named spindle may mint links,
        //    mint tokens, write social records, upload blobs, or submit patches
        //    on the private repo!
        for (label, signer, actor) in [
            ("indexer", &trusted_signer, &trusted_acc),
            ("spindle", &spindle_signer, &spindle_acc),
        ] {
            let link_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "org.tangled.repo.mintLink",
                &format!("audit1-ml-{label}"),
            );
            let ml = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.mintLink",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "method": "org.tangled.git.getTree",
                            "params": { "repo": priv_did_str },
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {link_tok}")),
                )
                .await;
            assert_eq!(
                ml.status,
                StatusCode::NOT_FOUND,
                "{label} must not mintLink on private repo"
            );

            let mt_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "org.tangled.repo.mintToken",
                &format!("audit1-mt-{label}"),
            );
            let mt = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.mintToken",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "aud": spindle_did.as_str(),
                            "lxm": "org.tangled.ci.getPipeline",
                            "exp": h.now_secs + 30,
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {mt_tok}")),
                )
                .await;
            assert_eq!(
                mt.status,
                StatusCode::NOT_FOUND,
                "{label} must not mintToken on private repo"
            );

            let cr_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "com.atproto.repo.createRecord",
                &format!("audit1-cr-{label}"),
            );
            let cr = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/com.atproto.repo.createRecord",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "collection": "org.tangled.track.ticket",
                            "record": {
                                "$type": "org.tangled.track.ticket",
                                "title": "Unauthorized write"
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {cr_tok}")),
                )
                .await;
            assert_eq!(
                cr.status,
                StatusCode::BAD_REQUEST,
                "{label} must not createRecord on private repo"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(body_bytes(&cr)).unwrap()["error"],
                "RepoNotFound"
            );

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
            assert_eq!(
                up.status,
                StatusCode::BAD_REQUEST,
                "{label} must not uploadBlob on private repo"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(body_bytes(&up)).unwrap()["error"],
                "RepoNotFound"
            );

            let sp_tok = h.jwt(
                signer,
                actor,
                &priv_did_str,
                "org.tangled.review.submitPatch",
                &format!("audit1-sp-{label}"),
            );
            let sp = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.review.submitPatch",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "patch": {
                                "ticket": "3lubrptx57d22",
                                "base": { "oid": c1.to_hex() },
                                "head": { "oid": c2.to_hex() },
                                "sourceRepo": priv_did_str,
                                "sourceBranch": "main",
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {sp_tok}")),
                )
                .await;
            assert_eq!(
                sp.status,
                StatusCode::NOT_FOUND,
                "{label} must not submitPatch on private repo"
            );
        }

        // 3. Per-repo `org.tangled.space.indexer.allow` `lxm` list is enforced
        //    on `narrow_idx`, while `trusted_idx` retains default read access!
        let narrow_ops_tok = h.jwt(
            &narrow_signer,
            &narrow_acc,
            &priv_did_str,
            "org.tangled.space.listRepoOps",
            "audit1-n-ops",
        );
        let narrow_ops = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {narrow_ops_tok}")),
            )
            .await;
        assert_eq!(narrow_ops.status, StatusCode::OK);

        let narrow_tree_tok = h.jwt(
            &narrow_signer,
            &narrow_acc,
            &priv_did_str,
            "org.tangled.git.getTree",
            "audit1-n-tree",
        );
        let narrow_tree = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {narrow_tree_tok}")),
            )
            .await;
        assert_eq!(
            narrow_tree.status,
            StatusCode::NOT_FOUND,
            "narrow indexer must be denied methods not listed in allow.lxm"
        );

        let narrow_sync_tok = h.jwt(
            &narrow_signer,
            &narrow_acc,
            &priv_did_str,
            "com.atproto.sync.getRepo",
            "audit1-n-sync",
        );
        let narrow_sync = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {narrow_sync_tok}")),
            )
            .await;
        assert_eq!(narrow_sync.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&narrow_sync)).unwrap()["error"],
            "RepoNotFound"
        );

        // Trusted indexer was seeded with DEFAULT_INDEXER_READ_LXMS (9 read
        // methods): sync.getRepo succeeds while non-seeded git.getTree is
        // rejected.
        let trusted_sync_tok = h.jwt(
            &trusted_signer,
            &trusted_acc,
            &priv_did_str,
            "com.atproto.sync.getRepo",
            "audit1-t-sync",
        );
        let trusted_sync = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {trusted_sync_tok}")),
            )
            .await;
        assert_eq!(
            trusted_sync.status,
            StatusCode::OK,
            "trusted indexer seeded allow list permits default sync.getRepo"
        );

        let trusted_tree_tok = h.jwt(
            &trusted_signer,
            &trusted_acc,
            &priv_did_str,
            "org.tangled.git.getTree",
            "audit1-t-tree",
        );
        let trusted_tree = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {trusted_tree_tok}")),
            )
            .await;
        assert_eq!(
            trusted_tree.status,
            StatusCode::NOT_FOUND,
            "trusted indexer seeded allow list excludes org.tangled.git.getTree"
        );
    });
}

#[test]
fn m3_audit_list_repo_ops_hides_private_vs_missing_existence_oracle() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-priv", true, "audit2-cr").await;
        let missing_did = "did:plc:missingrepo00000000000000";

        // Invalid Bearer token MUST return identical 401 for BOTH missing and
        // existing private repos!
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

        // Unauthorized valid Bearer token (Bob) MUST return identical 400
        // SpaceNotFound for both!
        let bob_priv_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "org.tangled.space.listRepoOps",
            "audit2-bob-1",
        );
        let bob_miss_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            missing_did,
            "org.tangled.space.listRepoOps",
            "audit2-bob-2",
        );
        let unauth_priv = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={priv_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {bob_priv_tok}")),
            )
            .await;
        let unauth_missing = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listRepoOps")
                    .with_query(format!("space={missing_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {bob_miss_tok}")),
            )
            .await;
        assert_eq!(unauth_priv.status, StatusCode::BAD_REQUEST);
        assert_eq!(unauth_missing.status, StatusCode::BAD_REQUEST);
        assert_eq!(unauth_priv.body, unauth_missing.body);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&unauth_priv)).unwrap()["error"],
            "SpaceNotFound"
        );
    });
}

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
fn tangled_interop_service_dids_without_pds_spindle_reads_and_mirror_indexer() {
    block_on(async {
        let spindle_did = "did:web:spindle.tangled.network";
        let spindle_key = p256::ecdsa::SigningKey::from_slice(&[51u8; 32]).unwrap();
        let spindle_mk = encode_multikey(
            KeyCodec::P256,
            spindle_key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        );

        let mirror_did = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[52u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });

        // Register real Tangled 1.0 service DID shapes: NO `#atproto_pds`!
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
        h.http.register_did_doc(
            mirror_did.as_str(),
            serde_json::to_vec(&json!({
                "id": mirror_did.as_str(),
                "verificationMethod": [{
                    "id": format!("{}#atproto", mirror_did.as_str()),
                    "type": "Multikey",
                    "controller": mirror_did.as_str(),
                    "publicKeyMultibase": mirror_signer.multikey(),
                }],
                "service": [{
                    "id": "#tangled_indexer",
                    "type": "TangledIndexer",
                    "serviceEndpoint": "https://mirror.tangled.network",
                }]
            }))
            .unwrap(),
        );

        // Create a private repo naming `spindle.tangled.network`.
        let create_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "interop-cr-1",
        );
        let create_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "prusik-private",
                        "private": true,
                        "spindle": spindle_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_tok}")),
            )
            .await;
        assert_eq!(
            create_resp.status,
            StatusCode::OK,
            "body: {:?}",
            create_resp.body
        );
        let priv_did_str =
            serde_json::from_slice::<Value>(body_bytes(&create_resp)).unwrap()["did"]
                .as_str()
                .unwrap()
                .to_owned();
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        // Push a commit so git reads have real data.
        let (_c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                c2
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.git.receivePack",
            "interop-push-1",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{priv_did_str}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Verify private repo seeded `blocks/self` and
        // `allow/did:web:mirror.tangled.network`.
        let seeded_blocks = h
            .meta
            .record(
                &priv_did,
                &prusik_social::indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .expect("private createRepo must seed indexer.blocks/self");
        assert!(
            prusik_social::decode_indexer_blocks(&seeded_blocks.body)
                .unwrap()
                .is_empty()
        );

        let seeded_allow = h
            .meta
            .record(
                &priv_did,
                &prusik_social::indexer_allow_collection(),
                &RecordRkey::new(mirror_did.as_str()).unwrap(),
            )
            .await
            .unwrap()
            .expect("private createRepo must seed indexer.allow for trusted_indexers");
        let seeded_allow_json =
            prusik_atrepo::ipld_to_json(&decode_cbor(&seeded_allow.body).unwrap());
        assert_eq!(
            seeded_allow_json["$type"],
            prusik_social::INDEXER_ALLOW_COLLECTION
        );
        assert!(seeded_allow_json.get("ttl").is_none());
        let seeded_lxms: Vec<&str> = seeded_allow_json["lxm"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(seeded_lxms, prusik_social::DEFAULT_INDEXER_READ_LXMS);

        // 1. P-256 Spindle (no #atproto_pds) succeeds on SPINDLE_READS methods.
        for (idx, (path, query, lxm)) in [
            (
                "/xrpc/com.atproto.repo.getRecord",
                format!("repo={priv_did_str}&collection=org.tangled.repo.manifest&rkey=self"),
                "com.atproto.repo.getRecord",
            ),
            (
                "/xrpc/com.atproto.repo.listRecords",
                format!("repo={priv_did_str}&collection=org.tangled.repo.manifest"),
                "com.atproto.repo.listRecords",
            ),
            (
                "/xrpc/com.atproto.sync.getLatestCommit",
                format!("did={priv_did_str}"),
                "com.atproto.sync.getLatestCommit",
            ),
            (
                "/xrpc/com.atproto.sync.getRepoStatus",
                format!("did={priv_did_str}"),
                "com.atproto.sync.getRepoStatus",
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
            assert_eq!(
                resp.status,
                StatusCode::OK,
                "spindle must be allowed on {lxm}, body: {:?}",
                resp.body
            );
        }

        // Spindle git-upload-pack (info/refs) also succeeds.
        let spindle_git_tok = mint_p256_service_jwt(
            &spindle_key,
            spindle_did,
            &priv_did_str,
            "org.tangled.git.uploadPack",
            "spindle-git-1",
            h.now_secs,
        );
        let spindle_git = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{priv_did_str}/info/refs"))
                    .with_query("service=git-upload-pack")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {spindle_git_tok}")),
            )
            .await;
        assert_eq!(spindle_git.status, StatusCode::OK);

        // 2. P-256 Spindle is REJECTED on non-SPINDLE_READS methods.
        for (idx, (path, query, lxm, expected_status)) in [
            (
                "/xrpc/com.atproto.repo.describeRepo",
                format!("repo={priv_did_str}"),
                "com.atproto.repo.describeRepo",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/xrpc/com.atproto.sync.getRepo",
                format!("did={priv_did_str}"),
                "com.atproto.sync.getRepo",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/xrpc/com.atproto.sync.listBlobs",
                format!("did={priv_did_str}"),
                "com.atproto.sync.listBlobs",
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
            assert_eq!(
                resp.status, expected_status,
                "spindle must be denied non-SPINDLE_READS method {lxm}"
            );
        }

        // 3. Standard tangled.org `refreshLease` (no `indexer` field) grants a
        //    lease to `did:web:mirror.tangled.network`, which authenticates
        //    without `#atproto_pds` and reads the private space.
        let rl_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.space.refreshLease",
            "interop-rl-1",
        );
        let rl_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({ "repo": priv_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {rl_tok}")),
            )
            .await;
        assert_eq!(rl_resp.status, StatusCode::OK, "body: {:?}", rl_resp.body);
        let rl_json: Value = serde_json::from_slice(body_bytes(&rl_resp)).unwrap();
        assert_eq!(rl_json["leases"].as_array().unwrap().len(), 1);
        assert_eq!(rl_json["leases"][0]["indexer"], mirror_did.as_str());

        let mirror_ls_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "mirror-ls-1",
        );
        let mirror_ls = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {mirror_ls_tok}")),
            )
            .await;
        assert_eq!(
            mirror_ls.status,
            StatusCode::OK,
            "body: {:?}",
            mirror_ls.body
        );
        let ls_json: Value = serde_json::from_slice(body_bytes(&mirror_ls)).unwrap();
        assert_eq!(ls_json["spaces"][0]["uri"], priv_did_str);

        let mirror_car_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            &priv_did_str,
            "com.atproto.sync.getRepo",
            "mirror-car-1",
        );
        let mirror_car = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {mirror_car_tok}")),
            )
            .await;
        assert_eq!(mirror_car.status, StatusCode::OK);
    });
}

#[test]
fn tangled_interop_indexer_allow_blocks_require_listening_and_legacy_fallback() {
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

        let register_indexer_doc = |did: &str, signer: &K256Signer, with_service: bool| {
            let services = if with_service {
                json!([{
                    "id": "#tangled_indexer",
                    "type": "TangledIndexer",
                    "serviceEndpoint": format!("https://{}", did.strip_prefix("did:web:").unwrap()),
                }])
            } else {
                json!([])
            };
            h.http.register_did_doc(
                did,
                serde_json::to_vec(&json!({
                    "id": did,
                    "verificationMethod": [{
                        "id": format!("{did}#atproto"),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": signer.multikey(),
                    }],
                    "service": services,
                }))
                .unwrap(),
            );
        };
        register_indexer_doc(mirror_did.as_str(), &mirror_signer, true);
        register_indexer_doc(extra_did.as_str(), &extra_signer, true);
        register_indexer_doc(deaf_did.as_str(), &deaf_signer, false);

        let priv_did_str = h.create_repo("idx-gov", true, "ig-cr-1").await;
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        // Add Bob as collaborator so we can verify member vs owner ACL.
        let collab_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "com.atproto.repo.createRecord",
            "ig-add-bob",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/com.atproto.repo.createRecord",
                        serde_json::to_vec(&json!({
                            "repo": priv_did_str,
                            "collection": "org.tangled.graph.collaborator",
                            "rkey": h.bob.as_str(),
                            "record": { "$type": "org.tangled.graph.collaborator" }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {collab_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // 1. require_listening: creating allow for DID without #tangled_indexer
        //    -> 400.
        let deaf_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did_str,
            "com.atproto.repo.createRecord",
            "ig-deaf-create",
        );
        let deaf_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did_str,
                        "collection": "org.tangled.space.indexer.allow",
                        "rkey": deaf_did.as_str(),
                        "record": {
                            "$type": "org.tangled.space.indexer.allow",
                            "lxm": ["com.atproto.sync.getRepo"],
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {deaf_tok}")),
            )
            .await;
        assert_eq!(deaf_resp.status, StatusCode::BAD_REQUEST);

        let v_before_create_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ig-ls-before-create",
        );
        let v_before_create_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces").with_header(
                    header::AUTHORIZATION,
                    &format!("Bearer {v_before_create_tok}"),
                ),
            )
            .await;
        assert_eq!(v_before_create_resp.status, StatusCode::OK);
        let v_before_create = serde_json::from_slice::<Value>(body_bytes(&v_before_create_resp))
            .unwrap()["version"]
            .as_u64()
            .unwrap();

        // 2. Collaborator creates allow entry for `extra_did` WITHOUT
        //    `listSpaces`.
        let extra_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did_str,
            "com.atproto.repo.createRecord",
            "ig-extra-create",
        );
        let extra_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did_str,
                        "collection": "org.tangled.space.indexer.allow",
                        "rkey": extra_did.as_str(),
                        "record": {
                            "$type": "org.tangled.space.indexer.allow",
                            "lxm": ["com.atproto.sync.getRepo"],
                            "ttl": 86_400,
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {extra_tok}")),
            )
            .await;
        assert_eq!(
            extra_resp.status,
            StatusCode::OK,
            "body: {:?}",
            extra_resp.body
        );
        let extra_cid = serde_json::from_slice::<Value>(body_bytes(&extra_resp)).unwrap()["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        let v_after_create_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ig-ls-after-create",
        );
        let v_after_create_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces").with_header(
                    header::AUTHORIZATION,
                    &format!("Bearer {v_after_create_tok}"),
                ),
            )
            .await;
        assert_eq!(v_after_create_resp.status, StatusCode::OK);
        let v_after_create = serde_json::from_slice::<Value>(body_bytes(&v_after_create_resp))
            .unwrap()["version"]
            .as_u64()
            .unwrap();
        assert!(
            v_after_create > v_before_create,
            "createRecord on org.tangled.space.indexer.allow must advance knot lease_version ({v_after_create} <= {v_before_create})"
        );

        // Refresh leases for all allowed indexers -> both mirror & extra get
        // leases.
        let rl_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.space.refreshLease",
            "ig-rl-1",
        );
        let rl1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({ "repo": priv_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {rl_tok1}")),
            )
            .await;
        assert_eq!(rl1.status, StatusCode::OK);
        let rl1_json: Value = serde_json::from_slice(body_bytes(&rl1)).unwrap();
        assert_eq!(rl1_json["leases"].as_array().unwrap().len(), 2);

        // `extra_did` omitted `org.tangled.space.listSpaces` -> listSpaces
        // omits repo!
        let extra_ls_tok = h.jwt(
            &extra_signer,
            &extra_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ig-extra-ls",
        );
        let extra_ls = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {extra_ls_tok}")),
            )
            .await;
        assert_eq!(extra_ls.status, StatusCode::OK);
        assert!(
            serde_json::from_slice::<Value>(body_bytes(&extra_ls)).unwrap()["spaces"]
                .as_array()
                .unwrap()
                .is_empty(),
            "listSpaces must require org.tangled.space.listSpaces in explicit allow.lxm"
        );

        // Owner updates `extra_did` via putRecord; if #tangled_indexer
        // disappears, putRecord re-checks require_listening and rejects with
        // 400!
        register_indexer_doc(extra_did.as_str(), &extra_signer, false);
        h.clock.advance_secs(301); // expire DID cache
        let put_deaf_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "com.atproto.repo.putRecord",
            "ig-extra-put-deaf",
        );
        let put_deaf = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did_str,
                        "collection": "org.tangled.space.indexer.allow",
                        "rkey": extra_did.as_str(),
                        "swapRecord": extra_cid,
                        "record": {
                            "$type": "org.tangled.space.indexer.allow",
                            "lxm": ["com.atproto.sync.getRepo", "org.tangled.space.listSpaces"],
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {put_deaf_tok}")),
            )
            .await;
        assert_eq!(put_deaf.status, StatusCode::BAD_REQUEST);

        // Capture persisted lease_version right before modifying
        // `indexer.allow`.
        let v_before_allow_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ig-ls-before-allow",
        );
        let v_before_allow_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces").with_header(
                    header::AUTHORIZATION,
                    &format!("Bearer {v_before_allow_tok}"),
                ),
            )
            .await;
        assert_eq!(v_before_allow_resp.status, StatusCode::OK);
        let v_before_allow = serde_json::from_slice::<Value>(body_bytes(&v_before_allow_resp))
            .unwrap()["version"]
            .as_u64()
            .unwrap();

        // Restore #tangled_indexer -> putRecord succeeds and listSpaces now
        // includes repo and advances knot-wide lease_version.
        register_indexer_doc(extra_did.as_str(), &extra_signer, true);
        let put_ok_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "com.atproto.repo.putRecord",
            "ig-extra-put-ok",
        );
        let put_ok = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did_str,
                        "collection": "org.tangled.space.indexer.allow",
                        "rkey": extra_did.as_str(),
                        "swapRecord": extra_cid,
                        "record": {
                            "$type": "org.tangled.space.indexer.allow",
                            "lxm": ["com.atproto.sync.getRepo", "org.tangled.space.listSpaces"],
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {put_ok_tok}")),
            )
            .await;
        assert_eq!(put_ok.status, StatusCode::OK, "body: {:?}", put_ok.body);

        let extra_ls2_tok = h.jwt(
            &extra_signer,
            &extra_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ig-extra-ls-2",
        );
        let extra_ls2 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {extra_ls2_tok}")),
            )
            .await;
        assert_eq!(extra_ls2.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&extra_ls2)).unwrap()["spaces"][0]["uri"],
            priv_did_str
        );

        let v_after_allow_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ig-ls-after-allow",
        );
        let v_after_allow_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces").with_header(
                    header::AUTHORIZATION,
                    &format!("Bearer {v_after_allow_tok}"),
                ),
            )
            .await;
        assert_eq!(v_after_allow_resp.status, StatusCode::OK);
        let v_after_allow = serde_json::from_slice::<Value>(body_bytes(&v_after_allow_resp))
            .unwrap()["version"]
            .as_u64()
            .unwrap();
        assert!(
            v_after_allow > v_before_allow,
            "putRecord on org.tangled.space.indexer.allow must advance knot lease_version ({v_after_allow} <= {v_before_allow})"
        );

        // 3. Block trusted `mirror_did` via putRecord on blocks/self ->
        //    immediately revokes reads, hides from listSpaces, and blocks
        //    refreshLease!
        let blocks_rec = h
            .meta
            .record(
                &priv_did,
                &prusik_social::indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        let block_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "com.atproto.repo.putRecord",
            "ig-block-mirror",
        );
        let block_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did_str,
                        "collection": "org.tangled.space.indexer.blocks",
                        "rkey": "self",
                        "swapRecord": blocks_rec.cid.to_string(),
                        "record": {
                            "$type": "org.tangled.space.indexer.blocks",
                            "indexers": [mirror_did.as_str()],
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {block_tok}")),
            )
            .await;
        assert_eq!(
            block_resp.status,
            StatusCode::OK,
            "body: {:?}",
            block_resp.body
        );

        // Even with an unexpired lease, blocked `mirror_did` can NO LONGER read
        // or list.
        let mirror_read_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            &priv_did_str,
            "com.atproto.sync.getRepo",
            "ig-mirror-blocked-read",
        );
        let mirror_read = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {mirror_read_tok}")),
            )
            .await;
        assert_eq!(mirror_read.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&mirror_read)).unwrap()["error"],
            "RepoNotFound"
        );

        let mirror_ls_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "ig-mirror-blocked-ls",
        );
        let mirror_ls = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {mirror_ls_tok}")),
            )
            .await;
        assert_eq!(mirror_ls.status, StatusCode::OK);
        let mirror_ls_json = serde_json::from_slice::<Value>(body_bytes(&mirror_ls)).unwrap();
        assert!(mirror_ls_json["spaces"].as_array().unwrap().is_empty());
        let v_after_block = mirror_ls_json["version"].as_u64().unwrap();
        assert!(
            v_after_block > v_after_allow,
            "putRecord on org.tangled.space.indexer.blocks must advance knot lease_version ({v_after_block} <= {v_after_allow})"
        );

        let rl_blocked_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.space.refreshLease",
            "ig-rl-blocked",
        );
        let rl_blocked = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({
                        "repo": priv_did_str,
                        "indexer": mirror_did.as_str(),
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {rl_blocked_tok}")),
            )
            .await;
        assert_eq!(rl_blocked.status, StatusCode::BAD_REQUEST);

        // 4. Legacy pre-seeding private repo fallback: delete seeded allow &
        //    blocks directly from store (simulating an existing pre-seeding
        //    repo) and verify `config.trusted_indexers` still leases and reads
        //    cleanly!
        let legacy_did_str = h.create_repo("legacy-priv", true, "ig-cr-legacy").await;
        let legacy_did = RepoDid::new(&legacy_did_str).unwrap();
        {
            let mut guard = h.meta.repos.lock().unwrap();
            let state = guard.get_mut(&legacy_did).unwrap();
            state.records.remove(&(
                prusik_social::indexer_blocks_collection(),
                RecordRkey::self_key(),
            ));
            state.records.remove(&(
                prusik_social::indexer_allow_collection(),
                RecordRkey::new(mirror_did.as_str()).unwrap(),
            ));
        }

        let rl_legacy_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &legacy_did_str,
            "org.tangled.space.refreshLease",
            "ig-rl-legacy",
        );
        let rl_legacy = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({ "repo": legacy_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {rl_legacy_tok}")),
            )
            .await;
        assert_eq!(rl_legacy.status, StatusCode::OK);
        let rl_legacy_json: Value = serde_json::from_slice(body_bytes(&rl_legacy)).unwrap();
        assert_eq!(rl_legacy_json["leases"][0]["indexer"], mirror_did.as_str());

        let legacy_read_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            &legacy_did_str,
            "com.atproto.sync.getRepo",
            "ig-legacy-read",
        );
        let legacy_read = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={legacy_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {legacy_read_tok}")),
            )
            .await;
        assert_eq!(legacy_read.status, StatusCode::OK);
    });
}

#[test]
fn tangled_interop_knot_wide_monotonic_lease_version_across_multiple_repos() {
    block_on(async {
        let mirror_did = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[71u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });
        h.http.register_did_doc(
            mirror_did.as_str(),
            serde_json::to_vec(&json!({
                "id": mirror_did.as_str(),
                "verificationMethod": [{
                    "id": format!("{}#atproto", mirror_did.as_str()),
                    "type": "Multikey",
                    "controller": mirror_did.as_str(),
                    "publicKeyMultibase": mirror_signer.multikey(),
                }],
                "service": [{
                    "id": "#tangled_indexer",
                    "type": "TangledIndexer",
                    "serviceEndpoint": "https://mirror.tangled.network",
                }]
            }))
            .unwrap(),
        );

        let repo_a = h.create_repo("space-a", true, "mv-cr-a").await;
        let repo_b = h.create_repo("space-b", true, "mv-cr-b").await;

        // Refresh repoA twice (simulating multiple earlier renewals on repoA).
        for i in 1..=2 {
            let tok = h.jwt(
                &h.alice_signer,
                &h.alice,
                &repo_a,
                "org.tangled.space.refreshLease",
                &format!("mv-rl-a-{i}"),
            );
            let resp = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.space.refreshLease",
                        serde_json::to_vec(&json!({ "repo": repo_a })).unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK);
        }

        // Full listSpaces scan records version v_full.
        let ls_full_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "mv-ls-full",
        );
        let ls_full = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {ls_full_tok}")),
            )
            .await;
        assert_eq!(ls_full.status, StatusCode::OK);
        let v_full = serde_json::from_slice::<Value>(body_bytes(&ls_full)).unwrap()["version"]
            .as_u64()
            .unwrap();
        assert!(v_full >= h.clock.now_unix_micros());

        // Refresh repoB even within the same clock tick -> targeted query
        // `?spaces=<repoB>` MUST return version >= v_full (never StaleListing)!
        let tok_b1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_b,
            "org.tangled.space.refreshLease",
            "mv-rl-b-1",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.space.refreshLease",
                        serde_json::to_vec(&json!({ "repo": repo_b })).unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok_b1}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        let ls_b1_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "mv-ls-b1",
        );
        let ls_b1 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={repo_b}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {ls_b1_tok}")),
            )
            .await;
        assert_eq!(ls_b1.status, StatusCode::OK);
        let v_b1 = serde_json::from_slice::<Value>(body_bytes(&ls_b1)).unwrap()["version"]
            .as_u64()
            .unwrap();
        assert!(
            v_b1 > v_full,
            "targeted ?spaces=<repoB> version ({v_b1}) must advance past earlier full scan ({v_full})"
        );

        // Steady-state listSpaces reads do NOT churn the persisted version when
        // no lease mutated — even after the clock advances or on a fresh
        // KnotService instance with a slightly skewed/earlier clock.
        h.clock.advance_secs(2);
        let ls_stable_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "mv-ls-stable",
        );
        let ls_stable = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={repo_b}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {ls_stable_tok}")),
            )
            .await;
        assert_eq!(ls_stable.status, StatusCode::OK);
        let v_stable = serde_json::from_slice::<Value>(body_bytes(&ls_stable)).unwrap()["version"]
            .as_u64()
            .unwrap();
        assert_eq!(
            v_stable, v_b1,
            "steady-state listSpaces read must return the persisted lease_version unchanged"
        );

        let skewed_clock = Arc::new(prusik_ports::ManualClock::new(
            h.clock.now_unix_micros().saturating_sub(5_000_000),
        ));
        let peer_service = crate::KnotService::new(
            h.service.config().clone(),
            crate::KnotPorts {
                objects: Arc::clone(&h.objects) as Arc<dyn prusik_ports::ObjectStore>,
                meta: Arc::clone(&h.meta) as Arc<dyn RepoMetaStore>,
                registry: Arc::clone(&h.registry) as Arc<dyn RegistryStore>,
                firehose: Arc::clone(&h.firehose) as Arc<dyn prusik_ports::FirehoseHub>,
                http: Arc::clone(&h.http) as Arc<dyn prusik_ports::HttpClient>,
                clock: skewed_clock,
                entropy: Arc::new(prusik_ports::SeededEntropy::new(8)),
                signer: Arc::clone(&h.knot_signer) as Arc<dyn prusik_ports::Signer>,
            },
        )
        .unwrap();
        let ls_peer_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "mv-ls-peer",
        );
        let ls_peer = peer_service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={repo_b}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {ls_peer_tok}")),
            )
            .await;
        assert_eq!(ls_peer.status, StatusCode::OK);
        let v_peer = serde_json::from_slice::<Value>(body_bytes(&ls_peer)).unwrap()["version"]
            .as_u64()
            .unwrap();
        assert_eq!(
            v_peer, v_b1,
            "fresh isolate with skewed clock must observe the exact same persisted lease_version"
        );

        // Advance clock past the 1-hour renew throttle and refresh repoB again
        // -> persisted version advances to new micros.
        h.clock.advance_secs(3_600);
        let tok_b2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_b,
            "org.tangled.space.refreshLease",
            "mv-rl-b-2",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.space.refreshLease",
                        serde_json::to_vec(&json!({ "repo": repo_b })).unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok_b2}")),
                )
                .await
                .status,
            StatusCode::OK
        );
        let ls_b2_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "mv-ls-b2",
        );
        let ls_b2 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={repo_b}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {ls_b2_tok}")),
            )
            .await;
        assert_eq!(ls_b2.status, StatusCode::OK);
        let v_b2 = serde_json::from_slice::<Value>(body_bytes(&ls_b2)).unwrap()["version"]
            .as_u64()
            .unwrap();
        assert!(v_b2 >= h.clock.now_unix_micros());
        assert!(v_b2 > v_b1);
    });
}

#[test]
fn list_spaces_monotonic_version_on_empty_absent_deleted_and_delete_order_and_refresh_throttle() {
    block_on(async {
        let mirror_did = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[73u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });
        h.http.register_did_doc(
            mirror_did.as_str(),
            serde_json::to_vec(&json!({
                "id": mirror_did.as_str(),
                "verificationMethod": [{
                    "id": format!("{}#atproto", mirror_did.as_str()),
                    "type": "Multikey",
                    "controller": mirror_did.as_str(),
                    "publicKeyMultibase": mirror_signer.multikey(),
                }],
                "service": [{
                    "id": "#tangled_indexer",
                    "type": "TangledIndexer",
                    "serviceEndpoint": "https://mirror.tangled.network",
                }]
            }))
            .unwrap(),
        );

        let lease_notices = Arc::new(Mutex::new(Vec::<Value>::new()));
        let delete_notices = Arc::new(Mutex::new(Vec::<(Value, bool)>::new()));
        let ln_clone = Arc::clone(&lease_notices);
        let dn_clone = Arc::clone(&delete_notices);
        let registry_clone = Arc::clone(&h.registry);
        let meta_clone = Arc::clone(&h.meta);
        h.http.set_custom(move |req| {
            if req.url.path() == "/xrpc/org.tangled.space.confirmNotify" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({
                            "challenge": body["challenge"].as_str().unwrap(),
                        }))
                        .unwrap(),
                    ),
                }));
            }
            if req.url.path() == "/xrpc/org.tangled.knot.notifyLeaseChanged" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                ln_clone.lock().unwrap().push(body);
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                }));
            }
            if req.url.path() == "/xrpc/org.tangled.space.notifySpaceDeleted" {
                let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                let deleted_did = RepoDid::new(body["space"].as_str().unwrap()).unwrap();
                // Verify the repo is ALREADY removed from both meta and
                // registry when `notifySpaceDeleted` is dispatched (no
                // delete-before-webhook race).
                let already_deleted = !registry_clone
                    .repos
                    .lock()
                    .unwrap()
                    .contains_key(&deleted_did)
                    && !meta_clone.repos.lock().unwrap().contains_key(&deleted_did);
                dn_clone.lock().unwrap().push((body, already_deleted));
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                }));
            }
            None
        });

        // 1. Empty knot (no repos at all): full and targeted listSpaces MUST
        //    return wall-clock version >= now_unix_micros, never 0.
        let ls_empty_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "absent-ls-empty",
        );
        let ls_empty = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_header(header::AUTHORIZATION, &format!("Bearer {ls_empty_tok}")),
            )
            .await;
        assert_eq!(ls_empty.status, StatusCode::OK);
        let empty_val: Value = serde_json::from_slice(body_bytes(&ls_empty)).unwrap();
        assert!(empty_val["spaces"].as_array().unwrap().is_empty());
        assert!(
            empty_val["version"].as_u64().unwrap() >= h.clock.now_unix_micros(),
            "empty listSpaces must never return version 0"
        );

        let absent_did = "did:plc:absentrepo000000000000001";
        let ls_absent_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "absent-ls-targeted",
        );
        let ls_absent = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={absent_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {ls_absent_tok}")),
            )
            .await;
        assert_eq!(ls_absent.status, StatusCode::OK);
        let absent_val: Value = serde_json::from_slice(body_bytes(&ls_absent)).unwrap();
        assert!(absent_val["spaces"].as_array().unwrap().is_empty());
        assert!(
            absent_val["version"].as_u64().unwrap() >= h.clock.now_unix_micros(),
            "targeted listSpaces for missing repo must never return version 0"
        );

        // 2. Register notify endpoint, create private repo, grant lease.
        let notify_token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 24]);
        let reg_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.registerNotify",
            "absent-rn-1",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.space.registerNotify",
                        serde_json::to_vec(&json!({
                            "endpoint": "https://mirror.tangled.network",
                            "token": notify_token,
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {reg_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        let priv_did_str = h.create_repo("ephemeral-priv", true, "absent-cr-1").await;
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        let rl1_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.space.refreshLease",
            "absent-rl-1",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.space.refreshLease",
                        serde_json::to_vec(&json!({ "repo": priv_did_str })).unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {rl1_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );
        let lease_after_first = h.meta.list_leases(&priv_did).await.unwrap();
        assert_eq!(lease_after_first.len(), 1);
        let v_first = lease_after_first[0].lease_version;
        let exp_first = lease_after_first[0].expires_at;
        assert_eq!(lease_notices.lock().unwrap().len(), 1);

        // 3. Immediate duplicate refreshLease within 1 hour is throttled (keeps
        //    existing lease without churning lease_version or re-firing
        //    notifyLeaseChanged).
        h.clock.advance_secs(60);
        let rl2_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.space.refreshLease",
            "absent-rl-2",
        );
        let rl2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.space.refreshLease",
                    serde_json::to_vec(&json!({ "repo": priv_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {rl2_tok}")),
            )
            .await;
        assert_eq!(rl2.status, StatusCode::OK);
        let lease_after_dup = h.meta.list_leases(&priv_did).await.unwrap();
        assert_eq!(lease_after_dup[0].lease_version, v_first);
        assert_eq!(lease_after_dup[0].expires_at, exp_first);
        assert_eq!(lease_notices.lock().unwrap().len(), 1);

        // After 1 hour elapses, refreshLease renews expires_at & lease_version.
        h.clock.advance_secs(3_600);
        let rl3_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.space.refreshLease",
            "absent-rl-3",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.space.refreshLease",
                        serde_json::to_vec(&json!({ "repo": priv_did_str })).unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {rl3_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );
        let lease_after_hour = h.meta.list_leases(&priv_did).await.unwrap();
        assert!(lease_after_hour[0].lease_version > v_first);
        assert!(lease_after_hour[0].expires_at > exp_first);

        // 4. deleteRepo deletes the repo BEFORE delivering notifySpaceDeleted,
        //    and immediate listSpaces?spaces=<deleted> returns spaces: [] with
        //    monotonic version >= notice.version (never 0!).
        let del_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did_str,
            "org.tangled.repo.deleteRepo",
            "absent-del-1",
        );
        let del_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.deleteRepo",
                    serde_json::to_vec(&json!({ "repo": priv_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_tok}")),
            )
            .await;
        assert_eq!(del_resp.status, StatusCode::OK, "body: {:?}", del_resp.body);

        let delete_notice_version = {
            let notices = delete_notices.lock().unwrap();
            assert_eq!(notices.len(), 1);
            assert!(
                notices[0].1,
                "repo must be deleted from registry BEFORE notifySpaceDeleted fires"
            );
            let version = notices[0].0["version"].as_u64().unwrap();
            assert!(version > lease_after_hour[0].lease_version);
            version
        };

        let ls_del_tok = h.jwt(
            &mirror_signer,
            &mirror_acc,
            h.service.knot_id().as_str(),
            "org.tangled.space.listSpaces",
            "absent-ls-after-del",
        );
        let ls_del = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
                    .with_query(format!("spaces={priv_did_str}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {ls_del_tok}")),
            )
            .await;
        assert_eq!(ls_del.status, StatusCode::OK);
        let del_val: Value = serde_json::from_slice(body_bytes(&ls_del)).unwrap();
        assert!(del_val["spaces"].as_array().unwrap().is_empty());
        assert!(
            del_val["version"].as_u64().unwrap() >= delete_notice_version,
            "post-delete targeted listSpaces version ({}) must be >= delete notice version ({delete_notice_version})",
            del_val["version"]
        );
    });
}

#[test]
fn private_repo_sync_get_repo_car_matches_bobbin_invariants() {
    use std::collections::{BTreeMap, HashMap, HashSet};

    use sha2::Digest as _;

    fn verify_bobbin_car(
        car_bytes: &[u8],
        expected_repo: &str,
    ) -> (String, BTreeMap<String, Value>) {
        enum Walk {
            Node(cid::Cid),
            Leaf(String, cid::Cid),
        }

        let decoded = prusik_atrepo::decode_car(car_bytes).expect("valid CAR v1");
        assert_eq!(decoded.roots.len(), 1, "CAR must have exactly one root");
        let root = decoded.roots[0];

        // Verify every single block CID hash (SHA-256) and DAG-CBOR codec
        // (0x71).
        let mut blocks = HashMap::with_capacity(decoded.blocks.len());
        for (cid, raw) in &decoded.blocks {
            assert_eq!(cid.codec(), 0x71, "block {cid} must be DAG-CBOR");
            assert_eq!(cid.hash().code(), 0x12, "block {cid} must use SHA-256");
            assert_eq!(
                cid.hash().digest(),
                sha2::Sha256::digest(raw).as_slice(),
                "block {cid} hash mismatch"
            );
            blocks.insert(*cid, raw.as_slice());
        }

        // Verify ATProto v3 commit root.
        let root_raw = blocks.get(&root).expect("commit block present");
        let prusik_atrepo::Ipld::Map(commit) = decode_cbor(root_raw).expect("commit DAG-CBOR")
        else {
            panic!("commit must be a map");
        };
        assert_eq!(
            commit.get("version"),
            Some(&prusik_atrepo::Ipld::Integer(3))
        );
        assert_eq!(
            commit.get("did"),
            Some(&prusik_atrepo::Ipld::String(expected_repo.to_owned()))
        );
        let Some(prusik_atrepo::Ipld::String(rev)) = commit.get("rev") else {
            panic!("commit missing rev");
        };
        Tid::new(rev).expect("commit rev must be valid TID");
        let Some(prusik_atrepo::Ipld::Link(data_cid)) = commit.get("data") else {
            panic!("commit missing data CID");
        };

        // Walk MST exactly like bobbin's `Car::leaves`: strictly increasing
        // keys, no repeated nodes, valid UTF-8 suffixes and char-boundary
        // prefixes.
        let mut stack = vec![Walk::Node(*data_cid)];
        let mut visited = HashSet::new();
        let mut last_key = String::new();
        let mut records = BTreeMap::new();

        while let Some(item) = stack.pop() {
            match item {
                Walk::Node(node_cid) => {
                    assert!(visited.insert(node_cid), "repeated MST node {node_cid}");
                    let raw = blocks.get(&node_cid).expect("MST node present");
                    let prusik_atrepo::Ipld::Map(node) = decode_cbor(raw).expect("MST node CBOR")
                    else {
                        panic!("MST node must be map");
                    };
                    let start = stack.len();
                    if let Some(prusik_atrepo::Ipld::Link(left)) = node.get("l") {
                        stack.push(Walk::Node(*left));
                    }
                    let Some(prusik_atrepo::Ipld::List(entries)) = node.get("e") else {
                        panic!("MST node missing entries list `e`");
                    };
                    let mut key = String::new();
                    for entry in entries {
                        let prusik_atrepo::Ipld::Map(fields) = entry else {
                            panic!("MST entry must be map");
                        };
                        let Some(prusik_atrepo::Ipld::Integer(prefix)) = fields.get("p") else {
                            panic!("MST entry missing prefix `p`");
                        };
                        let prefix = usize::try_from(*prefix).unwrap();
                        let Some(prusik_atrepo::Ipld::Bytes(suffix)) = fields.get("k") else {
                            panic!("MST entry missing bytes suffix `k`");
                        };
                        let suffix = std::str::from_utf8(suffix).expect("UTF-8 key suffix");
                        assert!(key.is_char_boundary(prefix), "invalid MST prefix boundary");
                        key.truncate(prefix);
                        key.push_str(suffix);
                        let Some(prusik_atrepo::Ipld::Link(val_cid)) = fields.get("v") else {
                            panic!("MST entry missing value CID `v`");
                        };
                        stack.push(Walk::Leaf(key.clone(), *val_cid));
                        if let Some(prusik_atrepo::Ipld::Link(right)) = fields.get("t") {
                            stack.push(Walk::Node(*right));
                        }
                    }
                    stack[start..].reverse();
                }
                Walk::Leaf(key, val_cid) => {
                    assert!(
                        key > last_key,
                        "MST keys must strictly increase ({key} <= {last_key})"
                    );
                    assert!(key.contains('/'), "MST key must be collection/rkey");
                    let raw = blocks.get(&val_cid).expect("record block present");
                    let ipld = decode_cbor(raw).expect("record DAG-CBOR");
                    records.insert(key.clone(), prusik_atrepo::ipld_to_json(&ipld));
                    last_key = key;
                }
            }
        }

        (rev.clone(), records)
    }

    block_on(async {
        let mirror_did = ServiceDid::new("did:web:mirror.tangled.network").unwrap();
        let mirror_acc = AccountDid::from(&mirror_did);
        let mirror_signer = K256Signer::from_slice(&[74u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers = vec![mirror_did.clone()];
        });
        h.http.register_did_doc(
            mirror_did.as_str(),
            serde_json::to_vec(&json!({
                "id": mirror_did.as_str(),
                "verificationMethod": [{
                    "id": format!("{}#atproto", mirror_did.as_str()),
                    "type": "Multikey",
                    "controller": mirror_did.as_str(),
                    "publicKeyMultibase": mirror_signer.multikey(),
                }],
                "service": [{
                    "id": "#tangled_indexer",
                    "type": "TangledIndexer",
                    "serviceEndpoint": "https://mirror.tangled.network",
                }]
            }))
            .unwrap(),
        );

        let priv_did = h.create_repo("bobbin-car-priv", true, "bcar-cr-1").await;

        let rl_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.space.refreshLease",
            "bcar-rl-1",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.space.refreshLease",
                        serde_json::to_vec(&json!({ "repo": priv_did })).unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {rl_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // 1. Snapshot immediately after createRepo(private=true)
        let get_tok_1 = h.jwt(
            &mirror_signer,
            &mirror_acc,
            &priv_did,
            "com.atproto.sync.getRepo",
            "bcar-get-1",
        );
        let resp1 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={priv_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {get_tok_1}")),
            )
            .await;
        assert_eq!(resp1.status, StatusCode::OK);
        let (rev1, recs1) = verify_bobbin_car(body_bytes(&resp1), &priv_did);
        let manifest = recs1
            .get("org.tangled.repo.manifest/self")
            .expect("manifest/self present");
        assert_eq!(manifest["$type"], "org.tangled.repo.manifest");
        assert_eq!(manifest["declaration"]["name"], "bobbin-car-priv");
        assert_eq!(manifest["declaration"]["owner"], h.alice.as_str());
        assert_eq!(manifest["visibility"], "private");
        assert_eq!(manifest["contributionPolicy"], "collaborators");
        assert!(manifest["createdAt"].as_str().is_some());
        assert!(recs1.contains_key(&format!(
            "org.tangled.space.indexer.allow/{}",
            mirror_did.as_str()
        )));
        assert!(recs1.contains_key("org.tangled.space.indexer.blocks/self"));

        // 2. Push commits and re-verify CAR snapshot includes
        //    org.tangled.git.refs/self
        let (_c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                c2
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.receivePack",
            "bcar-push-1",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{priv_did}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        let get_tok_2 = h.jwt(
            &mirror_signer,
            &mirror_acc,
            &priv_did,
            "com.atproto.sync.getRepo",
            "bcar-get-2",
        );
        let resp2 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepo")
                    .with_query(format!("did={priv_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {get_tok_2}")),
            )
            .await;
        assert_eq!(resp2.status, StatusCode::OK);
        let (rev2, recs2) = verify_bobbin_car(body_bytes(&resp2), &priv_did);
        assert!(rev2 > rev1, "commit rev must advance after push");
        let refs = recs2
            .get("org.tangled.git.refs/self")
            .expect("git.refs/self present after push");
        assert_eq!(refs["$type"], "org.tangled.git.refs");
        assert_eq!(refs["defaultBranch"], "main");
        let refs_b64 = refs["refs"]["$bytes"]
            .as_str()
            .expect("git.refs `refs` field must be DAG-CBOR bytes");
        let refs_raw = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(refs_b64)
            .expect("valid base64 $bytes");
        let refs_text = std::str::from_utf8(&refs_raw).expect("UTF-8 show-ref text");
        assert!(
            refs_text.contains(&format!("{} refs/heads/main", c2.to_hex())),
            "expected main ref in git.refs, got: {refs_text:?}"
        );
    });
}
