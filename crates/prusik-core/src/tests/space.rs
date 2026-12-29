use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_atrepo::decode as decode_cbor;
use prusik_git::{write_flush, write_str};
use prusik_ports::{
    HttpResponse, RecordCommitTx, RecordWrite, RecordWriteKind, RegistryStore, RepoMetaStore,
    SwapCondition,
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
        assert_eq!(idx_val["version"], 1);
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
            StatusCode::OK,
            "trusted indexer keeps default read access"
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
