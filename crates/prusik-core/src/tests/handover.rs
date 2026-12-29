use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use prusik_ports::{HttpResponse, RepoMetaStore, Signer};
use prusik_types::{HandoverPhase, RecordCollection, RecordRkey, RepoDid};
use serde_json::{Value, json};
use url::Url;

use super::harness::*;
use crate::CoreRequest;

#[test]
fn m3_handover_foster_and_signed_ack() {
    block_on(async {
        let origin = Harness::with_config(|cfg| {
            cfg.legacy_admin_secret = Some("origin-secret".to_owned());
        });
        let foster = Harness::with_config(|cfg| {
            cfg.hostname = "foster.example.com".to_owned();
            cfg.service_url = Url::parse("https://foster.example.com").unwrap();
            cfg.legacy_admin_secret = Some("foster-secret".to_owned());
        });

        let repo_did_str = origin.create_repo("handover-demo", false, "ho-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // Register repo DID doc on foster pointing to origin's signing key
        foster.http.register_actor_with_pds(
            &repo_did_str,
            "handover.example.com",
            &origin.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        // 1. Seed shadow repo on foster via legacy Basic admin
        let seed_resp = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "manifest": {
                            "owner": origin.alice.as_str(),
                            "name": "handover-demo",
                        },
                        "records": [{
                            "collection": "org.tangled.track.ticket",
                            "rkey": "3lubrptx57d22",
                            "value": {
                                "$type": "org.tangled.track.ticket",
                                "title": "Seeded ticket"
                            }
                        }]
                    }))
                    .unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(
            seed_resp.status,
            StatusCode::OK,
            "body: {:?}",
            seed_resp.body
        );

        // Foster uploadBlob & reMintShadow
        let f_blob = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.uploadBlob",
                    b"foster-blob".to_vec(),
                )
                .with_query(format!("repoDid={repo_did_str}"))
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                )
                .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(f_blob.status, StatusCode::OK);

        let f_remint = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.reMintShadow",
                    serde_json::to_vec(&json!({ "repoDid": repo_did_str })).unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(f_remint.status, StatusCode::OK);

        // 2. Foster ackHandover rejects tampered signature with 403 Forbidden
        let bad_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 64]);
        let bad_ack = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                serde_json::to_vec(&json!({
                    "context": "org.tangled.temp.handover.ack.v1",
                    "repoDid": repo_did_str,
                    "records": 1,
                    "ackedAt": origin.now_secs,
                    "signature": bad_sig,
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(bad_ack.status, StatusCode::FORBIDDEN);

        // 3. Wire origin's MockHttp to capture foster ack, first failing
        //    transiently to verify Pending + 409 conflict + cancel
        let ack_payload = Arc::new(Mutex::new(Option::<Bytes>::None));
        let fail_ack = Arc::new(AtomicBool::new(true));
        let ack_cap = Arc::clone(&ack_payload);
        let fail_ack_flag = Arc::clone(&fail_ack);
        origin.http.set_custom(move |req| {
            if req.url.host_str() != Some("foster.example.com") {
                return None;
            }
            if req.url.path() == "/xrpc/org.tangled.knot.describeKnot" {
                return Some(Ok(HttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({
                            "did": "did:web:foster.example.com",
                            "version": "v0.1.0",
                            "capabilities": ["tangled1.0", "knot-foster"],
                        }))
                        .unwrap(),
                    ),
                }));
            }
            if req.url.path() == "/xrpc/org.tangled.temp.server.ackHandover" {
                *ack_cap.lock().unwrap() = req.body.clone();
                let status = if fail_ack_flag.load(Ordering::SeqCst) {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                };
                return Some(Ok(HttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                }));
            }
            None
        });

        let ho_tok1 = origin.jwt(
            &origin.alice_signer,
            &origin.alice,
            origin.service.knot_id().as_str(),
            "org.tangled.temp.server.handoverRepo",
            "ho-1",
        );
        let ho_running = origin
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.handoverRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "fosterUrl": "https://foster.example.com",
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ho_tok1}")),
            )
            .await;
        assert_eq!(ho_running.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&ho_running)).unwrap()["state"],
            "running"
        );

        // Feed the exact origin-signed ackHandover payload directly into foster
        // -> 200 {} & Acked!
        let signed_body = ack_payload.lock().unwrap().clone().unwrap();
        let foster_ack_ok = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                signed_body.clone(),
            ))
            .await;
        assert_eq!(
            foster_ack_ok.status,
            StatusCode::OK,
            "body: {:?}",
            foster_ack_ok.body
        );
        assert_eq!(
            foster
                .meta
                .get_handover(&repo_did)
                .await
                .unwrap()
                .unwrap()
                .phase,
            HandoverPhase::Acked
        );

        // Re-delivering same ack is idempotent -> 200 {}
        let foster_ack_dup = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                signed_body,
            ))
            .await;
        assert_eq!(foster_ack_dup.status, StatusCode::OK);

        // Second handoverRepo while Pending -> 409 HandoverConflict
        let ho_tok2 = origin.jwt(
            &origin.alice_signer,
            &origin.alice,
            origin.service.knot_id().as_str(),
            "org.tangled.temp.server.handoverRepo",
            "ho-2",
        );
        let ho_conflict = origin
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.handoverRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "fosterUrl": "https://foster.example.com",
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ho_tok2}")),
            )
            .await;
        assert_eq!(ho_conflict.status, StatusCode::CONFLICT);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&ho_conflict)).unwrap()["error"],
            "HandoverConflict"
        );

        // cancelHandover transitions Pending -> Cancelled
        let cancel_tok = origin.jwt(
            &origin.alice_signer,
            &origin.alice,
            origin.service.knot_id().as_str(),
            "org.tangled.temp.server.cancelHandover",
            "ho-cancel",
        );
        let cancelled = origin
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.cancelHandover",
                    serde_json::to_vec(&json!({ "repoDid": repo_did_str })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {cancel_tok}")),
            )
            .await;
        assert_eq!(cancelled.status, StatusCode::OK);
        assert_eq!(
            origin
                .meta
                .get_handover(&repo_did)
                .await
                .unwrap()
                .unwrap()
                .phase,
            HandoverPhase::Cancelled
        );

        // Retry with healthy foster -> Completed ("done")
        fail_ack.store(false, Ordering::SeqCst);
        let ho_tok3 = origin.jwt(
            &origin.alice_signer,
            &origin.alice,
            origin.service.knot_id().as_str(),
            "org.tangled.temp.server.handoverRepo",
            "ho-3",
        );
        let ho_done = origin
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.handoverRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "fosterUrl": "https://foster.example.com",
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ho_tok3}")),
            )
            .await;
        assert_eq!(ho_done.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&ho_done)).unwrap()["state"],
            "done"
        );
    });
}

#[test]
fn m3_audit_handover_empty_superseded_cbor_seed_record_alias_and_retired_shadow() {
    block_on(async {
        let origin = Harness::with_config(|cfg| {
            cfg.legacy_admin_secret = Some("origin-secret".to_owned());
        });
        let foster = Harness::with_config(|cfg| {
            cfg.hostname = "foster.example.com".to_owned();
            cfg.service_url = Url::parse("https://foster.example.com").unwrap();
            cfg.legacy_admin_secret = Some("foster-secret".to_owned());
        });

        let repo_did_str = origin
            .create_repo("handover-wire", false, "audit4-cr")
            .await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // 1. Canonical DAG-CBOR encoding MUST omit `superseded` when empty.
        let cbor_none = crate::repo::handover::encode_handover_ack_cbor(
            crate::repo::handover::HANDOVER_ACK_CONTEXT,
            &repo_did,
            1,
            origin.now_secs,
            None,
        )
        .unwrap();
        let cbor_empty = crate::repo::handover::encode_handover_ack_cbor(
            crate::repo::handover::HANDOVER_ACK_CONTEXT,
            &repo_did,
            1,
            origin.now_secs,
            Some(&[]),
        )
        .unwrap();
        let non_empty = vec![format!("at://{repo_did_str}/org.tangled.track.ticket/1")];
        let cbor_non_empty = crate::repo::handover::encode_handover_ack_cbor(
            crate::repo::handover::HANDOVER_ACK_CONTEXT,
            &repo_did,
            1,
            origin.now_secs,
            Some(&non_empty),
        )
        .unwrap();
        assert_eq!(
            cbor_none, cbor_empty,
            "empty superseded slice must encode identically to None"
        );
        assert_ne!(cbor_none, cbor_non_empty);

        foster.http.register_actor_with_pds(
            &repo_did_str,
            "handover-wire.example.com",
            &origin.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        // 2. seedRepo accepts knot2's `record` field (plus extra knot2 fields)
        let seed_with_record = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "manifest": {
                            "declaration": {
                                "owner": origin.alice.as_str(),
                                "name": "handover-wire",
                            }
                        },
                        "records": [{
                            "collection": "org.tangled.track.ticket",
                            "rkey": "3lubrptx57d23",
                            "author": origin.alice.as_str(),
                            "createdAt": origin.now_secs,
                            "record": {
                                "$type": "org.tangled.track.ticket",
                                "title": "Knot2 wire-schema record"
                            }
                        }]
                    }))
                    .unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(
            seed_with_record.status,
            StatusCode::OK,
            "body: {:?}",
            seed_with_record.body
        );
        assert!(
            foster
                .meta
                .record(
                    &repo_did,
                    &RecordCollection::new("org.tangled.track.ticket").unwrap(),
                    &RecordRkey::new("3lubrptx57d23").unwrap(),
                )
                .await
                .unwrap()
                .is_some()
        );

        // 3. Foster ackHandover with `"superseded": []` verifies signature over
        //    canonical CBOR omitting `superseded`!
        let sig = origin.knot_signer.sign_secp256k1(&cbor_none).unwrap();
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig);
        let ack_resp = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                serde_json::to_vec(&json!({
                    "context": crate::repo::handover::HANDOVER_ACK_CONTEXT,
                    "repoDid": repo_did_str,
                    "records": 1,
                    "ackedAt": origin.now_secs,
                    "signature": sig_b64,
                    "superseded": [],
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(ack_resp.status, StatusCode::OK, "body: {:?}", ack_resp.body);

        // 4. Once retired (`Acked`), seedRepo / uploadBlob / reMintShadow MUST
        //    refuse writes with 409 HandoverConflict!
        let seed_after_ack = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "manifest": {
                            "declaration": {
                                "owner": origin.alice.as_str(),
                                "name": "handover-wire",
                            }
                        },
                        "records": []
                    }))
                    .unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(seed_after_ack.status, StatusCode::CONFLICT);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&seed_after_ack)).unwrap()["error"],
            "HandoverConflict"
        );

        let blob_after_ack = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.uploadBlob",
                    b"late-blob".to_vec(),
                )
                .with_query(format!("repoDid={repo_did_str}"))
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                )
                .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(blob_after_ack.status, StatusCode::CONFLICT);

        let remint_after_ack = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.reMintShadow",
                    serde_json::to_vec(&json!({ "repoDid": repo_did_str })).unwrap(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "foster-secret"),
                ),
            )
            .await;
        assert_eq!(remint_after_ack.status, StatusCode::CONFLICT);
    });
}
