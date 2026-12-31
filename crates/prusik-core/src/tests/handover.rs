use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use prusik_atproto::repo::{Ipld, encode as encode_cbor};
use prusik_ports::{HttpResponse, RepoMetaStore, Signer};
use prusik_types::{HandoverPhase, RecordCollection, RecordRkey, RepoDid};
use serde_json::json;
use url::Url;

use super::harness::*;
use crate::CoreRequest;

#[test]
fn handover_foster_and_signed_ack() {
    block_on(async {
        let origin = Harness::with_config(|cfg| {
            cfg.admin_secret = Some("origin-secret".to_owned());
        });
        let foster = Harness::with_config(|cfg| {
            cfg.hostname = "foster.example.com".to_owned();
            cfg.service_url = Url::parse("https://foster.example.com").unwrap();
            cfg.admin_secret = Some("foster-secret".to_owned());
        });

        let repo_did_str = origin.create_repo("handover-demo", false, "ho-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        foster.register_actor_with_pds(
            &repo_did_str,
            "handover.example.com",
            &origin.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        let foster_auth = basic_header("admin", "foster-secret");

        // 1. Seed shadow repo on foster via HTTP Basic admin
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
                .with_header(header::AUTHORIZATION, &foster_auth),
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
                .with_header(header::AUTHORIZATION, &foster_auth)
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
                .with_header(header::AUTHORIZATION, &foster_auth),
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
        origin.http.set_handler(move |req| {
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

        let ho_running = origin
            .post_xrpc_authed(
                "org.tangled.temp.server.handoverRepo",
                &json!({
                    "repoDid": repo_did_str,
                    "fosterUrl": "https://foster.example.com",
                }),
                &origin.alice_signer,
                &origin.alice,
                origin.service.knot_id.as_str(),
                "ho-1",
            )
            .await;
        assert_eq!(ho_running.status, StatusCode::OK);
        assert_eq!(json_body(&ho_running)["state"], "running");

        // Feed origin-signed ackHandover payload directly into foster -> Acked!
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
        assert_eq!(
            foster
                .service
                .handle_http(CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.ackHandover",
                    signed_body,
                ))
                .await
                .status,
            StatusCode::OK
        );

        // Second handoverRepo while Pending -> 409 HandoverConflict
        let ho_conflict = origin
            .post_xrpc_authed(
                "org.tangled.temp.server.handoverRepo",
                &json!({
                    "repoDid": repo_did_str,
                    "fosterUrl": "https://foster.example.com",
                }),
                &origin.alice_signer,
                &origin.alice,
                origin.service.knot_id.as_str(),
                "ho-2",
            )
            .await;
        assert_eq!(ho_conflict.status, StatusCode::CONFLICT);
        assert_eq!(json_body(&ho_conflict)["error"], "HandoverConflict");

        // cancelHandover transitions Pending -> Cancelled
        let cancelled = origin
            .post_xrpc_authed(
                "org.tangled.temp.server.cancelHandover",
                &json!({ "repoDid": repo_did_str }),
                &origin.alice_signer,
                &origin.alice,
                origin.service.knot_id.as_str(),
                "ho-cancel",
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
        let ho_done = origin
            .post_xrpc_authed(
                "org.tangled.temp.server.handoverRepo",
                &json!({
                    "repoDid": repo_did_str,
                    "fosterUrl": "https://foster.example.com",
                }),
                &origin.alice_signer,
                &origin.alice,
                origin.service.knot_id.as_str(),
                "ho-3",
            )
            .await;
        assert_eq!(ho_done.status, StatusCode::OK);
        assert_eq!(json_body(&ho_done)["state"], "done");
    });
}

#[test]
fn foster_seed_preserves_manifest_and_record_versions_and_ack_omits_empty_superseded() {
    block_on(async {
        let origin = Harness::with_config(|cfg| {
            cfg.admin_secret = Some("origin-secret".to_owned());
        });
        let foster = Harness::with_config(|cfg| {
            cfg.hostname = "foster.example.com".to_owned();
            cfg.service_url = Url::parse("https://foster.example.com").unwrap();
            cfg.admin_secret = Some("foster-secret".to_owned());
        });

        let repo_did_str = origin
            .create_repo("handover-wire", false, "audit4-cr")
            .await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        foster.register_actor_with_pds(
            &repo_did_str,
            "handover-wire.example.com",
            &origin.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        let foster_auth = basic_header("admin", "foster-secret");

        // 1. seedRepo supplying explicit manifest/self and ticket with
        //    per-record `x-tngl-editor` & `createdAt` must NOT synthesize a
        //    duplicate default manifest v1 and must preserve per-record version
        //    metadata.
        let seed_resp = foster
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
                        "records": [
                            {
                                "collection": "org.tangled.repo.manifest",
                                "rkey": "self",
                                "record": {
                                    "$type": "org.tangled.repo.manifest",
                                    "declaration": {
                                        "$type": "org.tangled.repo.manifest#declaration",
                                        "owner": origin.alice.as_str(),
                                        "name": "handover-wire",
                                    },
                                    "description": "Transferred manifest",
                                    "contributionPolicy": "anyone",
                                    "visibility": "public",
                                    "x-tngl-editor": origin.alice.as_str(),
                                    "createdAt": "2025-02-03T04:05:06Z",
                                }
                            },
                            {
                                "collection": "org.tangled.track.ticket",
                                "rkey": "3lubrptx57d23",
                                "record": {
                                    "$type": "org.tangled.track.ticket",
                                    "title": "Knot2 wire-schema record",
                                    "x-tngl-editor": origin.bob.as_str(),
                                    "createdAt": "2025-02-04T05:06:07Z",
                                }
                            }
                        ]
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &foster_auth),
            )
            .await;
        assert_eq!(
            seed_resp.status,
            StatusCode::OK,
            "body: {:?}",
            seed_resp.body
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

        let manifest_uri = percent_encoding::utf8_percent_encode(
            &format!("at://{repo_did_str}/org.tangled.repo.manifest/self"),
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        let manifest_vers = foster
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={manifest_uri}")),
            )
            .await;
        assert_eq!(manifest_vers.status, StatusCode::OK);
        let mv_json = json_body(&manifest_vers);
        assert_eq!(
            mv_json["total"], 1,
            "explicit manifest/self in seedRepo must not create a duplicate placeholder v1"
        );
        assert_eq!(mv_json["versions"][0]["editor"], origin.alice.as_str());
        assert_eq!(mv_json["versions"][0]["createdAt"], "2025-02-03T04:05:06Z");

        let ticket_uri = percent_encoding::utf8_percent_encode(
            &format!("at://{repo_did_str}/org.tangled.track.ticket/3lubrptx57d23"),
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        let ticket_vers = foster
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={ticket_uri}")),
            )
            .await;
        assert_eq!(ticket_vers.status, StatusCode::OK);
        let tv_json = json_body(&ticket_vers);
        assert_eq!(tv_json["total"], 1);
        assert_eq!(tv_json["versions"][0]["editor"], origin.bob.as_str());
        assert_eq!(tv_json["versions"][0]["createdAt"], "2025-02-04T05:06:07Z");

        // 2. Foster ackHandover with `"superseded": []` verifies signature over
        //    independent canonical DAG-CBOR omitting `superseded`!
        let ack_cbor = encode_cbor(&Ipld::Map(BTreeMap::from([
            (
                "ackedAt".to_owned(),
                Ipld::Integer(i128::from(origin.now_secs)),
            ),
            (
                "context".to_owned(),
                Ipld::String("org.tangled.temp.handover.ack.v1".to_owned()),
            ),
            ("records".to_owned(), Ipld::Integer(2)),
            ("repoDid".to_owned(), Ipld::String(repo_did_str.clone())),
        ])))
        .unwrap();
        let sig = origin.knot_signer.sign_secp256k1(&ack_cbor).unwrap();
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig);
        let ack_resp = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                serde_json::to_vec(&json!({
                    "context": "org.tangled.temp.handover.ack.v1",
                    "repoDid": repo_did_str,
                    "records": 2,
                    "ackedAt": origin.now_secs,
                    "signature": sig_b64,
                    "superseded": [],
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(ack_resp.status, StatusCode::OK, "body: {:?}", ack_resp.body);

        // 3. Once retired (`Acked`), seedRepo / uploadBlob / reMintShadow MUST
        //    refuse writes with 409 HandoverConflict!
        for req in [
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
            ),
            CoreRequest::post(
                "/xrpc/org.tangled.temp.server.uploadBlob",
                b"late-blob".to_vec(),
            )
            .with_query(format!("repoDid={repo_did_str}"))
            .with_header(header::CONTENT_TYPE, "text/plain"),
            CoreRequest::post(
                "/xrpc/org.tangled.temp.server.reMintShadow",
                serde_json::to_vec(&json!({ "repoDid": repo_did_str })).unwrap(),
            ),
        ] {
            let resp = foster
                .service
                .handle_http(req.with_header(header::AUTHORIZATION, &foster_auth))
                .await;
            assert_eq!(resp.status, StatusCode::CONFLICT);
            assert_eq!(json_body(&resp)["error"], "HandoverConflict");
        }
    });
}

#[test]
fn ack_handover_verifies_signature_before_idempotent_return_and_seed_preserves_description() {
    block_on(async {
        let origin = Harness::new();
        let foster = Harness::with_config(|cfg| {
            cfg.hostname = "foster.example.com".to_owned();
            cfg.service_url = Url::parse("https://foster.example.com").unwrap();
            cfg.admin_secret = Some("foster-secret".to_owned());
        });

        let repo_did_str = origin.create_repo("desc-ack-demo", false, "da-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        foster.register_actor_with_pds(
            &repo_did_str,
            "desc-ack.example.com",
            &origin.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        let foster_auth = basic_header("admin", "foster-secret");
        let desc = "Seeded foster description";
        let seed_resp = foster
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    serde_json::to_vec(&json!({
                        "repoDid": repo_did_str,
                        "manifest": {
                            "owner": origin.alice.as_str(),
                            "name": "desc-ack-demo",
                            "description": desc,
                        },
                        "records": []
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &foster_auth),
            )
            .await;
        assert_eq!(seed_resp.status, StatusCode::OK);

        // Both HostedRepo and the synthesized manifest/self record preserve
        // `manifest.description`.
        let hosted = foster.meta.get_repo(&repo_did).await.unwrap().unwrap();
        assert_eq!(hosted.description.as_deref(), Some(desc));
        let manifest_resp = foster
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.getRecord").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.repo.manifest&rkey=self"
                )),
            )
            .await;
        assert_eq!(manifest_resp.status, StatusCode::OK);
        assert_eq!(json_body(&manifest_resp)["value"]["description"], desc);

        // Valid signed ack succeeds and retires the shadow repo.
        let ack_cbor = encode_cbor(&Ipld::Map(BTreeMap::from([
            ("ackedAt".to_owned(), Ipld::Integer(origin.now_secs.into())),
            (
                "context".to_owned(),
                Ipld::String("org.tangled.temp.handover.ack.v1".to_owned()),
            ),
            ("records".to_owned(), Ipld::Integer(2)),
            ("repoDid".to_owned(), Ipld::String(repo_did_str.clone())),
        ])))
        .unwrap();
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(origin.knot_signer.sign_secp256k1(&ack_cbor).unwrap());
        let ok_ack = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                serde_json::to_vec(&json!({
                    "context": "org.tangled.temp.handover.ack.v1",
                    "repoDid": repo_did_str,
                    "records": 2,
                    "ackedAt": origin.now_secs,
                    "signature": sig_b64,
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(ok_ack.status, StatusCode::OK);

        // Bogus signature with older `ackedAt: 0` MUST be rejected with 403
        // instead of hitting the idempotent Acked early return.
        let bogus_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x55u8; 64]);
        let bad_ack = foster
            .service
            .handle_http(CoreRequest::post(
                "/xrpc/org.tangled.temp.server.ackHandover",
                serde_json::to_vec(&json!({
                    "context": "org.tangled.temp.handover.ack.v1",
                    "repoDid": repo_did_str,
                    "records": 2,
                    "ackedAt": 0,
                    "signature": bogus_sig,
                }))
                .unwrap(),
            ))
            .await;
        assert_eq!(bad_ack.status, StatusCode::FORBIDDEN);
    });
}
