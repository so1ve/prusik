use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, Method, StatusCode, header};
use prusik_atproto::repo::{Ipld, encode as encode_cbor};
use prusik_ports::{HttpResponse, RepoMetaStore, Signer};
use prusik_types::{HandoverPhase, RecordCollection, RecordRkey, RepoDid};
use serde_json::{Value, json};
use url::Url;

use super::harness::*;

async fn handover_pair(name: &str) -> (Harness, Harness, String, RepoDid, String) {
    let origin = Harness::with_config(|cfg| cfg.admin_secret = Some("origin-secret".into()));
    let foster = Harness::with_config(|cfg| {
        cfg.hostname = "foster.example.com".into();
        cfg.service_url = Url::parse("https://foster.example.com").unwrap();
        cfg.admin_secret = Some("foster-secret".into());
    });
    let did_str = origin.create_repo(name, false).await;
    let did = RepoDid::new(&did_str).unwrap();
    let knot_url = "https://knot.example.com";
    foster.register_actor_with_pds(
        &did_str,
        "handover.example.com",
        &origin.knot_signer,
        knot_url,
        Some(knot_url),
    );

    (
        origin,
        foster,
        did_str,
        did,
        basic_header("admin", "foster-secret"),
    )
}

fn sign_ack(origin: &Harness, repo_did: &str, records: i128, acked_at: i64) -> String {
    let cbor = encode_cbor(&Ipld::Map(BTreeMap::from([
        ("ackedAt".into(), Ipld::Integer(acked_at.into())),
        (
            "context".into(),
            Ipld::String("org.tangled.temp.handover.ack.v1".into()),
        ),
        ("records".into(), Ipld::Integer(records)),
        ("repoDid".into(), Ipld::String(repo_did.into())),
    ])))
    .unwrap();

    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(origin.knot_signer.sign_secp256k1(&cbor).unwrap())
}

async fn assert_single_version(foster: &Harness, uri: &str, editor: &str, created_at: &str) {
    let enc =
        percent_encoding::utf8_percent_encode(uri, percent_encoding::NON_ALPHANUMERIC).to_string();
    let j = ok_json(
        &foster
            .get(
                "/xrpc/org.tangled.repo.listRecordVersions",
                Some(&format!("uri={enc}")),
            )
            .await,
    );

    assert_eq!(j["total"], 1);
    assert_eq!(j["versions"][0]["editor"], editor);
    assert_eq!(j["versions"][0]["createdAt"], created_at);
}

#[test]
fn handover_foster_seed_description_signed_ack_cancel_and_idempotency() {
    block_on(async {
        let (origin, foster, did_str, repo_did, f_auth) = handover_pair("handover-demo").await;
        let desc = "Seeded foster description";

        // 1. seedRepo preserves manifest.description on HostedRepo &
        //    synthesized manifest/self, plus uploadBlob & reMintShadow.
        let seed_body = serde_json::to_vec(&json!({
            "repoDid": did_str,
            "manifest": { "owner": origin.alice.as_str(), "name": "handover-demo", "description": desc },
            "records": [{ "collection": "org.tangled.track.ticket", "rkey": "3lubrptx57d22", "value": { "$type": "org.tangled.track.ticket", "title": "Seeded" } }]
        }))
        .unwrap();
        assert_ok(
            &foster
                .post_raw(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    seed_body,
                    Some(&f_auth),
                )
                .await,
        );
        assert_eq!(
            foster
                .meta
                .get_repo(&repo_did)
                .await
                .unwrap()
                .unwrap()
                .description
                .as_deref(),
            Some(desc)
        );

        let mq = format!("repo={did_str}&collection=org.tangled.repo.manifest&rkey=self");
        assert_eq!(
            ok_json(
                &foster
                    .get("/xrpc/com.atproto.repo.getRecord", Some(&mq))
                    .await
            )["value"]["description"],
            desc
        );

        let up_q = format!("repoDid={did_str}");
        let up_hdrs = [
            (header::AUTHORIZATION, f_auth.as_str()),
            (header::CONTENT_TYPE, "text/plain"),
        ];
        assert_ok(
            &foster
                .req(
                    Method::POST,
                    "/xrpc/org.tangled.temp.server.uploadBlob",
                    Some(&up_q),
                    &up_hdrs,
                    &b"foster-blob"[..],
                )
                .await,
        );

        let remint = serde_json::to_vec(&json!({ "repoDid": did_str })).unwrap();
        assert_ok(
            &foster
                .post_raw(
                    "/xrpc/org.tangled.temp.server.reMintShadow",
                    remint,
                    Some(&f_auth),
                )
                .await,
        );

        // 2. Tampered ack rejected (403); origin handoverRepo fails transiently
        //    -> Pending -> conflict (409) -> cancel -> retry done.
        let bad_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 64]);
        let bad_ack = serde_json::to_vec(&json!({ "context": "org.tangled.temp.handover.ack.v1", "repoDid": did_str, "records": 1, "ackedAt": origin.now_secs, "signature": bad_sig })).unwrap();
        assert_status(
            &foster
                .post_raw("/xrpc/org.tangled.temp.server.ackHandover", bad_ack, None)
                .await,
            StatusCode::FORBIDDEN,
        );

        let ack_payload = Arc::new(Mutex::new(None::<Bytes>));
        let fail_ack = Arc::new(AtomicBool::new(true));
        let (cap, fail_c) = (Arc::clone(&ack_payload), Arc::clone(&fail_ack));

        origin.http.set_handler(move |req| {
            if req.url.host_str() != Some("foster.example.com") {
                return None;
            }

            match req.url.path() {
                "/xrpc/org.tangled.knot.describeKnot" => Some(Ok(prusik_testutil::ok_json_response(&json!({ "did": "did:web:foster.example.com", "version": "v0.1.0", "capabilities": ["tangled1.0", "knot-foster"] })))),
                "/xrpc/org.tangled.temp.server.ackHandover" => {
                    *cap.lock().unwrap() = req.body.clone();
                    let status = if fail_c.load(Ordering::SeqCst) { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK };
                    Some(Ok(HttpResponse { status, headers: HeaderMap::new(), body: Bytes::from_static(b"{}") }))
                }
                _ => None,
            }
        });

        let ho_body = json!({ "repoDid": did_str, "fosterUrl": "https://foster.example.com" });
        let ho_run = ok_json(
            &origin
                .alice_post(
                    origin.knot(),
                    "org.tangled.temp.server.handoverRepo",
                    &ho_body,
                )
                .await,
        );
        assert_eq!(ho_run["state"], "running");

        // Deliver origin-signed ack directly to foster -> Acked; re-delivering
        // same valid ack is idempotent; bogus signature with older ackedAt=0
        // MUST still return 403.
        let signed = ack_payload.lock().unwrap().clone().unwrap();
        assert_ok(
            &foster
                .post_raw(
                    "/xrpc/org.tangled.temp.server.ackHandover",
                    signed.clone(),
                    None,
                )
                .await,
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
        assert_ok(
            &foster
                .post_raw("/xrpc/org.tangled.temp.server.ackHandover", signed, None)
                .await,
        );

        let bogus = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x55u8; 64]);
        let bogus_ack = serde_json::to_vec(&json!({ "context": "org.tangled.temp.handover.ack.v1", "repoDid": did_str, "records": 2, "ackedAt": 0, "signature": bogus })).unwrap();
        assert_status(
            &foster
                .post_raw("/xrpc/org.tangled.temp.server.ackHandover", bogus_ack, None)
                .await,
            StatusCode::FORBIDDEN,
        );

        let conflict = origin
            .alice_post(
                origin.knot(),
                "org.tangled.temp.server.handoverRepo",
                &ho_body,
            )
            .await;
        assert_err(&conflict, StatusCode::CONFLICT, "HandoverConflict");

        assert_ok(
            &origin
                .alice_post(
                    origin.knot(),
                    "org.tangled.temp.server.cancelHandover",
                    &json!({ "repoDid": did_str }),
                )
                .await,
        );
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

        fail_ack.store(false, Ordering::SeqCst);
        let ho_done = ok_json(
            &origin
                .alice_post(
                    origin.knot(),
                    "org.tangled.temp.server.handoverRepo",
                    &ho_body,
                )
                .await,
        );

        assert_eq!(ho_done["state"], "done");
    });
}

#[test]
fn foster_seed_preserves_manifest_and_record_versions_and_ack_omits_empty_superseded() {
    block_on(async {
        let (origin, foster, did_str, repo_did, f_auth) = handover_pair("handover-wire").await;

        let seed_payload: Value = json!({
            "repoDid": did_str,
            "manifest": { "declaration": { "owner": origin.alice.as_str(), "name": "handover-wire" } },
            "records": [
                {
                    "collection": "org.tangled.repo.manifest",
                    "rkey": "self",
                    "record": {
                        "$type": "org.tangled.repo.manifest",
                        "declaration": { "$type": "org.tangled.repo.manifest#declaration", "owner": origin.alice.as_str(), "name": "handover-wire" },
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
        });

        let seed_bytes = serde_json::to_vec(&seed_payload).unwrap();
        assert_ok(
            &foster
                .post_raw(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    seed_bytes,
                    Some(&f_auth),
                )
                .await,
        );

        let tcol = RecordCollection::new("org.tangled.track.ticket").unwrap();
        let trk = RecordRkey::new("3lubrptx57d23").unwrap();
        assert!(
            foster
                .meta
                .record(&repo_did, &tcol, &trk)
                .await
                .unwrap()
                .is_some()
        );

        assert_single_version(
            &foster,
            &format!("at://{did_str}/org.tangled.repo.manifest/self"),
            origin.alice.as_str(),
            "2025-02-03T04:05:06Z",
        )
        .await;
        assert_single_version(
            &foster,
            &format!("at://{did_str}/org.tangled.track.ticket/3lubrptx57d23"),
            origin.bob.as_str(),
            "2025-02-04T05:06:07Z",
        )
        .await;

        // ackHandover with `"superseded": []` verifies over CBOR omitting
        // `superseded`, then locks shadow repo (409).
        let sig = sign_ack(&origin, &did_str, 2, origin.now_secs);
        let ack_bytes = serde_json::to_vec(&json!({ "context": "org.tangled.temp.handover.ack.v1", "repoDid": did_str, "records": 2, "ackedAt": origin.now_secs, "signature": sig, "superseded": [] })).unwrap();
        assert_ok(
            &foster
                .post_raw("/xrpc/org.tangled.temp.server.ackHandover", ack_bytes, None)
                .await,
        );

        let late_seed = serde_json::to_vec(&json!({ "repoDid": did_str, "manifest": { "declaration": { "owner": origin.alice.as_str(), "name": "handover-wire" } }, "records": [] })).unwrap();
        let late_remint = serde_json::to_vec(&json!({ "repoDid": did_str })).unwrap();
        let up_q = format!("repoDid={did_str}");
        let up_hdrs = [
            (header::AUTHORIZATION, f_auth.as_str()),
            (header::CONTENT_TYPE, "text/plain"),
        ];

        for r in [
            foster
                .post_raw(
                    "/xrpc/org.tangled.temp.server.seedRepo",
                    late_seed,
                    Some(&f_auth),
                )
                .await,
            foster
                .req(
                    Method::POST,
                    "/xrpc/org.tangled.temp.server.uploadBlob",
                    Some(&up_q),
                    &up_hdrs,
                    &b"late"[..],
                )
                .await,
            foster
                .post_raw(
                    "/xrpc/org.tangled.temp.server.reMintShadow",
                    late_remint,
                    Some(&f_auth),
                )
                .await,
        ] {
            assert_err(&r, StatusCode::CONFLICT, "HandoverConflict");
        }
    });
}
