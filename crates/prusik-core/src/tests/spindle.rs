use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_git::{PktLine, SidebandChannel, parse_pkt_lines, parse_sideband};
use prusik_ports::{HttpResponse, RepoMetaStore};
use prusik_testutil::git_fixtures::pkt_line;
use prusik_types::{
    ObjectFormat, Oid, RecordBody, RecordCollection, RecordRkey, RepoDid, ServiceDid,
};
use serde_json::{Value, json};

use super::harness::*;
use crate::CoreRequest;
use crate::access::policy;
use crate::domain::spindle::{MAX_SPINDLE_EVENT_BYTES, MAX_SPINDLE_MESSAGE_CHARS};

#[derive(Clone, Debug)]
struct CapturedRequest {
    url: String,
    host: String,
    path: String,
    auth: Option<String>,
    body_bytes: Bytes,
}

impl CapturedRequest {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body_bytes).unwrap()
    }
}

fn build_receive_pack_body_with_options(
    old_oid: Oid,
    new_oid: Oid,
    ref_name: &str,
    caps: &str,
    push_options: &[&str],
    pack_bytes: &[u8],
) -> Vec<u8> {
    let mut body = pkt_line(format!("{old_oid} {new_oid} {ref_name}\0{caps}\n").as_bytes());
    body.extend_from_slice(b"0000");
    for opt in push_options {
        body.extend_from_slice(&pkt_line(format!("{opt}\n").as_bytes()));
    }
    body.extend_from_slice(b"0000");
    body.extend_from_slice(pack_bytes);
    body
}

fn parse_sideband_channels(body: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut data_buf = Vec::new();
    let mut progress_lines = Vec::new();
    for frame in parse_pkt_lines(body, None) {
        let (pkt, _) = frame.unwrap();
        if let PktLine::Data(payload) = pkt {
            let (channel, chunk) = parse_sideband(payload).unwrap();
            match channel {
                SidebandChannel::Data => data_buf.extend_from_slice(chunk),
                SidebandChannel::Progress => {
                    progress_lines.push(String::from_utf8(chunk.to_vec()).unwrap());
                }
                SidebandChannel::Error => panic!("unexpected sideband error frame"),
            }
        }
    }
    (data_buf, progress_lines)
}

#[test]
fn spindle_push_notify_event_jwt_payload_sideband_progress_size_cap_and_retry() {
    block_on(async {
        let spindle_did = ServiceDid::new("did:web:spindle.example.com").unwrap();
        let spindle_signer = K256Signer::from_slice(&[81u8; 32]).unwrap();
        let retry_queue = Arc::new(MemNotifyRetryQueue::default());
        let retry_queue_cfg = Arc::clone(&retry_queue);

        let h = Harness::with_config(move |cfg| {
            cfg.notify_retry = Some(retry_queue_cfg);
        });
        h.register_spindle(
            spindle_did.as_str(),
            &spindle_signer,
            Some("https://spindle.example.com"),
        );

        let captured = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
        let mode = Arc::new(Mutex::new("ok_multiline"));
        let cap_clone = Arc::clone(&captured);
        let mode_clone = Arc::clone(&mode);
        h.http.set_handler(move |req| {
            if req.url.host_str() == Some("spindle.example.com")
                && req.url.path().starts_with("/xrpc/")
            {
                cap_clone.lock().unwrap().push(CapturedRequest {
                    url: req.url.to_string(),
                    host: req.url.host_str().unwrap_or("").to_owned(),
                    path: req.url.path().to_owned(),
                    auth: req
                        .headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                    body_bytes: req.body.clone().unwrap_or_default(),
                });
                let current_mode = *mode_clone.lock().unwrap();
                return Some(match current_mode {
                    "ok_multiline" => Ok(prusik_testutil::ok_json_response(&json!({
                        "ci": {
                            "pipelines": ["build", "test"],
                            "message": "queued 2 pipelines\nhttps://spindle.example.com/run/42"
                        }
                    }))),
                    "ok_long_msg" => {
                        let long_msg = "a".repeat(MAX_SPINDLE_MESSAGE_CHARS + 250);
                        Ok(prusik_testutil::ok_json_response(&json!({
                            "ci": { "message": long_msg }
                        })))
                    }
                    "ok_malformed_json" => {
                        Ok(prusik_testutil::ok_bytes_response(&b"{not-valid-json"[..]))
                    }
                    "503" => Ok(HttpResponse {
                        status: StatusCode::SERVICE_UNAVAILABLE,
                        headers: HeaderMap::new(),
                        body: Bytes::new(),
                    }),
                    _ => Ok(prusik_testutil::ok_json_response(&json!({}))),
                });
            }
            None
        });

        let knot_id = h.service.knot_id.as_str().to_owned();
        let create_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "spindle-pub",
                    "private": false,
                    "spindle": spindle_did.as_str(),
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "sp-pub-cr",
            )
            .await;
        assert_eq!(create_resp.status, StatusCode::OK);
        let pub_did_str = json_body(&create_resp)["did"].as_str().unwrap().to_owned();
        let pub_did = RepoDid::new(&pub_did_str).unwrap();

        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = Oid::null(ObjectFormat::Sha1);

        // 1. Push with side-band-64k + push-options -> verifies URL, Knot JWT,
        //    JSON shape, and multi-line ci.message echoed on sideband channel
        //    2.
        let body1 = build_receive_pack_body_with_options(
            null_oid,
            c1,
            "refs/heads/main",
            "report-status side-band-64k push-options",
            &["ci.skip=false", "env=staging"],
            &pack,
        );
        let tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did_str,
            "org.tangled.git.receivePack",
            "sp-push-1",
        );
        let resp1 = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{pub_did_str}/git-receive-pack"), body1)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok1}")),
            )
            .await;
        assert_eq!(resp1.status, StatusCode::OK);

        let (data1, progress1) = parse_sideband_channels(body_bytes(&resp1));
        let data1_str = String::from_utf8_lossy(&data1);
        assert!(data1_str.contains("unpack ok"));
        assert!(data1_str.contains("ok refs/heads/main"));
        assert_eq!(
            progress1,
            vec![
                "queued 2 pipelines\n".to_owned(),
                "https://spindle.example.com/run/42\n".to_owned(),
            ]
        );

        {
            let calls = captured.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(
                calls[0].url,
                "https://spindle.example.com/xrpc/org.tangled.event.notifyEvent"
            );
            h.verify_knot_jwt(
                calls[0].auth.as_deref().unwrap(),
                spindle_did.as_str(),
                "org.tangled.event.notifyEvent",
            );
            assert_eq!(
                calls[0].json(),
                json!({
                    "repo": pub_did_str,
                    "event": {
                        "$type": "org.tangled.event.push",
                        "repo": pub_did_str,
                        "ref": "refs/heads/main",
                        "oldSha": null_oid.to_hex(),
                        "newSha": c1.to_hex(),
                        "actor": h.alice.as_str(),
                        "pushOptions": ["ci.skip=false", "env=staging"],
                    }
                })
            );
        }
        assert!(retry_queue.jobs().is_empty());

        // 2. Oversized pushOptions (> 8 KiB) dropped cleanly; long ci.message
        //    capped to MAX_SPINDLE_MESSAGE_CHARS.
        captured.lock().unwrap().clear();
        *mode.lock().unwrap() = "ok_long_msg";
        let huge_opt = format!("note={}", "x".repeat(MAX_SPINDLE_EVENT_BYTES + 100));
        let body2 = build_receive_pack_body_with_options(
            c1,
            c2,
            "refs/heads/main",
            "report-status side-band-64k push-options",
            &[huge_opt.as_str()],
            &[],
        );
        let tok2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did_str,
            "org.tangled.git.receivePack",
            "sp-push-2",
        );
        let resp2 = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{pub_did_str}/git-receive-pack"), body2)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok2}")),
            )
            .await;
        assert_eq!(resp2.status, StatusCode::OK);
        let (_data2, progress2) = parse_sideband_channels(body_bytes(&resp2));
        assert_eq!(progress2.len(), 1);
        assert_eq!(
            progress2[0].trim_end_matches('\n').chars().count(),
            MAX_SPINDLE_MESSAGE_CHARS
        );

        {
            let calls = captured.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert!(calls[0].body_bytes.len() <= MAX_SPINDLE_EVENT_BYTES);
            let payload = calls[0].json();
            assert!(payload["event"].get("pushOptions").is_none());
            assert_eq!(payload["event"]["oldSha"], c1.to_hex());
            assert_eq!(payload["event"]["newSha"], c2.to_hex());
        }

        // 3. Malformed JSON response from Spindle is ignored (never fails
        //    push).
        captured.lock().unwrap().clear();
        *mode.lock().unwrap() = "ok_malformed_json";
        let body3 = build_receive_pack_body(
            null_oid,
            c1,
            "refs/tags/v0.1.0",
            "report-status side-band-64k",
            &[],
        );
        let tok3 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did_str,
            "org.tangled.git.receivePack",
            "sp-push-3",
        );
        let resp3 = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{pub_did_str}/git-receive-pack"), body3)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok3}")),
            )
            .await;
        assert_eq!(resp3.status, StatusCode::OK);
        let (_data3, progress3) = parse_sideband_channels(body_bytes(&resp3));
        assert!(progress3.is_empty());
        assert!(retry_queue.jobs().is_empty());

        // 4. 503 response from Spindle enqueues a NotifyRetryJob without
        //    failing push.
        captured.lock().unwrap().clear();
        *mode.lock().unwrap() = "503";
        let body4 = build_receive_pack_body(
            null_oid,
            c2,
            "refs/tags/v1.0.0",
            "report-status side-band-64k",
            &[],
        );
        let tok4 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &pub_did_str,
            "org.tangled.git.receivePack",
            "sp-push-4",
        );
        let resp4 = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{pub_did_str}/git-receive-pack"), body4)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok4}")),
            )
            .await;
        assert_eq!(resp4.status, StatusCode::OK);
        let jobs = retry_queue.jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].audience, spindle_did);
        assert_eq!(
            jobs[0].url,
            "https://spindle.example.com/xrpc/org.tangled.event.notifyEvent"
        );
        assert_eq!(jobs[0].lxm, "org.tangled.event.notifyEvent");
        assert_eq!(jobs[0].repo_did, pub_did);
        assert_eq!(jobs[0].rev, None);
        let retry_payload: Value = serde_json::from_str(&jobs[0].body_json).unwrap();
        assert_eq!(retry_payload["event"]["ref"], "refs/tags/v1.0.0");
        assert_eq!(retry_payload["event"]["newSha"], c2.to_hex());

        // 5. Verify repo_spindle_did strips optional #fragment and ignores
        //    malformed values.
        let manifest_col = RecordCollection::new("org.tangled.repo.manifest").unwrap();
        let frag_body = RecordBody::from_cbor(&json!({
            "spindle": "did:web:spindle.example.com#tangled_spindle"
        }))
        .unwrap();
        h.meta.with_repo_session(&pub_did, |s| {
            s.exec(
                "UPDATE at_records SET body = ? WHERE collection = ? AND rkey = ?",
                &[
                    SqlParam::Blob(frag_body.as_bytes()),
                    SqlParam::Text(manifest_col.as_str()),
                    SqlParam::Text(RecordRkey::self_key().as_str()),
                ],
            )
            .unwrap();
        });
        assert_eq!(
            policy::repo_spindle_did(&h.service, &pub_did)
                .await
                .unwrap(),
            Some(spindle_did)
        );

        let bad_body = RecordBody::from_cbor(&json!({ "spindle": "not-a-did" })).unwrap();
        h.meta.with_repo_session(&pub_did, |s| {
            s.exec(
                "UPDATE at_records SET body = ? WHERE collection = ? AND rkey = ?",
                &[
                    SqlParam::Blob(bad_body.as_bytes()),
                    SqlParam::Text(manifest_col.as_str()),
                    SqlParam::Text(RecordRkey::self_key().as_str()),
                ],
            )
            .unwrap();
        });
        assert_eq!(
            policy::repo_spindle_did(&h.service, &pub_did)
                .await
                .unwrap(),
            None
        );
    });
}

#[test]
fn private_repo_spindle_pipeline_notify_event_bare_write_manifest_change_and_delete() {
    block_on(async {
        let spindle1_did = ServiceDid::new("did:web:spindle1.example.com").unwrap();
        let spindle1_signer = K256Signer::from_slice(&[82u8; 32]).unwrap();
        let spindle2_did = ServiceDid::new("did:web:spindle2.example.com").unwrap();
        let spindle2_signer = K256Signer::from_slice(&[83u8; 32]).unwrap();

        // Zero trusted_indexers and zero leased indexers!
        let h = Harness::with_config(|cfg| {
            cfg.trusted_indexers.clear();
        });
        h.register_spindle(
            spindle1_did.as_str(),
            &spindle1_signer,
            Some("https://spindle1.example.com"),
        );
        h.register_spindle(
            spindle2_did.as_str(),
            &spindle2_signer,
            Some("https://spindle2.example.com"),
        );

        let captured = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
        let cap_clone = Arc::clone(&captured);
        h.http.set_handler(move |req| {
            let host = req.url.host_str().unwrap_or("");
            if (host == "spindle1.example.com" || host == "spindle2.example.com")
                && req.url.path().starts_with("/xrpc/")
            {
                cap_clone.lock().unwrap().push(CapturedRequest {
                    url: req.url.to_string(),
                    host: host.to_owned(),
                    path: req.url.path().to_owned(),
                    auth: req
                        .headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                    body_bytes: req.body.clone().unwrap_or_default(),
                });
                return Some(Ok(prusik_testutil::ok_json_response(&json!({}))));
            }
            None
        });

        let knot_id = h.service.knot_id.as_str().to_owned();
        let create_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "spindle-priv",
                    "private": true,
                    "spindle": spindle1_did.as_str(),
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "sp-priv-cr",
            )
            .await;
        assert_eq!(create_resp.status, StatusCode::OK);
        let priv_did_str = json_body(&create_resp)["did"].as_str().unwrap().to_owned();
        let priv_did = RepoDid::new(&priv_did_str).unwrap();
        assert!(h.meta.list_leases(&priv_did).await.unwrap().is_empty());
        assert_eq!(h.firehose.count(), 0);

        // Initial createRepo itself should have delivered a Bare notifyWrite to
        // spindle1.
        {
            let calls = captured.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].host, "spindle1.example.com");
            assert_eq!(calls[0].path, "/xrpc/org.tangled.space.notifyWrite");
            assert!(calls[0].json().get("blocks").is_none());
        }

        // 1. Push main and feature branch -> delivers BOTH Bare notifyWrite AND
        //    notifyEvent to spindle1 even with 0 leased indexers!
        captured.lock().unwrap().clear();
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = Oid::null(ObjectFormat::Sha1);
        assert_eq!(
            h.push_pack(
                &priv_did_str,
                null_oid,
                c2,
                "refs/heads/main",
                &pack,
                "sp-priv-push-main",
            )
            .await
            .status,
            StatusCode::OK
        );
        {
            let calls = captured.lock().unwrap();
            assert_eq!(calls.len(), 2);
            let write_call = calls
                .iter()
                .find(|c| c.path == "/xrpc/org.tangled.space.notifyWrite")
                .expect("Bare notifyWrite delivered to spindle1");
            assert_eq!(write_call.host, "spindle1.example.com");
            h.verify_knot_jwt(
                write_call.auth.as_deref().unwrap(),
                spindle1_did.as_str(),
                "org.tangled.space.notifyWrite",
            );
            let write_json = write_call.json();
            assert_eq!(write_json["space"], priv_did_str);
            assert!(
                write_json.get("blocks").is_none(),
                "Spindle notifyWrite MUST be Bare (blocks: None), got {write_json}"
            );

            let event_call = calls
                .iter()
                .find(|c| c.path == "/xrpc/org.tangled.event.notifyEvent")
                .expect("notifyEvent delivered to spindle1");
            assert_eq!(event_call.host, "spindle1.example.com");
            h.verify_knot_jwt(
                event_call.auth.as_deref().unwrap(),
                spindle1_did.as_str(),
                "org.tangled.event.notifyEvent",
            );
            assert_eq!(event_call.json()["event"]["ref"], "refs/heads/main");
            assert_eq!(event_call.json()["event"]["newSha"], c2.to_hex());
        }
        assert_eq!(h.firehose.count(), 0);

        // Push feature branch then deleteBranch -> delivers BOTH Bare
        // notifyWrite AND delete notifyEvent to spindle1!
        assert_eq!(
            h.push_pack(
                &priv_did_str,
                null_oid,
                c1,
                "refs/heads/feature",
                &[],
                "sp-priv-push-feat",
            )
            .await
            .status,
            StatusCode::OK
        );
        captured.lock().unwrap().clear();
        let del_branch = h
            .post_xrpc_authed(
                "org.tangled.git.deleteBranch",
                &json!({ "repo": priv_did_str, "branch": "feature" }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "sp-priv-del-branch",
            )
            .await;
        assert_eq!(del_branch.status, StatusCode::OK);
        {
            let calls = captured.lock().unwrap();
            assert_eq!(calls.len(), 2);
            let write_call = calls
                .iter()
                .find(|c| c.path == "/xrpc/org.tangled.space.notifyWrite")
                .expect("Bare notifyWrite on deleteBranch");
            assert_eq!(write_call.host, "spindle1.example.com");
            assert!(write_call.json().get("blocks").is_none());

            let event_call = calls
                .iter()
                .find(|c| c.path == "/xrpc/org.tangled.event.notifyEvent")
                .expect("notifyEvent on deleteBranch");
            assert_eq!(event_call.host, "spindle1.example.com");
            let event_json = event_call.json();
            assert_eq!(event_json["event"]["ref"], "refs/heads/feature");
            assert_eq!(event_json["event"]["oldSha"], c1.to_hex());
            assert_eq!(event_json["event"]["newSha"], null_oid.to_hex());
        }
        assert_eq!(h.firehose.count(), 0);

        // 2. Updating manifest.spindle to spindle2 sends Bare notifyWrite to
        //    spindle2!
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
        captured.lock().unwrap().clear();
        let update_manifest = h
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
                            "name": "spindle-priv",
                        },
                        "spindle": spindle2_did.as_str(),
                        "contributionPolicy": "collaborators",
                        "visibility": "private",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "sp-priv-swap-spindle",
            )
            .await;
        assert_eq!(
            update_manifest.status,
            StatusCode::OK,
            "body: {:?}",
            update_manifest.body
        );
        {
            let calls = captured.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].host, "spindle2.example.com");
            assert_eq!(calls[0].path, "/xrpc/org.tangled.space.notifyWrite");
            h.verify_knot_jwt(
                calls[0].auth.as_deref().unwrap(),
                spindle2_did.as_str(),
                "org.tangled.space.notifyWrite",
            );
            let body = calls[0].json();
            assert_eq!(body["space"], priv_did_str);
            assert!(body.get("blocks").is_none());
        }

        // 3. deleteRepo sends notifySpaceDeleted to spindle2 even with 0 leased
        //    indexers!
        captured.lock().unwrap().clear();
        let del_repo = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": priv_did_str }),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "sp-priv-del-repo",
            )
            .await;
        assert_eq!(del_repo.status, StatusCode::OK);
        {
            let calls = captured.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].host, "spindle2.example.com");
            assert_eq!(calls[0].path, "/xrpc/org.tangled.space.notifySpaceDeleted");
            h.verify_knot_jwt(
                calls[0].auth.as_deref().unwrap(),
                spindle2_did.as_str(),
                "org.tangled.space.notifySpaceDeleted",
            );
            let body = calls[0].json();
            assert_eq!(body["space"], priv_did_str);
            assert!(body["version"].as_u64().unwrap() > 0);
        }
        assert_eq!(h.firehose.count(), 0);
    });
}
