use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_git::{PktLine, SidebandChannel, parse_pkt_lines, parse_sideband};
use prusik_ports::{HttpRequest, HttpResponse, RepoMetaStore};
use prusik_testutil::git_fixtures::pkt_line;
use prusik_types::{
    ObjectFormat, Oid, RecordBody, RecordCollection, RecordRkey, RepoDid, ServiceDid,
};
use serde_json::{Value, json};

use super::harness::*;
use crate::access::policy;
use crate::domain::spindle::{MAX_SPINDLE_EVENT_BYTES, MAX_SPINDLE_MESSAGE_CHARS};

fn push_body_with_opts(
    old: Oid,
    new: Oid,
    ref_name: &str,
    caps: &str,
    opts: &[&str],
    pack: &[u8],
) -> Vec<u8> {
    let mut b = pkt_line(format!("{old} {new} {ref_name}\0{caps}\n").as_bytes());
    b.extend_from_slice(b"0000");

    if !opts.is_empty() {
        for opt in opts {
            b.extend_from_slice(&pkt_line(format!("{opt}\n").as_bytes()));
        }
        b.extend_from_slice(b"0000");
    }

    b.extend_from_slice(pack);

    b
}

fn parse_sideband_channels(body: &[u8]) -> (Vec<u8>, Vec<String>) {
    let (mut data, mut progress) = (Vec::new(), Vec::new());
    for frame in parse_pkt_lines(body, None) {
        if let PktLine::Data(payload) = frame.unwrap().0 {
            match parse_sideband(payload).unwrap() {
                (SidebandChannel::Data, c) => data.extend_from_slice(c),
                (SidebandChannel::Progress, c) => {
                    progress.push(String::from_utf8(c.to_vec()).unwrap());
                }
                (SidebandChannel::Error, _) => panic!("unexpected sideband error"),
            }
        }
    }

    (data, progress)
}

fn spindle_calls(h: &Harness, hosts: &[&str]) -> Vec<HttpRequest> {
    h.http
        .recorded_requests()
        .into_iter()
        .filter(|r| {
            hosts.contains(&r.url.host_str().unwrap_or("")) && r.url.path().starts_with("/xrpc/")
        })
        .collect()
}

fn req_json(r: &HttpRequest) -> Value {
    serde_json::from_slice(r.body.as_deref().unwrap()).unwrap()
}

fn req_auth(r: &HttpRequest) -> &str {
    r.headers
        .get(header::AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap()
}

#[test]
fn spindle_push_notify_event_jwt_payload_sideband_progress_size_cap_and_retry() {
    block_on(async {
        let spindle_did = ServiceDid::new("did:web:spindle.example.com").unwrap();
        let spindle_signer = K256Signer::from_slice(&[81u8; 32]).unwrap();
        let retry_queue = Arc::new(MemNotifyRetryQueue::default());
        let rq_cfg = Arc::clone(&retry_queue);
        let h = Harness::with_config(move |cfg| cfg.notify_retry = Some(rq_cfg));

        h.register_spindle(
            spindle_did.as_str(),
            &spindle_signer,
            Some("https://spindle.example.com"),
        );

        let mode = Arc::new(Mutex::new("ok_multiline"));
        let mode_c = Arc::clone(&mode);

        h.http.set_handler(move |req| {
            if req.url.host_str() != Some("spindle.example.com") || !req.url.path().starts_with("/xrpc/") {
                return None;
            }

            Some(match *mode_c.lock().unwrap() {
                "ok_multiline" => Ok(prusik_testutil::ok_json_response(&json!({ "ci": { "pipelines": ["build", "test"], "message": "queued 2 pipelines\nhttps://spindle.example.com/run/42" } }))),
                "ok_long_msg" => Ok(prusik_testutil::ok_json_response(&json!({ "ci": { "message": "a".repeat(MAX_SPINDLE_MESSAGE_CHARS + 250) } }))),
                "ok_malformed_json" => Ok(prusik_testutil::ok_bytes_response(&b"{not-valid-json"[..])),
                "503" => Ok(HttpResponse { status: StatusCode::SERVICE_UNAVAILABLE, headers: HeaderMap::new(), body: Bytes::new() }),
                _ => Ok(prusik_testutil::ok_json_response(&json!({}))),
            })
        });

        let cr_body =
            json!({ "name": "spindle-pub", "private": false, "spindle": spindle_did.as_str() });
        let pub_str = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &cr_body)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let pub_did = RepoDid::new(&pub_str).unwrap();
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = Oid::null(ObjectFormat::Sha1);

        let push = |body: Vec<u8>| {
            let h = &h;
            let pub_str = &pub_str;

            async move {
                let auth = h.bearer(h.alice(), pub_str, "org.tangled.git.receivePack");

                h.post_raw(&format!("/{pub_str}/git-receive-pack"), body, Some(&auth))
                    .await
            }
        };

        // 1. side-band-64k + push-options -> verifies JWT, JSON payload, and
        //    multi-line progress.
        h.http.clear_recorded();

        let b1 = push_body_with_opts(
            null_oid,
            c1,
            "refs/heads/main",
            "report-status side-band-64k push-options",
            &["ci.skip=false", "env=staging"],
            &pack,
        );
        let r1 = push(b1).await;
        let (d1, p1) = parse_sideband_channels(body_bytes(&r1));
        assert_ok(&r1);
        assert!(String::from_utf8_lossy(&d1).contains("ok refs/heads/main"));
        assert_eq!(
            p1,
            vec![
                "queued 2 pipelines\n",
                "https://spindle.example.com/run/42\n"
            ]
        );

        let calls = spindle_calls(&h, &["spindle.example.com"]);
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].url.as_str(),
            "https://spindle.example.com/xrpc/org.tangled.event.notifyEvent"
        );

        h.verify_knot_jwt(
            req_auth(&calls[0]),
            spindle_did.as_str(),
            "org.tangled.event.notifyEvent",
        );
        let exp_ev = json!({ "repo": pub_str, "event": { "$type": "org.tangled.event.push", "repo": pub_str, "ref": "refs/heads/main", "oldSha": null_oid.to_hex(), "newSha": c1.to_hex(), "actor": h.alice.as_str(), "pushOptions": ["ci.skip=false", "env=staging"] } });
        assert_eq!(req_json(&calls[0]), exp_ev);
        assert!(retry_queue.jobs().is_empty());

        // 2. Oversized pushOptions dropped; long ci.message capped.
        h.http.clear_recorded();
        *mode.lock().unwrap() = "ok_long_msg";

        let huge_opt = format!("note={}", "x".repeat(MAX_SPINDLE_EVENT_BYTES + 100));
        let b2 = push_body_with_opts(
            c1,
            c2,
            "refs/heads/main",
            "report-status side-band-64k push-options",
            &[&huge_opt],
            &[],
        );
        let (_, p2) = parse_sideband_channels(body_bytes(&push(b2).await));
        assert_eq!(
            (p2.len(), p2[0].trim_end_matches('\n').chars().count()),
            (1, MAX_SPINDLE_MESSAGE_CHARS)
        );

        let calls = spindle_calls(&h, &["spindle.example.com"]);
        assert!(calls[0].body.as_ref().unwrap().len() <= MAX_SPINDLE_EVENT_BYTES);
        assert!(req_json(&calls[0])["event"].get("pushOptions").is_none());

        // 3. Malformed JSON ignored; 503 enqueues NotifyRetryJob without
        //    failing push.
        *mode.lock().unwrap() = "ok_malformed_json";

        let r3 = push(push_body_with_opts(
            null_oid,
            c1,
            "refs/tags/v0.1.0",
            "report-status side-band-64k",
            &[],
            &[],
        ))
        .await;
        assert_ok(&r3);
        assert!(
            parse_sideband_channels(body_bytes(&r3)).1.is_empty() && retry_queue.jobs().is_empty()
        );

        *mode.lock().unwrap() = "503";
        let r4 = push(push_body_with_opts(
            null_oid,
            c2,
            "refs/tags/v1.0.0",
            "report-status side-band-64k",
            &[],
            &[],
        ))
        .await;
        assert_ok(&r4);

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

        let rp: Value = serde_json::from_str(&jobs[0].body_json).unwrap();
        assert_eq!(rp["event"]["ref"], "refs/tags/v1.0.0");
        assert_eq!(rp["event"]["newSha"], c2.to_hex());

        // 4. repo_spindle_did strips #fragment and ignores malformed values.
        let mcol = RecordCollection::new("org.tangled.repo.manifest").unwrap();
        for (raw, expected) in [
            (
                "did:web:spindle.example.com#tangled_spindle",
                Some(spindle_did),
            ),
            ("not-a-did", None),
        ] {
            let body = RecordBody::from_cbor(&json!({ "spindle": raw })).unwrap();
            h.meta.with_repo_session(&pub_did, |s| {
                let params = [
                    SqlParam::Blob(body.as_bytes()),
                    SqlParam::Text(mcol.as_str()),
                    SqlParam::Text("self"),
                ];
                s.exec(
                    "UPDATE at_records SET body = ? WHERE collection = ? AND rkey = ?",
                    &params,
                )
                .unwrap();
            });
            assert_eq!(
                policy::repo_spindle_did(&h.service, &pub_did)
                    .await
                    .unwrap(),
                expected
            );
        }
    });
}

#[test]
fn private_repo_spindle_pipeline_notify_event_bare_write_manifest_change_and_delete() {
    block_on(async {
        let sp1 = ServiceDid::new("did:web:spindle1.example.com").unwrap();
        let sp1_s = K256Signer::from_slice(&[82u8; 32]).unwrap();
        let sp2 = ServiceDid::new("did:web:spindle2.example.com").unwrap();
        let sp2_s = K256Signer::from_slice(&[83u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| cfg.trusted_indexers.clear());
        h.register_spindle(sp1.as_str(), &sp1_s, Some("https://spindle1.example.com"));
        h.register_spindle(sp2.as_str(), &sp2_s, Some("https://spindle2.example.com"));
        let hosts = ["spindle1.example.com", "spindle2.example.com"];
        h.http.set_handler(move |req| {
            (hosts.contains(&req.url.host_str().unwrap_or(""))
                && req.url.path().starts_with("/xrpc/"))
            .then(|| Ok(prusik_testutil::ok_json_response(&json!({}))))
        });

        let cr_body = json!({ "name": "spindle-priv", "private": true, "spindle": sp1.as_str() });
        let priv_str = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &cr_body)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let priv_did = RepoDid::new(&priv_str).unwrap();
        assert!(h.meta.list_leases(&priv_did).await.unwrap().is_empty() && h.firehose.count() == 0);

        let calls = spindle_calls(&h, &hosts);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].url.host_str(), Some("spindle1.example.com"));
        assert_eq!(calls[0].url.path(), "/xrpc/org.tangled.space.notifyWrite");
        assert!(req_json(&calls[0]).get("blocks").is_none());

        // 1. Push main -> Bare notifyWrite + notifyEvent to spindle1 (0 leases,
        //    0 firehose).
        h.http.clear_recorded();

        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null = Oid::null(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&priv_str, c2, &pack).await);

        let calls = spindle_calls(&h, &hosts);
        assert_eq!(calls.len(), 2);

        let w = calls
            .iter()
            .find(|r| r.url.path() == "/xrpc/org.tangled.space.notifyWrite")
            .unwrap();
        h.verify_knot_jwt(req_auth(w), sp1.as_str(), "org.tangled.space.notifyWrite");
        assert_eq!(req_json(w)["space"], priv_str);
        assert!(req_json(w).get("blocks").is_none());

        let e = calls
            .iter()
            .find(|r| r.url.path() == "/xrpc/org.tangled.event.notifyEvent")
            .unwrap();
        h.verify_knot_jwt(req_auth(e), sp1.as_str(), "org.tangled.event.notifyEvent");
        assert_eq!(req_json(e)["event"]["ref"], "refs/heads/main");
        assert_eq!(req_json(e)["event"]["newSha"], c2.to_hex());

        // Push feature then deleteBranch -> Bare notifyWrite + delete
        // notifyEvent.
        assert_ok(
            &h.push_pack(&priv_str, null, c1, "refs/heads/feature", &[])
                .await,
        );

        h.http.clear_recorded();
        assert_ok(
            &h.alice_post(
                &priv_str,
                "org.tangled.git.deleteBranch",
                &json!({ "repo": priv_str, "branch": "feature" }),
            )
            .await,
        );

        let calls = spindle_calls(&h, &hosts);
        assert_eq!(calls.len(), 2);

        let del_ev = req_json(
            calls
                .iter()
                .find(|r| r.url.path() == "/xrpc/org.tangled.event.notifyEvent")
                .unwrap(),
        );
        assert_eq!(del_ev["event"]["ref"], "refs/heads/feature");
        assert_eq!(del_ev["event"]["oldSha"], c1.to_hex());
        assert_eq!(del_ev["event"]["newSha"], null.to_hex());

        // 2. Updating manifest.spindle -> spindle2 receives Bare notifyWrite;
        //    deleteRepo -> spindle2 receives notifySpaceDeleted.
        let mcol = RecordCollection::new("org.tangled.repo.manifest").unwrap();
        let mrec = h
            .meta
            .record(&priv_did, &mcol, &RecordRkey::self_key())
            .await
            .unwrap()
            .unwrap();
        h.http.clear_recorded();

        let put_m = json!({
            "repo": priv_str,
            "collection": "org.tangled.repo.manifest",
            "rkey": "self",
            "swapRecord": mrec.cid.to_string(),
            "record": { "$type": "org.tangled.repo.manifest", "declaration": { "$type": "org.tangled.repo.manifest#declaration", "owner": h.alice.as_str(), "name": "spindle-priv" }, "spindle": sp2.as_str(), "contributionPolicy": "collaborators", "visibility": "private" }
        });
        assert_ok(
            &h.alice_post(&priv_str, "com.atproto.repo.putRecord", &put_m)
                .await,
        );

        let calls = spindle_calls(&h, &hosts);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].url.host_str(), Some("spindle2.example.com"));
        assert_eq!(calls[0].url.path(), "/xrpc/org.tangled.space.notifyWrite");
        assert!(req_json(&calls[0]).get("blocks").is_none());

        h.verify_knot_jwt(
            req_auth(&calls[0]),
            sp2.as_str(),
            "org.tangled.space.notifyWrite",
        );

        h.http.clear_recorded();
        assert_ok(&h.delete_repo(h.alice(), &priv_str, false).await);

        let calls = spindle_calls(&h, &hosts);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].url.host_str(), Some("spindle2.example.com"));
        assert_eq!(
            calls[0].url.path(),
            "/xrpc/org.tangled.space.notifySpaceDeleted"
        );

        h.verify_knot_jwt(
            req_auth(&calls[0]),
            sp2.as_str(),
            "org.tangled.space.notifySpaceDeleted",
        );

        assert!(req_json(&calls[0])["version"].as_u64().unwrap() > 0 && h.firehose.count() == 0);
    });
}
