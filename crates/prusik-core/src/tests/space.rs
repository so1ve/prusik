use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use futures::FutureExt;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use p256::ecdsa::signature::Signer;
use prusik_atproto::repo::{decode as decode_cbor, decode_car, decode_frame, read_tree};
use prusik_atproto::{K256Signer, KeyCodec, encode_multikey};
use prusik_ports::{HttpResponse, ListRecordsQuery, PortError, RegistryStore, RepoMetaStore};
use prusik_types::{
    AccountDid, ContributionPolicy, ObjectFormat, RecordCollection, RecordRkey, RepoDid,
    ServiceDid, Tid, Visibility,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::harness::*;
use crate::CoreRequest;
use crate::social::{indexer_allow_collection, indexer_blocks_collection};

struct TestIndexer {
    did: ServiceDid,
    acc: AccountDid,
    signer: K256Signer,
    host: String,
}

impl TestIndexer {
    fn new(host: &str, seed: u8) -> Self {
        let did = ServiceDid::new(format!("did:web:{host}")).unwrap();
        let acc = AccountDid::from(&did);
        let signer = K256Signer::from_slice(&[seed; 32]).unwrap();

        Self {
            did,
            acc,
            signer,
            host: host.to_owned(),
        }
    }

    fn actor(&self) -> Actor<'_> {
        (&self.signer, &self.acc)
    }

    fn reg(&self, h: &Harness, with_svc: bool) {
        h.register_indexer(self.acc.as_str(), &self.signer, with_svc);
    }
}

struct NotifyRecorder {
    writes: Arc<Mutex<Vec<Value>>>,
    leases: Arc<Mutex<Vec<(String, Value)>>>,
    deletes: Arc<Mutex<Vec<(Value, bool)>>>,
    bad_challenge: Arc<AtomicBool>,
}

impl NotifyRecorder {
    fn install(h: &Harness) -> Self {
        let rec = Self {
            writes: Arc::new(Mutex::new(Vec::new())),
            leases: Arc::new(Mutex::new(Vec::new())),
            deletes: Arc::new(Mutex::new(Vec::new())),
            bad_challenge: Arc::new(AtomicBool::new(false)),
        };
        let (nw, ln, dn, bc) = (
            Arc::clone(&rec.writes),
            Arc::clone(&rec.leases),
            Arc::clone(&rec.deletes),
            Arc::clone(&rec.bad_challenge),
        );
        let (reg, meta) = (Arc::clone(&h.registry), Arc::clone(&h.meta));

        h.http.set_handler(move |req| {
            let parse = || serde_json::from_slice::<Value>(req.body.as_ref().unwrap()).unwrap();
            let empty = || Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])));

            match req.url.path() {
                "/xrpc/org.tangled.space.confirmNotify" => {
                    let ch = if bc.load(Ordering::SeqCst) {
                        "wrong-challenge".to_owned()
                    } else {
                        parse()["challenge"].as_str().unwrap().to_owned()
                    };

                    Some(Ok(prusik_testutil::ok_json_response(
                        &json!({ "challenge": ch }),
                    )))
                }
                "/xrpc/org.tangled.space.notifyWrite" => {
                    nw.lock().unwrap().push(parse());
                    empty()
                }
                "/xrpc/org.tangled.knot.notifyLeaseChanged" => {
                    let host = req.url.host_str().unwrap_or("").to_owned();
                    ln.lock().unwrap().push((host, parse()));
                    empty()
                }
                "/xrpc/org.tangled.space.notifySpaceDeleted" => {
                    let body = parse();
                    let did = RepoDid::new(body["space"].as_str().unwrap()).unwrap();
                    let gone = reg
                        .get_repo(&did)
                        .now_or_never()
                        .unwrap()
                        .unwrap()
                        .is_none()
                        && !meta.has_repo(&did);
                    dn.lock().unwrap().push((body, gone));

                    empty()
                }
                _ => None,
            }
        });

        rec
    }
}

fn mint_p256_jwt(
    key: &p256::ecdsa::SigningKey,
    iss: &str,
    aud: &str,
    lxm: &str,
    jti: &str,
    now: i64,
) -> String {
    let enc = |v: &Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    };
    let hdr = enc(&json!({ "alg": "ES256", "typ": "JWT" }));
    let pl = enc(
        &json!({ "iss": iss, "aud": aud, "lxm": lxm, "jti": jti, "iat": now, "exp": now + 60 }),
    );
    let inp = format!("{hdr}.{pl}");
    let sig: p256::ecdsa::Signature = key.sign(inp.as_bytes());

    format!(
        "{inp}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes())
    )
}

fn notify_token(seed: u8) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([seed; 24])
}

async fn reg_notify(h: &Harness, idx: &TestIndexer, seed: u8) -> Value {
    let body = json!({ "endpoint": format!("https://{}", idx.host), "token": notify_token(seed) });

    ok_json(
        &h.post_xrpc(
            idx.actor(),
            h.knot(),
            "org.tangled.space.registerNotify",
            &body,
        )
        .await,
    )
}

async fn list_sp(h: &Harness, idx: &TestIndexer, q: Option<&str>) -> Value {
    ok_json(
        &h.get_xrpc(idx.actor(), h.knot(), "org.tangled.space.listSpaces", q)
            .await,
    )
}

async fn list_ver(h: &Harness, idx: &TestIndexer, q: Option<&str>) -> u64 {
    list_sp(h, idx, q).await["version"].as_u64().unwrap()
}

async fn idx_get_repo(h: &Harness, idx: &TestIndexer, repo: &str) -> crate::CoreResponse {
    let q = format!("did={repo}");

    h.get_xrpc(idx.actor(), repo, "com.atproto.sync.getRepo", Some(&q))
        .await
}

fn allow_body(
    repo: &str,
    rkey: &str,
    lxms: &[&str],
    ttl: Option<u64>,
    swap: Option<&str>,
) -> Value {
    let mut rec = json!({ "$type": "org.tangled.space.indexer.allow", "lxm": lxms });
    if let Some(t) = ttl {
        rec["ttl"] = json!(t);
    }

    let mut body = json!({ "repo": repo, "collection": "org.tangled.space.indexer.allow", "rkey": rkey, "record": rec });
    if let Some(s) = swap {
        body["swapRecord"] = json!(s);
    }

    body
}

fn blocks_body(repo: &str, swap: &str, indexers: &Value) -> Value {
    json!({
        "repo": repo,
        "collection": "org.tangled.space.indexer.blocks",
        "rkey": "self",
        "swapRecord": swap,
        "record": { "$type": "org.tangled.space.indexer.blocks", "indexers": indexers }
    })
}

#[test]
fn spaces_leases_list_repo_ops_and_notify_handshake() {
    block_on(async {
        let idx = TestIndexer::new("indexer.example.com", 33);
        let h = Harness::with_config(|cfg| cfg.trusted_indexers = vec![idx.did.clone()]);
        idx.reg(&h, true);
        let rec = NotifyRecorder::install(&h);

        let priv_did = h.create_repo("secret-space", true).await;
        let pub_did = h.create_repo("open-repo", false).await;
        let pub_fh = h.firehose.count();

        // 1. Member listSpaces omits version/leaseSeconds; spaces+limit mix
        //    rejected.
        let ls_lxm = "org.tangled.space.listSpaces";
        let v = ok_json(&h.alice_get(h.knot(), ls_lxm, None).await);
        assert!(v.get("version").is_none() && v["spaces"][0].get("leaseSeconds").is_none());
        assert_eq!(v["spaces"].as_array().unwrap().len(), 1);
        assert_eq!(v["spaces"][0]["uri"], priv_did);

        let bad_q = format!("spaces={priv_did}&limit=10");
        assert_status(
            &h.alice_get(h.knot(), ls_lxm, Some(&bad_q)).await,
            StatusCode::BAD_REQUEST,
        );

        // 2. registerNotify: Bob 403, bad challenge 400, valid true then
        //    idempotent false.
        let rn_lxm = "org.tangled.space.registerNotify";
        let reg_b = json!({ "endpoint": "https://indexer.example.com", "token": notify_token(7) });
        assert_status(
            &h.bob_post(h.knot(), rn_lxm, &reg_b).await,
            StatusCode::FORBIDDEN,
        );

        rec.bad_challenge.store(true, Ordering::SeqCst);
        assert_status(
            &h.post_xrpc(idx.actor(), h.knot(), rn_lxm, &reg_b).await,
            StatusCode::BAD_REQUEST,
        );

        rec.bad_challenge.store(false, Ordering::SeqCst);
        assert_eq!(reg_notify(&h, &idx, 7).await["created"], true);
        assert_eq!(reg_notify(&h, &idx, 7).await["created"], false);

        // 3. refreshLease: public 400; private grants 3d lease & emits
        //    notifyLeaseChanged.
        assert_status(
            &h.refresh_lease(&pub_did, None).await,
            StatusCode::BAD_REQUEST,
        );

        let rl = ok_json(&h.refresh_lease(&priv_did, Some(idx.did.as_str())).await);
        assert_eq!(rl["leases"][0]["indexer"], idx.did.as_str());
        assert_eq!(rl["leases"][0]["leaseSeconds"], 259_200);
        assert_eq!(rec.leases.lock().unwrap().len(), 1);

        let idx_val = list_sp(&h, &idx, None).await;
        assert!(idx_val["version"].as_u64().unwrap() >= h.clock.now_unix_micros());
        assert_eq!(idx_val["spaces"][0]["uri"], priv_did);
        assert_eq!(idx_val["spaces"][0]["leaseSeconds"], 259_200);

        // 4. Ticket write & collaborator cascade ban notify indexers without
        //    public firehose.
        h.alice_ticket(&priv_did, "Priv").await;
        assert_eq!(h.firehose.count(), pub_fh);
        assert_eq!(rec.writes.lock().unwrap().len(), 1);
        assert_eq!(rec.writes.lock().unwrap()[0]["space"], priv_did);

        h.add_collaborator(&priv_did, &h.bob).await;
        let nw_before = rec.writes.lock().unwrap().len();
        let ban = json!({ "repo": h.knot(), "collection": "org.tangled.knot.block", "rkey": h.bob.as_str(), "record": { "reason": "cascade notify check" } });
        assert_ok(
            &h.alice_post(h.knot(), "com.atproto.repo.createRecord", &ban)
                .await,
        );
        assert_eq!(rec.writes.lock().unwrap().len(), nw_before + 1);
        assert_eq!(h.firehose.count(), pub_fh);

        // 5. listRepoOps: leased OK, anon SpaceNotFound w/o DID leak, truncated
        //    SinceTooOld.
        let ops_lxm = "org.tangled.space.listRepoOps";
        let sp_q = format!("space={priv_did}");
        let ops = ok_json(
            &h.get_xrpc(idx.actor(), &priv_did, ops_lxm, Some(&sp_q))
                .await,
        );
        assert!(
            ops["ops"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["collection"] == "org.tangled.track.ticket")
        );

        let anon = h.get(&format!("/xrpc/{ops_lxm}"), Some(&sp_q)).await;
        assert_err(&anon, StatusCode::BAD_REQUEST, "SpaceNotFound");
        assert!(
            !json_body(&anon)["message"]
                .as_str()
                .unwrap()
                .contains(&priv_did)
        );

        let priv_repo = RepoDid::new(&priv_did).unwrap();
        h.meta.with_repo_session(&priv_repo, |s| {
            s.exec(
                "DELETE FROM outbox WHERE rev = (SELECT MIN(rev) FROM outbox)",
                &[],
            )
            .unwrap();
        });

        let old_q = format!("space={priv_did}&since={}", Tid::from_parts(1, 0).unwrap());
        let old_ops = h
            .get_xrpc(idx.actor(), &priv_did, ops_lxm, Some(&old_q))
            .await;
        assert_err(&old_ops, StatusCode::BAD_REQUEST, "SinceTooOld");

        // 6. Expired leases are revoked on listSpaces.
        assert_eq!(h.meta.list_leases(&priv_repo).await.unwrap().len(), 1);

        h.clock.advance_secs(259_201);
        assert!(
            list_sp(&h, &idx, None).await["spaces"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(h.meta.list_leases(&priv_repo).await.unwrap().is_empty());
    });
}

#[test]
fn notify_retry_queue_enqueues_retryable_failures_only() {
    block_on(async {
        let idx = TestIndexer::new("indexer.example.com", 35);
        let rq = Arc::new(MemNotifyRetryQueue::default());
        let (rq_c, idx_did) = (Arc::clone(&rq), idx.did.clone());
        let h = Harness::with_config(move |cfg| {
            cfg.trusted_indexers = vec![idx_did];
            cfg.notify_retry = Some(rq_c);
        });
        idx.reg(&h, true);

        let mode = Arc::new(Mutex::new("ok"));
        let mc = Arc::clone(&mode);

        h.http.set_handler(move |req| match req.url.path() {
            "/xrpc/org.tangled.space.confirmNotify" => {
                let b: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                Some(Ok(prusik_testutil::ok_json_response(
                    &json!({ "challenge": b["challenge"] }),
                )))
            }
            "/xrpc/org.tangled.knot.notifyLeaseChanged" => {
                Some(Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])))
            }
            "/xrpc/org.tangled.space.notifyWrite" => {
                let empty = |status| {
                    Ok(HttpResponse {
                        status,
                        headers: HeaderMap::new(),
                        body: Bytes::new(),
                    })
                };

                Some(match *mc.lock().unwrap() {
                    "503" => empty(StatusCode::SERVICE_UNAVAILABLE),
                    "429" => empty(StatusCode::TOO_MANY_REQUESTS),
                    "network" => Err(PortError::Unavailable("connection reset".into())),
                    "400" => empty(StatusCode::BAD_REQUEST),
                    "blocked" => Err(PortError::BlockedHost("private ip".into())),
                    _ => Ok(prusik_testutil::ok_bytes_response(&b"{}"[..])),
                })
            }
            _ => None,
        });

        reg_notify(&h, &idx, 12).await;
        let priv_did = h.create_repo("retry-space", true).await;
        assert_ok(&h.refresh_lease(&priv_did, None).await);

        for (m, enq) in [
            ("503", true),
            ("429", true),
            ("network", true),
            ("400", false),
            ("blocked", false),
            ("ok", false),
        ] {
            rq.clear();
            *mode.lock().unwrap() = m;
            h.alice_ticket(&priv_did, &format!("case {m}")).await;
            let jobs = rq.jobs();

            if enq {
                assert_eq!(jobs.len(), 1, "mode {m}");
                assert_eq!(
                    jobs[0].url,
                    "https://indexer.example.com/xrpc/org.tangled.space.notifyWrite"
                );
                assert_eq!(jobs[0].audience, idx.did);
                assert_eq!(jobs[0].lxm, "org.tangled.space.notifyWrite");
                assert_eq!(jobs[0].repo_did.as_str(), priv_did);
                assert_eq!(
                    serde_json::from_str::<Value>(&jobs[0].body_json).unwrap()["space"],
                    priv_did
                );
            } else {
                assert!(jobs.is_empty(), "mode {m}");
            }
        }
    });
}

#[test]
fn private_repo_defaults_and_indexer_spindle_write_link_isolation() {
    block_on(async {
        let trusted = TestIndexer::new("trusted-idx.example.com", 41);
        let narrow = TestIndexer::new("narrow-idx.example.com", 42);
        let spindle = TestIndexer::new("spindle-ci.example.com", 43);

        let h = Harness::with_config(|cfg| cfg.trusted_indexers = vec![trusted.did.clone()]);
        trusted.reg(&h, true);
        narrow.reg(&h, true);
        h.register_actor(spindle.acc.as_str(), &spindle.host, &spindle.signer);

        let cr =
            json!({ "name": "priv-guarded", "private": true, "spindle": spindle.did.as_str() });
        let priv_str = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &cr)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let priv_did = RepoDid::new(&priv_str).unwrap();
        let pub_did = RepoDid::new(&h.create_repo("pub-default", false).await).unwrap();

        // 1. Default policies: private -> Collaborators, public -> Anyone.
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

        let mcol = RecordCollection::new("org.tangled.repo.manifest").unwrap();
        let mrec = h
            .meta
            .record(&priv_did, &mcol, &RecordRkey::self_key())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            prusik_atproto::repo::ipld_to_json(&decode_cbor(&mrec.body).unwrap())["contributionPolicy"],
            "collaborators"
        );

        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&priv_str, c2, &pack).await);

        let allow = allow_body(
            &priv_str,
            narrow.did.as_str(),
            &["org.tangled.space.listRepoOps"],
            Some(86_400),
            None,
        );
        assert_ok(
            &h.alice_post(&priv_str, "com.atproto.repo.createRecord", &allow)
                .await,
        );
        assert_ok(&h.refresh_lease(&priv_str, None).await);

        // 2. Indexer & spindle cannot mint links/tokens, write records, upload
        //    blobs, or submit patches.
        let link_r = json!({ "repo": priv_str, "method": "org.tangled.git.getTree", "params": { "repo": priv_str } });
        let tok_r = json!({ "repo": priv_str, "aud": spindle.did.as_str(), "lxm": "org.tangled.ci.getPipeline", "exp": h.now_secs + 30 });
        let patch_r = json!({ "repo": priv_str, "patch": { "ticket": "3lubrptx57d22", "base": { "oid": c1.to_hex() }, "head": { "oid": c2.to_hex() }, "sourceRepo": priv_str, "sourceBranch": "main" } });

        for actor in [trusted.actor(), spindle.actor()] {
            assert_status(
                &h.post_xrpc(actor, &priv_str, "org.tangled.repo.mintLink", &link_r)
                    .await,
                StatusCode::NOT_FOUND,
            );
            assert_status(
                &h.post_xrpc(actor, &priv_str, "org.tangled.repo.mintToken", &tok_r)
                    .await,
                StatusCode::NOT_FOUND,
            );
            assert_err(
                &h.create_ticket(actor, &priv_str, "nope").await,
                StatusCode::BAD_REQUEST,
                "RepoNotFound",
            );

            let auth = h.bearer(actor, &priv_str, "com.atproto.repo.uploadBlob");
            let hdrs = [
                (header::AUTHORIZATION, auth.as_str()),
                (header::CONTENT_TYPE, "text/plain"),
            ];
            let up = h
                .req(
                    http::Method::POST,
                    "/xrpc/com.atproto.repo.uploadBlob",
                    None,
                    &hdrs,
                    &b"nope"[..],
                )
                .await;
            assert_err(&up, StatusCode::BAD_REQUEST, "RepoNotFound");
            assert_status(
                &h.post_xrpc(actor, &priv_str, "org.tangled.review.submitPatch", &patch_r)
                    .await,
                StatusCode::NOT_FOUND,
            );
        }

        // 3. Per-repo `indexer.allow` `lxm` list enforced on both indexers.
        let (qs, qr, qd) = (
            format!("space={priv_str}"),
            format!("repo={priv_str}"),
            format!("did={priv_str}"),
        );

        for (who, lxm, q, st) in [
            (
                narrow.actor(),
                "org.tangled.space.listRepoOps",
                &qs,
                StatusCode::OK,
            ),
            (
                narrow.actor(),
                "org.tangled.git.getTree",
                &qr,
                StatusCode::NOT_FOUND,
            ),
            (
                narrow.actor(),
                "com.atproto.sync.getRepo",
                &qd,
                StatusCode::BAD_REQUEST,
            ),
            (
                trusted.actor(),
                "com.atproto.sync.getRepo",
                &qd,
                StatusCode::OK,
            ),
            (
                trusted.actor(),
                "org.tangled.git.getTree",
                &qr,
                StatusCode::NOT_FOUND,
            ),
        ] {
            assert_status(&h.get_xrpc(who, &priv_str, lxm, Some(q)).await, st);
        }
    });
}

#[test]
fn list_repo_ops_hides_private_vs_missing_existence_oracle() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("oracle-priv", true).await;
        let missing = "did:plc:missingrepo00000000000000";
        let (qp, qm) = (format!("space={priv_did}"), format!("space={missing}"));
        let bad = [(header::AUTHORIZATION, "Bearer not.a.validjwt")];

        let bad_p = h
            .get_hdrs("/xrpc/org.tangled.space.listRepoOps", Some(&qp), &bad)
            .await;
        let bad_m = h
            .get_hdrs("/xrpc/org.tangled.space.listRepoOps", Some(&qm), &bad)
            .await;
        assert_status(&bad_p, StatusCode::UNAUTHORIZED);
        assert_status(&bad_m, StatusCode::UNAUTHORIZED);
        assert_eq!(bad_p.body, bad_m.body);

        let up = h
            .bob_get(&priv_did, "org.tangled.space.listRepoOps", Some(&qp))
            .await;
        let um = h
            .bob_get(missing, "org.tangled.space.listRepoOps", Some(&qm))
            .await;
        assert_err(&up, StatusCode::BAD_REQUEST, "SpaceNotFound");
        assert_status(&um, StatusCode::BAD_REQUEST);
        assert_eq!(up.body, um.body);
    });
}

#[test]
fn tangled_interop_service_dids_without_pds_spindle_reads_and_mirror_indexer() {
    block_on(async {
        let sp_did = "did:web:spindle.tangled.network";
        let sp_key = p256::ecdsa::SigningKey::from_slice(&[51u8; 32]).unwrap();
        let sp_mk = encode_multikey(
            KeyCodec::P256,
            sp_key.verifying_key().to_sec1_point(true).as_bytes(),
        );
        let mirror = TestIndexer::new("mirror.tangled.network", 52);

        let h = Harness::with_config(|cfg| cfg.trusted_indexers = vec![mirror.did.clone()]);
        let doc = json!({
            "id": sp_did,
            "verificationMethod": [{ "id": format!("{sp_did}#atproto"), "type": "Multikey", "controller": sp_did, "publicKeyMultibase": sp_mk }],
            "service": [{ "id": "#tangled_spindle", "type": "TangledSpindle", "serviceEndpoint": "https://spindle.tangled.network" }]
        });
        h.http
            .register_did_doc(sp_did, serde_json::to_vec(&doc).unwrap());
        mirror.reg(&h, true);

        let cr = json!({ "name": "prusik-private", "private": true, "spindle": sp_did });
        let priv_str = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &cr)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let priv_did = RepoDid::new(&priv_str).unwrap();

        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&priv_str, c2, &pack).await);

        // Verify seeded blocks/self and allow/<mirror>.
        let blocks = h
            .meta
            .record(
                &priv_did,
                &indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(
            crate::social::decode_indexer_blocks(&blocks.body)
                .unwrap()
                .is_empty()
        );

        let ark = RecordRkey::new(mirror.did.as_str()).unwrap();
        let allow = h
            .meta
            .record(&priv_did, &indexer_allow_collection(), &ark)
            .await
            .unwrap()
            .unwrap();
        let aj = prusik_atproto::repo::ipld_to_json(&decode_cbor(&allow.body).unwrap());
        let lxms: Vec<&str> = aj["lxm"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            lxms,
            prusik_protocol::xrpc::default_indexer_read_lxms().collect::<Vec<_>>()
        );

        // 1. P-256 Spindle (no #atproto_pds) allowed on SPINDLE_READ + git
        //    upload-pack, denied otherwise.
        let info_p = format!("/{priv_str}/info/refs");
        let (qd, qr, qs) = (
            format!("did={priv_str}"),
            format!("repo={priv_str}"),
            format!("space={priv_str}"),
        );
        let qrec = format!("repo={priv_str}&collection=org.tangled.repo.manifest&rkey=self");

        let cases = [
            (
                "/xrpc/com.atproto.repo.getRecord",
                qrec.as_str(),
                "com.atproto.repo.getRecord",
                StatusCode::OK,
            ),
            (
                "/xrpc/com.atproto.sync.getLatestCommit",
                qd.as_str(),
                "com.atproto.sync.getLatestCommit",
                StatusCode::OK,
            ),
            (
                "/xrpc/org.tangled.git.getTree",
                qr.as_str(),
                "org.tangled.git.getTree",
                StatusCode::OK,
            ),
            (
                "/xrpc/org.tangled.space.listRepoOps",
                qs.as_str(),
                "org.tangled.space.listRepoOps",
                StatusCode::OK,
            ),
            (
                info_p.as_str(),
                "service=git-upload-pack",
                "org.tangled.git.uploadPack",
                StatusCode::OK,
            ),
            (
                "/xrpc/com.atproto.sync.getRepo",
                qd.as_str(),
                "com.atproto.sync.getRepo",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/xrpc/org.tangled.repo.getImportStatus",
                qr.as_str(),
                "org.tangled.repo.getImportStatus",
                StatusCode::NOT_FOUND,
            ),
        ];

        for (i, (path, q, lxm, st)) in cases.into_iter().enumerate() {
            let tok = mint_p256_jwt(
                &sp_key,
                sp_did,
                &priv_str,
                lxm,
                &format!("sp-{i}"),
                h.now_secs,
            );
            let auth = format!("Bearer {tok}");
            assert_eq!(
                h.get_hdrs(path, Some(q), &[(header::AUTHORIZATION, &auth)])
                    .await
                    .status,
                st,
                "spindle {lxm}"
            );
        }

        // 2. Standard refreshLease grants lease to mirror indexer (no
        //    #atproto_pds).
        assert_eq!(
            ok_json(&h.refresh_lease(&priv_str, None).await)["leases"][0]["indexer"],
            mirror.did.as_str()
        );
        assert_eq!(
            list_sp(&h, &mirror, None).await["spaces"][0]["uri"],
            priv_str
        );
        assert_ok(&idx_get_repo(&h, &mirror, &priv_str).await);
    });
}

#[test]
fn tangled_interop_indexer_allow_blocks_require_listening_and_lease_notifications() {
    block_on(async {
        let mirror = TestIndexer::new("mirror.tangled.network", 61);
        let extra = TestIndexer::new("extra-idx.example.com", 62);
        let deaf = TestIndexer::new("not-an-indexer.example.com", 63);

        let h = Harness::with_config(|cfg| cfg.trusted_indexers = vec![mirror.did.clone()]);
        mirror.reg(&h, true);
        extra.reg(&h, true);
        deaf.reg(&h, false);
        let rec = NotifyRecorder::install(&h);

        let priv_str = h.create_repo("idx-gov", true).await;
        let priv_did = RepoDid::new(&priv_str).unwrap();
        h.add_collaborator(&priv_str, &h.bob).await;

        let cr_lxm = "com.atproto.repo.createRecord";
        let put_lxm = "com.atproto.repo.putRecord";
        let helper = h.create_repo("policy-helper", true).await;
        let ha = allow_body(
            &helper,
            extra.did.as_str(),
            &["com.atproto.sync.getRepo"],
            None,
            None,
        );
        assert_ok(&h.alice_post(&helper, cr_lxm, &ha).await);

        reg_notify(&h, &mirror, 29).await;
        reg_notify(&h, &extra, 29).await;

        assert_ok(&h.refresh_lease(&priv_str, Some(mirror.did.as_str())).await);

        let both = BTreeSet::from([mirror.host.as_str(), extra.host.as_str()]);
        let take_notified = |last_ver: &mut u64| {
            let ns = std::mem::take(&mut *rec.leases.lock().unwrap());
            let hosts: BTreeSet<&str> = ns.iter().map(|(h, _)| h.as_str()).collect();
            assert_eq!(hosts, both);
            let v = ns[0].1["version"].as_u64().unwrap();
            assert!(v > *last_ver);
            *last_ver = v;
        };

        // 1. require_listening rejects deaf DID on createRecord -> 400.
        let da = allow_body(
            &priv_str,
            deaf.did.as_str(),
            &["com.atproto.sync.getRepo"],
            None,
            None,
        );
        assert_status(
            &h.bob_post(&priv_str, cr_lxm, &da).await,
            StatusCode::BAD_REQUEST,
        );

        let mut last_ver = list_ver(&h, &mirror, None).await;
        rec.leases.lock().unwrap().clear();

        // 2. Collaborator creates allow for `extra` without `listSpaces`:
        //    notifies both & advances version.
        let ea = allow_body(
            &priv_str,
            extra.did.as_str(),
            &["com.atproto.sync.getRepo"],
            Some(86_400),
            None,
        );
        let extra_cid = ok_json(&h.bob_post(&priv_str, cr_lxm, &ea).await)["cid"]
            .as_str()
            .unwrap()
            .to_owned();
        take_notified(&mut last_ver);

        assert_eq!(
            ok_json(&h.refresh_lease(&priv_str, None).await)["leases"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(
            list_sp(&h, &extra, None).await["spaces"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Removing #tangled_indexer causes putRecord to reject (400); restoring
        // succeeds & notifies both.
        extra.reg(&h, false);
        h.clock.advance_secs(301);

        let pa = allow_body(
            &priv_str,
            extra.did.as_str(),
            &["com.atproto.sync.getRepo", "org.tangled.space.listSpaces"],
            None,
            Some(&extra_cid),
        );
        assert_status(
            &h.alice_post(&priv_str, put_lxm, &pa).await,
            StatusCode::BAD_REQUEST,
        );

        extra.reg(&h, true);
        rec.leases.lock().unwrap().clear();
        assert_ok(&h.alice_post(&priv_str, put_lxm, &pa).await);

        take_notified(&mut last_ver);
        assert_eq!(
            list_sp(&h, &extra, None).await["spaces"][0]["uri"],
            priv_str
        );

        // 3. Blocking `extra` then clearing `blocks/self` notifies both & bumps
        //    version; blocking `mirror` revokes access.
        let brec = h
            .meta
            .record(
                &priv_did,
                &indexer_blocks_collection(),
                &RecordRkey::self_key(),
            )
            .await
            .unwrap()
            .unwrap();

        let mut bcid = brec.cid.to_string();
        for idx_arr in [json!([extra.did.as_str()]), json!([])] {
            rec.leases.lock().unwrap().clear();
            let p = blocks_body(&priv_str, &bcid, &idx_arr);
            bcid = ok_json(&h.alice_post(&priv_str, put_lxm, &p).await)["cid"]
                .as_str()
                .unwrap()
                .to_owned();
            take_notified(&mut last_ver);
        }

        let bm = blocks_body(&priv_str, &bcid, &json!([mirror.did.as_str()]));
        assert_ok(&h.alice_post(&priv_str, put_lxm, &bm).await);
        assert_err(
            &idx_get_repo(&h, &mirror, &priv_str).await,
            StatusCode::BAD_REQUEST,
            "RepoNotFound",
        );

        let m_ls = list_sp(&h, &mirror, None).await;
        assert!(m_ls["spaces"].as_array().unwrap().is_empty());
        assert!(m_ls["version"].as_u64().unwrap() > last_ver);
        assert_status(
            &h.refresh_lease(&priv_str, Some(mirror.did.as_str())).await,
            StatusCode::BAD_REQUEST,
        );

        // 4. Legacy pre-seeding private repo fallback still permits
        //    config.trusted_indexers.
        let leg_str = h.create_repo("legacy-priv", true).await;
        let leg_did = RepoDid::new(&leg_str).unwrap();
        let (bc, ac) = (indexer_blocks_collection(), indexer_allow_collection());
        h.meta.with_repo_session(&leg_did, |s| {
            for (c, rk) in [(bc.as_str(), "self"), (ac.as_str(), mirror.did.as_str())] {
                s.exec(
                    "DELETE FROM at_records WHERE collection = ? AND rkey = ?",
                    &[SqlParam::Text(c), SqlParam::Text(rk)],
                )
                .unwrap();
            }
        });

        assert_ok(&h.refresh_lease(&leg_str, None).await);
        assert_ok(&idx_get_repo(&h, &mirror, &leg_str).await);
    });
}

#[test]
fn lease_version_monotonicity_across_repos_skewed_isolates_throttle_and_deletes() {
    block_on(async {
        let mirror = TestIndexer::new("mirror.tangled.network", 73);
        let h = Harness::with_config(|cfg| cfg.trusted_indexers = vec![mirror.did.clone()]);
        mirror.reg(&h, true);
        let rec = NotifyRecorder::install(&h);

        // 1. Empty & absent queries return version >= now_micros.
        let now_us = h.clock.now_unix_micros();
        assert!(list_ver(&h, &mirror, None).await >= now_us);
        assert!(
            list_ver(
                &h,
                &mirror,
                Some("spaces=did:plc:absentrepo000000000000001")
            )
            .await
                >= now_us
        );

        reg_notify(&h, &mirror, 9).await;
        let repo_a = h.create_repo("space-a", true).await;
        let repo_b = h.create_repo("space-b", true).await;
        let repo_b_did = RepoDid::new(&repo_b).unwrap();

        assert_ok(&h.refresh_lease(&repo_a, None).await);

        let v_full = list_ver(&h, &mirror, None).await;
        assert_ok(&h.refresh_lease(&repo_b, None).await);

        let qb = format!("spaces={repo_b}");
        let v_b1 = list_ver(&h, &mirror, Some(&qb)).await;
        assert!(v_b1 > v_full);

        // 2. Duplicate refreshLease within 1h is throttled; skewed peer isolate
        //    preserves version.
        let n_before = rec.leases.lock().unwrap().len();
        h.clock.advance_secs(60);
        assert_ok(&h.refresh_lease(&repo_b, None).await);
        assert_eq!(rec.leases.lock().unwrap().len(), n_before);

        let peer_ports = crate::KnotPorts {
            objects: Arc::clone(&h.objects) as Arc<dyn prusik_ports::ObjectStore>,
            meta: Arc::clone(&h.meta) as Arc<dyn RepoMetaStore>,
            registry: Arc::clone(&h.registry) as Arc<dyn RegistryStore>,
            firehose: Arc::clone(&h.firehose) as Arc<dyn prusik_ports::FirehoseHub>,
            http: Arc::clone(&h.http) as Arc<dyn prusik_ports::HttpClient>,
            clock: Arc::new(ManualClock::new(
                h.clock.now_unix_micros().saturating_sub(5_000_000),
            )),
            entropy: Arc::new(SeededEntropy::new(8)),
            signer: Arc::clone(&h.knot_signer) as Arc<dyn prusik_ports::Signer>,
        };

        let peer = crate::KnotService::new(h.service.config.clone(), peer_ports).unwrap();
        let auth = h.bearer(mirror.actor(), h.knot(), "org.tangled.space.listSpaces");
        let req = CoreRequest::get("/xrpc/org.tangled.space.listSpaces")
            .with_query(&qb)
            .with_header(header::AUTHORIZATION, &auth);
        assert_eq!(
            json_body(&peer.handle_http(req).await)["version"]
                .as_u64()
                .unwrap(),
            v_b1
        );

        // After 1h, refreshLease renews expires_at & lease_version.
        let exp_before = h.meta.list_leases(&repo_b_did).await.unwrap()[0].expires_at;
        h.clock.advance_secs(3_600);
        assert_ok(&h.refresh_lease(&repo_b, None).await);

        let la = &h.meta.list_leases(&repo_b_did).await.unwrap()[0];
        assert!(la.lease_version > v_b1 && la.expires_at > exp_before);

        // 3. deleteRepo deletes repo BEFORE webhook & bumps version
        //    monotonically.
        assert_ok(&h.delete_repo(h.alice(), &repo_b, false).await);

        let del_ver = {
            let ns = rec.deletes.lock().unwrap();
            assert!(
                ns.len() == 1 && ns[0].1,
                "repo must be deleted before webhook fires"
            );
            let v = ns[0].0["version"].as_u64().unwrap();
            assert!(v > la.lease_version);

            v
        };

        let dv = list_sp(&h, &mirror, Some(&qb)).await;
        assert!(
            dv["spaces"].as_array().unwrap().is_empty()
                && dv["version"].as_u64().unwrap() >= del_ver
        );

        // 4. Expired-lease deleteRepo still advances version with 0 webhooks.
        h.clock.advance_secs(259_201);
        rec.deletes.lock().unwrap().clear();
        let v_pre = list_ver(&h, &mirror, None).await;

        assert_ok(&h.delete_repo(h.alice(), &repo_a, false).await);
        assert!(rec.deletes.lock().unwrap().is_empty());
        assert!(list_ver(&h, &mirror, Some(&format!("spaces={repo_a}"))).await > v_pre);
    });
}

#[test]
fn go_public_erases_indexer_records_notifies_indexers_and_onboards_without_rev_collision() {
    #[derive(Deserialize)]
    struct CommitDataRoot {
        data: cid::Cid,
    }

    #[derive(Deserialize)]
    struct SyncFrameBlocks {
        blocks: Bytes,
    }

    block_on(async {
        let mirror = TestIndexer::new("mirror.example.com", 84);
        let extra = TestIndexer::new("extra-pub.example.com", 85);

        let h = Harness::with_config(|cfg| cfg.trusted_indexers = vec![mirror.did.clone()]);
        mirror.reg(&h, true);
        extra.reg(&h, true);
        let rec = NotifyRecorder::install(&h);

        let priv_str = h.create_repo("going-public", true).await;
        let priv_did = RepoDid::new(&priv_str).unwrap();

        let ea = allow_body(
            &priv_str,
            extra.did.as_str(),
            &["com.atproto.sync.getRepo", "org.tangled.space.listSpaces"],
            None,
            None,
        );
        assert_ok(
            &h.alice_post(&priv_str, "com.atproto.repo.createRecord", &ea)
                .await,
        );

        reg_notify(&h, &mirror, 21).await;
        reg_notify(&h, &extra, 21).await;

        assert_ok(&h.refresh_lease(&priv_str, Some(mirror.did.as_str())).await);

        let prev_ver = h.meta.list_leases(&priv_did).await.unwrap()[0].lease_version;

        for i in 0..3 {
            h.alice_ticket(&priv_str, &format!("Private {i}")).await;
        }

        assert_eq!(h.firehose.count(), 0);

        rec.leases.lock().unwrap().clear();

        let mcol = RecordCollection::new("org.tangled.repo.manifest").unwrap();
        let mrec = h
            .meta
            .record(&priv_did, &mcol, &RecordRkey::self_key())
            .await
            .unwrap()
            .unwrap();

        let pub_b = json!({
            "repo": priv_str,
            "collection": "org.tangled.repo.manifest",
            "rkey": "self",
            "swapRecord": mrec.cid.to_string(),
            "record": {
                "$type": "org.tangled.repo.manifest",
                "declaration": { "$type": "org.tangled.repo.manifest#declaration", "owner": h.alice.as_str(), "name": "going-public" },
                "contributionPolicy": "anyone",
                "visibility": "public",
            }
        });
        assert_ok(
            &h.alice_post(&priv_str, "com.atproto.repo.putRecord", &pub_b)
                .await,
        );
        assert_eq!(
            h.registry
                .get_repo(&priv_did)
                .await
                .unwrap()
                .unwrap()
                .visibility,
            Visibility::Public
        );

        // 1. All indexer.{allow,blocks} erased.
        let q = ListRecordsQuery {
            collection: indexer_allow_collection(),
            limit: 100,
            cursor: None,
            reverse: true,
        };
        assert!(h.meta.list_records(&priv_did, q).await.unwrap().is_empty());
        assert!(
            h.meta
                .record(
                    &priv_did,
                    &indexer_blocks_collection(),
                    &RecordRkey::self_key()
                )
                .await
                .unwrap()
                .is_none()
        );

        // 2. Both sync.getRepo CAR and #sync firehose CAR omit indexer records,
        //    with 4 distinct revs.
        let assert_clean_car = |car: &[u8]| {
            let dec = decode_car(car).unwrap();
            let map: BTreeMap<cid::Cid, Vec<u8>> = dec.blocks.into_iter().collect();
            let root: CommitDataRoot = serde_ipld_dagcbor::from_slice(&map[&dec.roots[0]]).unwrap();
            let entries = read_tree(root.data, &map).unwrap();

            assert!(
                !entries
                    .keys()
                    .any(|k| k.starts_with("org.tangled.space.indexer."))
            );
            assert!(entries.contains_key("org.tangled.repo.manifest/self"));
        };

        let car_r = h
            .get(
                "/xrpc/com.atproto.sync.getRepo",
                Some(&format!("did={priv_str}")),
            )
            .await;
        assert_ok(&car_r);
        assert_clean_car(body_bytes(&car_r));

        assert_eq!(
            h.firehose.event_types(),
            vec!["#identity", "#account", "#commit", "#sync"]
        );

        let frames = h.firehose.frames.lock().unwrap().clone();
        assert_eq!(
            frames
                .iter()
                .map(|f| f.rev)
                .collect::<BTreeSet<Tid>>()
                .len(),
            4
        );
        assert_eq!(
            decode_frame(&frames[3].bytes)
                .unwrap()
                .event_type
                .as_deref(),
            Some("#sync")
        );

        let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(&frames[3].bytes);
        let _hdr = serde::de::IgnoredAny::deserialize(&mut de).unwrap();
        assert_clean_car(&SyncFrameBlocks::deserialize(&mut de).unwrap().blocks);

        // 3. Both mirror & extra notified with bumped version.
        let ns = rec.leases.lock().unwrap();
        let hosts: BTreeSet<&str> = ns.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(
            hosts,
            BTreeSet::from([mirror.host.as_str(), extra.host.as_str()])
        );

        for (_, body) in ns.iter() {
            assert_eq!(body["spaces"], json!([priv_str]));
            assert!(body["version"].as_u64().unwrap() > prev_ver);
        }
    });
}

#[test]
fn list_repo_ops_pages_by_limit_and_propagates_retention_check_errors() {
    block_on(async {
        let (h, fm) = Harness::with_fault_meta(|_| {});
        let priv_did = h.create_repo("paged-ops", true).await;
        for i in 0..5 {
            h.alice_ticket(&priv_did, &format!("t-{i}")).await;
        }

        let _ = fm.take_list_private_ops_limits();
        let mut cursor: Option<String> = None;
        let mut seen = 0;

        for _ in 0..10 {
            let q = match &cursor {
                Some(c) => format!("space={priv_did}&limit=2&cursor={c}"),
                None => format!("space={priv_did}&limit=2"),
            };

            let body = ok_json(
                &h.alice_get(&priv_did, "org.tangled.space.listRepoOps", Some(&q))
                    .await,
            );
            seen += body["ops"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["collection"] == "org.tangled.track.ticket")
                .count();
            cursor = body["cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }

        assert_eq!(seen, 5);

        let lims = fm.take_list_private_ops_limits();
        assert!(!lims.is_empty() && lims.iter().all(|&l| l <= 2));

        fm.set_fail_list_private_ops(true);
        let q = format!(
            "space={priv_did}&since={}&limit=2",
            Tid::from_parts(1, 0).unwrap()
        );
        let err = h
            .alice_get(&priv_did, "org.tangled.space.listRepoOps", Some(&q))
            .await;

        assert!(err.status.is_server_error(), "got {}", err.status);
    });
}
