mod commit;
mod git_http;
mod governance;
mod handover;
mod harness;
mod http_preconditions;
mod imports;
mod maintenance;
mod pds;
mod social;
mod social_engine;
mod space;
mod spindle;
mod ssh_gateway;
mod staged_index;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, Method, StatusCode, header};
use prusik_ports::{HttpResponse, RegistryStore, RepoMetaStore};
use prusik_protocol::xrpc::{INBOUND_ENDPOINTS, XrpcMethod};
use prusik_reads::ReadBudgets;
use prusik_types::{
    AccountDid, AdmissionPolicy, ObjectFormat, PackLimits, RepoDid, ServiceDid, StorageQuota,
};
use serde_json::json;
use url::Url;

use self::harness::*;
use crate::domain::identity::KNOT_VERSION;
use crate::transport::{HttpRouteClass, HttpRouteKind, classify_http_route};
use crate::{
    CoreRequest, CoreResponse, GitPackStreamFraming, GitPackStreamSpec, KnotConfig, KnotSettings,
    RuntimeProfile,
};

#[test]
fn knot_settings_defaults_profiles_secrets_and_env_parsing() {
    let def = KnotSettings::default();
    let url = Url::parse("https://knot.example.com").unwrap();
    let cfg = KnotConfig::new("knot.example.com", url);

    for (fmt, pl, rb) in [
        (def.default_object_format, def.pack_limits, def.read_budgets),
        (cfg.default_object_format, cfg.pack_limits, cfg.read_budgets),
    ] {
        assert_eq!(fmt, ObjectFormat::Sha1);
        assert_eq!(pl, PackLimits::native_default());
        assert_eq!(rb, ReadBudgets::native_default());
    }

    assert!(KnotConfig::from_settings(def).is_err());

    let wasm_json = json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "admin_secret": "top-secret-password",
        "ssh_gateway_secret": "top-secret-ssh-gateway",
        "compaction_policy": { "min_l0_packs": 7 }
    })
    .to_string();
    let ws = KnotSettings::from_json_for_profile(&wasm_json, RuntimeProfile::Wasm).unwrap();
    assert_eq!(ws.compaction_policy.min_l0_packs, 7);
    assert_eq!(
        ws.compaction_policy.retire_grace_secs,
        prusik_git::CompactionPolicy::default().retire_grace_secs
    );

    let dbg = format!("{ws:?}");
    assert!(!dbg.contains("top-secret-password") && !dbg.contains("top-secret-ssh-gateway"));

    let wc = KnotConfig::from_settings(ws).unwrap();
    assert_eq!(wc.pack_limits, PackLimits::wasm_fast_path());
    assert_eq!(wc.read_budgets, ReadBudgets::wasm_fast_path());
    assert_eq!(wc.admin_secret.as_deref(), Some("top-secret-password"));
    assert_eq!(
        wc.ssh_gateway_secret.as_deref(),
        Some("top-secret-ssh-gateway")
    );

    let sha256: KnotSettings = serde_json::from_value(json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "default_object_format": "sha256",
        "ssh_gateway_secret": ""
    }))
    .unwrap();
    assert_eq!(
        (sha256.default_object_format, sha256.ssh_gateway_secret),
        (ObjectFormat::Sha256, None)
    );

    let env_from = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };

    let bad_envs = [
        ("PRUSIK_QUOTA_REPO_BYTES", "1GB"),
        ("PRUSIK_QUOTA_OWNER_BYTES", "-10"),
        ("PRUSIK_OBJECT_FORMAT", "md5"),
        ("PRUSIK_OPEN_ADMISSION", "maybe"),
        ("PRUSIK_COMPACTION_MIN_L0_PACKS", "1.5"),
        ("PRUSIK_COMPACTION_MAX_L0_BYTES", "+1024"),
        ("PRUSIK_COMPACTION_RETIRE_GRACE_SECS", "-5"),
        ("PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES", "nope"),
        ("PRUSIK_SERVICE_URL", "not-a-url"),
        ("PRUSIK_ADMINS", "not-a-did"),
        ("PRUSIK_TRUSTED_INDEXERS", "not-a-service-did"),
    ];

    for (key, val) in bad_envs {
        let env = env_from(&[
            ("PRUSIK_HOSTNAME", "knot.example.com"),
            ("PRUSIK_SERVICE_URL", "https://knot.example.com"),
            (key, val),
        ]);
        let err = KnotSettings::from_env_map(&env, RuntimeProfile::Wasm).unwrap_err();
        assert!(err.contains(key), "err for {key}={val:?}: {err}");
    }

    let partial = KnotSettings::from_env_map(
        &env_from(&[
            ("PRUSIK_HOSTNAME", "  knot.example.com "),
            ("PRUSIK_SERVICE_URL", "https://knot.example.com"),
            ("PRUSIK_OBJECT_FORMAT", ""),
            ("PRUSIK_OPEN_ADMISSION", "  "),
            ("PRUSIK_COMPACTION_MIN_L0_PACKS", "8"),
            ("PRUSIK_ADMIN_SECRET", "  admin-secret-123  "),
            ("PRUSIK_SSH_GATEWAY_SECRET", "   "),
        ]),
        RuntimeProfile::Wasm,
    )
    .unwrap();
    assert_eq!(partial.hostname, "knot.example.com");
    assert_eq!(partial.default_object_format, ObjectFormat::Sha1);
    assert_eq!(partial.admission, AdmissionPolicy::Closed);
    assert_eq!(partial.compaction_policy.min_l0_packs, 8);
    assert_eq!(partial.admin_secret.as_deref(), Some("admin-secret-123"));
    assert_eq!(partial.ssh_gateway_secret, None);
    assert_eq!(partial.pack_limits, PackLimits::wasm_fast_path());
    assert_eq!(
        partial.compute_offload_threshold_bytes,
        crate::DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES
    );

    let full = KnotSettings::from_env_map(
        &env_from(&[
            ("PRUSIK_HOSTNAME", "knot.tangled.sh"),
            ("PRUSIK_SERVICE_URL", "https://knot.tangled.sh"),
            (
                "PRUSIK_ADMINS",
                "did:plc:aliceuser1234567890abcd, did:plc:bobuser1234567890abcdef ,",
            ),
            ("PRUSIK_PLC_URL", "https://plc.custom.test"),
            ("PRUSIK_OBJECT_FORMAT", "SHA256"),
            ("PRUSIK_OPEN_ADMISSION", "TRUE"),
            (
                "PRUSIK_CRAWLERS",
                "https://relay1.test, https://relay2.test",
            ),
            ("PRUSIK_CONTACT_EMAIL", "ops@tangled.sh"),
            ("PRUSIK_PRIVACY_POLICY_URL", "https://tangled.sh/privacy"),
            ("PRUSIK_TERMS_OF_SERVICE_URL", "https://tangled.sh/tos"),
            ("PRUSIK_TRUSTED_INDEXERS", "did:web:indexer.tangled.sh"),
            ("PRUSIK_QUOTA_REPO_BYTES", "1048576"),
            ("PRUSIK_QUOTA_OWNER_BYTES", "10485760"),
            ("PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES", "262144"),
            ("PRUSIK_COMPACTION_MIN_L0_PACKS", "5"),
            ("PRUSIK_COMPACTION_MAX_L0_BYTES", "524288"),
            ("PRUSIK_COMPACTION_RETIRE_GRACE_SECS", "900"),
            ("PRUSIK_SSH_GATEWAY_SECRET", "gw-secret"),
        ]),
        RuntimeProfile::Native,
    )
    .unwrap();

    let exp_admins = vec![
        AccountDid::new("did:plc:aliceuser1234567890abcd").unwrap(),
        AccountDid::new("did:plc:bobuser1234567890abcdef").unwrap(),
    ];

    assert_eq!(full.admins, exp_admins);
    assert_eq!(full.plc_url, "https://plc.custom.test");
    assert_eq!(full.default_object_format, ObjectFormat::Sha256);
    assert_eq!(full.admission, AdmissionPolicy::Open);
    assert_eq!(full.contact_email.as_deref(), Some("ops@tangled.sh"));
    assert_eq!(
        full.privacy_policy_url.as_deref(),
        Some("https://tangled.sh/privacy")
    );
    assert_eq!(
        full.terms_of_service_url.as_deref(),
        Some("https://tangled.sh/tos")
    );
    assert_eq!(
        full.storage_quota,
        StorageQuota {
            max_repo_bytes: Some(1_048_576),
            max_owner_bytes: Some(10_485_760)
        }
    );
    assert_eq!(full.compute_offload_threshold_bytes, 262_144);
    assert_eq!(full.compaction_policy.min_l0_packs, 5);
    assert_eq!(full.compaction_policy.max_l0_bytes, 524_288);
    assert_eq!(full.compaction_policy.retire_grace_secs, 900);
    assert_eq!(full.ssh_gateway_secret.as_deref(), Some("gw-secret"));
    assert_eq!(full.pack_limits, PackLimits::native_default());
    assert_eq!(
        full.crawlers,
        vec!["https://relay1.test", "https://relay2.test"]
    );
    assert_eq!(
        full.trusted_indexers,
        vec![ServiceDid::new("did:web:indexer.tangled.sh").unwrap()]
    );
}

#[test]
fn git_pack_stream_spec_exposes_protocol_agnostic_framing_fields() {
    use GitPackStreamFraming as F;

    let cases = [
        (
            F::V2Fetch {
                sideband_all: false,
            },
            b"000dpackfile\n".as_slice(),
            65_515,
        ),
        (
            F::V2Fetch { sideband_all: true },
            b"000e\x01packfile\n".as_slice(),
            65_515,
        ),
        (
            F::V1 { sideband_64k: true },
            b"0008NAK\n".as_slice(),
            65_515,
        ),
        (
            F::V1 {
                sideband_64k: false,
            },
            b"0008NAK\n".as_slice(),
            995,
        ),
    ];

    for (framing, prefix, max_chunk) in cases {
        let spec = GitPackStreamSpec {
            key: "packs/did:plc:demo/l1.pack".to_owned(),
            framing,
        };
        assert_eq!(spec.prefix_bytes(), prefix);
        assert_eq!(spec.max_chunk_bytes(), max_chunk);
        assert_eq!(spec.trailer_bytes(), b"0000".as_slice());
    }
}

#[test]
fn classify_http_route_matches_backend_and_streaming_upload_routes() {
    let oid = "a".repeat(64);
    let cls = |kind, is_large_body, is_receive_pack| HttpRouteClass {
        kind,
        is_large_body,
        is_receive_pack,
    };
    let (b, f, s) = (
        HttpRouteKind::Backend,
        HttpRouteKind::Frontend,
        HttpRouteKind::SubscribeRepos,
    );
    let (post, get, put) = (&Method::POST, &Method::GET, &Method::PUT);
    let check = |m: &Method, p: &str, exp| assert_eq!(classify_http_route(m, p), exp, "{m} {p}");

    for (m, p, exp) in [
        (
            post,
            "/did:plc:repo1234567890abcdefghij/git-receive-pack",
            cls(b, true, true),
        ),
        (
            post,
            "/alice.example.com/demo.git/git-receive-pack",
            cls(b, true, true),
        ),
        (
            post,
            "/alice.test/demo/git-receive-pack",
            cls(b, true, true),
        ),
        (
            post,
            "/did%3Aplc%3Aabc/git-receive-pack",
            cls(b, true, true),
        ),
        (
            post,
            "/did%3Aplc%3Aabc/git%2Dreceive%2Dpack",
            cls(b, true, true),
        ),
        (
            post,
            "/alice.test/my%20repo/git%2Dreceive%2Dpack",
            cls(b, true, true),
        ),
        (post, "/%ZZ/git-receive-pack", cls(b, true, true)),
        (post, "/%FF/git-receive-pack", cls(f, false, false)),
        (
            post,
            "/did:plc:repo1234567890abcdefghij/git-upload-pack",
            cls(b, true, false),
        ),
        (
            post,
            "/alice.test/demo/git-upload-pack",
            cls(b, true, false),
        ),
        (
            post,
            "/xrpc/com.atproto.repo.uploadBlob",
            cls(b, true, false),
        ),
        (
            post,
            "/xrpc/org.tangled.temp.server.uploadBlob",
            cls(b, true, false),
        ),
        (
            get,
            "/did:plc:repo1234567890abcdefghij/git-receive-pack",
            cls(b, false, false),
        ),
        (
            post,
            "/did:plc:repo1234567890abcdefghij/git-upload-archive",
            cls(b, false, false),
        ),
        (
            post,
            "/did:plc:repo1234567890abcdefghij/info/lfs/objects/batch",
            cls(b, false, false),
        ),
        (
            post,
            "/did:plc:repo1234567890abcdefghij/info/lfs/objects/verify",
            cls(b, false, false),
        ),
        (
            post,
            "/alice.example.com/demo.git/info/lfs/objects/verify",
            cls(b, false, false),
        ),
        (
            post,
            "/xrpc/org.tangled.repo.createRepo",
            cls(b, false, false),
        ),
        (
            get,
            "/xrpc/com.atproto.sync.subscribeRepos",
            cls(s, false, false),
        ),
        (get, "/", cls(f, false, false)),
        (
            get,
            "/so1ve.dev/prusik/blob/info/refs",
            cls(f, false, false),
        ),
        (get, "/so1ve.dev/prusik/info/refs", cls(b, false, false)),
        (get, "/invite/abc123", cls(b, false, false)),
        (get, "/invite/abc/extra", cls(f, false, false)),
    ] {
        check(m, p, exp);
    }

    check(
        put,
        &format!("/did:plc:repo1234567890abcdefghij/info/lfs/objects/{oid}"),
        cls(b, true, false),
    );
    check(
        put,
        &format!("/did%3Aplc%3Aabc/info/lfs/objects/{oid}"),
        cls(b, true, false),
    );
    check(
        put,
        &format!("/alice.example.com/demo.git/info/lfs/objects/{oid}"),
        cls(b, true, false),
    );
    check(
        get,
        &format!("/did:plc:repo1234567890abcdefghij/info/lfs/objects/{oid}"),
        cls(b, false, false),
    );
}

#[test]
fn delete_repo_checks_pds_status_propagates_meta_errors_orders_cleanup_and_admin_force() {
    block_on(async {
        let objects = Arc::new(MemObjects::new());
        let (h, spy_objects, _) = Harness::with_spies(Arc::clone(&objects), |_| {});
        let watched = Arc::new(Mutex::new(None::<RepoDid>));
        let saw_cleanup = Arc::new(AtomicBool::new(false));
        let reg_live = Arc::new(AtomicBool::new(false));
        let meta_live = Arc::new(AtomicBool::new(false));

        {
            let (w, sc, rl, ml, reg, meta) = (
                Arc::clone(&watched),
                Arc::clone(&saw_cleanup),
                Arc::clone(&reg_live),
                Arc::clone(&meta_live),
                Arc::clone(&h.registry),
                Arc::clone(&h.meta),
            );

            spy_objects.set_on_delete_batch(move |_| {
                if let Some(did) = w.lock().unwrap().clone() {
                    sc.store(true, Ordering::SeqCst);
                    if futures::FutureExt::now_or_never(reg.get_repo(&did))
                        .unwrap()
                        .unwrap()
                        .is_some()
                    {
                        rl.store(true, Ordering::SeqCst);
                    }

                    if futures::FutureExt::now_or_never(meta.get_repo(&did))
                        .unwrap()
                        .unwrap()
                        .is_some()
                    {
                        ml.store(true, Ordering::SeqCst);
                    }
                }
            });
        }

        // 1. Meta delete failure propagates 503 after tombstoning registry.
        let r0_str = h.create_repo("del-meta-err", false).await;
        let r0 = RepoDid::new(&r0_str).unwrap();
        h.meta.set_fail_delete_repo(true);
        assert_status(
            &h.delete_repo(h.alice(), &r0_str, false).await,
            StatusCode::SERVICE_UNAVAILABLE,
        );
        assert!(
            h.registry.get_repo(&r0).await.unwrap().is_none()
                && h.registry.is_deleted(&r0).await.unwrap()
        );

        h.meta.set_fail_delete_repo(false);

        // 2. PDS HTTP status checks (200 conflict / admin force override,
        //    503/500/429 reject, 404/400 allow) + cleanup ordering.
        let pds_status = Arc::new(AtomicU16::new(200));
        let pds_c = Arc::clone(&pds_status);

        h.http.set_handler(move |req| {
            if req.url.host_str() == Some("pds.example.com")
                && req.url.path() == "/xrpc/com.atproto.repo.getRecord"
            {
                let status = StatusCode::from_u16(pds_c.load(Ordering::SeqCst)).unwrap();
                let body = if status == StatusCode::OK {
                    b"{\"value\":{}}".as_slice()
                } else {
                    b"{\"error\":\"PdsStatus\"}"
                };

                return Some(Ok(HttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(body),
                }));
            }

            None
        });

        let bob_cr = ok_json(
            &h.bob_post(
                h.knot(),
                "org.tangled.repo.createRepo",
                &json!({ "name": "bob-declared" }),
            )
            .await,
        );
        let bob_str = bob_cr["did"].as_str().unwrap().to_owned();
        let bob_did = RepoDid::new(&bob_str).unwrap();
        assert_status(
            &h.delete_repo(h.bob(), &bob_str, false).await,
            StatusCode::CONFLICT,
        );
        assert_status(
            &h.delete_repo(h.bob(), &bob_str, true).await,
            StatusCode::FORBIDDEN,
        );
        assert_ok(&h.delete_repo(h.alice(), &bob_str, true).await);
        assert!(h.registry.is_deleted(&bob_did).await.unwrap());

        let r1_str = h.create_repo("del-pds-status", false).await;
        let r1 = RepoDid::new(&r1_str).unwrap();
        let seeded = [
            format!("packs/{r1_str}/p1.pack"),
            format!("blobs/{r1_str}/b1"),
            format!("lfs/{r1_str}/l1"),
            format!("staging/snapshots/{r1_str}/snap1.ndjson.gz"),
            format!("staging/indexes/{r1_str}/idx1.ndjson"),
        ];
        for k in &seeded {
            objects.insert(k, b"payload".as_slice());
        }

        for code in [503u16, 500, 429] {
            pds_status.store(code, Ordering::SeqCst);
            assert_status(
                &h.delete_repo(h.alice(), &r1_str, false).await,
                StatusCode::SERVICE_UNAVAILABLE,
            );
            assert!(
                h.registry.get_repo(&r1).await.unwrap().is_some() && objects.contains(&seeded[0])
            );
        }

        *watched.lock().unwrap() = Some(r1.clone());
        pds_status.store(404, Ordering::SeqCst);
        assert_ok(&h.delete_repo(h.alice(), &r1_str, false).await);
        assert!(
            saw_cleanup.load(Ordering::SeqCst)
                && !reg_live.load(Ordering::SeqCst)
                && !meta_live.load(Ordering::SeqCst)
        );
        assert!(seeded.iter().all(|k| !objects.contains(k)));

        // 400 Bad Request allows deletion even if best-effort object cleanup
        // errors.
        let r2_str = h.create_repo("del-pds-400", false).await;
        let r2 = RepoDid::new(&r2_str).unwrap();

        objects.insert(
            format!("staging/snapshots/{r2_str}/snap2.ndjson.gz"),
            b"x".as_slice(),
        );
        *watched.lock().unwrap() = Some(r2.clone());
        spy_objects.set_fail_deletes(true);
        pds_status.store(400, Ordering::SeqCst);

        assert_ok(&h.delete_repo(h.alice(), &r2_str, false).await);
        assert!(
            h.registry.is_deleted(&r2).await.unwrap()
                && h.meta.get_repo(&r2).await.unwrap().is_none()
        );
    });
}

#[test]
fn list_records_paginates_with_returned_cursor_in_desc_and_asc_order() {
    block_on(async {
        let h = Harness::new();
        let repo = h.create_repo("order-repo", false).await;
        let tail = |uri: &str| uri.rsplit('/').next().unwrap().to_owned();
        let mut minted = Vec::new();
        for i in 0..3 {
            h.clock.advance_secs(1);
            let v = h.alice_ticket(&repo, &format!("T{i}")).await;
            minted.push(tail(v["uri"].as_str().unwrap()));
        }

        assert!(minted[0] < minted[1] && minted[1] < minted[2]);

        let rkeys = |resp: &CoreResponse| -> Vec<String> {
            json_body(resp)["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| tail(r["uri"].as_str().unwrap()))
                .collect()
        };

        for (rev, first, second) in [
            (
                "",
                vec![minted[2].clone(), minted[1].clone()],
                vec![minted[0].clone()],
            ),
            (
                "&reverse=true",
                vec![minted[0].clone(), minted[1].clone()],
                vec![minted[2].clone()],
            ),
        ] {
            let base = format!("repo={repo}&collection=org.tangled.track.ticket&limit=2{rev}");
            let p1 = h
                .get("/xrpc/com.atproto.repo.listRecords", Some(&base))
                .await;
            assert_eq!(rkeys(&p1), first);

            let cursor = json_body(&p1)["cursor"].as_str().unwrap().to_owned();
            let p2 = h
                .get(
                    "/xrpc/com.atproto.repo.listRecords",
                    Some(&format!("{base}&cursor={cursor}")),
                )
                .await;
            assert_eq!(rkeys(&p2), second);
            assert!(json_body(&p2).get("cursor").is_none());
        }
    });
}

#[test]
fn describe_knot_capabilities_and_homepage_banner() {
    block_on(async {
        let base = vec![
            "tangled1.0",
            "knot-acl",
            "repo-did-input",
            "atproto-firehose",
            "knot-repo-token-mint",
            "knot-link",
            "knot-social-writes",
            "tfm",
            "knot-private-repos",
            "knot-repo-write-tokens",
        ];

        let mut with_foster = base.clone();
        with_foster.push("knot-foster");

        for (secret, expected) in [
            (None, &base),
            (Some("   "), &base),
            (Some("foster-secret"), &with_foster),
        ] {
            let h = Harness::with_config(|cfg| cfg.admin_secret = secret.map(str::to_owned));
            let resp = h.get("/xrpc/org.tangled.knot.describeKnot", None).await;
            let caps: Vec<String> = json_body(&resp)["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(caps, *expected);
            assert!(!caps.iter().any(|c| c == "knot-keepcommit"));
        }

        let h = Harness::new();
        let _ = h.create_repo("public-proj", false).await;
        let _ = h.create_repo("secret-proj", true).await;
        let home = h.get("/", None).await;
        let text = std::str::from_utf8(body_bytes(&home)).unwrap();

        assert_ok(&home);
        assert_hdr(
            &home,
            header::CONTENT_TYPE,
            Some("text/plain; charset=utf-8"),
        );
        assert!(text.contains(KNOT_VERSION) && text.contains("did:web:knot.example.com"));
        assert!(!text.contains('<') && !text.contains("secret-proj"));
    });
}

#[test]
fn xrpc_dispatcher_bijects_all_inbound_endpoints_and_rejects_wrong_methods() {
    block_on(async {
        let h = Harness::new();
        for spec in INBOUND_ENDPOINTS {
            let path = format!("/xrpc/{}", spec.nsid);
            let (good, wrong) = match spec.method {
                XrpcMethod::Get => (Method::GET, Method::POST),
                XrpcMethod::Post => (Method::POST, Method::GET),
            };

            let ok_r = h.send(CoreRequest::new(good, path.clone())).await;
            let ok_msg = json_body(&ok_r)
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            assert!(!ok_msg.contains("unknown XRPC method"), "{}", spec.nsid);

            for bad in [wrong, Method::PUT] {
                let r = h.send(CoreRequest::new(bad, path.clone())).await;
                assert_err(&r, StatusCode::NOT_FOUND, "NotFound");
                assert!(
                    json_body(&r)["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("unknown XRPC method"))
                );
            }

            let pre = h.send(CoreRequest::new(Method::OPTIONS, path)).await;
            assert_status(&pre, StatusCode::NO_CONTENT);
            assert_hdr(&pre, header::ACCESS_CONTROL_ALLOW_ORIGIN, Some("*"));
        }

        let unk = h.get("/xrpc/org.example.notARealEndpoint", None).await;

        assert_status(&unk, StatusCode::NOT_FOUND);
        assert!(
            json_body(&unk)["message"]
                .as_str()
                .is_some_and(|m| m.contains("unknown XRPC method"))
        );
    });
}
