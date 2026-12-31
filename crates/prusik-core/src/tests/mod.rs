mod access;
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

use bytes::Bytes;
use futures::executor::block_on;
use http::{Method, StatusCode, header};
use prusik_ports::{ObjectStore, PutOptions, RegistryStore};
use prusik_protocol::xrpc::{INBOUND_ENDPOINTS, XrpcMethod};
use prusik_reads::ReadBudgets;
use prusik_types::{BlobCid, ObjectFormat, PackLimits, RepoDid};
use serde_json::json;
use url::Url;

use crate::domain::identity::KNOT_VERSION;
use crate::tests::harness::{Harness, SpyObjectStore, body_bytes, json_body};
use crate::transport::{HttpRouteClass, HttpRouteKind, classify_http_route};
use crate::{CoreBody, CoreRequest, CoreResponse, KnotConfig, KnotSettings, RuntimeProfile};

#[test]
fn knot_settings_defaults_runtime_profiles_secrets_and_partial_compaction_policy() {
    let default_settings = KnotSettings::default();
    assert_eq!(default_settings.default_object_format, ObjectFormat::Sha1);
    assert_eq!(default_settings.pack_limits, PackLimits::native_default());
    assert_eq!(default_settings.read_budgets, ReadBudgets::native_default());

    let cfg = KnotConfig::new(
        "knot.example.com",
        Url::parse("https://knot.example.com").unwrap(),
    );
    assert_eq!(cfg.default_object_format, ObjectFormat::Sha1);
    assert_eq!(cfg.pack_limits, PackLimits::native_default());
    assert_eq!(cfg.read_budgets, ReadBudgets::native_default());

    let wasm_json = json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "admin_secret": "top-secret-password",
        "ssh_gateway_secret": "top-secret-ssh-gateway",
        "compaction_policy": { "min_l0_packs": 7 }
    })
    .to_string();
    let wasm_settings =
        KnotSettings::from_json_for_profile(&wasm_json, RuntimeProfile::Wasm).unwrap();
    assert_eq!(wasm_settings.default_object_format, ObjectFormat::Sha1);
    assert_eq!(wasm_settings.compaction_policy.min_l0_packs, 7);
    assert_eq!(
        wasm_settings.compaction_policy.retire_grace_secs,
        prusik_git::CompactionPolicy::default().retire_grace_secs
    );

    let wasm_cfg = KnotConfig::from_settings(wasm_settings.clone()).unwrap();
    assert_eq!(wasm_cfg.pack_limits, PackLimits::wasm_fast_path());
    assert_eq!(wasm_cfg.read_budgets, ReadBudgets::wasm_fast_path());
    assert_eq!(
        wasm_cfg.admin_secret.as_deref(),
        Some("top-secret-password")
    );
    assert_eq!(
        wasm_cfg.ssh_gateway_secret.as_deref(),
        Some("top-secret-ssh-gateway")
    );
    let debug_str = format!("{wasm_settings:?}");
    assert!(!debug_str.contains("top-secret-password"));
    assert!(!debug_str.contains("top-secret-ssh-gateway"));

    let sha256_json = json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "default_object_format": "sha256",
        "ssh_gateway_secret": ""
    })
    .to_string();
    let sha256_settings: KnotSettings = serde_json::from_str(&sha256_json).unwrap();
    assert_eq!(sha256_settings.default_object_format, ObjectFormat::Sha256);
    assert_eq!(sha256_settings.ssh_gateway_secret, None);

    // Empty hostname is rejected by KnotConfig::from_settings.
    assert!(KnotConfig::from_settings(KnotSettings::default()).is_err());
}

#[test]
fn knot_settings_from_env_map_parses_defaults_overrides_and_rejects_malformed_values() {
    use std::collections::BTreeMap;

    use prusik_types::{AccountDid, AdmissionPolicy, ServiceDid, StorageQuota};

    let env_from = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };

    // Fail-fast rejection on every malformed PRUSIK_* var, naming the key.
    for (key, val) in [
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
    ] {
        let env = env_from(&[
            ("PRUSIK_HOSTNAME", "knot.example.com"),
            ("PRUSIK_SERVICE_URL", "https://knot.example.com"),
            (key, val),
        ]);
        let err = KnotSettings::from_env_map(&env, RuntimeProfile::Wasm)
            .expect_err(&format!("expected {key}={val:?} to fail"));
        assert!(
            err.contains(key),
            "error for {key}={val:?} must mention key, got: {err}"
        );
    }

    // Minimal env + empty optional strings fall back to canonical defaults.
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
    assert_eq!(
        partial.compaction_policy.max_l0_bytes,
        prusik_git::CompactionPolicy::default().max_l0_bytes
    );
    assert_eq!(partial.admin_secret.as_deref(), Some("admin-secret-123"));
    assert_eq!(partial.ssh_gateway_secret, None);
    assert_eq!(partial.pack_limits, PackLimits::wasm_fast_path());
    assert_eq!(partial.read_budgets, ReadBudgets::wasm_fast_path());
    assert_eq!(
        partial.compute_offload_threshold_bytes,
        crate::DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES
    );

    // Full populated env parses all fields accurately.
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
    assert_eq!(
        full.admins,
        vec![
            AccountDid::new("did:plc:aliceuser1234567890abcd").unwrap(),
            AccountDid::new("did:plc:bobuser1234567890abcdef").unwrap(),
        ]
    );
    assert_eq!(full.plc_url, "https://plc.custom.test");
    assert_eq!(full.default_object_format, ObjectFormat::Sha256);
    assert_eq!(full.admission, AdmissionPolicy::Open);
    assert_eq!(
        full.crawlers,
        vec![
            "https://relay1.test".to_owned(),
            "https://relay2.test".to_owned()
        ]
    );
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
        full.trusted_indexers,
        vec![ServiceDid::new("did:web:indexer.tangled.sh").unwrap()]
    );
    assert_eq!(
        full.storage_quota,
        StorageQuota {
            max_repo_bytes: Some(1_048_576),
            max_owner_bytes: Some(10_485_760),
        }
    );
    assert_eq!(full.compute_offload_threshold_bytes, 262_144);
    assert_eq!(full.compaction_policy.min_l0_packs, 5);
    assert_eq!(full.compaction_policy.max_l0_bytes, 524_288);
    assert_eq!(full.compaction_policy.retire_grace_secs, 900);
    assert_eq!(full.ssh_gateway_secret.as_deref(), Some("gw-secret"));
    assert_eq!(full.pack_limits, PackLimits::native_default());
}

#[test]
fn git_pack_stream_spec_exposes_protocol_agnostic_framing_fields() {
    use crate::{GitPackStreamFraming, GitPackStreamSpec};

    let cases = [
        (
            GitPackStreamFraming::V2Fetch {
                sideband_all: false,
            },
            b"000dpackfile\n".as_slice(),
            65_515usize,
        ),
        (
            GitPackStreamFraming::V2Fetch { sideband_all: true },
            b"000e\x01packfile\n".as_slice(),
            65_515usize,
        ),
        (
            GitPackStreamFraming::V1 { sideband_64k: true },
            b"0008NAK\n".as_slice(),
            65_515usize,
        ),
        (
            GitPackStreamFraming::V1 {
                sideband_64k: false,
            },
            b"0008NAK\n".as_slice(),
            995usize,
        ),
    ];

    for (framing, expected_prefix, expected_max_chunk) in cases {
        let spec = GitPackStreamSpec {
            key: "packs/did:plc:demo/l1.pack".to_owned(),
            framing,
        };
        assert_eq!(spec.prefix_bytes(), expected_prefix);
        assert_eq!(spec.max_chunk_bytes(), expected_max_chunk);
        assert_eq!(spec.trailer_bytes(), b"0000");
    }
}

#[test]
fn classify_http_route_matches_backend_and_streaming_upload_routes() {
    let oid = "a".repeat(64);
    for (method, path) in [
        (
            Method::POST,
            "/did:plc:repo1234567890abcdefghij/git-receive-pack".to_owned(),
        ),
        (
            Method::POST,
            "/alice.example.com/demo.git/git-receive-pack".to_owned(),
        ),
        (
            Method::POST,
            "/did:plc:repo1234567890abcdefghij/git-upload-pack".to_owned(),
        ),
        (
            Method::PUT,
            format!("/did:plc:repo1234567890abcdefghij/info/lfs/objects/{oid}"),
        ),
        (
            Method::PUT,
            format!("/alice.example.com/demo.git/info/lfs/objects/{oid}"),
        ),
        (Method::POST, "/xrpc/com.atproto.repo.uploadBlob".to_owned()),
        (
            Method::POST,
            "/xrpc/org.tangled.temp.server.uploadBlob".to_owned(),
        ),
    ] {
        assert!(
            classify_http_route(&method, &path).is_large_body,
            "expected large-body route: {method} {path}"
        );
    }

    for (method, path) in [
        (
            Method::GET,
            "/did:plc:repo1234567890abcdefghij/git-receive-pack".to_owned(),
        ),
        (
            Method::POST,
            "/did:plc:repo1234567890abcdefghij/git-upload-archive".to_owned(),
        ),
        (
            Method::POST,
            "/did:plc:repo1234567890abcdefghij/info/lfs/objects/batch".to_owned(),
        ),
        (
            Method::POST,
            "/did:plc:repo1234567890abcdefghij/info/lfs/objects/verify".to_owned(),
        ),
        (
            Method::POST,
            "/alice.example.com/demo.git/info/lfs/objects/verify".to_owned(),
        ),
        (
            Method::GET,
            format!("/did:plc:repo1234567890abcdefghij/info/lfs/objects/{oid}"),
        ),
        (Method::POST, "/xrpc/org.tangled.repo.createRepo".to_owned()),
        (Method::POST, "/%FF/git-receive-pack".to_owned()),
    ] {
        assert!(
            !classify_http_route(&method, &path).is_large_body,
            "expected non-large-body route: {method} {path}"
        );
    }

    assert_eq!(
        classify_http_route(&Method::POST, "/alice.test/demo/git-receive-pack"),
        HttpRouteClass {
            kind: HttpRouteKind::Backend,
            is_large_body: true,
            is_receive_pack: true,
        }
    );
    assert_eq!(
        classify_http_route(&Method::POST, "/%FF/git-receive-pack"),
        HttpRouteClass {
            kind: HttpRouteKind::Frontend,
            is_large_body: false,
            is_receive_pack: false,
        }
    );
    assert_eq!(
        classify_http_route(&Method::GET, "/xrpc/com.atproto.sync.subscribeRepos"),
        HttpRouteClass {
            kind: HttpRouteKind::SubscribeRepos,
            is_large_body: false,
            is_receive_pack: false,
        }
    );
    assert!(!classify_http_route(&Method::GET, "/").kind.is_backend());
    assert!(
        !classify_http_route(&Method::GET, "/so1ve.dev/prusik/blob/info/refs")
            .kind
            .is_backend()
    );
    assert!(
        classify_http_route(&Method::GET, "/so1ve.dev/prusik/info/refs")
            .kind
            .is_backend()
    );
    assert!(
        classify_http_route(&Method::GET, "/invite/abc123")
            .kind
            .is_backend()
    );
    assert!(
        !classify_http_route(&Method::GET, "/invite/abc/extra")
            .kind
            .is_backend()
    );
}

#[test]
fn sync_get_blob_sniffs_unregistered_object_and_streams_range() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("blob-sniff", false, "bs-create").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.resize(1024, 0x42);
        let cid = BlobCid::from_bytes(&png);
        let key = crate::social::blob_object_key(&repo_did, cid);
        h.objects
            .put(&key, Bytes::from(png.clone()), PutOptions::default())
            .await
            .unwrap();

        let resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={repo_did_str}&cid={cid}")),
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.header_str(&header::CONTENT_TYPE), Some("image/png"));
        assert_eq!(resp.header_str(&header::CONTENT_LENGTH), Some("1024"));
        assert_eq!(
            resp.body,
            CoreBody::ObjectRange {
                key,
                offset: None,
                length: None,
            }
        );
        assert_eq!(h.resolve_body(&resp.body).await.as_ref(), png.as_slice());
    });
}

#[test]
fn delete_repo_propagates_meta_errors_and_admin_force_overrides_pds_declaration() {
    block_on(async {
        let h = Harness::new();
        let knot_id = h.service.knot_id.as_str().to_owned();
        let repo_did_str = h.create_repo("del-meta-err", false, "dme-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        h.meta.set_fail_delete_repo(true);
        let fail_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": repo_did_str, "force": false }),
                &h.alice_signer,
                &h.alice,
                &repo_did_str,
                "dme-del-fail",
            )
            .await;
        assert_eq!(fail_resp.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            h.registry.get_repo(&repo_did).await.unwrap().is_none(),
            "registry must be tombstoned before meta.delete_repo so a meta failure never leaves a hollow live repo"
        );
        assert!(h.registry.is_deleted(&repo_did).await.unwrap());
        h.meta.set_fail_delete_repo(false);

        // Bob (non-admin) creates a public repo whose PDS still serves its
        // `org.tangled.repo.declaration` record.
        let bob_cr = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "bob-declared" }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "dme-bob-cr",
            )
            .await;
        assert_eq!(bob_cr.status, StatusCode::OK);
        let bob_did_str = json_body(&bob_cr)["did"].as_str().unwrap().to_owned();
        let bob_did = RepoDid::new(&bob_did_str).unwrap();

        h.http.set_handler(|req| {
            if req.url.host_str() == Some("pds.example.com")
                && req.url.path() == "/xrpc/com.atproto.repo.getRecord"
            {
                return Some(Ok(prusik_testutil::ok_json_response(
                    &json!({ "value": {} }),
                )));
            }
            None
        });

        // Ordinary delete fails with 409 Conflict while PDS declaration exists.
        let conflict = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": bob_did_str, "force": false }),
                &h.bob_signer,
                &h.bob,
                &bob_did_str,
                "dme-bob-del-conflict",
            )
            .await;
        assert_eq!(conflict.status, StatusCode::CONFLICT);

        // Non-admin owner cannot pass `force: true` -> 403 Forbidden.
        let non_admin_force = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": bob_did_str, "force": true }),
                &h.bob_signer,
                &h.bob,
                &bob_did_str,
                "dme-bob-del-force",
            )
            .await;
        assert_eq!(non_admin_force.status, StatusCode::FORBIDDEN);

        // Knot admin (Alice) with `force: true` deletes despite live PDS
        // declaration.
        let admin_force = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": bob_did_str, "force": true }),
                &h.alice_signer,
                &h.alice,
                &bob_did_str,
                "dme-admin-force",
            )
            .await;
        assert_eq!(admin_force.status, StatusCode::OK);
        assert!(h.registry.get_repo(&bob_did).await.unwrap().is_none());
        assert!(h.registry.is_deleted(&bob_did).await.unwrap());
    });
}

#[test]
fn list_records_paginates_with_returned_cursor_in_desc_and_asc_order() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("order-repo", false, "ord-cr").await;

        let mut minted = Vec::new();
        for i in 0..3 {
            h.clock.advance_secs(1);
            let resp = h
                .post_xrpc_authed(
                    "com.atproto.repo.createRecord",
                    &json!({
                        "repo": repo_did_str,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": format!("Ticket {i}"),
                        }
                    }),
                    &h.alice_signer,
                    &h.alice,
                    &repo_did_str,
                    &format!("ord-create-{i}"),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK);
            let rkey = json_body(&resp)["uri"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            minted.push(rkey);
        }
        assert!(minted[0] < minted[1] && minted[1] < minted[2]);

        let extract_rkeys = |resp: &CoreResponse| -> Vec<String> {
            json_body(resp)["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    r["uri"]
                        .as_str()
                        .unwrap()
                        .rsplit('/')
                        .next()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        };

        // Default (DESC): page 1 returns cursor pointing to minted[1], page 2
        // uses that returned cursor and omits cursor on exhaustion.
        let desc1 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.track.ticket&limit=2"
                )),
            )
            .await;
        assert_eq!(desc1.status, StatusCode::OK);
        assert_eq!(
            extract_rkeys(&desc1),
            vec![minted[2].clone(), minted[1].clone()]
        );
        let desc_cursor = json_body(&desc1)["cursor"].as_str().unwrap().to_owned();

        let desc2 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.track.ticket&limit=2&cursor={desc_cursor}"
                )),
            )
            .await;
        assert_eq!(extract_rkeys(&desc2), vec![minted[0].clone()]);
        assert!(json_body(&desc2).get("cursor").is_none());

        // `reverse=true` (ASC): page 1 returns cursor, page 2 finishes cleanly.
        let asc1 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.track.ticket&reverse=true&limit=2"
                )),
            )
            .await;
        assert_eq!(asc1.status, StatusCode::OK);
        assert_eq!(
            extract_rkeys(&asc1),
            vec![minted[0].clone(), minted[1].clone()]
        );
        let asc_cursor = json_body(&asc1)["cursor"].as_str().unwrap().to_owned();

        let asc2 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.track.ticket&reverse=true&limit=2&cursor={asc_cursor}"
                )),
            )
            .await;
        assert_eq!(extract_rkeys(&asc2), vec![minted[2].clone()]);
        assert!(json_body(&asc2).get("cursor").is_none());
    });
}

#[test]
fn describe_knot_capabilities_gate_knot_foster_on_admin_secret_and_omit_keepcommit() {
    block_on(async {
        let expected_defaults = vec![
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

        // Without admin_secret: exact 10 defaults, no knot-foster, no
        // knot-keepcommit.
        let h_no_secret = Harness::new();
        let resp = h_no_secret
            .service
            .handle_http(CoreRequest::get("/xrpc/org.tangled.knot.describeKnot"))
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let caps_no_secret: Vec<String> = json_body(&resp)["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(caps_no_secret, expected_defaults);
        assert!(!caps_no_secret.iter().any(|c| c == "knot-foster"));
        assert!(!caps_no_secret.iter().any(|c| c == "knot-keepcommit"));

        // With whitespace-only admin_secret: still exact 10 defaults.
        let h_blank_secret = Harness::with_config(|cfg| {
            cfg.admin_secret = Some("   ".to_owned());
        });
        let resp_blank = h_blank_secret
            .service
            .handle_http(CoreRequest::get("/xrpc/org.tangled.knot.describeKnot"))
            .await;
        assert_eq!(resp_blank.status, StatusCode::OK);
        let caps_blank: Vec<String> = json_body(&resp_blank)["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(caps_blank, expected_defaults);

        // With admin_secret: exact 11 including knot-foster, still no
        // knot-keepcommit.
        let h_foster = Harness::with_config(|cfg| {
            cfg.admin_secret = Some("foster-secret".to_owned());
        });
        let resp_foster = h_foster
            .service
            .handle_http(CoreRequest::get("/xrpc/org.tangled.knot.describeKnot"))
            .await;
        assert_eq!(resp_foster.status, StatusCode::OK);
        let caps_foster: Vec<String> = json_body(&resp_foster)["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        let mut expected_with_foster = expected_defaults;
        expected_with_foster.push("knot-foster");
        assert_eq!(caps_foster, expected_with_foster);
        assert!(!caps_foster.iter().any(|c| c == "knot-keepcommit"));
    });
}

#[test]
fn homepage_returns_minimal_plain_text_banner() {
    block_on(async {
        let h = Harness::new();
        let _pub_did = h.create_repo("public-proj", false, "home-pub").await;
        let _priv_did = h.create_repo("secret-proj", true, "home-priv").await;

        let resp = h.service.handle_http(CoreRequest::get("/")).await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(
            resp.header_str(&header::CONTENT_TYPE),
            Some("text/plain; charset=utf-8")
        );
        let body = std::str::from_utf8(body_bytes(&resp)).unwrap();
        assert!(body.contains(KNOT_VERSION));
        assert!(body.contains("did:web:knot.example.com"));
        assert!(!body.contains('<'));
        assert!(!body.contains("secret-proj"));
    });
}

#[test]
fn xrpc_dispatcher_bijects_all_inbound_endpoints_and_rejects_wrong_methods() {
    block_on(async {
        assert_eq!(INBOUND_ENDPOINTS.len(), 62);
        let h = Harness::new();

        for spec in INBOUND_ENDPOINTS {
            let path = format!("/xrpc/{}", spec.nsid);
            let (good_method, wrong_method) = match spec.method {
                XrpcMethod::Get => (Method::GET, Method::POST),
                XrpcMethod::Post => (Method::POST, Method::GET),
            };

            let good_resp = h
                .service
                .handle_http(CoreRequest::new(good_method, path.clone()))
                .await;
            let good_msg = json_body(&good_resp)
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            assert!(
                !good_msg.contains("unknown XRPC method"),
                "inbound endpoint {} ({:?}) fell through to unknown XRPC method: {good_msg}",
                spec.nsid,
                spec.method
            );

            for bad_method in [wrong_method, Method::PUT] {
                let bad_resp = h
                    .service
                    .handle_http(CoreRequest::new(bad_method.clone(), path.clone()))
                    .await;
                assert_eq!(
                    bad_resp.status,
                    StatusCode::NOT_FOUND,
                    "wrong method {bad_method} on {} must return 404",
                    spec.nsid
                );
                let bad_json = json_body(&bad_resp);
                assert_eq!(bad_json["error"], "NotFound");
                assert!(
                    bad_json["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("unknown XRPC method")),
                    "wrong method {bad_method} on {} must report unknown XRPC method, got {bad_json}",
                    spec.nsid
                );
            }

            let preflight = h
                .service
                .handle_http(CoreRequest::new(Method::OPTIONS, path))
                .await;
            assert_eq!(preflight.status, StatusCode::NO_CONTENT);
            assert_eq!(
                preflight.header_str(&header::ACCESS_CONTROL_ALLOW_ORIGIN),
                Some("*")
            );
        }

        let unknown = h
            .service
            .handle_http(CoreRequest::get("/xrpc/org.example.notARealEndpoint"))
            .await;
        assert_eq!(unknown.status, StatusCode::NOT_FOUND);
        assert!(
            json_body(&unknown)["message"]
                .as_str()
                .is_some_and(|m| m.contains("unknown XRPC method"))
        );
    });
}

#[test]
fn delete_repo_checks_pds_http_status_deletes_registry_meta_before_objects_and_cleans_staging() {
    use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
    use std::sync::{Arc, Mutex};

    use http::HeaderMap;
    use prusik_ports::{Clock, HttpResponse, RepoMetaStore};

    use crate::tests::harness::{
        CustomStores, ManualClock, MemObjects, MemRegistryTransport, MemRepoTransport,
    };

    block_on(async {
        let now_secs = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let objects = Arc::new(MemObjects::new());
        let meta = Arc::new(
            MemRepoTransport::with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&objects) as Arc<dyn ObjectStore>)
                .into_store(),
        );
        let registry = Arc::new(
            MemRegistryTransport::with_clock(Arc::clone(&clock) as Arc<dyn Clock>).into_store(),
        );
        let watched = Arc::new(Mutex::new(None::<RepoDid>));
        let saw_cleanup = Arc::new(AtomicBool::new(false));
        let registry_live_during_cleanup = Arc::new(AtomicBool::new(false));
        let meta_live_during_cleanup = Arc::new(AtomicBool::new(false));

        let spy_objects = SpyObjectStore::new(Arc::clone(&objects));
        {
            let watched = Arc::clone(&watched);
            let saw_cleanup = Arc::clone(&saw_cleanup);
            let registry_live = Arc::clone(&registry_live_during_cleanup);
            let meta_live = Arc::clone(&meta_live_during_cleanup);
            let registry = Arc::clone(&registry);
            let meta = Arc::clone(&meta);
            spy_objects.set_on_delete_batch(move |_keys| {
                let maybe_did = watched.lock().unwrap().clone();
                if let Some(did) = maybe_did {
                    saw_cleanup.store(true, Ordering::SeqCst);
                    if futures::FutureExt::now_or_never(registry.get_repo(&did))
                        .unwrap()
                        .unwrap()
                        .is_some()
                    {
                        registry_live.store(true, Ordering::SeqCst);
                    }
                    if futures::FutureExt::now_or_never(meta.get_repo(&did))
                        .unwrap()
                        .unwrap()
                        .is_some()
                    {
                        meta_live.store(true, Ordering::SeqCst);
                    }
                }
            });
        }
        let h = Harness::with_custom_stores(
            CustomStores {
                clock,
                now_secs,
                objects: Arc::clone(&objects),
                object_store: Arc::clone(&spy_objects) as Arc<dyn ObjectStore>,
                meta: Arc::clone(&meta),
                meta_store: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
                registry: Arc::clone(&registry),
            },
            |_| {},
        );

        let pds_status = Arc::new(AtomicU16::new(503));
        let pds_status_clone = Arc::clone(&pds_status);
        h.http.set_handler(move |req| {
            if req.url.host_str() == Some("pds.example.com")
                && req.url.path() == "/xrpc/com.atproto.repo.getRecord"
            {
                let code = StatusCode::from_u16(pds_status_clone.load(Ordering::SeqCst)).unwrap();
                return Some(Ok(HttpResponse {
                    status: code,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{\"error\":\"PdsStatus\"}"),
                }));
            }
            None
        });

        let repo1_str = h.create_repo("del-pds-status", false, "dps-cr-1").await;
        let repo1 = RepoDid::new(&repo1_str).unwrap();
        let seeded_keys = [
            format!("packs/{repo1_str}/p1.pack"),
            format!("blobs/{repo1_str}/b1"),
            format!("lfs/{repo1_str}/l1"),
            format!("staging/snapshots/{repo1_str}/snap1.ndjson.gz"),
            format!("staging/indexes/{repo1_str}/idx1.ndjson"),
        ];
        for key in &seeded_keys {
            objects.insert(key, b"payload".as_slice());
        }

        // 503, 500, and 429 from owner's PDS must REJECT deletion (never
        // silently treat transient upstream errors as declaration absent!).
        for (idx, code) in [503u16, 500, 429].into_iter().enumerate() {
            pds_status.store(code, Ordering::SeqCst);
            let resp = h
                .post_xrpc_authed(
                    "org.tangled.repo.deleteRepo",
                    &json!({ "repo": repo1_str, "force": false }),
                    &h.alice_signer,
                    &h.alice,
                    &repo1_str,
                    &format!("dps-reject-{idx}"),
                )
                .await;
            assert_eq!(
                resp.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "PDS HTTP {code} must block deleteRepo"
            );
            assert!(registry.get_repo(&repo1).await.unwrap().is_some());
            assert!(objects.contains(&seeded_keys[0]));
        }

        // 404 Not Found -> proceeds, removes registry & meta BEFORE deleting
        // all 5 prefixes.
        *watched.lock().unwrap() = Some(repo1.clone());
        pds_status.store(404, Ordering::SeqCst);
        let del1 = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": repo1_str, "force": false }),
                &h.alice_signer,
                &h.alice,
                &repo1_str,
                "dps-allow-404",
            )
            .await;
        assert_eq!(del1.status, StatusCode::OK);
        assert!(saw_cleanup.load(Ordering::SeqCst));
        assert!(
            !registry_live_during_cleanup.load(Ordering::SeqCst),
            "registry entry must be removed before object deletion"
        );
        assert!(
            !meta_live_during_cleanup.load(Ordering::SeqCst),
            "meta entry must be removed before object deletion"
        );
        assert!(registry.is_deleted(&repo1).await.unwrap());
        for key in &seeded_keys {
            assert!(
                !objects.contains(key),
                "expected {key} to be deleted during deleteRepo"
            );
        }

        // 400 Bad Request -> allows deletion even when best-effort object
        // cleanup errors.
        let repo2_str = h.create_repo("del-pds-400", false, "dps-cr-2").await;
        let repo2 = RepoDid::new(&repo2_str).unwrap();
        objects.insert(
            format!("staging/snapshots/{repo2_str}/snap2.ndjson.gz"),
            b"x".as_slice(),
        );
        *watched.lock().unwrap() = Some(repo2.clone());
        spy_objects.set_fail_deletes(true);
        pds_status.store(400, Ordering::SeqCst);
        let del2 = h
            .post_xrpc_authed(
                "org.tangled.repo.deleteRepo",
                &json!({ "repo": repo2_str, "force": false }),
                &h.alice_signer,
                &h.alice,
                &repo2_str,
                "dps-allow-400",
            )
            .await;
        assert_eq!(del2.status, StatusCode::OK);
        assert!(registry.get_repo(&repo2).await.unwrap().is_none());
        assert!(registry.is_deleted(&repo2).await.unwrap());
        assert!(meta.get_repo(&repo2).await.unwrap().is_none());
    });
}
