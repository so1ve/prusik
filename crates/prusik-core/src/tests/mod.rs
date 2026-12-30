mod git_http;
mod governance;
mod handover;
mod harness;
mod imports;
mod pds;
mod social;
mod space;
mod ssh_auth;

use std::sync::atomic::Ordering;

use bytes::Bytes;
use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_atproto::parse_service_jwt;
use prusik_ports::{KeyReservation, ObjectStore, PutOptions, RegistryStore};
use prusik_reads::ReadBudgets;
use prusik_types::{BlobCid, Nsid, ObjectFormat, PackLimits, RepoDid, RepoRkey, UnixSeconds};
use url::Url;

use crate::tests::harness::{Harness, body_bytes};
use crate::{CoreBody, CoreRequest, CoreResponse, KnotConfig, KnotSettings, RuntimeProfile};

#[test]
fn knot_settings_defaults_to_sha1_and_resolves_runtime_profiles() {
    let default_settings = KnotSettings::default();
    assert_eq!(default_settings.default_object_format, ObjectFormat::Sha1);
    assert_eq!(default_settings.runtime_profile, RuntimeProfile::Native);
    assert_eq!(default_settings.pack_limits, PackLimits::native_default());

    let cfg = KnotConfig::new(
        "knot.example.com",
        Url::parse("https://knot.example.com").unwrap(),
    );
    assert_eq!(cfg.default_object_format, ObjectFormat::Sha1);
    assert_eq!(cfg.runtime_profile, RuntimeProfile::Native);

    // Explicit `"runtime_profile": "wasm"` defaults pack_limits and
    // read_budgets to wasm_fast_path.
    let wasm_json = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "runtime_profile": "wasm",
        "admin_secret": "top-secret-password",
        "ssh_gateway_secret": "top-secret-ssh-gateway"
    })
    .to_string();
    let wasm_settings: KnotSettings = serde_json::from_str(&wasm_json).unwrap();
    assert_eq!(wasm_settings.default_object_format, ObjectFormat::Sha1);

    let sha256_json = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "default_object_format": "sha256"
    })
    .to_string();
    let sha256_settings: KnotSettings = serde_json::from_str(&sha256_json).unwrap();
    assert_eq!(sha256_settings.default_object_format, ObjectFormat::Sha256);
    assert_eq!(wasm_settings.runtime_profile, RuntimeProfile::Wasm);
    assert_eq!(wasm_settings.pack_limits, PackLimits::wasm_fast_path());
    assert_eq!(wasm_settings.read_budgets, ReadBudgets::wasm_fast_path());
    assert_eq!(
        wasm_settings.read_budgets.max_archive_bytes,
        32 * 1024 * 1024
    );
    assert_eq!(
        wasm_settings.admin_secret.as_deref(),
        Some("top-secret-password")
    );
    assert_eq!(
        wasm_settings.ssh_gateway_secret.as_deref(),
        Some("top-secret-ssh-gateway")
    );
    let debug_str = format!("{wasm_settings:?}");
    assert!(!debug_str.contains("top-secret-password"));
    assert!(!debug_str.contains("top-secret-ssh-gateway"));

    // Empty ssh_gateway_secret filters to None
    let empty_secret_json = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "ssh_gateway_secret": ""
    })
    .to_string();
    let empty_secret_settings: KnotSettings = serde_json::from_str(&empty_secret_json).unwrap();
    assert_eq!(empty_secret_settings.ssh_gateway_secret, None);
    let cfg_with_empty = KnotConfig::new(
        "knot.example.com",
        Url::parse("https://knot.example.com").unwrap(),
    )
    .with_ssh_gateway_secret("");
    assert_eq!(cfg_with_empty.ssh_gateway_secret, None);
    let cfg_with_secret = KnotConfig::new(
        "knot.example.com",
        Url::parse("https://knot.example.com").unwrap(),
    )
    .with_ssh_gateway_secret("gw-secret");
    assert_eq!(
        cfg_with_secret.ssh_gateway_secret.as_deref(),
        Some("gw-secret")
    );

    let wasm_for_profile = KnotSettings::for_profile(
        "knot.example.com",
        Url::parse("https://knot.example.com").unwrap(),
        RuntimeProfile::Wasm,
    );
    assert_eq!(wasm_for_profile.read_budgets, ReadBudgets::wasm_fast_path());

    // Partial `pack_limits` and `read_budgets` overrides under WASM preserve
    // wasm_fast_path defaults for omitted fields.
    let partial_json = serde_json::json!({
        "hostname": "knot.example.com",
        "service_url": "https://knot.example.com",
        "pack_limits": { "max_pack_bytes": 16_777_216 },
        "read_budgets": { "max_blob_bytes": 2_097_152, "blame_timeout_micros": null }
    })
    .to_string();
    let partial_wasm =
        KnotSettings::from_json_for_profile(&partial_json, RuntimeProfile::Wasm).unwrap();
    assert_eq!(partial_wasm.runtime_profile, RuntimeProfile::Wasm);
    assert_eq!(partial_wasm.pack_limits.max_pack_bytes, 16_777_216);
    assert_eq!(
        partial_wasm.pack_limits.max_objects,
        PackLimits::wasm_fast_path().max_objects
    );
    assert_eq!(partial_wasm.read_budgets.max_blob_bytes, 2_097_152);
    assert_eq!(partial_wasm.read_budgets.blame_timeout_micros, None);
    assert_eq!(
        partial_wasm.read_budgets.max_archive_bytes,
        ReadBudgets::wasm_fast_path().max_archive_bytes
    );

    // Empty hostname is rejected by KnotConfig::from_settings.
    assert!(KnotConfig::from_settings(KnotSettings::default()).is_err());
}

#[test]
fn sign_service_jwt_mints_fresh_60s_tokens_with_unique_jti() {
    let h = Harness::new();
    let lxm = Nsid::new("org.tangled.space.notifyWrite").unwrap();
    let aud = "did:web:indexer.example.com";

    let jwt1 = h.service.sign_service_jwt(aud, &lxm).unwrap();
    let jwt2 = h.service.sign_service_jwt(aud, &lxm).unwrap();
    assert_ne!(jwt1, jwt2, "each minted JWT must carry a fresh random jti");

    let parsed = parse_service_jwt(&jwt1).unwrap();
    assert_eq!(parsed.claims.iss.as_str(), h.service.knot_id().as_str());
    assert_eq!(parsed.claims.aud_did, aud);
    assert_eq!(parsed.claims.lxm.as_ref(), Some(&lxm));
    assert_eq!(parsed.claims.iat, h.now_secs);
    assert_eq!(parsed.claims.exp, h.now_secs + 60);
    assert!(parsed.claims.jti.as_deref().is_some_and(|j| j.len() == 32));
}

#[test]
fn sync_get_blob_sniffs_when_unregistered_and_put_reservation_uses_now() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("blob-sniff", false, "bs-create").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // Put a PNG directly in ObjectStore without `register_blob` metadata:
        // `sync_get_blob` must sniff the first 512 bytes and still return
        // ObjectRange.
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.resize(1024, 0x42);
        let cid = BlobCid::from_bytes(&png);
        let key = prusik_social::blob_object_key(&repo_did, cid);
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

        // `put_reservation(..., now)` rejects active reservation by another
        // owner and allows re-reserving once `now >= expires_at`.
        let reserved = RepoDid::new("did:plc:expirytest1234567890abcd").unwrap();
        let now = UnixSeconds::new(1_700_000_000);
        let alice_res = KeyReservation {
            repo_did: reserved.clone(),
            owner: h.alice.clone(),
            rkey: RepoRkey::new("r1").unwrap(),
            signing_key_multibase: "zKey1".into(),
            expires_at: now.saturating_add_secs(60),
        };
        h.registry.put_reservation(alice_res, now).await.unwrap();

        let bob_res = KeyReservation {
            repo_did: reserved.clone(),
            owner: h.bob.clone(),
            rkey: RepoRkey::new("r2").unwrap(),
            signing_key_multibase: "zKey2".into(),
            expires_at: now.saturating_add_secs(120),
        };
        assert!(
            h.registry
                .put_reservation(bob_res.clone(), now.saturating_add_secs(30))
                .await
                .is_err()
        );
        h.registry
            .put_reservation(bob_res, now.saturating_add_secs(60))
            .await
            .unwrap();
    });
}

#[test]
fn prepare_at_commit_uses_list_record_cids_and_delete_repo_propagates_meta_errors() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("cid-fast-path", false, "cid-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // Creating a repo invokes `prepare_at_commit` which must use
        // `list_record_cids` instead of loading full CBOR bodies via
        // `all_records`.
        assert!(
            h.meta.list_record_cids_calls.load(Ordering::SeqCst) >= 1,
            "prepare_at_commit must call list_record_cids"
        );
        assert_eq!(
            h.meta.all_records_calls.load(Ordering::SeqCst),
            0,
            "prepare_at_commit must not call all_records"
        );

        // If `meta.delete_repo` fails, `delete_repo` must propagate the error
        // and leave the registry entry intact instead of orphaning the repo DB.
        h.meta.fail_delete_repo.store(true, Ordering::SeqCst);
        let del_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.repo.deleteRepo",
            "cid-del-fail",
        );
        let resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.deleteRepo",
                    serde_json::to_vec(&serde_json::json!({
                        "repo": repo_did_str,
                        "force": false,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_tok}")),
            )
            .await;
        assert_eq!(resp.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            h.registry.get_repo(&repo_did).await.unwrap().is_some(),
            "registry entry must remain when meta.delete_repo fails"
        );
    });
}

#[test]
fn list_records_orders_desc_by_default_and_asc_when_reversed() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("order-repo", false, "ord-cr").await;

        let mut minted = Vec::new();
        for i in 0..3 {
            h.clock.advance_secs(1);
            let tok = h.jwt(
                &h.alice_signer,
                &h.alice,
                &repo_did_str,
                "com.atproto.repo.createRecord",
                &format!("ord-create-{i}"),
            );
            let resp = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/com.atproto.repo.createRecord",
                        serde_json::to_vec(&serde_json::json!({
                            "repo": repo_did_str,
                            "collection": "org.tangled.track.ticket",
                            "record": {
                                "$type": "org.tangled.track.ticket",
                                "title": format!("Ticket {i}"),
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
            let v: serde_json::Value = serde_json::from_slice(body_bytes(&resp)).unwrap();
            let rkey = v["uri"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            minted.push(rkey);
        }
        assert!(minted[0] < minted[1] && minted[1] < minted[2]);

        let rkeys = |resp: &CoreResponse| -> Vec<String> {
            let v: serde_json::Value = serde_json::from_slice(body_bytes(resp)).unwrap();
            v["records"]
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

        // Default (`reverse=false`) returns DESC by rkey; cursor advances
        // downward.
        let desc = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.track.ticket&limit=2"
                )),
            )
            .await;
        assert_eq!(desc.status, StatusCode::OK);
        assert_eq!(rkeys(&desc), vec![minted[2].clone(), minted[1].clone()]);

        let desc_p2 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.track.ticket&cursor={}",
                    minted[1]
                )),
            )
            .await;
        assert_eq!(rkeys(&desc_p2), vec![minted[0].clone()]);

        // `reverse=true` returns ASC by rkey; cursor advances upward.
        let asc = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.track.ticket&reverse=true&limit=2"
                )),
            )
            .await;
        assert_eq!(asc.status, StatusCode::OK);
        assert_eq!(rkeys(&asc), vec![minted[0].clone(), minted[1].clone()]);

        let asc_p2 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did_str}&collection=org.tangled.track.ticket&reverse=true&cursor={}",
                    minted[1]
                )),
            )
            .await;
        assert_eq!(rkeys(&asc_p2), vec![minted[2].clone()]);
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
        assert_eq!(
            body,
            concat!(
                "     │\n",
                "   ╭─┼─╮   prusik v0.1.0\n",
                "   │═╪═│   Tangled 1.0 Knot\n",
                "   │═╪═│\n",
                "   ╰─┼─╯   did:web:knot.example.com\n",
                "     │     https://tangled.org/so1ve.dev/prusik\n",
            )
        );
        assert!(!body.contains('<'));
        assert!(!body.contains("secret-proj"));
    });
}
