use std::sync::Arc;

use http::{StatusCode, header};
use prusik_ports::{Clock, HttpRequest, HttpResponse, PortError};
use prusik_testutil::{
    ManualClock, MockHttpClient, ok_bytes_response, ok_json_response, status_response,
};
use prusik_types::{AccountDid, Handle};
use serde_json::{Value, json};
use url::Url;

use super::*;
use crate::AtprotoError;
use crate::keys::{K256Signer, KeyCodec, encode_multikey};

fn new_cache(clock: &Arc<ManualClock>) -> IdentityCache {
    IdentityCache::new(
        Url::parse("https://plc.directory").unwrap(),
        Arc::clone(clock) as Arc<dyn Clock>,
    )
}

fn did_doc(did: &str, mk: &str, aka: &[&str], services: &Value) -> Vec<u8> {
    let doc = json!({
        "id": did,
        "alsoKnownAs": aka,
        "verificationMethod": [{ "id": format!("{did}#atproto"), "type": "Multikey", "controller": did, "publicKeyMultibase": mk }],
        "service": services,
    });

    serde_json::to_vec(&doc).unwrap()
}

fn mock_doh_actor(
    did: &str,
    handle: &str,
    mk: &str,
    wk_did: Option<&'static str>,
    doh: impl Fn(&HttpRequest) -> Result<HttpResponse, PortError> + Send + Sync + 'static,
) -> MockHttpClient {
    let http = MockHttpClient::new();
    http.register_did_actor(did, handle, mk, Some("https://pds.example.com"), None);

    http.set_handler(move |req| {
        if req.url.host_str() == Some("cloudflare-dns.com") {
            return Some(doh(req));
        }

        if req.url.path() == "/.well-known/atproto-did"
            && let Some(wk) = wk_did
        {
            return Some(Ok(ok_bytes_response(wk.as_bytes().to_vec())));
        }

        None
    });

    http
}

#[test]
fn document_url_handles_did_plc_and_did_web_variants() {
    let plc = Url::parse("https://plc.directory").unwrap();
    for (did, exp) in [
        ("did:plc:squid", "https://plc.directory/did:plc:squid"),
        (
            "did:web:example.com",
            "https://example.com/.well-known/did.json",
        ),
        (
            "did:web:example.com:users:alice",
            "https://example.com/users/alice/did.json",
        ),
        (
            "did:web:localhost%3A3000",
            "https://localhost:3000/.well-known/did.json",
        ),
    ] {
        assert_eq!(
            document_url(&AccountDid::new(did).unwrap(), &plc)
                .unwrap()
                .as_str(),
            exp
        );
    }

    for bad in [
        "did:web:example.com:.",
        "did:web:example.com:..",
        "did:web:example.com:users:..:admin",
        "did:web:example.com:a%2fb",
        "did:web:example.com:a%2Fb",
        "did:web:example.com:%2e%2e",
        "did:web:example.com:.%2E",
    ] {
        assert!(matches!(
            document_url(&AccountDid::new(bad).unwrap(), &plc),
            Err(AtprotoError::InvalidDid(_))
        ));
    }
}

#[test]
fn identity_cache_ttl_refresh_and_negative_caching() {
    let signer = K256Signer::from_slice(&[2u8; 32]).unwrap();
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let cache = new_cache(&clock);
    let [alice, missing, malformed, flaky503, flaky429] = [
        "did:plc:alice",
        "did:plc:missing",
        "did:plc:malformed",
        "did:plc:flaky503",
        "did:plc:flaky429",
    ]
    .map(|s| AccountDid::new(s).unwrap());

    let http = MockHttpClient::new();
    http.register_did_actor(
        "did:plc:alice",
        "alice.example.com",
        &signer.multikey(),
        Some("https://pds.example.com"),
        None,
    );
    http.register_did_doc(malformed.as_str(), b"{not valid json".to_vec());
    http.set_handler(|req| match req.url.path() {
        "/did:plc:flaky503" => Some(Ok(status_response(StatusCode::SERVICE_UNAVAILABLE))),
        "/did:plc:flaky429" => Some(Ok(status_response(StatusCode::TOO_MANY_REQUESTS))),
        _ => None,
    });

    futures::executor::block_on(async {
        let id = cache.resolve(&http, &alice).await.unwrap();
        assert_eq!(id.handles, [Handle::new("alice.example.com").unwrap()]);
        assert_eq!(http.recorded_requests().len(), 1);

        cache.resolve(&http, &alice).await.unwrap();
        assert_eq!(http.recorded_requests().len(), 1);

        cache.refresh(&http, &alice).await.unwrap();
        assert_eq!(http.recorded_requests().len(), 2);

        clock.advance_secs(301);
        cache.resolve(&http, &alice).await.unwrap();
        assert_eq!(http.recorded_requests().len(), 3);

        for did in [&missing, &malformed] {
            assert!(matches!(
                cache.resolve(&http, did).await.unwrap_err(),
                AtprotoError::Resolution(_)
            ));

            let n = http.recorded_requests().len();
            assert!(matches!(
                cache.resolve(&http, did).await.unwrap_err(),
                AtprotoError::NegativelyCached(_)
            ));
            assert_eq!(http.recorded_requests().len(), n);
        }

        http.clear_recorded();

        for (did, code) in [(&flaky503, 503), (&flaky429, 429)] {
            for _ in 0..2 {
                assert!(
                    matches!(cache.resolve(&http, did).await.unwrap_err(), AtprotoError::HttpStatus { status } if status == code)
                );
            }
        }

        assert_eq!(http.recorded_requests().len(), 4);

        http.register_did_actor(
            missing.as_str(),
            "missing.example.com",
            &signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );
        clock.advance_secs(31);
        assert_eq!(cache.resolve(&http, &missing).await.unwrap().did, missing);
    });
}

#[test]
fn resolve_handle_rename_bidirectional_check_doh_priority_and_fallbacks() {
    let mk = K256Signer::from_slice(&[12u8; 32]).unwrap().multikey();
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let did = AccountDid::new("did:plc:alice").unwrap();
    let (old_h, new_h) = (
        Handle::new("old.example.com").unwrap(),
        Handle::new("new.example.com").unwrap(),
    );
    let http = mock_doh_actor(
        did.as_str(),
        old_h.as_str(),
        &mk,
        Some("did:plc:alice\n"),
        |_| Ok(status_response(StatusCode::NOT_FOUND)),
    );
    let cache = new_cache(&clock);

    futures::executor::block_on(async {
        assert!(
            cache
                .resolve(&http, &did)
                .await
                .unwrap()
                .claims_handle(&old_h)
        );

        http.register_did_actor(
            did.as_str(),
            new_h.as_str(),
            &mk,
            Some("https://pds.example.com"),
            None,
        );
        assert_eq!(cache.resolve_handle(&http, &new_h).await.unwrap().did, did);

        let n = http.recorded_requests().len();
        assert_eq!(cache.resolve_handle(&http, &new_h).await.unwrap().did, did);
        assert_eq!(http.recorded_requests().len(), n);

        let imp = Handle::new("fake.example.com").unwrap();
        let http2 = mock_doh_actor(
            "did:plc:eve",
            "eve.example.com",
            &mk,
            Some("did:plc:eve"),
            |_| Ok(status_response(StatusCode::NOT_FOUND)),
        );
        let cache2 = new_cache(&clock);
        assert!(
            cache2
                .resolve_handle(&http2, &imp)
                .await
                .unwrap_err()
                .to_string()
                .contains("does not claim")
        );
        assert_eq!(
            http2
                .recorded_requests()
                .iter()
                .filter(|r| r.url.path() == "/did:plc:eve")
                .count(),
            1
        );

        let before = http2.recorded_requests().len();
        assert!(matches!(
            cache2.resolve_handle(&http2, &imp).await.unwrap_err(),
            AtprotoError::NegativelyCached(_)
        ));
        assert_eq!(http2.recorded_requests().len(), before);
    });

    // DoH TXT runs first (concatenating multi-chunk TXT) with case-insensitive
    // AT://
    let hdoh = MockHttpClient::new();
    let pds_svc = json!([{ "id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://pds.example.com" }]);
    hdoh.register_did_doc(
        "did:plc:so1ve",
        did_doc("did:plc:so1ve", &mk, &["AT://So1ve.DEV"], &pds_svc),
    );

    hdoh.set_handler(|req| {
        if req.url.host_str() == Some("cloudflare-dns.com") {
            assert_eq!(
                req.headers
                    .get(header::ACCEPT)
                    .and_then(|v| v.to_str().ok()),
                Some("application/dns-json")
            );
            assert!(
                req.url
                    .query()
                    .unwrap_or("")
                    .contains("name=_atproto.so1ve.dev")
            );

            let ans = json!({
                "Status": 0,
                "Answer": [
                    { "type": 5, "data": "target.example.com." },
                    { "type": 16, "data": "\"v=spf1 -all\"" },
                    { "type": 16, "data": "\"did=did:plc:\" \"so1ve\"" }
                ]
            });

            return Some(Ok(ok_json_response(&ans)));
        }

        assert_ne!(
            req.url.path(),
            "/.well-known/atproto-did",
            "well-known skipped on DoH hit"
        );

        None
    });

    let cdoh = new_cache(&clock);
    futures::executor::block_on(async {
        let id = cdoh
            .resolve_handle(&hdoh, &Handle::new("SO1VE.DEV").unwrap())
            .await
            .unwrap();
        assert_eq!(
            (id.did.as_str(), hdoh.recorded_requests().len()),
            ("did:plc:so1ve", 2)
        );

        cdoh.resolve_handle(&hdoh, &Handle::new("so1ve.dev").unwrap())
            .await
            .unwrap();
        assert_eq!(hdoh.recorded_requests().len(), 2);
    });

    // DoH fallback on 500 & transport error; reject ambiguous/malformed TXT
    let carol = Handle::new("carol.example.com").unwrap();
    for doh in [
        (|_: &HttpRequest| Ok(status_response(StatusCode::INTERNAL_SERVER_ERROR)))
            as fn(&HttpRequest) -> Result<HttpResponse, PortError>,
        |_| Err(PortError::Unavailable("dns offline".into())),
    ] {
        let h = mock_doh_actor(
            "did:plc:carol",
            "carol.example.com",
            &mk,
            Some("did:plc:carol"),
            doh,
        );
        assert_eq!(
            futures::executor::block_on(new_cache(&clock).resolve_handle(&h, &carol))
                .unwrap()
                .did
                .as_str(),
            "did:plc:carol"
        );
    }

    for second in ["\"did=did:plc:other\"", "\"did=not-a-valid-did\""] {
        let h = mock_doh_actor("did:plc:carol", "carol.example.com", &mk, None, move |_| {
            Ok(ok_json_response(
                &json!({ "Status": 0, "Answer": [{ "type": 16, "data": "\"did=did:plc:carol\"" }, { "type": 16, "data": second }] }),
            ))
        });
        assert_eq!(
            futures::executor::block_on(resolve_handle_dns_txt(&h, &carol)).unwrap(),
            None
        );
        assert!(matches!(
            futures::executor::block_on(new_cache(&clock).resolve_handle(&h, &carol)).unwrap_err(),
            AtprotoError::Resolution(_)
        ));
    }
}

#[test]
fn parse_did_document_service_dids_indexer_and_spindle_rules() {
    let p256_k = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
    let p256_mk = encode_multikey(
        KeyCodec::P256,
        p256_k.verifying_key().to_sec1_point(true).as_bytes(),
    );
    let k256_mk = K256Signer::from_slice(&[9u8; 32]).unwrap().multikey();

    let sp_did = AccountDid::new("did:web:spindle.example.com").unwrap();
    let sp_svc = json!([{ "id": "#tangled_spindle", "type": "TangledSpindle", "serviceEndpoint": "https://spindle.example.com" }]);
    let sp =
        parse_did_document(&sp_did, &did_doc(sp_did.as_str(), &p256_mk, &[], &sp_svc)).unwrap();
    assert!(
        sp.signing_key.codec == KeyCodec::P256
            && sp.pds.is_none()
            && sp.indexer_endpoint.is_none()
            && sp.pds().is_err()
    );
    assert_eq!(
        sp.spindle_endpoint.as_ref().map(Url::as_str),
        Some("https://spindle.example.com/")
    );

    let idx_did = AccountDid::new("did:web:mirror.tangled.network").unwrap();
    let idx_svc = json!([{ "id": "#tangled_indexer", "type": "TangledIndexer", "serviceEndpoint": "https://mirror.tangled.network" }]);
    let idx = parse_did_document(
        &idx_did,
        &did_doc(idx_did.as_str(), &k256_mk, &[], &idx_svc),
    )
    .unwrap();
    assert_eq!(
        idx.indexer_endpoint.as_ref().map(Url::as_str),
        Some("https://mirror.tangled.network/")
    );

    let bad_pds = json!([{ "id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "ftp://invalid.example.com" }]);
    assert!(
        parse_did_document(
            &idx_did,
            &did_doc(idx_did.as_str(), &k256_mk, &[], &bad_pds)
        )
        .is_err()
    );

    for (services, exp) in [
        (
            json!([{ "id": "did:web:spindle.example.com#tangled_spindle", "type": "TangledSpindle", "serviceEndpoint": "https://full.spindle.example.com/api" }]),
            Some("https://full.spindle.example.com/api"),
        ),
        (
            json!([{ "id": "#tangled_spindle", "type": "CustomSpindleService", "serviceEndpoint": "http://127.0.0.1:6555" }]),
            Some("http://127.0.0.1:6555/"),
        ),
        (
            json!([{ "id": "#tangled_spindle", "type": "Custom", "serviceEndpoint": "https://fallback.example.com" }, { "id": "did:web:spindle.example.com#tangled_spindle", "type": "TangledSpindle", "serviceEndpoint": "https://preferred.example.com" }]),
            Some("https://preferred.example.com/"),
        ),
        (
            json!([{ "id": "#tangled_spindle", "type": "TangledSpindle", "serviceEndpoint": "ftp://bad.example.com" }, { "id": "#tangled_spindle", "type": "Custom", "serviceEndpoint": "https://valid-fallback.example.com" }]),
            Some("https://valid-fallback.example.com/"),
        ),
        (
            json!([{ "id": "#tangled_spindle", "type": "TangledSpindle", "serviceEndpoint": "ftp://bad.example.com" }, { "id": "#tangled_spindle", "type": "Custom", "serviceEndpoint": { "uri": "https://obj.example.com" } }]),
            None,
        ),
        (
            json!([{ "id": "#tangled_other", "type": "TangledSpindle", "serviceEndpoint": "https://wrong-id.example.com" }]),
            None,
        ),
    ] {
        let p = parse_did_document(&sp_did, &did_doc(sp_did.as_str(), &k256_mk, &[], &services))
            .unwrap();
        assert_eq!(p.spindle_endpoint.as_ref().map(Url::as_str), exp);
    }
}
