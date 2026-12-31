use std::sync::Arc;

use http::header;
use prusik_ports::{Clock, HttpRequest, HttpResponse, PortError};
use prusik_testutil::{ManualClock, MockHttpClient, ok_bytes_response, ok_json_response};
use prusik_types::{AccountDid, Handle};
use serde_json::json;
use url::Url;

use super::cache::DEFAULT_NEGATIVE_TTL_SECS;
use super::*;
use crate::AtprotoError;
use crate::keys::{K256Signer, KeyCodec};

fn status_response(status: http::StatusCode) -> HttpResponse {
    HttpResponse {
        status,
        headers: http::HeaderMap::new(),
        body: bytes::Bytes::new(),
    }
}

fn new_cache(clock: &Arc<ManualClock>) -> IdentityCache {
    IdentityCache::new(
        Url::parse("https://plc.directory").unwrap(),
        Arc::clone(clock) as Arc<dyn Clock>,
    )
}

fn mock_doh_actor(
    did: &str,
    handle: &str,
    multikey: &str,
    well_known_did: Option<&'static str>,
    doh_reply: impl Fn(&HttpRequest) -> Result<HttpResponse, PortError> + Send + Sync + 'static,
) -> MockHttpClient {
    let http = MockHttpClient::new();
    http.register_did_actor(did, handle, multikey, Some("https://pds.example.com"), None);
    http.set_handler(move |req| {
        if req.url.host_str() == Some("cloudflare-dns.com") {
            return Some(doh_reply(req));
        }
        if req.url.path() == "/.well-known/atproto-did"
            && let Some(wk) = well_known_did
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
    assert_eq!(
        document_url(&AccountDid::new("did:plc:squid").unwrap(), &plc)
            .unwrap()
            .as_str(),
        "https://plc.directory/did:plc:squid"
    );
    assert_eq!(
        document_url(&AccountDid::new("did:web:example.com").unwrap(), &plc)
            .unwrap()
            .as_str(),
        "https://example.com/.well-known/did.json"
    );
    assert_eq!(
        document_url(
            &AccountDid::new("did:web:example.com:users:alice").unwrap(),
            &plc
        )
        .unwrap()
        .as_str(),
        "https://example.com/users/alice/did.json"
    );
    assert_eq!(
        document_url(&AccountDid::new("did:web:localhost%3A3000").unwrap(), &plc)
            .unwrap()
            .as_str(),
        "https://localhost:3000/.well-known/did.json"
    );

    for bad in [
        "did:web:example.com:.",
        "did:web:example.com:..",
        "did:web:example.com:users:..:admin",
        "did:web:example.com:a%2fb",
        "did:web:example.com:a%2Fb",
        "did:web:example.com:%2e%2e",
        "did:web:example.com:.%2E",
    ] {
        let did = AccountDid::new(bad).unwrap();
        assert!(
            matches!(
                document_url(&did, &plc),
                Err(AtprotoError::UnresolvableDid(_))
            ),
            "expected UnresolvableDid for {bad}"
        );
    }
}

#[test]
fn identity_cache_serves_hits_expires_and_refreshes() {
    let signer = K256Signer::from_slice(&[2u8; 32]).unwrap();
    let did = AccountDid::new("did:plc:alice").unwrap();
    let http = MockHttpClient::new();
    http.register_did_actor(
        "did:plc:alice",
        "alice.example.com",
        &signer.multikey(),
        Some("https://pds.example.com"),
        None,
    );

    let clock = Arc::new(ManualClock::new(1_000_000_000)); // 1000s
    let cache = new_cache(&clock);

    futures::executor::block_on(async {
        let id1 = cache.resolve(&http, &did).await.unwrap();
        assert_eq!(id1.handles, vec![Handle::new("alice.example.com").unwrap()]);
        assert_eq!(http.recorded_requests().len(), 1);

        // Second resolve hits cache
        let _ = cache.resolve(&http, &did).await.unwrap();
        assert_eq!(http.recorded_requests().len(), 1);

        // Refresh bypasses cache
        let _ = cache.refresh(&http, &did).await.unwrap();
        assert_eq!(http.recorded_requests().len(), 2);

        // Advance past TTL -> re-fetches
        clock.advance_secs(301);
        let _ = cache.resolve(&http, &did).await.unwrap();
        assert_eq!(http.recorded_requests().len(), 3);
    });
}

#[test]
fn identity_cache_negative_caches_permanent_errors_not_transients_and_bounds_entries() {
    let signer = K256Signer::from_slice(&[10u8; 32]).unwrap();
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let cache = new_cache(&clock);

    let missing = AccountDid::new("did:plc:missing").unwrap();
    let malformed = AccountDid::new("did:plc:malformed").unwrap();
    let transient_503 = AccountDid::new("did:plc:flaky503").unwrap();
    let transient_429 = AccountDid::new("did:plc:flaky429").unwrap();

    let http = MockHttpClient::new();
    http.register_did_doc(malformed.as_str(), b"{not valid json".to_vec());
    http.set_handler(|req| match req.url.path() {
        "/did:plc:flaky503" => Some(Ok(status_response(http::StatusCode::SERVICE_UNAVAILABLE))),
        "/did:plc:flaky429" => Some(Ok(status_response(http::StatusCode::TOO_MANY_REQUESTS))),
        _ => None,
    });

    futures::executor::block_on(async {
        // 404 -> DidGone, then cached as NegativelyCached without another
        // HTTP call.
        let err1 = cache.resolve(&http, &missing).await.unwrap_err();
        assert!(matches!(err1, AtprotoError::DidGone { status: 404, .. }));
        assert_eq!(http.recorded_requests().len(), 1);
        let err2 = cache.resolve(&http, &missing).await.unwrap_err();
        assert!(matches!(err2, AtprotoError::NegativelyCached(_)));
        assert_eq!(http.recorded_requests().len(), 1);

        // Malformed DID doc -> MalformedDocument, then NegativelyCached.
        let bad1 = cache.resolve(&http, &malformed).await.unwrap_err();
        assert!(matches!(bad1, AtprotoError::MalformedDocument(_)));
        let reqs_after_bad = http.recorded_requests().len();
        let bad2 = cache.resolve(&http, &malformed).await.unwrap_err();
        assert!(matches!(bad2, AtprotoError::NegativelyCached(_)));
        assert_eq!(http.recorded_requests().len(), reqs_after_bad);

        // Transient 503 and 429 are NEVER negatively cached.
        http.clear_recorded();
        assert!(matches!(
            cache.resolve(&http, &transient_503).await.unwrap_err(),
            AtprotoError::HttpStatus { status: 503 }
        ));
        assert!(matches!(
            cache.resolve(&http, &transient_503).await.unwrap_err(),
            AtprotoError::HttpStatus { status: 503 }
        ));
        assert!(matches!(
            cache.resolve(&http, &transient_429).await.unwrap_err(),
            AtprotoError::HttpStatus { status: 429 }
        ));
        assert!(matches!(
            cache.resolve(&http, &transient_429).await.unwrap_err(),
            AtprotoError::HttpStatus { status: 429 }
        ));
        assert_eq!(http.recorded_requests().len(), 4);

        // Negative TTL expiry (30s): after 31s, re-fetches and sees newly
        // registered doc.
        http.register_did_actor(
            missing.as_str(),
            "missing.example.com",
            &signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );
        clock.advance_secs(DEFAULT_NEGATIVE_TTL_SECS as u64 + 1);
        let recovered = cache.resolve(&http, &missing).await.unwrap();
        assert_eq!(recovered.did, missing);

        // max_entries bound applies to negative entries (both dids and
        // handles).
        let bounded_clock = Arc::new(ManualClock::new(2_000_000_000));
        let bounded = new_cache(&bounded_clock);
        bounded.dids.lock().unwrap().max_entries = 2;
        bounded.handles.lock().unwrap().max_entries = 2;
        let not_found_http = MockHttpClient::new();

        for i in 0..4 {
            let did = AccountDid::new(format!("did:plc:absent{i}")).unwrap();
            let _ = bounded.resolve(&not_found_http, &did).await.unwrap_err();
            assert!(bounded.dids.lock().unwrap().entries.len() <= 2);

            let handle = Handle::new(format!("absent{i}.example.com")).unwrap();
            let _ = bounded
                .resolve_handle(&not_found_http, &handle)
                .await
                .unwrap_err();
            assert!(bounded.handles.lock().unwrap().entries.len() <= 2);
        }
        // The latest negative handle is still cached and returns
        // NegativelyCached.
        let latest_handle = Handle::new("absent3.example.com").unwrap();
        let reqs_before = not_found_http.recorded_requests().len();
        assert!(matches!(
            bounded
                .resolve_handle(&not_found_http, &latest_handle)
                .await
                .unwrap_err(),
            AtprotoError::NegativelyCached(_)
        ));
        assert_eq!(not_found_http.recorded_requests().len(), reqs_before);
    });
}

#[test]
fn resolve_handle_enforces_bidirectional_also_known_as() {
    let signer = K256Signer::from_slice(&[3u8; 32]).unwrap();
    let http = mock_doh_actor(
        "did:plc:bob",
        "bob.example.com",
        &signer.multikey(),
        Some("did:plc:bob\n"),
        |_req| Ok(status_response(http::StatusCode::NOT_FOUND)),
    );
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let cache = new_cache(&clock);

    futures::executor::block_on(async {
        let ok = cache
            .resolve_handle(&http, &Handle::new("bob.example.com").unwrap())
            .await
            .unwrap();
        assert_eq!(ok.did.as_str(), "did:plc:bob");

        let err = cache
            .resolve_handle(&http, &Handle::new("impostor.example.com").unwrap())
            .await
            .unwrap_err();
        assert!(matches!(err, AtprotoError::HandleMismatch { .. }));

        // Persistent HandleMismatch is negatively cached without issuing new
        // HTTP requests until the negative TTL expires.
        let reqs_after_mismatch = http.recorded_requests().len();
        let neg = cache
            .resolve_handle(&http, &Handle::new("impostor.example.com").unwrap())
            .await
            .unwrap_err();
        assert!(matches!(neg, AtprotoError::NegativelyCached(_)));
        assert_eq!(http.recorded_requests().len(), reqs_after_mismatch);
    });
}

#[test]
fn resolve_handle_refreshes_stale_cached_did_once_and_recovers_on_handle_rename() {
    let signer = K256Signer::from_slice(&[12u8; 32]).unwrap();
    let did = AccountDid::new("did:plc:alice").unwrap();
    let old_handle = Handle::new("old.example.com").unwrap();
    let new_handle = Handle::new("new.example.com").unwrap();

    let http = mock_doh_actor(
        did.as_str(),
        old_handle.as_str(),
        &signer.multikey(),
        Some("did:plc:alice"),
        |_req| Ok(status_response(http::StatusCode::NOT_FOUND)),
    );
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let cache = new_cache(&clock);

    futures::executor::block_on(async {
        // Warm DID cache with the old handle.
        let initial = cache.resolve(&http, &did).await.unwrap();
        assert!(initial.claims_handle(&old_handle));

        // Actor renames handle in PLC document; cached DID doc is now stale.
        http.register_did_actor(
            did.as_str(),
            new_handle.as_str(),
            &signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );

        let recovered = cache.resolve_handle(&http, &new_handle).await.unwrap();
        assert_eq!(recovered.did, did);
        assert!(recovered.claims_handle(&new_handle));

        // Subsequent lookup hits both caches with zero HTTP calls.
        let reqs_after_recover = http.recorded_requests().len();
        let cached = cache.resolve_handle(&http, &new_handle).await.unwrap();
        assert_eq!(cached.did, did);
        assert_eq!(http.recorded_requests().len(), reqs_after_recover);

        // Now resolve an unclaimed handle against a fresh (uncached) DID: no
        // redundant refresh, and the mismatch is immediately negatively cached.
        let eve_did = AccountDid::new("did:plc:eve").unwrap();
        let impostor = Handle::new("fake.example.com").unwrap();
        let http2 = mock_doh_actor(
            eve_did.as_str(),
            "eve.example.com",
            &signer.multikey(),
            Some("did:plc:eve"),
            |_req| Ok(status_response(http::StatusCode::NOT_FOUND)),
        );
        let cache2 = new_cache(&clock);
        assert!(matches!(
            cache2.resolve_handle(&http2, &impostor).await.unwrap_err(),
            AtprotoError::HandleMismatch { .. }
        ));
        let plc_fetches = http2
            .recorded_requests()
            .iter()
            .filter(|r| r.url.path() == "/did:plc:eve")
            .count();
        assert_eq!(plc_fetches, 1);

        let total_before_neg = http2.recorded_requests().len();
        assert!(matches!(
            cache2.resolve_handle(&http2, &impostor).await.unwrap_err(),
            AtprotoError::NegativelyCached(_)
        ));
        assert_eq!(http2.recorded_requests().len(), total_before_neg);
    });
}

#[test]
fn resolve_handle_uses_doh_txt_first_and_verifies_case_insensitive_also_known_as() {
    let signer = K256Signer::from_slice(&[4u8; 32]).unwrap();
    let http = MockHttpClient::new();
    http.register_did_doc(
        "did:plc:so1ve",
        serde_json::to_vec(&json!({
            "id": "did:plc:so1ve",
            "alsoKnownAs": ["AT://So1ve.DEV"],
            "verificationMethod": [{
                "id": "did:plc:so1ve#atproto",
                "type": "Multikey",
                "controller": "did:plc:so1ve",
                "publicKeyMultibase": signer.multikey()
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.example.com"
            }]
        }))
        .unwrap(),
    );
    http.set_handler(|req| {
        if req.url.host_str() == Some("cloudflare-dns.com") {
            assert_eq!(req.url.path(), "/dns-query");
            assert_eq!(
                req.headers
                    .get(header::ACCEPT)
                    .and_then(|v| v.to_str().ok()),
                Some("application/dns-json")
            );
            let query = req.url.query().unwrap_or("");
            assert!(query.contains("name=_atproto.so1ve.dev"));
            assert!(query.contains("type=TXT"));
            return Some(Ok(ok_json_response(&json!({
                "Status": 0,
                "Answer": [
                    { "name": "_atproto.so1ve.dev", "type": 5, "data": "target.example.com." },
                    { "name": "_atproto.so1ve.dev", "type": 16, "data": "\"v=spf1 -all\"" },
                    { "name": "_atproto.so1ve.dev", "type": 16, "data": "\"did=did:plc:\" \"so1ve\"" }
                ]
            }))));
        }
        if req.url.path() == "/.well-known/atproto-did" {
            panic!("well-known must not be called when DoH TXT succeeds");
        }
        None
    });

    let clock = Arc::new(ManualClock::new(2_000_000_000));
    let cache = new_cache(&clock);

    futures::executor::block_on(async {
        let cached1 = cache
            .resolve_handle(&http, &Handle::new("SO1VE.DEV").unwrap())
            .await
            .unwrap();
        assert_eq!(cached1.did.as_str(), "did:plc:so1ve");
        assert_eq!(cached1.handles, vec![Handle::new("so1ve.dev").unwrap()]);
        let count_after_first = http.recorded_requests().len();
        assert_eq!(count_after_first, 2); // DoH + PLC

        let cached2 = cache
            .resolve_handle(&http, &Handle::new("so1ve.dev").unwrap())
            .await
            .unwrap();
        assert_eq!(cached2.did.as_str(), "did:plc:so1ve");
        assert_eq!(http.recorded_requests().len(), count_after_first);
    });
}

#[test]
fn resolve_handle_falls_back_to_well_known_on_doh_failure_non_200_or_ambiguous_txt() {
    let signer = K256Signer::from_slice(&[5u8; 32]).unwrap();
    let mk = signer.multikey();
    let clock = Arc::new(ManualClock::new(2_000_000_000));
    let handle = Handle::new("carol.example.com").unwrap();

    // 1. DoH returns HTTP 500 -> falls back to .well-known/atproto-did
    let http_500 = mock_doh_actor(
        "did:plc:carol",
        "carol.example.com",
        &mk,
        Some("did:plc:carol"),
        |_| Ok(status_response(http::StatusCode::INTERNAL_SERVER_ERROR)),
    );
    let id =
        futures::executor::block_on(new_cache(&clock).resolve_handle(&http_500, &handle)).unwrap();
    assert_eq!(id.did.as_str(), "did:plc:carol");

    // 2. DoH network error -> falls back to .well-known/atproto-did
    let http_err = mock_doh_actor(
        "did:plc:carol",
        "carol.example.com",
        &mk,
        Some("did:plc:carol"),
        |_| Err(PortError::Unavailable("dns offline".into())),
    );
    let id =
        futures::executor::block_on(new_cache(&clock).resolve_handle(&http_err, &handle)).unwrap();
    assert_eq!(id.did.as_str(), "did:plc:carol");

    // 3. Ambiguous DoH TXT (two distinct did= entries) -> rejected by
    // resolve_handle_dns_txt and fails when .well-known is 404.
    let http_ambiguous = mock_doh_actor("did:plc:carol", "carol.example.com", &mk, None, |_| {
        Ok(ok_json_response(&json!({
            "Status": 0,
            "Answer": [
                { "type": 16, "data": "\"did=did:plc:carol\"" },
                { "type": 16, "data": "\"did=did:plc:other\"" }
            ]
        })))
    });
    futures::executor::block_on(async {
        assert_eq!(
            resolve_handle_dns_txt(&http_ambiguous, &handle)
                .await
                .unwrap(),
            None
        );
        let err = new_cache(&clock)
            .resolve_handle(&http_ambiguous, &handle)
            .await
            .unwrap_err();
        assert!(matches!(err, AtprotoError::HandleUnresolvable(_)));
    });

    // 4. Malformed did= TXT entry alongside a valid one -> rejected by DNS.
    let http_bad_did = mock_doh_actor("did:plc:carol", "carol.example.com", &mk, None, |_| {
        Ok(ok_json_response(&json!({
            "Status": 0,
            "Answer": [
                { "type": 16, "data": "\"did=did:plc:carol\"" },
                { "type": 16, "data": "\"did=not-a-valid-did\"" }
            ]
        })))
    });
    assert_eq!(
        futures::executor::block_on(resolve_handle_dns_txt(&http_bad_did, &handle)).unwrap(),
        None
    );
}

#[test]
fn parse_did_document_allows_service_dids_without_pds_and_extracts_indexer_endpoint() {
    let p256_key = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
    let p256_mk = crate::keys::encode_multikey(
        KeyCodec::P256,
        p256_key.verifying_key().to_sec1_point(true).as_bytes(),
    );
    let spindle_did = AccountDid::new("did:web:spindle.tangled.network").unwrap();
    let spindle_doc = serde_json::to_vec(&json!({
        "id": "did:web:spindle.tangled.network",
        "verificationMethod": [{
            "id": "did:web:spindle.tangled.network#atproto",
            "type": "Multikey",
            "controller": "did:web:spindle.tangled.network",
            "publicKeyMultibase": p256_mk,
        }],
        "service": [{
            "id": "#tangled_spindle",
            "type": "TangledSpindle",
            "serviceEndpoint": "https://spindle.tangled.network",
        }]
    }))
    .unwrap();

    let spindle_id = parse_did_document(&spindle_did, &spindle_doc).unwrap();
    assert_eq!(spindle_id.signing_key.codec, KeyCodec::P256);
    assert_eq!(spindle_id.pds, None);
    assert!(matches!(spindle_id.pds(), Err(AtprotoError::MissingPds)));
    assert_eq!(spindle_id.indexer_endpoint, None);
    assert_eq!(
        spindle_id.spindle_endpoint.as_ref().map(Url::as_str),
        Some("https://spindle.tangled.network/")
    );

    let k256_signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
    let mirror_did = AccountDid::new("did:web:mirror.tangled.network").unwrap();
    let mirror_doc = serde_json::to_vec(&json!({
        "id": "did:web:mirror.tangled.network",
        "verificationMethod": [{
            "id": "did:web:mirror.tangled.network#atproto",
            "type": "Multikey",
            "controller": "did:web:mirror.tangled.network",
            "publicKeyMultibase": k256_signer.multikey(),
        }],
        "service": [{
            "id": "#tangled_indexer",
            "type": "TangledIndexer",
            "serviceEndpoint": "https://mirror.tangled.network",
        }]
    }))
    .unwrap();

    let mirror_id = parse_did_document(&mirror_did, &mirror_doc).unwrap();
    assert_eq!(mirror_id.signing_key.codec, KeyCodec::Secp256k1);
    assert_eq!(mirror_id.pds, None);
    assert!(matches!(mirror_id.pds(), Err(AtprotoError::MissingPds)));
    assert_eq!(
        mirror_id.indexer_endpoint.as_ref().map(Url::as_str),
        Some("https://mirror.tangled.network/")
    );
    assert_eq!(mirror_id.spindle_endpoint, None);

    // Present but malformed #atproto_pds still fails with BadEndpoint.
    let bad_pds_doc = serde_json::to_vec(&json!({
        "id": "did:web:mirror.tangled.network",
        "verificationMethod": [{
            "id": "did:web:mirror.tangled.network#atproto",
            "type": "Multikey",
            "controller": "did:web:mirror.tangled.network",
            "publicKeyMultibase": k256_signer.multikey(),
        }],
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": "ftp://invalid.example.com",
        }]
    }))
    .unwrap();
    assert!(matches!(
        parse_did_document(&mirror_did, &bad_pds_doc),
        Err(AtprotoError::BadEndpoint(_))
    ));
}

#[test]
fn parse_did_document_extracts_spindle_endpoint() {
    assert_eq!(crate::TANGLED_SPINDLE_SERVICE, "tangled_spindle");
    assert_eq!(crate::TANGLED_SPINDLE_TYPE, "TangledSpindle");

    let signer = K256Signer::from_slice(&[11u8; 32]).unwrap();
    let did = AccountDid::new("did:web:spindle.example.com").unwrap();
    let build_doc = |services: serde_json::Value| {
        serde_json::to_vec(&json!({
            "id": did.as_str(),
            "verificationMethod": [{
                "id": format!("{}#atproto", did.as_str()),
                "type": "Multikey",
                "controller": did.as_str(),
                "publicKeyMultibase": signer.multikey(),
            }],
            "service": services,
        }))
        .unwrap()
    };

    // 1. Exact TangledSpindle type with fragment ID.
    let exact = parse_did_document(
        &did,
        &build_doc(json!([{
            "id": "#tangled_spindle",
            "type": "TangledSpindle",
            "serviceEndpoint": "https://spindle.example.com",
        }])),
    )
    .unwrap();
    assert_eq!(
        exact.spindle_endpoint.as_ref().map(Url::as_str),
        Some("https://spindle.example.com/")
    );

    // 2. Full <did>#tangled_spindle ID.
    let full_id = parse_did_document(
        &did,
        &build_doc(json!([{
            "id": "did:web:spindle.example.com#tangled_spindle",
            "type": "TangledSpindle",
            "serviceEndpoint": "https://full.spindle.example.com/api",
        }])),
    )
    .unwrap();
    assert_eq!(
        full_id.spindle_endpoint.as_ref().map(Url::as_str),
        Some("https://full.spindle.example.com/api")
    );

    // 3. Fallback to any #tangled_spindle entry with a valid HTTP(S) URL.
    let fallback_type = parse_did_document(
        &did,
        &build_doc(json!([{
            "id": "#tangled_spindle",
            "type": "CustomSpindleService",
            "serviceEndpoint": "http://127.0.0.1:6555",
        }])),
    )
    .unwrap();
    assert_eq!(
        fallback_type.spindle_endpoint.as_ref().map(Url::as_str),
        Some("http://127.0.0.1:6555/")
    );

    // 4. Prefers exact TangledSpindle type over earlier fallback-type entry.
    let preferred = parse_did_document(
        &did,
        &build_doc(json!([
            {
                "id": "#tangled_spindle",
                "type": "CustomSpindleService",
                "serviceEndpoint": "https://fallback.example.com",
            },
            {
                "id": "did:web:spindle.example.com#tangled_spindle",
                "type": "TangledSpindle",
                "serviceEndpoint": "https://preferred.example.com",
            }
        ])),
    )
    .unwrap();
    assert_eq!(
        preferred.spindle_endpoint.as_ref().map(Url::as_str),
        Some("https://preferred.example.com/")
    );

    // 5. Invalid URLs and non-string endpoints are ignored without erroring;
    //    falls back to another valid #tangled_spindle entry if present.
    let invalid_urls = parse_did_document(
        &did,
        &build_doc(json!([
            {
                "id": "#tangled_spindle",
                "type": "TangledSpindle",
                "serviceEndpoint": "ftp://spindle.example.com",
            },
            {
                "id": "#tangled_spindle",
                "type": "CustomSpindle",
                "serviceEndpoint": "not-a-valid-url",
            },
            {
                "id": "#tangled_spindle",
                "type": "CustomSpindle",
                "serviceEndpoint": { "uri": "https://object.example.com" },
            }
        ])),
    )
    .unwrap();
    assert_eq!(invalid_urls.spindle_endpoint, None);

    let invalid_preferred_falls_back = parse_did_document(
        &did,
        &build_doc(json!([
            {
                "id": "#tangled_spindle",
                "type": "TangledSpindle",
                "serviceEndpoint": "ftp://invalid.example.com",
            },
            {
                "id": "#tangled_spindle",
                "type": "CustomSpindle",
                "serviceEndpoint": "https://valid-fallback.example.com",
            }
        ])),
    )
    .unwrap();
    assert_eq!(
        invalid_preferred_falls_back
            .spindle_endpoint
            .as_ref()
            .map(Url::as_str),
        Some("https://valid-fallback.example.com/")
    );

    // 6. Missing #tangled_spindle service (or wrong fragment ID) -> None.
    let missing = parse_did_document(
        &did,
        &build_doc(json!([{
            "id": "#tangled_other",
            "type": "TangledSpindle",
            "serviceEndpoint": "https://wrong-id.example.com",
        }])),
    )
    .unwrap();
    assert_eq!(missing.spindle_endpoint, None);
}
