use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use http::{HeaderMap, HeaderName, Method, StatusCode, header};
use prusik_atproto::{K256Signer, KeyCodec, PublicKey, parse_service_jwt};
use prusik_testutil::{
    ManualClock, MockHttpClient, SeededEntropy, ok_bytes_response, ok_json_response,
    status_response,
};
use prusik_types::{KnotId, RepoDid};
use serde_json::json;
use url::Url;

use super::*;
use crate::xrpc::types::{
    ConfirmNotifyInput, ConfirmNotifyOut, CreateInviteCodeInput, EmptyObject, GetRecordParams,
    RequestCrawlInput, SyncGetRepoParams,
};
use crate::xrpc::{
    ConfirmNotify, CreateInviteCode, DescribeKnot, GetRecord, NotifyWrite, RequestCrawl,
    SyncGetRepo,
};

fn hdr<'a>(req: &'a HttpRequest, name: &HeaderName) -> Option<&'a str> {
    req.headers.get(name).and_then(|v| v.to_str().ok())
}

#[test]
fn client_validates_base_urls_and_joins_subpaths_cleanly() {
    let http = MockHttpClient::new();
    for bad in [
        "ftp://knot.example.com",
        "mailto:ops@example.com",
        "https://knot.example.com?foo=bar",
        "https://knot.example.com#frag",
        "https://knot.example.com/sub#frag",
    ] {
        assert!(matches!(
            XrpcClient::new(&http, Url::parse(bad).unwrap()),
            Err(XrpcError::InvalidUrl(_))
        ));
    }

    for base in ["https://knot.example.com", "https://knot.example.com/"] {
        let c = XrpcClient::new(&http, Url::parse(base).unwrap()).unwrap();
        assert_eq!(
            c.endpoint_url::<DescribeKnot>(None).as_str(),
            "https://knot.example.com/xrpc/org.tangled.knot.describeKnot"
        );
    }

    let sub = XrpcClient::new(
        &http,
        Url::parse("https://knot.example.com/tangled/knot/").unwrap(),
    )
    .unwrap();

    assert_eq!(
        sub.endpoint_url::<SyncGetRepo>(Some("did=did%3Aplc%3Aabc"))
            .as_str(),
        "https://knot.example.com/tangled/knot/xrpc/com.atproto.sync.getRepo?did=did%3Aplc%3Aabc"
    );
}

#[test]
fn client_supports_auth_modes_and_typed_or_raw_calls() {
    let http = MockHttpClient::new();
    http.set_handler(|req| match req.url.path() {
        "/sub/xrpc/org.tangled.knot.describeKnot" => Some(Ok(ok_json_response(&json!({ "did": "did:web:knot.example.com", "version": "v0.1.0", "capabilities": ["tangled1.0"] })))),
        "/sub/xrpc/com.atproto.sync.getRepo" => Some(Ok(ok_bytes_response(&b"CAR-BYTES"[..]))),
        "/sub/xrpc/org.tangled.temp.server.createInviteCode" => Some(Ok(ok_json_response(&json!({ "code": "deadbeef" })))),
        "/sub/xrpc/org.tangled.space.confirmNotify" => Some(Ok(ok_json_response(&json!({ "challenge": "chal-123" })))),
        "/sub/xrpc/com.atproto.sync.requestCrawl" => Some(Ok(status_response(StatusCode::OK))),
        "/sub/xrpc/org.tangled.space.notifyWrite" => Some(Ok(ok_json_response(&json!({})))),
        _ => None,
    });

    let c = XrpcClient::new(&http, Url::parse("https://knot.example.com/sub").unwrap())
        .unwrap()
        .with_user_agent("prusik-test/1.0");
    let signer = K256Signer::from_slice(&[7u8; 32]).unwrap();
    let knot_id = KnotId::from_hostname("knot.example.com").unwrap();
    let clock = ManualClock::new(1_700_000_000_000_000);
    let entropy = SeededEntropy::new(42);

    block_on(async {
        let desc = c.query::<DescribeKnot>(&(), XrpcAuth::None).await.unwrap();
        assert_eq!(
            (desc.did, desc.capabilities),
            (knot_id.clone(), vec!["tangled1.0".into()])
        );

        let sp = SyncGetRepoParams {
            did: RepoDid::new("did:plc:repo11111111111111111111").unwrap(),
            since: None,
        };
        assert_eq!(
            c.query_raw::<SyncGetRepo>(&sp, XrpcAuth::Bearer("tok-123"))
                .await
                .unwrap()
                .body
                .as_ref(),
            b"CAR-BYTES"
        );

        let inv = c
            .call::<CreateInviteCode>(
                &CreateInviteCodeInput { max_uses: Some(3) },
                XrpcAuth::Basic {
                    username: "admin",
                    password: "pw",
                },
            )
            .await
            .unwrap();
        assert_eq!(inv.code, "deadbeef");

        let jwt_auth = XrpcAuth::KnotServiceJwt {
            signer: &signer,
            knot_id: &knot_id,
            clock: &clock,
            entropy: &entropy,
            audience: "did:web:indexer.example.com",
        };

        let conf = c
            .call::<ConfirmNotify>(
                &ConfirmNotifyInput {
                    token: "secret-tok".into(),
                    challenge: "chal-123".into(),
                },
                jwt_auth,
            )
            .await
            .unwrap();
        assert_eq!(
            conf,
            ConfirmNotifyOut {
                challenge: "chal-123".into()
            }
        );

        let crawl = c
            .call::<RequestCrawl>(
                &RequestCrawlInput {
                    hostname: "knot.example.com".into(),
                },
                XrpcAuth::None,
            )
            .await
            .unwrap();
        assert_eq!(crawl, EmptyObject {});

        let nw = c
            .post_json_raw::<NotifyWrite>(
                Bytes::from_static(br#"{"space":"did:plc:abc","rev":"3abc","ops":[]}"#),
                XrpcAuth::None,
            )
            .await
            .unwrap();

        assert_eq!(nw.status, StatusCode::OK);
    });

    let reqs = http.recorded_requests();
    assert_eq!(reqs.len(), 6);
    assert_eq!(
        (reqs[0].method.clone(), hdr(&reqs[0], &header::USER_AGENT)),
        (Method::GET, Some("prusik-test/1.0"))
    );
    assert!(hdr(&reqs[0], &header::AUTHORIZATION).is_none());
    assert_eq!(
        hdr(&reqs[1], &header::AUTHORIZATION),
        Some("Bearer tok-123")
    );
    assert_eq!(
        hdr(&reqs[2], &header::AUTHORIZATION),
        Some("Basic YWRtaW46cHc=")
    );

    let jwt = hdr(&reqs[3], &header::AUTHORIZATION)
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let parsed = parse_service_jwt(jwt).unwrap();
    parsed
        .check_claims(
            &["did:web:indexer.example.com"],
            &[ConfirmNotify::NSID],
            1_700_000_000,
        )
        .unwrap();
    assert_eq!(parsed.claims.iss.as_str(), knot_id.as_str());
    assert_eq!(
        parsed.claims.exp - parsed.claims.iat,
        KNOT_SERVICE_JWT_TTL_SECS
    );

    let pk = PublicKey {
        codec: KeyCodec::Secp256k1,
        bytes: signer.public_key_compressed().to_vec(),
    };
    parsed.verify_signature(&pk).unwrap();
}

#[test]
fn http_error_display_decode_transport_and_jwt_validation() {
    let cases: &[(StatusCode, &[u8], &str)] = &[
        (
            StatusCode::UNAUTHORIZED,
            br#"{"error":"AuthenticationRequired","message":"invalid admin creds"}"#,
            "HTTP 401 Unauthorized AuthenticationRequired: invalid admin creds",
        ),
        (
            StatusCode::NOT_FOUND,
            br#"{"error":"RepoNotFound"}"#,
            "HTTP 404 Not Found RepoNotFound",
        ),
        (
            StatusCode::BAD_REQUEST,
            br#"{"message":"bad field"}"#,
            "HTTP 400 Bad Request: bad field",
        ),
        (
            StatusCode::BAD_GATEWAY,
            b"upstream reset\n",
            "HTTP 502 Bad Gateway: upstream reset",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            b"",
            "HTTP 503 Service Unavailable",
        ),
    ];

    let http = MockHttpClient::new();
    let q = Arc::new(Mutex::new(cases.iter().copied()));
    let qc = Arc::clone(&q);
    http.set_handler(move |_| {
        let (status, body, _) = qc.lock().unwrap().next()?;

        Some(Ok(HttpResponse {
            status,
            headers: HeaderMap::new(),
            body: Bytes::from_static(body),
        }))
    });

    let base = Url::parse("https://knot.example.com").unwrap();
    let c = XrpcClient::new(&http, base.clone()).unwrap();

    block_on(async {
        for &(_, _, exp) in cases {
            assert_eq!(
                c.query::<DescribeKnot>(&(), XrpcAuth::None)
                    .await
                    .unwrap_err()
                    .to_string(),
                exp
            );
        }
    });

    let http2 = MockHttpClient::new();
    http2.set_handler(|req| match req.url.path() {
        "/xrpc/com.atproto.repo.getRecord" => Some(Ok(ok_bytes_response(&b"not-json"[..]))),
        "/xrpc/org.tangled.knot.describeKnot" => Some(Err(PortError::Timeout("timed out".into()))),
        _ => None,
    });
    let c2 = XrpcClient::new(&http2, base).unwrap();

    block_on(async {
        let gp = GetRecordParams {
            repo: "did:plc:alice".into(),
            collection: "org.tangled.repo.declaration".into(),
            rkey: "demo".into(),
            cid: Some("bafy123".into()),
        };

        assert!(matches!(
            c2.query::<GetRecord>(&gp, XrpcAuth::None)
                .await
                .unwrap_err(),
            XrpcError::Decode(_)
        ));
        assert_eq!(
            http2.recorded_requests()[0].url.as_str(),
            "https://knot.example.com/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Aalice&collection=org.tangled.repo.declaration&rkey=demo&cid=bafy123"
        );
        assert!(matches!(
            c2.query::<DescribeKnot>(&(), XrpcAuth::None)
                .await
                .unwrap_err(),
            XrpcError::Transport(PortError::Timeout(_))
        ));
    });

    let signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
    let kid = KnotId::from_hostname("knot.example.com").unwrap();
    let (clock, entropy) = (
        ManualClock::new(1_700_000_000_000_000),
        SeededEntropy::new(1),
    );

    for (aud, lxm) in [
        ("   ", ConfirmNotify::NSID),
        ("did:web:indexer.example.com", "not a valid nsid"),
    ] {
        assert!(sign_knot_service_jwt(&signer, &kid, &clock, &entropy, aud, lxm).is_err());
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn client_futures_are_send_on_native_targets() {
    fn assert_send<F: std::future::Future + Send>(_: &F) {}

    let http = MockHttpClient::new();
    let c = XrpcClient::new(&http, Url::parse("https://knot.example.com").unwrap()).unwrap();

    assert_send(&c.query::<DescribeKnot>(&(), XrpcAuth::None));
    assert_send(
        &c.call::<CreateInviteCode>(&CreateInviteCodeInput { max_uses: Some(1) }, XrpcAuth::None),
    );
    assert_send(&c.post_json_raw::<NotifyWrite>(Bytes::from_static(b"{}"), XrpcAuth::None));
}
