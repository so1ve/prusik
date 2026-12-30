use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use http::{HeaderMap, Method, StatusCode, header};
use prusik_atproto::{K256Signer, KeyCodec, PublicKey, parse_service_jwt};
use prusik_testutil::{
    ManualClock, MockHttpClient, SeededEntropy, ok_bytes_response, ok_json_response,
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
        let url = Url::parse(bad).unwrap();
        assert!(
            matches!(XrpcClient::new(&http, url), Err(XrpcError::InvalidUrl(_))),
            "expected InvalidUrl for {bad}"
        );
    }

    let root = XrpcClient::new(&http, Url::parse("https://knot.example.com").unwrap()).unwrap();
    assert_eq!(
        root.endpoint_url::<DescribeKnot>(None).as_str(),
        "https://knot.example.com/xrpc/org.tangled.knot.describeKnot"
    );
    let root_slash =
        XrpcClient::new(&http, Url::parse("https://knot.example.com/").unwrap()).unwrap();
    assert_eq!(
        root_slash.endpoint_url::<DescribeKnot>(None).as_str(),
        "https://knot.example.com/xrpc/org.tangled.knot.describeKnot"
    );

    let subpath = XrpcClient::new(
        &http,
        Url::parse("https://knot.example.com/tangled/knot/").unwrap(),
    )
    .unwrap();
    assert_eq!(
        subpath
            .endpoint_url::<SyncGetRepo>(Some("did=did%3Aplc%3Aabc"))
            .as_str(),
        "https://knot.example.com/tangled/knot/xrpc/com.atproto.sync.getRepo?did=did%3Aplc%3Aabc"
    );
}

#[test]
fn client_supports_bearer_basic_knot_jwt_and_typed_or_raw_calls() {
    let http = MockHttpClient::new();
    let captured = Arc::new(Mutex::new(Vec::<HttpRequest>::new()));
    let captured_clone = Arc::clone(&captured);

    http.set_handler(move |req| {
        captured_clone.lock().unwrap().push(req.clone());
        match req.url.path() {
            "/sub/xrpc/org.tangled.knot.describeKnot" => Some(Ok(ok_json_response(&json!({
                "did": "did:web:knot.example.com",
                "version": "v0.1.0",
                "capabilities": ["tangled1.0"],
            })))),
            "/sub/xrpc/com.atproto.sync.getRepo" => {
                Some(Ok(ok_bytes_response(Bytes::from_static(b"CAR-BYTES"))))
            }
            "/sub/xrpc/org.tangled.temp.server.createInviteCode" => {
                Some(Ok(ok_json_response(&json!({
                    "code": "deadbeef",
                    "url": "https://knot.example.com/invite/deadbeef",
                    "uri": "https://knot.example.com/invite/deadbeef",
                }))))
            }
            "/sub/xrpc/org.tangled.space.confirmNotify" => Some(Ok(ok_json_response(&json!({
                "challenge": "chal-123",
            })))),
            "/sub/xrpc/com.atproto.sync.requestCrawl" => Some(Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::new(),
            })),
            "/sub/xrpc/org.tangled.space.notifyWrite" => Some(Ok(ok_json_response(&json!({})))),
            _ => None,
        }
    });

    let client = XrpcClient::new(&http, Url::parse("https://knot.example.com/sub").unwrap())
        .unwrap()
        .with_user_agent("prusik-test/1.0");

    let signer = K256Signer::from_slice(&[7u8; 32]).unwrap();
    let knot_id = KnotId::from_hostname("knot.example.com").unwrap();
    let clock = ManualClock::new(1_700_000_000_000_000);
    let entropy = SeededEntropy::new(42);

    block_on(async {
        // 1. Typed GET query (no auth)
        let desc = client
            .query::<DescribeKnot>(&(), XrpcAuth::None)
            .await
            .unwrap();
        assert_eq!(desc.did, knot_id);
        assert_eq!(desc.capabilities, vec!["tangled1.0"]);

        // 2. Raw GET query with params + Bearer auth
        let car = client
            .query_raw::<SyncGetRepo>(
                &SyncGetRepoParams {
                    did: RepoDid::new("did:plc:repo11111111111111111111").unwrap(),
                    since: None,
                },
                XrpcAuth::Bearer("tok-123"),
            )
            .await
            .unwrap();
        assert_eq!(car.body.as_ref(), b"CAR-BYTES");

        // 3. Typed POST procedure with Basic auth
        let invite = client
            .call::<CreateInviteCode>(
                &CreateInviteCodeInput { max_uses: Some(3) },
                XrpcAuth::Basic {
                    username: "admin",
                    password: "pw",
                },
            )
            .await
            .unwrap();
        assert_eq!(invite.code, "deadbeef");

        // 4. Typed POST procedure with dynamically minted KnotServiceJwt
        let confirmed = client
            .call::<ConfirmNotify>(
                &ConfirmNotifyInput {
                    token: "secret-tok".to_owned(),
                    challenge: "chal-123".to_owned(),
                },
                XrpcAuth::KnotServiceJwt {
                    signer: &signer,
                    knot_id: &knot_id,
                    clock: &clock,
                    entropy: &entropy,
                    audience: "did:web:indexer.example.com",
                },
            )
            .await
            .unwrap();
        assert_eq!(
            confirmed,
            ConfirmNotifyOut {
                challenge: "chal-123".to_owned(),
            }
        );

        // 5. Empty 200 OK body decodes cleanly to EmptyObject
        let crawl = client
            .call::<RequestCrawl>(
                &RequestCrawlInput {
                    hostname: "knot.example.com".to_owned(),
                },
                XrpcAuth::None,
            )
            .await
            .unwrap();
        assert_eq!(crawl, EmptyObject {});

        // 6. Pre-serialized post_json_raw
        let notify_resp = client
            .post_json_raw::<NotifyWrite>(
                Bytes::from_static(br#"{"space":"did:plc:abc","rev":"3abc","ops":[]}"#),
                XrpcAuth::None,
            )
            .await
            .unwrap();
        assert_eq!(notify_resp.status, StatusCode::OK);
    });

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 6);
    assert_eq!(reqs[0].method, Method::GET);
    assert_eq!(
        reqs[0]
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok()),
        Some("prusik-test/1.0")
    );
    assert!(reqs[0].headers.get(header::AUTHORIZATION).is_none());

    assert_eq!(
        reqs[1]
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer tok-123")
    );
    assert_eq!(
        reqs[2]
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some("Basic YWRtaW46cHc=")
    );

    let jwt_hdr = reqs[3]
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    let jwt = jwt_hdr.strip_prefix("Bearer ").unwrap();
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
    parsed
        .verify_signature(&PublicKey {
            codec: KeyCodec::Secp256k1,
            bytes: signer.public_key_compressed().to_vec(),
        })
        .unwrap();
}

#[test]
fn http_error_display_matches_admin_format_across_all_shapes() {
    let http = MockHttpClient::new();
    let responses = Arc::new(Mutex::new(vec![
        HttpResponse {
            status: StatusCode::UNAUTHORIZED,
            headers: HeaderMap::new(),
            body: Bytes::from_static(
                br#"{"error":"AuthenticationRequired","message":"invalid admin creds"}"#,
            ),
        },
        HttpResponse {
            status: StatusCode::NOT_FOUND,
            headers: HeaderMap::new(),
            body: Bytes::from_static(br#"{"error":"RepoNotFound"}"#),
        },
        HttpResponse {
            status: StatusCode::BAD_REQUEST,
            headers: HeaderMap::new(),
            body: Bytes::from_static(br#"{"message":"bad field"}"#),
        },
        HttpResponse {
            status: StatusCode::BAD_GATEWAY,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"upstream reset\n"),
        },
        HttpResponse {
            status: StatusCode::SERVICE_UNAVAILABLE,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        },
    ]));
    let responses_clone = Arc::clone(&responses);
    http.set_handler(move |_| {
        let next = responses_clone.lock().unwrap().remove(0);
        Some(Ok(next))
    });

    let client = XrpcClient::new(&http, Url::parse("https://knot.example.com").unwrap()).unwrap();
    block_on(async {
        let e1 = client
            .query::<DescribeKnot>(&(), XrpcAuth::None)
            .await
            .unwrap_err();
        assert_eq!(
            e1.to_string(),
            "HTTP 401 Unauthorized AuthenticationRequired: invalid admin creds"
        );

        let e2 = client
            .query::<DescribeKnot>(&(), XrpcAuth::None)
            .await
            .unwrap_err();
        assert_eq!(e2.to_string(), "HTTP 404 Not Found RepoNotFound");

        let e3 = client
            .query::<DescribeKnot>(&(), XrpcAuth::None)
            .await
            .unwrap_err();
        assert_eq!(e3.to_string(), "HTTP 400 Bad Request: bad field");

        let e4 = client
            .query::<DescribeKnot>(&(), XrpcAuth::None)
            .await
            .unwrap_err();
        assert_eq!(e4.to_string(), "HTTP 502 Bad Gateway: upstream reset");

        let e5 = client
            .query::<DescribeKnot>(&(), XrpcAuth::None)
            .await
            .unwrap_err();
        assert_eq!(e5.to_string(), "HTTP 503 Service Unavailable");
    });
}

#[test]
fn query_params_decode_transport_and_jwt_validation_errors() {
    let http = MockHttpClient::new();
    let last_url = Arc::new(Mutex::new(None::<String>));
    let last_url_clone = Arc::clone(&last_url);
    http.set_handler(move |req| {
        *last_url_clone.lock().unwrap() = Some(req.url.to_string());
        match req.url.path() {
            "/xrpc/com.atproto.repo.getRecord" => {
                Some(Ok(ok_bytes_response(Bytes::from_static(b"not-json"))))
            }
            "/xrpc/org.tangled.knot.describeKnot" => {
                Some(Err(PortError::Timeout("timed out".to_owned())))
            }
            _ => None,
        }
    });

    let client = XrpcClient::new(&http, Url::parse("https://knot.example.com").unwrap()).unwrap();
    block_on(async {
        let decode_err = client
            .query::<GetRecord>(
                &GetRecordParams {
                    repo: "did:plc:alice".to_owned(),
                    collection: "org.tangled.repo.declaration".to_owned(),
                    rkey: "demo".to_owned(),
                    cid: Some("bafy123".to_owned()),
                },
                XrpcAuth::None,
            )
            .await
            .unwrap_err();
        assert!(matches!(decode_err, XrpcError::Decode(_)));
        assert_eq!(
            last_url.lock().unwrap().as_deref(),
            Some(
                "https://knot.example.com/xrpc/com.atproto.repo.getRecord?repo=did%3Aplc%3Aalice&collection=org.tangled.repo.declaration&rkey=demo&cid=bafy123"
            )
        );

        let transport_err = client
            .query::<DescribeKnot>(&(), XrpcAuth::None)
            .await
            .unwrap_err();
        assert!(matches!(
            transport_err,
            XrpcError::Transport(PortError::Timeout(_))
        ));
    });

    let signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
    let knot_id = KnotId::from_hostname("knot.example.com").unwrap();
    let clock = ManualClock::new(1_700_000_000_000_000);
    let entropy = SeededEntropy::new(1);
    assert!(
        sign_knot_service_jwt(
            &signer,
            &knot_id,
            &clock,
            &entropy,
            "   ",
            ConfirmNotify::NSID
        )
        .is_err()
    );
    assert!(
        sign_knot_service_jwt(
            &signer,
            &knot_id,
            &clock,
            &entropy,
            "did:web:indexer.example.com",
            "not a valid nsid"
        )
        .is_err()
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn client_futures_are_send_on_native_targets() {
    fn assert_send_future<F: std::future::Future + Send>(_fut: &F) {}

    let http = MockHttpClient::new();
    let client = XrpcClient::new(&http, Url::parse("https://knot.example.com").unwrap()).unwrap();
    let get_params = GetRecordParams {
        repo: "did:plc:alice".to_owned(),
        collection: "org.tangled.repo.declaration".to_owned(),
        rkey: "demo".to_owned(),
        cid: None,
    };
    let invite_input = CreateInviteCodeInput { max_uses: Some(1) };

    assert_send_future(&client.query_raw::<GetRecord>(&get_params, XrpcAuth::None));
    assert_send_future(&client.query::<DescribeKnot>(&(), XrpcAuth::None));
    assert_send_future(&client.call_raw::<CreateInviteCode>(&invite_input, XrpcAuth::None));
    assert_send_future(&client.call::<CreateInviteCode>(&invite_input, XrpcAuth::None));
    assert_send_future(
        &client.post_json_raw::<NotifyWrite>(Bytes::from_static(b"{}"), XrpcAuth::None),
    );
}
