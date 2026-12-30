#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use prusik::{HttpLimits, NativeKnot, ObjectStoreAdapter, ReqwestHttpClient, serve};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_core::{CoreRequest, KnotConfig};
use prusik_ports::{BoxFuture, HttpClient, HttpRequest, HttpResponse, PortError};
use prusik_testutil::MockHttpClient;
use prusik_types::AccountDid;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .cast_signed()
}

pub fn sign_jwt(signer: &K256Signer, issuer: &str, audience: &str, lxm: &str, jti: &str) -> String {
    let now = now_secs();
    mint_service_jwt(signer, issuer, audience, lxm, jti, now, now + 240)
        .unwrap()
        .as_str()
        .to_owned()
}

pub fn core_post(
    path: impl Into<String>,
    body: impl Into<Bytes>,
    bearer: Option<&str>,
) -> CoreRequest {
    let mut headers = HeaderMap::new();
    if let Some(token) = bearer {
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
    }
    CoreRequest {
        method: Method::POST,
        path: path.into(),
        query: None,
        headers,
        body: body.into(),
    }
}

/// Hybrid HTTP client: serves registered DID docs via [`MockHttpClient`] while
/// forwarding real loopback HTTP requests through [`ReqwestHttpClient`].
pub struct HybridHttpClient {
    did_mock: MockHttpClient,
    reqwest: ReqwestHttpClient,
}

impl HybridHttpClient {
    pub fn new() -> Self {
        let reqwest = ReqwestHttpClient::new(HttpLimits {
            block_private_addresses: false,
            ..HttpLimits::default()
        })
        .unwrap();
        Self {
            did_mock: MockHttpClient::new(),
            reqwest,
        }
    }

    pub fn register_did(&self, did: &str, signer: &K256Signer, pds_endpoint: Option<&str>) {
        self.did_mock
            .register_did_actor(did, did, &signer.multikey(), pds_endpoint, None);
    }
}

impl HttpClient for HybridHttpClient {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        if let Some(resp) = self.did_mock.resolve_did_doc(&req) {
            return Box::pin(async move { Ok(resp) });
        }
        self.reqwest.execute(req)
    }
}

pub struct LiveKnot {
    pub addr: SocketAddr,
    pub base_url: Url,
    pub knot_did: String,
    pub knot: Arc<NativeKnot>,
    pub http: reqwest::Client,
    _dir: TempDir,
    shutdown: CancellationToken,
    server: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for LiveKnot {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl LiveKnot {
    pub async fn start(
        hostname: &str,
        signer: K256Signer,
        http_client: Arc<dyn HttpClient>,
        configure: impl FnOnce(&mut KnotConfig),
        compute_secret: Option<String>,
        max_body_bytes: Option<usize>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = Url::parse(&format!("http://{addr}")).unwrap();

        let mut config = KnotConfig::new(hostname, base_url.clone());
        config.plc_url = "local".to_owned();
        configure(&mut config);

        let objects = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
        let mut knot = NativeKnot::open_with_http(config, dir.path(), objects, http_client, signer)
            .unwrap()
            .with_compute_secret(compute_secret);
        if let Some(limit) = max_body_bytes {
            knot = knot.with_max_body_bytes(limit);
        }
        let knot = Arc::new(knot);
        let knot_did = knot.service.knot_id().as_str().to_owned();

        let shutdown = CancellationToken::new();
        let shutdown_for_server = shutdown.clone();
        let knot_for_server = Arc::clone(&knot);
        let server = tokio::spawn(async move {
            let _ = serve(
                listener,
                knot_for_server,
                shutdown_for_server.cancelled_owned(),
            )
            .await;
        });

        Self {
            addr,
            base_url,
            knot_did,
            knot,
            http: reqwest::Client::new(),
            _dir: dir,
            shutdown,
            server: Some(server),
        }
    }

    pub async fn create_repo(
        &self,
        owner: &AccountDid,
        owner_signer: &K256Signer,
        name: &str,
        private: bool,
        jti: &str,
    ) -> String {
        let tok = sign_jwt(
            owner_signer,
            owner.as_str(),
            &self.knot_did,
            "org.tangled.repo.createRepo",
            jti,
        );
        let resp = self
            .http
            .post(format!("{}xrpc/org.tangled.repo.createRepo", self.base_url))
            .bearer_auth(tok)
            .json(&json!({
                "name": name,
                "defaultBranch": "main",
                "description": format!("E2E repo {name}"),
                "private": private,
            }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "createRepo failed: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        v["did"].as_str().unwrap().to_owned()
    }

    pub async fn stop(mut self) {
        self.shutdown.cancel();
        if let Some(server) = self.server.take() {
            let _ = server.await;
        }
    }
}
