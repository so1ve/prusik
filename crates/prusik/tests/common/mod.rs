use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use http::StatusCode;
use prusik::{HttpLimits, NativeKnot, ObjectStoreAdapter, ReqwestHttpClient, serve};
use prusik_atproto::{K256Signer, ServiceJwtClaims, mint_service_jwt};
use prusik_core::KnotConfig;
use prusik_ports::{HttpClient, HttpRequest, HttpResponse, PortError, portable_async_trait};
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

    mint_service_jwt(
        signer,
        ServiceJwtClaims {
            iss: issuer,
            aud: audience,
            lxm,
            jti,
            iat: now,
            exp: now + 240,
        },
    )
    .unwrap()
    .as_str()
    .to_owned()
}

/// Routes loopback requests to real [`ReqwestHttpClient`] and all other URLs
/// (DID docs, PDS, DoH) to [`MockHttpClient`].
pub struct HybridHttpClient {
    pub mock: MockHttpClient,
    real: ReqwestHttpClient,
}

impl HybridHttpClient {
    pub fn new() -> Self {
        let real = ReqwestHttpClient::new(HttpLimits {
            block_private_addresses: false,
            ..HttpLimits::default()
        })
        .unwrap();

        Self {
            mock: MockHttpClient::new(),
            real,
        }
    }
}

#[portable_async_trait]
impl HttpClient for HybridHttpClient {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
        if matches!(req.url.host_str(), Some("127.0.0.1" | "localhost" | "::1")) {
            self.real.execute(req).await
        } else {
            self.mock.execute(req).await
        }
    }
}

pub struct LiveKnot {
    pub base_url: Url,
    pub knot_did: String,
    pub knot: Arc<NativeKnot>,
    pub http: reqwest::Client,
    jti_seq: AtomicU64,
    _dir: TempDir,
    shutdown: CancellationToken,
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
        let mut knot =
            NativeKnot::open_with_http(config, dir.path(), objects, http_client, signer).unwrap();
        if let Some(limit) = max_body_bytes {
            knot = knot.with_max_body_bytes(limit);
        }

        let knot = Arc::new(knot);
        let knot_did = knot.service.knot_id.as_str().to_owned();

        let shutdown = CancellationToken::new();
        let shutdown_for_server = shutdown.clone();
        let knot_for_server = Arc::clone(&knot);
        tokio::spawn(async move {
            let _ = serve(
                listener,
                knot_for_server,
                shutdown_for_server.cancelled_owned(),
            )
            .await;
        });

        Self {
            base_url,
            knot_did,
            knot,
            http: reqwest::Client::new(),
            jti_seq: AtomicU64::new(1),
            _dir: dir,
            shutdown,
        }
    }

    pub fn jwt(&self, signer: &K256Signer, issuer: &str, aud: &str, lxm: &str) -> String {
        let seq = self.jti_seq.fetch_add(1, Ordering::Relaxed);
        sign_jwt(signer, issuer, aud, lxm, &format!("jti-{seq}"))
    }

    pub async fn post_xrpc(
        &self,
        signer: &K256Signer,
        issuer: &str,
        aud: &str,
        lxm: &str,
        body: &Value,
    ) -> reqwest::Response {
        let tok = self.jwt(signer, issuer, aud, lxm);

        self.http
            .post(format!("{}xrpc/{lxm}", self.base_url))
            .bearer_auth(tok)
            .json(body)
            .send()
            .await
            .unwrap()
    }

    pub async fn create_repo(
        &self,
        owner: &AccountDid,
        owner_signer: &K256Signer,
        name: &str,
        private: bool,
    ) -> String {
        let resp = self
            .post_xrpc(
                owner_signer,
                owner.as_str(),
                &self.knot_did,
                "org.tangled.repo.createRepo",
                &json!({
                    "name": name,
                    "defaultBranch": "main",
                    "description": format!("E2E repo {name}"),
                    "private": private,
                }),
            )
            .await;

        let status = resp.status();
        let body = resp.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "createRepo failed: {body}");

        serde_json::from_str::<Value>(&body).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}
