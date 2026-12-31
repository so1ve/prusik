use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use http::StatusCode;
use prusik::{NativeKnot, ObjectStoreAdapter, serve};
use prusik_atproto::{K256Signer, ServiceJwtClaims, mint_service_jwt};
use prusik_core::KnotConfig;
use prusik_ports::HttpClient;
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

pub struct LiveKnot {
    pub base_url: Url,
    pub knot_did: String,
    pub knot: Arc<NativeKnot>,
    pub http: reqwest::Client,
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
            _dir: dir,
            shutdown,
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
}
