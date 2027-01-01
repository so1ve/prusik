use std::collections::HashMap;
use std::sync::Mutex;

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use prusik_ports::{HttpClient, HttpRequest, HttpResponse, PortError, portable_async_trait};
use serde_json::{Value, json};

type MockHttpHandler =
    Box<dyn Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>> + Send + Sync>;

/// Programmable in-memory [`HttpClient`] with custom handler, DID document
/// registry, and request recording.
#[derive(Default)]
pub struct MockHttpClient {
    did_docs: Mutex<HashMap<String, Vec<u8>>>,
    recorded: Mutex<Vec<HttpRequest>>,
    handler: Mutex<Option<MockHttpHandler>>,
}

impl MockHttpClient {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`MockHttpClient`] backed by a handler invoked for every
    /// request.
    pub fn with_handler(
        handler: impl Fn(&HttpRequest) -> Result<HttpResponse, PortError> + Send + Sync + 'static,
    ) -> Self {
        let client = Self::new();
        client.set_handler(move |req| Some(handler(req)));

        client
    }

    /// Installs an optional request interceptor that runs before DID document
    /// lookups. Returning `None` falls through to the registered DID document
    /// table.
    pub fn set_handler(
        &self,
        handler: impl Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>>
        + Send
        + Sync
        + 'static,
    ) {
        *self.handler.lock().unwrap() = Some(Box::new(handler));
    }

    /// Registers a raw JSON DID document for `did` (served at `/{did}` and
    /// `/.well-known/did.json` for `did:web:<host>`).
    pub fn register_did_doc(&self, did: impl Into<String>, doc_json: Vec<u8>) {
        self.did_docs.lock().unwrap().insert(did.into(), doc_json);
    }

    /// Builds and registers an ATProto DID document with optional PDS and
    /// Tangled Knot service endpoints.
    pub fn register_did_actor(
        &self,
        did: &str,
        handle: &str,
        multikey: &str,
        pds_endpoint: Option<&str>,
        knot_endpoint: Option<&str>,
    ) {
        let mut services = Vec::new();
        if let Some(pds_ep) = pds_endpoint {
            services.push(json!({
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds_ep,
            }));
        }

        if let Some(knot_ep) = knot_endpoint {
            services.push(json!({
                "id": "#tangled_knot",
                "type": "TangledKnot",
                "serviceEndpoint": knot_ep,
            }));
        }

        let doc = serde_json::to_vec(&json!({
            "id": did,
            "alsoKnownAs": [format!("at://{handle}")],
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey,
            }],
            "service": services,
        }))
        .unwrap();

        self.register_did_doc(did, doc);
    }

    /// Resolves a registered DID document for `req`, matching either `/{did}`
    /// or `did:web:<host>/.well-known/did.json`.
    pub fn resolve_did_doc(&self, req: &HttpRequest) -> Option<HttpResponse> {
        let path = req.url.path();
        let did_key = if path == "/.well-known/did.json" {
            req.url
                .host_str()
                .map(|host| format!("did:web:{host}"))
                .unwrap_or_default()
        } else {
            path.trim_start_matches('/').to_owned()
        };
        let doc = self.did_docs.lock().unwrap().get(&did_key).cloned()?;

        Some(ok_bytes_response(doc))
    }

    pub fn recorded_requests(&self) -> Vec<HttpRequest> {
        self.recorded.lock().unwrap().clone()
    }

    pub fn clear_recorded(&self) {
        self.recorded.lock().unwrap().clear();
    }
}

#[portable_async_trait]
impl HttpClient for MockHttpClient {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
        self.recorded.lock().unwrap().push(req.clone());
        if let Some(res) = self
            .handler
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|handler| handler(&req))
        {
            return res;
        }

        if let Some(resp) = self.resolve_did_doc(&req) {
            return Ok(resp);
        }

        Ok(HttpResponse {
            status: StatusCode::NOT_FOUND,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        })
    }
}

/// Builds a `200 OK` [`HttpResponse`] with raw bytes.
pub fn ok_bytes_response(body: impl Into<Bytes>) -> HttpResponse {
    HttpResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: body.into(),
    }
}

/// Builds an empty [`HttpResponse`] with the given HTTP status code.
pub fn status_response(status: StatusCode) -> HttpResponse {
    HttpResponse {
        status,
        headers: HeaderMap::new(),
        body: Bytes::new(),
    }
}

/// Builds a `200 OK` [`HttpResponse`] with serialized JSON bytes.
pub fn ok_json_response(value: &Value) -> HttpResponse {
    ok_bytes_response(serde_json::to_vec(value).unwrap())
}
