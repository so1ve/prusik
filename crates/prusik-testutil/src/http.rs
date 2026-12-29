use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use prusik_ports::{BoxFuture, HttpClient, HttpRequest, HttpResponse, PortError};
use serde_json::{Value, json};

/// Programmable interceptor callback for [`MockHttpClient`].
pub type MockHttpHandler =
    Box<dyn Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>> + Send + Sync>;

/// Programmable in-memory [`HttpClient`] with route table, custom handler,
/// DID document registry, PDS declaration lookup, and request recording.
#[derive(Default)]
pub struct MockHttpClient {
    routes: Mutex<HashMap<(Method, String), HttpResponse>>,
    did_docs: Mutex<HashMap<String, Vec<u8>>>,
    pds_declarations: Mutex<HashSet<String>>,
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

    /// Installs an optional request interceptor that runs before route and DID
    /// document lookups. Returning `None` falls through to the built-in
    /// lookup tables.
    pub fn set_handler(
        &self,
        handler: impl Fn(&HttpRequest) -> Option<Result<HttpResponse, PortError>>
        + Send
        + Sync
        + 'static,
    ) {
        *self.handler.lock().unwrap() = Some(Box::new(handler));
    }

    pub fn clear_handler(&self) {
        *self.handler.lock().unwrap() = None;
    }

    /// Registers a static response for an exact `(method, path)` pair.
    pub fn route(&self, method: Method, path: impl Into<String>, response: HttpResponse) {
        self.routes
            .lock()
            .unwrap()
            .insert((method, path.into()), response);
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

    pub fn add_pds_declaration(&self, url: impl Into<String>) {
        self.pds_declarations.lock().unwrap().insert(url.into());
    }

    pub fn remove_pds_declaration(&self, url: &str) {
        self.pds_declarations.lock().unwrap().remove(url);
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

impl HttpClient for MockHttpClient {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        self.recorded.lock().unwrap().push(req.clone());
        if let Some(res) = self
            .handler
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|handler| handler(&req))
        {
            return Box::pin(async move { res });
        }

        let path = req.url.path().to_owned();
        if let Some(resp) = self
            .routes
            .lock()
            .unwrap()
            .get(&(req.method.clone(), path.clone()))
            .cloned()
        {
            return Box::pin(async move { Ok(resp) });
        }

        if let Some(resp) = self.resolve_did_doc(&req) {
            return Box::pin(async move { Ok(resp) });
        }

        if path == "/xrpc/com.atproto.repo.getRecord" {
            let exists = self
                .pds_declarations
                .lock()
                .unwrap()
                .contains(req.url.as_str());
            let status = if exists {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            return Box::pin(async move {
                Ok(HttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"{}"),
                })
            });
        }

        Box::pin(async {
            Ok(HttpResponse {
                status: StatusCode::NOT_FOUND,
                headers: HeaderMap::new(),
                body: Bytes::new(),
            })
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

/// Builds a `200 OK` [`HttpResponse`] with serialized JSON bytes.
pub fn ok_json_response(value: &Value) -> HttpResponse {
    ok_bytes_response(serde_json::to_vec(value).unwrap())
}
