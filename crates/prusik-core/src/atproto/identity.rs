//! Identity, health, discovery, and homepage endpoints.

use http::StatusCode;
use prusik_atproto::knot_did_document;
use prusik_types::{Capability, WireError};
use serde::Serialize;

use crate::KnotService;
use crate::http_types::{CoreRequest, CoreResponse};

pub const KNOT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize)]
struct DescribeKnotLinks<'a> {
    #[serde(rename = "privacyPolicy", skip_serializing_if = "Option::is_none")]
    privacy_policy: Option<&'a str>,
    #[serde(rename = "termsOfService", skip_serializing_if = "Option::is_none")]
    terms_of_service: Option<&'a str>,
}

#[derive(Serialize)]
struct DescribeKnotContact<'a> {
    email: &'a str,
}

#[derive(Serialize)]
struct DescribeKnotOut<'a> {
    did: &'a str,
    version: String,
    capabilities: Vec<Capability>,
    links: DescribeKnotLinks<'a>,
    contact: DescribeKnotContact<'a>,
}

impl KnotService {
    /// `GET /` — minimal plain-text service banner.
    pub(crate) fn handle_homepage(&self) -> CoreResponse {
        CoreResponse::text(
            StatusCode::OK,
            format!(
                concat!(
                    "     │\n",
                    "   ╭─┼─╮   prusik v{}\n",
                    "   │═╪═│   Tangled 1.0 Knot\n",
                    "   │═╪═│\n",
                    "   ╰─┼─╯   {}\n",
                    "     │     https://tangled.org/so1ve.dev/prusik\n",
                ),
                KNOT_VERSION, self.knot_id,
            ),
        )
    }

    /// `GET /.well-known/did.json` — Tangled 1.0 Knot W3C DID document.
    pub(crate) fn handle_did_json(&self) -> CoreResponse {
        let doc = knot_did_document(
            &self.knot_id,
            &self.signer.public_key_compressed(),
            &self.config.service_url,
        );
        CoreResponse::ok_json(&doc)
    }

    /// `GET /xrpc/_health` — liveness & storage health check.
    pub(crate) async fn handle_health(&self) -> CoreResponse {
        if let Err(err) = self.registry.list_repos(None, 1).await {
            return CoreResponse::text(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("storage unhealthy: {err}"),
            );
        }
        CoreResponse::ok_json(&serde_json::json!({
            "version": format!("knot {KNOT_VERSION}"),
        }))
    }

    /// `GET /xrpc/org.tangled.knot.describeKnot`
    pub(crate) fn handle_describe_knot(&self) -> CoreResponse {
        let out = DescribeKnotOut {
            did: self.knot_id.as_str(),
            version: format!("v{KNOT_VERSION}"),
            capabilities: Capability::milestone3_defaults(),
            links: DescribeKnotLinks {
                privacy_policy: self.config.privacy_policy_url.as_deref(),
                terms_of_service: self.config.terms_of_service_url.as_deref(),
            },
            contact: DescribeKnotContact {
                email: self.config.contact_email.as_deref().unwrap_or(""),
            },
        };
        CoreResponse::ok_json(&out)
    }

    /// `GET /xrpc/com.atproto.server.describeServer`
    pub(crate) fn handle_describe_server(&self) -> CoreResponse {
        CoreResponse::ok_json(&serde_json::json!({
            "did": self.knot_id.as_str(),
            "availableUserDomains": [],
        }))
    }

    /// `GET /xrpc/com.atproto.identity.resolveHandle?handle=<h>`
    pub(crate) fn handle_resolve_handle(&self, req: &CoreRequest) -> CoreResponse {
        let Some(handle) = req.query_param("handle") else {
            return CoreResponse::wire_error(&WireError::invalid_request(
                "missing handle parameter",
            ));
        };
        if handle.eq_ignore_ascii_case(&self.config.hostname) {
            CoreResponse::ok_json(&serde_json::json!({
                "did": self.knot_id.as_str(),
            }))
        } else {
            CoreResponse::wire_error(&WireError::named(
                StatusCode::BAD_REQUEST,
                "HandleNotFound",
                format!("handle {handle} is not hosted on this knot"),
            ))
        }
    }
}
