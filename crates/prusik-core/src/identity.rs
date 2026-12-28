//! Identity, health, discovery, and homepage endpoints.

use std::fmt::Write;

use http::StatusCode;
use prusik_atproto::knot_did_document;
use prusik_ports::{
    Clock, Entropy, FirehoseHub, HttpClient, ObjectStore, RegistryStore, RepoMetaStore, Signer,
};
use prusik_types::{Capability, Visibility, WireError};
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

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

impl<O, M, R, F, H, C, E, S> KnotService<O, M, R, F, H, C, E, S>
where
    O: ObjectStore,
    M: RepoMetaStore,
    R: RegistryStore,
    F: FirehoseHub,
    H: HttpClient,
    C: Clock,
    E: Entropy,
    S: Signer,
{
    /// `GET /` — minimal HTML homepage listing public hosted repositories and
    /// clone URLs.
    pub(crate) async fn handle_homepage(&self) -> CoreResponse {
        let base = self.config.service_url.as_str().trim_end_matches('/');
        let host = html_escape(&self.config.hostname);
        let did = html_escape(self.knot_id.as_str());

        let repos = match self.registry.list_repos(None, 200).await {
            Ok(page) => page.repos,
            Err(_) => Vec::new(),
        };

        let mut items = String::new();
        for repo in repos
            .into_iter()
            .filter(|r| r.visibility == Visibility::Public)
        {
            let owner = html_escape(repo.owner.as_str());
            let name = html_escape(repo.name.as_str());
            let clone_did = html_escape(&format!("{base}/{}", repo.did));
            let clone_named = html_escape(&format!("{base}/{}/{}", repo.owner, repo.name));
            let desc = repo
                .description
                .as_deref()
                .map(|d| format!(" &mdash; {}", html_escape(d)))
                .unwrap_or_default();
            let _ = writeln!(
                items,
                "<li><strong>{owner}/{name}</strong>{desc}<br><code>{clone_named}</code> (<code>{clone_did}</code>)</li>"
            );
        }

        let body = format!(
            "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{host}</title></head>\
            <body><h1>{host}</h1><p>Tangled 1.0 Knot (<code>{did}</code>)</p>\
            <h2>Repositories</h2><ul>{items}</ul></body></html>\n"
        );
        CoreResponse::html(StatusCode::OK, body)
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
