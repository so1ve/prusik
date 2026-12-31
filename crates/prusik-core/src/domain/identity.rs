//! Pure domain logic for knot identity, health, discovery, and handle
//! resolution endpoints.

use http::StatusCode;
use prusik_atproto::did_document;
use prusik_protocol::xrpc::types::{DescribeKnotContact, DescribeKnotLinks, DescribeKnotOut};
use prusik_types::{Capability, WireError};
use serde::Serialize;
use serde_json::Value;

use crate::KnotService;
use crate::http_types::CoreResult;

pub const KNOT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Response payload for `GET /xrpc/_health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct HealthOut {
    pub(crate) version: String,
}

/// Response payload for `GET /xrpc/com.atproto.server.describeServer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DescribeServerOut<'a> {
    pub(crate) did: &'a str,
    pub(crate) available_user_domains: &'static [&'static str],
}

/// Response payload for `GET /xrpc/com.atproto.identity.resolveHandle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ResolveHandleOut<'a> {
    pub(crate) did: &'a str,
}

/// Renders the plain-text service banner for `GET /`.
pub(crate) fn homepage_text(svc: &KnotService) -> String {
    format!(
        concat!(
            "     │\n",
            "   ╭─┼─╮   prusik v{}\n",
            "   │═╪═│   Tangled 1.0 Knot\n",
            "   │═╪═│\n",
            "   ╰─┼─╯   {}\n",
            "     │     https://tangled.org/so1ve.dev/prusik\n",
        ),
        KNOT_VERSION, svc.knot_id,
    )
}

/// Builds the Tangled 1.0 Knot W3C DID document for
/// `GET /.well-known/did.json`.
pub(crate) fn did_doc(svc: &KnotService) -> Value {
    did_document(
        svc.knot_id.as_str(),
        &svc.signer.public_key_compressed(),
        &svc.config.service_url,
    )
}

/// Checks liveness and registry storage connectivity for `GET /xrpc/_health`.
pub(crate) async fn health(svc: &KnotService) -> Result<HealthOut, String> {
    if let Err(err) = svc.registry.list_repos(None, 1).await {
        return Err(format!("storage unhealthy: {err}"));
    }
    Ok(HealthOut {
        version: format!("prusik {KNOT_VERSION}"),
    })
}

/// Builds the knot metadata response for
/// `GET /xrpc/org.tangled.knot.describeKnot`.
pub(crate) fn describe_knot(svc: &KnotService) -> DescribeKnotOut {
    let mut capabilities = Capability::knot_defaults();
    if svc
        .config
        .admin_secret
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        capabilities.push(Capability::KnotFoster);
    }
    DescribeKnotOut {
        did: svc.knot_id.clone(),
        version: format!("v{KNOT_VERSION}"),
        capabilities: capabilities
            .into_iter()
            .map(|c| c.token().to_owned())
            .collect(),
        links: DescribeKnotLinks {
            privacy_policy: svc.config.privacy_policy_url.clone(),
            terms_of_service: svc.config.terms_of_service_url.clone(),
        },
        contact: DescribeKnotContact {
            email: svc.config.contact_email.clone().unwrap_or_default(),
        },
    }
}

/// Builds the server description for
/// `GET /xrpc/com.atproto.server.describeServer`.
pub(crate) fn describe_server(svc: &KnotService) -> DescribeServerOut<'_> {
    DescribeServerOut {
        did: svc.knot_id.as_str(),
        available_user_domains: &[],
    }
}

/// Resolves `handle` against this knot's configured hostname for
/// `GET /xrpc/com.atproto.identity.resolveHandle`.
pub(crate) fn resolve_handle<'a>(
    svc: &'a KnotService,
    handle: &str,
) -> CoreResult<ResolveHandleOut<'a>> {
    if handle.is_empty() {
        return Err(WireError::invalid_request("missing handle parameter"));
    }
    if handle.eq_ignore_ascii_case(&svc.config.hostname) {
        Ok(ResolveHandleOut {
            did: svc.knot_id.as_str(),
        })
    } else {
        Err(WireError::named(
            StatusCode::BAD_REQUEST,
            "HandleNotFound",
            format!("handle {handle} is not hosted on this knot"),
        ))
    }
}
