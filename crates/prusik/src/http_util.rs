//! Shared HTTP URL normalization and Axum wire-error response helpers.

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use prusik_core::{CoreResponse, finalize_response};
use prusik_types::WireError;
use url::Url;

/// Validates that `url` uses `http://` or `https://` and contains a host.
pub fn validate_http_base_url(url: &Url, label: &str) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return Err(format!(
            "{label} must use http:// or https:// with a host, got {url}"
        ));
    }
    Ok(())
}

/// Appends a relative path (and optional `?query`) onto `base`, stripping any
/// fragment and normalizing slashes between `base.path()` and `path_and_query`.
pub fn join_url_path_and_query(base: &Url, path_and_query: &str) -> Url {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let mut url = base.clone();
    let base_path = url.path().trim_end_matches('/');
    let rel_path = path.trim_start_matches('/');
    url.set_path(&format!("{base_path}/{rel_path}"));
    url.set_query(query);
    url.set_fragment(None);
    url
}

/// Converts a buffered [`CoreResponse`] into an Axum [`Response`].
pub fn core_bytes_response_to_axum(resp: CoreResponse) -> Response {
    let CoreResponse {
        status,
        headers,
        body,
    } = resp;
    let bytes = body.into_bytes().unwrap_or_default();
    let mut builder = Response::builder().status(status);
    if let Some(resp_headers) = builder.headers_mut() {
        *resp_headers = headers;
    }
    builder
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Serializes a [`WireError`] into an Axum JSON error response without CORS or
/// `Cache-Control` finalization (used by internal compute endpoints).
pub fn wire_error_response(err: &WireError) -> Response {
    core_bytes_response_to_axum(CoreResponse::wire_error(err))
}

/// Serializes a [`WireError`] with global CORS and conditional
/// `Cache-Control: no-store` headers applied via [`finalize_response`].
pub fn finalized_wire_error_response(err: &WireError, had_auth: bool) -> Response {
    core_bytes_response_to_axum(finalize_response(CoreResponse::wire_error(err), had_auth))
}
