//! `org.tangled.git.*` read-only XRPC HTTP handlers (13 GET endpoints) and
//! conditional/range XRPC archive response formatting.

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use prusik_ports::{ArchiveWireMode, HostedRepo};
use prusik_protocol::xrpc::{
    EndpointSpec, GitGetArchive, GitGetBlame, GitGetBlob, GitGetBranch, GitGetDiff, GitGetEntry,
    GitGetTag, GitGetTree, GitListBranches, GitListCommits, GitListLanguages, GitListRefs,
    GitListTags, XrpcEndpoint, XrpcQuery,
};
use prusik_reads::{
    ArchiveData, ArchiveFormat, GetArchiveParams, GitReadEngine, ListCommitsParams, PageParams,
};
use prusik_types::{ObjectFormat, Oid, RepoDid, Visibility, WireError, lowercase_hex};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{git_read_cache_control, json_read_cache_control, unknown_xrpc_method};
use crate::KnotService;
use crate::access::jwt;
use crate::access::links::VerifiedLink;
use crate::domain::compute;
use crate::http_types::{
    ConditionalRangeSpec, CoreBody, CoreRequest, CoreResponse, CoreResult,
    check_etag_preconditions, conditional_range_response,
};

const RAW_BLOB_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

fn parse_archive_format(raw: Option<&str>) -> CoreResult<ArchiveFormat> {
    ArchiveFormat::parse_xrpc(raw.unwrap_or_default()).map_err(WireError::from)
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitPageQuery {
    #[query(opt_limit)]
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitRefPathQuery {
    #[query(rename = "ref")]
    refspec: Option<String>,
    #[query(default)]
    path: String,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitListCommitsQuery {
    #[query(rename = "ref", default)]
    refspec: String,
    path: Option<String>,
    #[query(opt_limit)]
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetDiffQuery {
    #[query(default)]
    base: String,
    #[query(default)]
    head: String,
    #[query(csv)]
    paths: Vec<String>,
}

#[derive(XrpcQuery)]
#[query(decode_only)]
struct GitGetArchiveQuery {
    #[query(parse = "parse_archive_format")]
    format: ArchiveFormat,
    #[query(rename = "ref", default)]
    refspec: String,
    #[query(default)]
    prefix: String,
}

fn is_exact_commit_oid(refspec: Option<&str>, format: ObjectFormat) -> bool {
    refspec.is_some_and(|raw| {
        Oid::from_hex(raw)
            .ok()
            .is_some_and(|oid| oid.format() == format)
    })
}

fn is_immutable_commit_ref(refspec: &str, format: ObjectFormat) -> bool {
    let base = match refspec.split_once('~') {
        Some((prefix, suffix))
            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) =>
        {
            prefix
        }
        _ => refspec,
    };

    is_exact_commit_oid(Some(base), format)
}

fn git_json_read_response<T: Serialize>(
    req: &CoreRequest,
    visibility: Visibility,
    immutable_ref: bool,
    value: &T,
) -> CoreResult<CoreResponse> {
    let bytes = serde_json::to_vec(value)
        .map_err(|err| WireError::internal(format!("failed to serialize response JSON: {err}")))?;
    let etag = format!("\"{}\"", lowercase_hex(&Sha256::digest(&bytes)));
    let cache = json_read_cache_control(visibility, immutable_ref);

    if let Some(resp) = check_etag_preconditions(&req.headers, &etag, cache, None) {
        return Ok(resp);
    }

    let content_len = bytes.len();
    let mut resp = CoreResponse::bytes(StatusCode::OK, "application/json", bytes)
        .with_header(header::ETAG, &etag)
        .with_static_header(header::CACHE_CONTROL, cache);
    resp.headers
        .insert(header::CONTENT_LENGTH, HeaderValue::from(content_len));

    Ok(resp)
}

fn combined_header_values(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let mut iter = headers.get_all(name).iter().peekable();
    iter.peek()?;
    let parts: Vec<&str> = iter.filter_map(|v| v.to_str().ok()).collect();

    Some(parts.join(", "))
}

/// Formats an already-built repository archive into a conditional/range-aware
/// HTTP [`CoreResponse`] for `org.tangled.git.getArchive`.
pub fn format_xrpc_archive_response(
    method: &Method,
    headers: &HeaderMap,
    repo_did: &RepoDid,
    visibility: Visibility,
    service_url: &str,
    archive: ArchiveData,
) -> CoreResponse {
    let cache = git_read_cache_control(visibility);
    let link_query = {
        let mut link_q = url::form_urlencoded::Serializer::new(String::new());
        link_q.append_pair("format", archive.format.as_str());
        link_q.append_pair("prefix", archive.prefix.as_str());
        link_q.append_pair("ref", &archive.commit.to_hex());
        link_q.append_pair("repo", repo_did.as_str());

        link_q.finish()
    };
    let base = service_url.trim_end_matches('/');
    let link = format!(
        "<{base}/xrpc/{}?{link_query}>; rel=\"immutable\"",
        GitGetArchive::NSID
    );

    let total_size = archive.bytes.len() as u64;
    let bytes = archive.bytes;

    conditional_range_response(
        method,
        headers,
        ConditionalRangeSpec {
            content_type: archive.content_type,
            etag: &archive.etag,
            cache_control: cache,
            total_size,
            last_modified_secs: Some(archive.modified_secs),
            emit_last_modified: true,
            content_disposition: Some(&archive.content_disposition),
            link: Some(&link),
        },
        |range| match range {
            Some(r) => CoreBody::Bytes(bytes.slice(r.start as usize..r.end as usize)),
            None => CoreBody::Bytes(bytes),
        },
    )
}

async fn handle_git_get_archive(
    svc: &KnotService,
    req: &CoreRequest,
    repo: &HostedRepo,
    engine: &GitReadEngine,
) -> CoreResult<CoreResponse> {
    let q: GitGetArchiveQuery = req.parse_query()?;
    let wire = ArchiveWireMode::Xrpc {
        visibility: repo.visibility,
        service_url: svc.config.service_url.as_str().to_owned(),
        if_match: combined_header_values(&req.headers, &header::IF_MATCH),
        if_none_match: combined_header_values(&req.headers, &header::IF_NONE_MATCH),
        if_range: req.header_str(&header::IF_RANGE).map(str::to_owned),
        range: req.header_str(&header::RANGE).map(str::to_owned),
    };

    if let Some(spec) =
        compute::maybe_offload_archive(svc, repo, &q.refspec, &q.prefix, q.format, wire).await?
    {
        return Ok(CoreResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: CoreBody::compute_stream(spec),
        });
    }

    let archive = engine
        .get_archive(GetArchiveParams {
            refspec: q.refspec,
            prefix: q.prefix,
            format: q.format,
            max_archive_bytes: None,
        })
        .await?;

    Ok(format_xrpc_archive_response(
        &req.method,
        &req.headers,
        &repo.did,
        repo.visibility,
        svc.config.service_url.as_str(),
        archive,
    ))
}

pub async fn dispatch(
    svc: &KnotService,
    req: &CoreRequest,
    spec: &EndpointSpec,
    verified_link: &mut Option<VerifiedLink>,
) -> CoreResult<CoreResponse> {
    let (repo, _, link) = jwt::resolve_readable_xrpc_repo(svc, req, spec).await?;
    *verified_link = link;
    let engine = svc.read_engine(&repo);

    macro_rules! git_json {
        ($immutable:expr, $out:expr) => {
            git_json_read_response(req, repo.visibility, $immutable, &$out)
        };
    }

    match spec.nsid {
        GitGetTree::NSID => {
            let refspec = req.query_param("ref");
            let path = req.query_param("path");
            let immutable = is_exact_commit_oid(refspec.as_deref(), repo.object_format);

            git_json!(
                immutable,
                engine.get_tree(refspec.as_deref(), path.as_deref()).await?
            )
        }
        GitListCommits::NSID => {
            let q: GitListCommitsQuery = req.parse_query()?;
            let immutable = is_exact_commit_oid(Some(&q.refspec), repo.object_format);
            let out = engine
                .list_commits(ListCommitsParams {
                    refspec: q.refspec,
                    path: q.path,
                    limit: q.limit,
                    cursor: q.cursor,
                })
                .await?;

            git_json!(immutable, out)
        }
        GitListBranches::NSID => {
            let q: GitPageQuery = req.parse_query()?;
            git_json!(
                false,
                engine
                    .list_branches(PageParams {
                        limit: q.limit,
                        cursor: q.cursor
                    })
                    .await?
            )
        }
        GitGetBranch::NSID => {
            let name = req.query_param("name").unwrap_or_default();
            git_json!(false, engine.get_branch(&name).await?)
        }
        GitListTags::NSID => {
            let q: GitPageQuery = req.parse_query()?;
            git_json!(
                false,
                engine
                    .list_tags(PageParams {
                        limit: q.limit,
                        cursor: q.cursor
                    })
                    .await?
            )
        }
        GitGetTag::NSID => {
            let tag = req.query_param("tag").unwrap_or_default();
            git_json!(false, engine.get_tag(&tag).await?)
        }
        GitGetBlob::NSID => {
            let q: GitRefPathQuery = req.parse_query()?;
            let blob = engine.get_blob(q.refspec.as_deref(), &q.path).await?;
            let cache = git_read_cache_control(repo.visibility);
            if let Some(resp) = check_etag_preconditions(&req.headers, &blob.etag, cache, None) {
                return Ok(resp);
            }

            let content_len = blob.bytes.len();
            let mut resp =
                CoreResponse::bytes(StatusCode::OK, "application/octet-stream", blob.bytes)
                    .with_header(header::ETAG, &blob.etag)
                    .with_static_header(header::CACHE_CONTROL, cache)
                    .with_static_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .with_static_header(header::CONTENT_SECURITY_POLICY, RAW_BLOB_CSP);
            resp.headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(content_len));

            Ok(resp)
        }
        GitGetEntry::NSID => {
            let q: GitRefPathQuery = req.parse_query()?;
            let immutable = is_exact_commit_oid(q.refspec.as_deref(), repo.object_format);
            git_json!(
                immutable,
                engine.get_entry(q.refspec.as_deref(), &q.path).await?
            )
        }
        GitGetBlame::NSID => {
            let q: GitRefPathQuery = req.parse_query()?;
            let refspec = q.refspec.as_deref().unwrap_or("");
            let immutable = is_exact_commit_oid(Some(refspec), repo.object_format);

            git_json!(immutable, engine.get_blame(refspec, &q.path).await?)
        }
        GitGetDiff::NSID => {
            let q: GitGetDiffQuery = req.parse_query()?;
            let immutable = (q.base.is_empty()
                || is_immutable_commit_ref(&q.base, repo.object_format))
                && is_exact_commit_oid(Some(&q.head), repo.object_format);
            git_json!(
                immutable,
                engine.get_diff(&q.base, &q.head, &q.paths).await?
            )
        }
        GitGetArchive::NSID => handle_git_get_archive(svc, req, &repo, &engine).await,
        GitListLanguages::NSID => {
            let refspec = req.query_param("ref");
            let immutable = is_exact_commit_oid(refspec.as_deref(), repo.object_format);
            git_json!(immutable, engine.list_languages(refspec.as_deref()).await?)
        }
        GitListRefs::NSID => {
            let q: GitPageQuery = req.parse_query()?;
            git_json!(
                false,
                engine
                    .list_refs(PageParams {
                        limit: q.limit,
                        cursor: q.cursor
                    })
                    .await?
            )
        }
        other => Err(unknown_xrpc_method(req, other)),
    }
}
