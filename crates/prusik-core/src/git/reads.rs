//! All 13 Tangled 1.0 `org.tangled.git.*` read XRPC endpoints wired to
//! `prusik-reads`.

use http::{StatusCode, header};
use prusik_ports::HostedRepo;
use prusik_ports::http_preconditions::etag_matches;
use prusik_reads::{
    ArchiveFormat, GetArchiveParams, GetBlameParams, GetBlobParams, GetBranchParams, GetDiffParams,
    GetEntryParams, GetTagParams, GitReadEngine, ListBranchesParams, ListCommitsParams,
    ListLanguagesParams, ListRefsParams, ListTagsParams, TreeParams,
};
use prusik_types::{Visibility, WireError};

use crate::KnotService;
use crate::http_types::{
    ConditionalRangeSpec, CoreBody, CoreError, CoreRequest, CoreResponse, CoreResult,
    conditional_range_response,
};

pub const RAW_BLOB_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

fn parse_optional_usize(raw: Option<&str>, name: &str) -> CoreResult<Option<usize>> {
    match raw {
        None | Some("") => Ok(None),
        Some(s) => s.parse::<usize>().map(Some).map_err(|_| {
            CoreError::new(WireError::invalid_request(format!(
                "{name} must be an integer"
            )))
        }),
    }
}

fn cache_control_for(visibility: Visibility) -> &'static str {
    match visibility {
        Visibility::Public => "no-cache",
        Visibility::Private => "no-store",
    }
}

impl KnotService {
    pub(crate) async fn dispatch_git_read(
        &self,
        req: &CoreRequest,
        nsid: &str,
    ) -> CoreResult<CoreResponse> {
        let (repo, _, verified_link) = self
            .resolve_readable_xrpc_repo(req, "repo", nsid, false)
            .await?;
        let resp = self.dispatch_git_read_for_repo(req, nsid, &repo).await?;
        Ok(resp.with_verified_link(verified_link.as_ref()))
    }

    async fn dispatch_git_read_for_repo(
        &self,
        req: &CoreRequest,
        nsid: &str,
        repo: &HostedRepo,
    ) -> CoreResult<CoreResponse> {
        let engine = self.read_engine(repo);

        match nsid {
            "org.tangled.git.getTree" => {
                let out = engine
                    .get_tree(TreeParams {
                        refspec: req.query_param("ref"),
                        path: req.query_param("path"),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.listCommits" => {
                let out = engine
                    .list_commits(ListCommitsParams {
                        refspec: req.query_param("ref").unwrap_or_default(),
                        path: req.query_param("path"),
                        limit: parse_optional_usize(req.query_param("limit").as_deref(), "limit")?,
                        cursor: req.query_param("cursor"),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.listBranches" => {
                let out = engine
                    .list_branches(ListBranchesParams {
                        limit: parse_optional_usize(req.query_param("limit").as_deref(), "limit")?,
                        cursor: req.query_param("cursor"),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.getBranch" => {
                let out = engine
                    .get_branch(GetBranchParams {
                        name: req.query_param("name").unwrap_or_default(),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.listTags" => {
                let out = engine
                    .list_tags(ListTagsParams {
                        limit: parse_optional_usize(req.query_param("limit").as_deref(), "limit")?,
                        cursor: req.query_param("cursor"),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.getTag" => {
                let out = engine
                    .get_tag(GetTagParams {
                        tag: req.query_param("tag").unwrap_or_default(),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.getBlob" => {
                let blob = engine
                    .get_blob(GetBlobParams {
                        refspec: req.query_param("ref"),
                        path: req.query_param("path").unwrap_or_default(),
                    })
                    .await
                    .map_err(WireError::from)?;
                let cache = cache_control_for(repo.visibility);
                if etag_matches(&req.headers, &blob.etag) {
                    return Ok(CoreResponse::empty(StatusCode::NOT_MODIFIED)
                        .with_header(header::ETAG, &blob.etag)
                        .with_static_header(header::CACHE_CONTROL, cache));
                }
                let resp =
                    CoreResponse::bytes(StatusCode::OK, "application/octet-stream", blob.bytes)
                        .with_header(header::ETAG, &blob.etag)
                        .with_static_header(header::CACHE_CONTROL, cache)
                        .with_static_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                        .with_static_header(header::CONTENT_SECURITY_POLICY, RAW_BLOB_CSP);
                Ok(resp)
            }
            "org.tangled.git.getEntry" => {
                let out = engine
                    .get_entry(GetEntryParams {
                        refspec: req.query_param("ref"),
                        path: req.query_param("path").unwrap_or_default(),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.getBlame" => {
                let out = engine
                    .get_blame(GetBlameParams {
                        refspec: req.query_param("ref").unwrap_or_default(),
                        path: req.query_param("path").unwrap_or_default(),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.getDiff" => {
                let mut paths = Vec::new();
                for raw in req.query_params("paths") {
                    for part in raw.split(',') {
                        let trimmed = part.trim();
                        if !trimmed.is_empty() {
                            paths.push(trimmed.to_owned());
                        }
                    }
                }
                let out = engine
                    .get_diff(GetDiffParams {
                        base: req.query_param("base").unwrap_or_default(),
                        head: req.query_param("head").unwrap_or_default(),
                        paths,
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.getArchive" => self.handle_get_archive(req, repo, &engine).await,
            "org.tangled.git.listLanguages" => {
                let out = engine
                    .list_languages(ListLanguagesParams {
                        refspec: req.query_param("ref"),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            "org.tangled.git.listRefs" => {
                let out = engine
                    .list_refs(ListRefsParams {
                        limit: parse_optional_usize(req.query_param("limit").as_deref(), "limit")?,
                        cursor: req.query_param("cursor"),
                    })
                    .await
                    .map_err(WireError::from)?;
                Ok(CoreResponse::ok_json(&out))
            }
            _ => Err(CoreError::new(WireError::not_found(
                "unknown git read XRPC method",
            ))),
        }
    }

    async fn handle_get_archive(
        &self,
        req: &CoreRequest,
        repo: &HostedRepo,
        engine: &GitReadEngine,
    ) -> CoreResult<CoreResponse> {
        let format_raw = req.query_param("format").unwrap_or_default();
        let format = ArchiveFormat::parse_xrpc(&format_raw)?;
        let archive = engine
            .get_archive(GetArchiveParams {
                refspec: req.query_param("ref").unwrap_or_default(),
                prefix: req.query_param("prefix").unwrap_or_default(),
                format,
                max_archive_bytes: None,
            })
            .await?;

        let cache = cache_control_for(repo.visibility);
        let link_query = {
            let mut link_q = url::form_urlencoded::Serializer::new(String::new());
            link_q.append_pair("format", archive.format.as_str());
            link_q.append_pair("prefix", archive.prefix.as_str());
            link_q.append_pair("ref", &archive.commit.to_hex());
            link_q.append_pair("repo", repo.did.as_str());
            link_q.finish()
        };
        let base = self.config.service_url.as_str().trim_end_matches('/');
        let link =
            format!("<{base}/xrpc/org.tangled.git.getArchive?{link_query}>; rel=\"immutable\"");

        let total_size = archive.bytes.len() as u64;
        let bytes = archive.bytes;
        Ok(conditional_range_response(
            req,
            ConditionalRangeSpec {
                content_type: archive.content_type,
                etag: &archive.etag,
                cache_control: cache,
                total_size,
                last_modified_secs: Some(archive.modified_secs),
                emit_last_modified: true,
                content_disposition: Some(&archive.content_disposition),
                link: Some(&link),
                is_head: false,
            },
            |range| match range {
                Some(r) => CoreBody::Bytes(bytes.slice(r.start as usize..r.end as usize)),
                None => CoreBody::Bytes(bytes),
            },
        ))
    }
}
