//! All 13 Tangled 1.0 `org.tangled.git.*` read XRPC endpoints wired to
//! `prusik-reads`.

use std::time::{Duration, UNIX_EPOCH};

use http::{StatusCode, header};
use prusik_lfs::{RangeError, if_range_allows, parse_single_byte_range};
use prusik_ports::{
    Clock, Entropy, FirehoseHub, HostedRepo, HttpClient, ObjectStore, RegistryStore, RepoMetaStore,
    Signer,
};
use prusik_reads::{
    ArchiveFormat, GetArchiveParams, GetBlameParams, GetBlobParams, GetBranchParams, GetDiffParams,
    GetEntryParams, GetTagParams, ListBranchesParams, ListCommitsParams, ListLanguagesParams,
    ListRefsParams, ListTagsParams, TreeParams, etag_matches,
};
use prusik_types::{Visibility, WireError};

use crate::KnotService;
use crate::governance::VerifiedLink;
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult};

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
    async fn resolve_readable_git_repo(
        &self,
        req: &CoreRequest,
        nsid: &str,
    ) -> CoreResult<(HostedRepo, Option<VerifiedLink>)> {
        let raw_repo = req
            .query_param("repo")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing repo parameter")))?;
        let hosted = self.lookup_repo_xrpc(&raw_repo, false).await?;
        let (actor, verified_link) = self
            .authenticate_reader_for_repo(req, &hosted.did, nsid)
            .await?;
        self.require_xrpc_read_for_method(&hosted, actor.as_ref(), Some(nsid), false)
            .await?;
        Ok((hosted, verified_link))
    }

    pub(crate) async fn handle_git_read_xrpc(&self, req: &CoreRequest, nsid: &str) -> CoreResponse {
        match self.dispatch_git_read(req, nsid).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn dispatch_git_read(&self, req: &CoreRequest, nsid: &str) -> CoreResult<CoreResponse> {
        let (repo, verified_link) = self.resolve_readable_git_repo(req, nsid).await?;
        let resp = self.dispatch_git_read_for_repo(req, nsid, &repo).await?;
        Ok(match verified_link {
            Some(link) => Self::apply_link_headers(resp, &link),
            None => resp,
        })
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
                let matched = req
                    .headers
                    .get_all(header::IF_NONE_MATCH)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .any(|v| etag_matches(v, &blob.etag));
                if matched {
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
            "org.tangled.git.getArchive" => {
                let format_raw = req.query_param("format").unwrap_or_default();
                let format = ArchiveFormat::parse_xrpc(&format_raw).map_err(WireError::from)?;
                let archive = engine
                    .get_archive(GetArchiveParams {
                        refspec: req.query_param("ref").unwrap_or_default(),
                        prefix: req.query_param("prefix").unwrap_or_default(),
                        format,
                        max_archive_bytes: None,
                    })
                    .await
                    .map_err(WireError::from)?;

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
                let link = format!(
                    "<{base}/xrpc/org.tangled.git.getArchive?{link_query}>; rel=\"immutable\""
                );

                let matched = req
                    .headers
                    .get_all(header::IF_NONE_MATCH)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .any(|v| etag_matches(v, &archive.etag));
                if matched {
                    return Ok(CoreResponse::empty(StatusCode::NOT_MODIFIED)
                        .with_header(header::ETAG, &archive.etag)
                        .with_header(header::LINK, &link)
                        .with_static_header(header::CACHE_CONTROL, cache));
                }

                let last_mod_sys =
                    UNIX_EPOCH + Duration::from_secs(archive.modified_secs.max(0) as u64);
                let last_modified = httpdate::fmt_http_date(last_mod_sys);
                let total_len = archive.bytes.len() as u64;

                if let Some(range_val) = req.header_str(&header::RANGE)
                    && if_range_allows(&req.headers, &archive.etag, Some(archive.modified_secs))
                {
                    match parse_single_byte_range(range_val, total_len) {
                        Ok(Some(range)) => {
                            let content_range =
                                format!("bytes {}-{}/{}", range.start, range.end - 1, total_len);
                            let slice = archive
                                .bytes
                                .slice(range.start as usize..range.end as usize);
                            return Ok(CoreResponse::bytes(
                                StatusCode::PARTIAL_CONTENT,
                                archive.content_type,
                                slice,
                            )
                            .with_header(header::CONTENT_RANGE, &content_range)
                            .with_static_header(header::ACCEPT_RANGES, "bytes")
                            .with_header(header::CONTENT_DISPOSITION, &archive.content_disposition)
                            .with_header(header::LINK, &link)
                            .with_header(header::ETAG, &archive.etag)
                            .with_header(header::LAST_MODIFIED, &last_modified)
                            .with_static_header(header::CACHE_CONTROL, cache));
                        }
                        Ok(None) => {}
                        Err(RangeError::Unsatisfiable { total_size }) => {
                            return Ok(CoreResponse::empty(StatusCode::RANGE_NOT_SATISFIABLE)
                                .with_header(
                                    header::CONTENT_RANGE,
                                    &format!("bytes */{total_size}"),
                                )
                                .with_static_header(header::ACCEPT_RANGES, "bytes")
                                .with_header(header::ETAG, &archive.etag)
                                .with_static_header(header::CACHE_CONTROL, cache));
                        }
                    }
                }

                Ok(
                    CoreResponse::bytes(StatusCode::OK, archive.content_type, archive.bytes)
                        .with_static_header(header::ACCEPT_RANGES, "bytes")
                        .with_header(header::CONTENT_DISPOSITION, &archive.content_disposition)
                        .with_header(header::LINK, &link)
                        .with_header(header::ETAG, &archive.etag)
                        .with_header(header::LAST_MODIFIED, &last_modified)
                        .with_static_header(header::CACHE_CONTROL, cache),
                )
            }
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
}
