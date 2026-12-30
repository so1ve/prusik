//! ATProto PDS Sync (`com.atproto.sync.*`) query endpoints and shared PDS read
//! helpers.

use std::collections::BTreeMap;

use bytes::Bytes;
use cid::Cid;
use http::{HeaderValue, StatusCode, header};
use prusik_atrepo::{build as build_mst, car, export_repo_car};
use prusik_ports::{HostedRepo, PortError};
use prusik_social::blob_object_key;
use prusik_types::{BlobCid, RecordCollection, RecordRkey, RepoDid, Tid, Visibility, WireError};
use serde_json::json;

use crate::KnotService;
use crate::auth::credentials::VerifiedLink;
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult};

const SYNC_LIST_DEFAULT: u32 = 500;
const SYNC_LIST_MAX: u32 = 1000;
const MAX_GET_BLOCKS_CIDS: usize = 1000;

pub fn parse_u32_clamped(raw: Option<&str>, default: u32, max: u32) -> CoreResult<u32> {
    match raw {
        None | Some("") => Ok(default),
        Some(s) => {
            let n: u32 = s.parse().map_err(|_| {
                CoreError::new(WireError::invalid_request(
                    "limit must be a positive integer",
                ))
            })?;
            Ok(n.clamp(1, max))
        }
    }
}

pub fn atproto_repo_not_found() -> CoreError {
    CoreError::new(WireError::named(
        StatusCode::BAD_REQUEST,
        "RepoNotFound",
        "repository not found on this knot",
    ))
}

fn atproto_blob_not_found() -> CoreError {
    CoreError::new(WireError::named(
        StatusCode::NOT_FOUND,
        "BlobNotFound",
        "blob not found",
    ))
}

impl KnotService {
    pub(crate) fn is_knot_subject(&self, raw: &str) -> bool {
        raw == self.knot_id.as_str() || raw.eq_ignore_ascii_case(&self.config.hostname)
    }

    pub(crate) async fn resolve_readable_pds_repo(
        &self,
        req: &CoreRequest,
        param_name: &str,
        nsid: &str,
    ) -> CoreResult<(HostedRepo, Option<VerifiedLink>)> {
        let raw = req
            .query_param(param_name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request(format!(
                    "missing {param_name} parameter"
                )))
            })?;
        let hosted = self.lookup_repo_xrpc(&raw, true).await?;
        let (actor, verified_link) = self
            .authenticate_reader_for_repo(req, &hosted.did, nsid)
            .await?;
        self.require_xrpc_read_for_method(&hosted, actor.as_ref(), Some(nsid), true)
            .await?;
        Ok((hosted, verified_link))
    }

    async fn export_car(&self, repo: &RepoDid, path_filter: Option<&str>) -> CoreResult<Bytes> {
        if let Some(exported) = self.meta.export_car(repo, path_filter).await? {
            return Ok(exported);
        }
        let head = self
            .meta
            .head(repo)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        let records = self.meta.all_records(repo).await?;
        let bytes = export_repo_car(
            head.head.cid.cid(),
            head.commit_bytes.as_ref(),
            &records,
            path_filter,
        )?;
        Ok(Bytes::from(bytes))
    }

    /// `GET /xrpc/com.atproto.sync.listRepos`
    pub(crate) async fn sync_list_repos(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let limit = parse_u32_clamped(
            req.query_param("limit").as_deref(),
            SYNC_LIST_DEFAULT,
            SYNC_LIST_MAX,
        )?;
        let mut cursor = req.query_param("cursor").filter(|s| !s.is_empty());
        let mut repos = Vec::new();
        let mut next_cursor: Option<String> = None;

        for _ in 0..64 {
            let remaining = (limit as usize).saturating_sub(repos.len());
            if remaining == 0 {
                break;
            }
            let page = self
                .registry
                .list_repos(cursor.as_deref(), remaining as u32)
                .await?;
            let page_empty = page.repos.is_empty();
            for repo in page.repos {
                if repo.visibility != Visibility::Public {
                    continue;
                }
                let Some(head) = self.meta.head(&repo.did).await? else {
                    continue;
                };
                repos.push(json!({
                    "did": repo.did.as_str(),
                    "head": head.head.cid.to_string(),
                    "rev": head.head.rev.as_str(),
                    "active": true,
                }));
            }
            next_cursor = page.next_cursor;
            if next_cursor.is_none() || page_empty || next_cursor == cursor {
                break;
            }
            cursor = next_cursor.clone();
        }

        let mut body = json!({ "repos": repos });
        if let Some(next) = next_cursor {
            body["cursor"] = json!(next);
        }
        Ok(CoreResponse::ok_json(&body))
    }

    /// `GET /xrpc/com.atproto.sync.getLatestCommit?did=...`
    pub(crate) async fn sync_get_latest_commit(
        &self,
        req: &CoreRequest,
    ) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "did", "com.atproto.sync.getLatestCommit")
            .await?;
        let head = self
            .meta
            .head(&repo.did)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        let resp = CoreResponse::ok_json(&json!({
            "cid": head.head.cid.to_string(),
            "rev": head.head.rev.as_str(),
        }));
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.sync.getRepoStatus?did=...`
    pub(crate) async fn sync_get_repo_status(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let raw = req
            .query_param("did")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing did parameter")))?;
        if self.is_knot_subject(&raw) {
            return Ok(CoreResponse::ok_json(&json!({
                "did": self.knot_id.as_str(),
                "active": true,
            })));
        }
        let did = RepoDid::new(&raw)
            .map_err(|_| CoreError::new(WireError::invalid_request("invalid did parameter")))?;

        if let Some(hosted) = self.registry.get_repo(&did).await? {
            let (actor, link) = self
                .authenticate_reader_for_repo(req, &hosted.did, "com.atproto.sync.getRepoStatus")
                .await?;
            self.require_xrpc_read_for_method(
                &hosted,
                actor.as_ref(),
                Some("com.atproto.sync.getRepoStatus"),
                true,
            )
            .await?;
            let head = self.meta.head(&hosted.did).await?;
            let mut out = json!({
                "did": hosted.did.as_str(),
                "active": true,
            });
            if let Some(h) = head {
                out["rev"] = json!(h.head.rev.as_str());
            }
            let resp = CoreResponse::ok_json(&out);
            return Ok(match link {
                Some(l) => Self::apply_link_headers(resp, &l),
                None => resp,
            });
        }

        if self.registry.is_deleted(&did).await? {
            return Ok(CoreResponse::ok_json(&json!({
                "did": did.as_str(),
                "active": false,
                "status": "deleted",
            })));
        }

        Err(atproto_repo_not_found())
    }

    /// `GET /xrpc/com.atproto.sync.getRepo?did=...&since?`
    pub(crate) async fn sync_get_repo(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "did", "com.atproto.sync.getRepo")
            .await?;
        if let Some(since_raw) = req.query_param("since").filter(|s| !s.is_empty()) {
            let _ = Tid::new(&since_raw).map_err(|_| {
                CoreError::new(WireError::invalid_request("since must be a valid TID"))
            })?;
        }
        let car_bytes = self.export_car(&repo.did, None).await?;
        let resp = CoreResponse::bytes(StatusCode::OK, "application/vnd.ipld.car", car_bytes);
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.sync.getRecord?did=...&collection=...&rkey=...`
    pub(crate) async fn sync_get_record(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "did", "com.atproto.sync.getRecord")
            .await?;
        let col_raw = req
            .query_param("collection")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request("missing collection parameter"))
            })?;
        let rkey_raw = req
            .query_param("rkey")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing rkey parameter")))?;
        let collection = RecordCollection::new(&col_raw)?;
        let rkey = RecordRkey::new(&rkey_raw)?;
        let key = format!("{}/{}", collection.as_str(), rkey.as_str());
        let car_bytes = self.export_car(&repo.did, Some(&key)).await?;
        let resp = CoreResponse::bytes(StatusCode::OK, "application/vnd.ipld.car", car_bytes);
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.sync.getBlocks?did=...&cids=...`
    pub(crate) async fn sync_get_blocks(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "did", "com.atproto.sync.getBlocks")
            .await?;
        let mut wanted: Vec<Cid> = Vec::new();
        for raw in req.query_params("cids") {
            for part in raw.split(',') {
                let s = part.trim();
                if s.is_empty() {
                    continue;
                }
                let cid: Cid = s.parse().map_err(|_| {
                    CoreError::new(WireError::invalid_request(format!("invalid cid: {s}")))
                })?;
                wanted.push(cid);
            }
        }
        if wanted.is_empty() {
            return Err(CoreError::new(WireError::invalid_request(
                "missing cids parameter",
            )));
        }
        if wanted.len() > MAX_GET_BLOCKS_CIDS {
            return Err(CoreError::new(WireError::invalid_request(format!(
                "requested {} cids exceeds limit {MAX_GET_BLOCKS_CIDS}",
                wanted.len()
            ))));
        }

        let head = self
            .meta
            .head(&repo.did)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        let records = self.meta.all_records(&repo.did).await?;
        let mut all_blocks: BTreeMap<Cid, Bytes> = BTreeMap::new();
        all_blocks.insert(head.head.cid.cid(), head.commit_bytes);
        let mut mst_map = BTreeMap::new();
        for rec in records {
            mst_map.insert(
                format!("{}/{}", rec.collection.as_str(), rec.rkey.as_str()),
                rec.cid.cid(),
            );
            all_blocks.insert(rec.cid.cid(), rec.body);
        }
        if let Ok(tree) = build_mst(&mst_map) {
            for (c, bytes) in tree.nodes {
                all_blocks.insert(c, Bytes::from(bytes));
            }
        }

        let missing_record_cids: Vec<prusik_types::RecordCid> = wanted
            .iter()
            .filter(|cid| !all_blocks.contains_key(cid))
            .filter_map(|cid| prusik_types::RecordCid::new(*cid))
            .collect();
        if !missing_record_cids.is_empty() {
            let historical = self
                .meta
                .historical_record_blocks(&repo.did, &missing_record_cids)
                .await?;
            for block in historical {
                all_blocks.entry(block.cid.cid()).or_insert(block.body);
            }
        }

        let mut selected: Vec<(Cid, Bytes)> = Vec::new();
        for cid in wanted {
            if let Some(bytes) = all_blocks.get(&cid) {
                selected.push((cid, bytes.clone()));
            }
        }
        let root_cid = head.head.cid.cid();
        let bytes = car(root_cid, selected.iter().map(|(c, b)| (c, b.as_ref())))?;
        let resp = CoreResponse::bytes(StatusCode::OK, "application/vnd.ipld.car", bytes);
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.sync.listBlobs?did=...&since?&limit?&cursor?`
    pub(crate) async fn sync_list_blobs(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "did", "com.atproto.sync.listBlobs")
            .await?;
        let since = req
            .query_param("since")
            .filter(|s| !s.is_empty())
            .map(|s| Tid::new(&s))
            .transpose()?;
        let cursor = req.query_param("cursor").filter(|s| !s.is_empty());
        let limit = parse_u32_clamped(
            req.query_param("limit").as_deref(),
            SYNC_LIST_DEFAULT,
            SYNC_LIST_MAX,
        )?;

        let page = self
            .meta
            .list_blobs(&repo.did, since.as_ref(), cursor.as_deref(), limit)
            .await?;
        let cids: Vec<String> = page.cids.into_iter().map(|c| c.to_string()).collect();
        let mut out = json!({ "cids": cids });
        if let Some(next) = page.next_cursor {
            out["cursor"] = json!(next);
        }
        let resp = CoreResponse::ok_json(&out);
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.sync.getBlob?did=...&cid=...`
    pub(crate) async fn sync_get_blob(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "did", "com.atproto.sync.getBlob")
            .await?;
        let cid_raw = req
            .query_param("cid")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing cid parameter")))?;
        let cid = BlobCid::parse(&cid_raw)
            .ok_or_else(|| CoreError::new(WireError::invalid_request("invalid raw blob cid")))?;
        let key = blob_object_key(&repo.did, cid);
        let obj_meta = self
            .objects
            .head(&key)
            .await?
            .ok_or_else(atproto_blob_not_found)?;

        let stored_mime = self
            .meta
            .get_blob_meta(&repo.did, cid)
            .await?
            .map(|m| m.mime_type)
            .filter(|m| !m.trim().is_empty() && !prusik_social::blobs::is_html_mime(m));

        let content_type = match stored_mime {
            Some(mime) => mime,
            None => {
                let sniff_len = obj_meta.size.min(prusik_social::blobs::SNIFF_BYTES as u64);
                let prefix = if sniff_len > 0 {
                    match self.objects.get_range(&key, 0..sniff_len).await {
                        Ok(bytes) => bytes,
                        Err(PortError::NotFound(_)) => return Err(atproto_blob_not_found()),
                        Err(err) => return Err(CoreError::from(err)),
                    }
                } else {
                    Bytes::new()
                };
                prusik_social::blobs::sniff_mime(&prefix)
                    .unwrap_or(prusik_social::blobs::OCTET_STREAM)
                    .to_owned()
            }
        };

        let cache_control = match repo.visibility {
            Visibility::Public => "public, max-age=31536000, immutable",
            Visibility::Private => "private, no-store",
        };
        let mut resp = CoreResponse::object_range(StatusCode::OK, &content_type, key, None, None)
            .with_static_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .with_static_header(
                header::CONTENT_SECURITY_POLICY,
                prusik_social::blobs::BLOB_CSP,
            )
            .with_static_header(header::CACHE_CONTROL, cache_control);
        resp.headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(obj_meta.size));
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }
}
