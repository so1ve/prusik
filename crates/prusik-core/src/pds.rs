//! ATProto PDS Sync (`com.atproto.sync.*`), Repo (`com.atproto.repo.*`), and
//! Tangled `org.tangled.review.submitPatch` endpoints.

use std::collections::BTreeMap;

use bytes::Bytes;
use cid::Cid;
use http::{HeaderValue, StatusCode, header};
use prusik_atproto::{did_document, extract_auth_jwt, knot_did_document, parse_service_jwt};
use prusik_atrepo::{
    build as build_mst, car, decode as decode_cbor, export_repo_car, ipld_to_json,
};
use prusik_ports::{
    Clock, Entropy, FirehoseHub, HostedRepo, HttpClient, ListRecordsQuery, ObjectStore, PortError,
    PushCommitTx, PutOptions, RecordCommitTx, RefUpdate, RegistryStore, RepoMetaStore, RepoPatch,
    Signer, SocialStanding, StoredBlobMeta,
};
use prusik_social::{
    COLLABORATOR_COLLECTION, CREATE_RECORD_NSID, DELETE_RECORD_NSID, PUT_RECORD_NSID,
    PreparedRecordWrite, SUBMIT_PATCH_NSID, SubmitPatchInput, UPLOAD_BLOB_NSID, WriteRecordInput,
    blob_object_key, plan_create_record, plan_delete_record, plan_put_record, plan_submit_patch,
    validate_upload_blob,
};
use prusik_types::{
    AccountDid, BlobCid, ContributionPolicy, RecordCid, RecordCollection, RecordRkey,
    RefTransition, RepoDid, RepoRole, Tid, Visibility, WireError,
};
use serde_json::json;

use crate::KnotService;
use crate::auth::{AudienceScope, AuthScheme, ReplayMode};
use crate::governance::VerifiedLink;
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult, parse_json_body};

const SYNC_LIST_DEFAULT: u32 = 500;
const SYNC_LIST_MAX: u32 = 1000;
const REPO_LIST_DEFAULT: u32 = 50;
const REPO_LIST_MAX: u32 = 100;
const MAX_GET_BLOCKS_CIDS: usize = 1000;

fn parse_u32_clamped(raw: Option<&str>, default: u32, max: u32) -> CoreResult<u32> {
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

fn atproto_repo_not_found() -> CoreError {
    CoreError::new(WireError::named(
        StatusCode::BAD_REQUEST,
        "RepoNotFound",
        "repository not found on this knot",
    ))
}

fn atproto_record_not_found() -> CoreError {
    CoreError::new(WireError::named(
        StatusCode::BAD_REQUEST,
        "RecordNotFound",
        "record not found",
    ))
}

fn atproto_blob_not_found() -> CoreError {
    CoreError::new(WireError::named(
        StatusCode::NOT_FOUND,
        "BlobNotFound",
        "blob not found",
    ))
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
    fn is_knot_subject(&self, raw: &str) -> bool {
        raw == self.knot_id.as_str() || raw.eq_ignore_ascii_case(&self.config.hostname)
    }

    /// Resolves effective repository social standing by elevating configured
    /// knot administrators and blending knot-wide member/blocklist state from
    /// [`RegistryStore`].
    async fn resolve_social_standing(
        &self,
        repo: &RepoDid,
        actor: &AccountDid,
    ) -> CoreResult<SocialStanding> {
        let mut standing = self.meta.social_standing(repo, actor).await?;
        if self.is_admin(actor) {
            standing.blocked = false;
            if matches!(standing.role, RepoRole::Stranger | RepoRole::Member) {
                standing.role = RepoRole::KnotAdmin { is_member: true };
            }
        } else {
            if let Ok(true) = self.registry.is_blocked(actor).await {
                standing.blocked = true;
            }
            if standing.role == RepoRole::Stranger
                && let Ok(true) = self.registry.is_member(actor).await
            {
                standing.role = RepoRole::Member;
            }
        }
        Ok(standing)
    }

    async fn resolve_readable_pds_repo(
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
        )
        .map_err(|err| CoreError::new(WireError::internal(format!("CAR export: {err}"))))?;
        Ok(Bytes::from(bytes))
    }

    /// Validates, stores, and registers an uploaded ATProto blob for `hosted`,
    /// enforcing storage quotas and updating owner byte accounting.
    pub(crate) async fn upload_and_register_blob(
        &self,
        hosted: &HostedRepo,
        req: &CoreRequest,
    ) -> CoreResult<CoreResponse> {
        self.enforce_storage_quota(hosted, req.body.len() as u64)
            .await?;

        let content_type_hint = req.header_str(&header::CONTENT_TYPE);
        let claimed = validate_upload_blob(&req.body, content_type_hint)?;
        let key = blob_object_key(&hosted.did, claimed.cid);

        match self
            .objects
            .put(
                &key,
                req.body.clone(),
                PutOptions {
                    content_type: Some(claimed.mime_type.clone()),
                    cache_control: None,
                    if_not_exists: true,
                },
            )
            .await
        {
            Ok(()) | Err(PortError::AlreadyExists(_)) => {}
            Err(PortError::QuotaExceeded(msg)) => {
                return Err(CoreError::new(WireError::named(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "BlobStoreFull",
                    msg,
                )));
            }
            Err(err) => return Err(CoreError::from(err)),
        }

        let head = self.meta.head(&hosted.did).await?;
        self.meta
            .register_blob(
                &hosted.did,
                StoredBlobMeta {
                    cid: claimed.cid,
                    mime_type: claimed.mime_type.clone(),
                    size: claimed.size,
                    rev: head.map(|h| h.head.rev),
                    created_at_secs: self.clock.now_unix_seconds(),
                },
            )
            .await?;
        self.sync_repo_storage_bytes(&hosted.did).await;

        Ok(CoreResponse::ok_json(&json!({ "blob": claimed })))
    }

    // -----------------------------------------------------------------------
    // com.atproto.sync.*
    // -----------------------------------------------------------------------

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

        let mut selected: Vec<(Cid, Bytes)> = Vec::new();
        for cid in wanted {
            if let Some(bytes) = all_blocks.get(&cid) {
                selected.push((cid, bytes.clone()));
            }
        }
        let root_cid = head.head.cid.cid();
        let bytes =
            car(root_cid, selected.iter().map(|(c, b)| (c, b.as_ref()))).map_err(|err| {
                CoreError::new(WireError::internal(format!("CAR encode failed: {err}")))
            })?;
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
        let bytes = self
            .objects
            .get(&key)
            .await?
            .ok_or_else(atproto_blob_not_found)?;

        let (content_type, nosniff, csp, cache_control) =
            prusik_social::blobs::blob_download_headers(&bytes, repo.visibility);
        let len = bytes.len();
        let mut resp = CoreResponse::bytes(StatusCode::OK, content_type, bytes)
            .with_static_header(header::X_CONTENT_TYPE_OPTIONS, nosniff)
            .with_static_header(header::CONTENT_SECURITY_POLICY, csp)
            .with_static_header(header::CACHE_CONTROL, cache_control);
        resp.headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    // -----------------------------------------------------------------------
    // com.atproto.repo.* (read)
    // -----------------------------------------------------------------------

    /// `GET /xrpc/com.atproto.repo.getRecord?repo=...&collection=...&rkey=...&
    /// cid?`
    pub(crate) async fn repo_get_record(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "repo", "com.atproto.repo.getRecord")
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

        let stored = self
            .meta
            .record(&repo.did, &collection, &rkey)
            .await?
            .ok_or_else(atproto_record_not_found)?;

        if let Some(want_cid_raw) = req.query_param("cid").filter(|s| !s.is_empty()) {
            let want_cid = RecordCid::parse(&want_cid_raw).ok_or_else(|| {
                CoreError::new(WireError::invalid_request("invalid cid parameter"))
            })?;
            if stored.cid != want_cid {
                return Err(atproto_record_not_found());
            }
        }

        let ipld = decode_cbor(&stored.body).map_err(|err| {
            CoreError::new(WireError::internal(format!(
                "stored record CBOR corrupt: {err}"
            )))
        })?;
        let value = ipld_to_json(&ipld);

        let resp = CoreResponse::ok_json(&json!({
            "uri": format!("at://{}/{collection}/{rkey}", repo.did),
            "cid": stored.cid.to_string(),
            "value": value,
        }));
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.repo.listRecords?repo=...&collection=...&limit?&
    /// cursor?&reverse?`
    pub(crate) async fn repo_list_records(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "repo", "com.atproto.repo.listRecords")
            .await?;
        let col_raw = req
            .query_param("collection")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request("missing collection parameter"))
            })?;
        let collection = RecordCollection::new(&col_raw)?;
        let limit = parse_u32_clamped(
            req.query_param("limit").as_deref(),
            REPO_LIST_DEFAULT,
            REPO_LIST_MAX,
        )?;
        let cursor = req.query_param("cursor").filter(|s| !s.is_empty());
        let reverse = req
            .query_param("reverse")
            .is_some_and(|v| v == "true" || v == "1");

        let mut rows = self
            .meta
            .list_records(
                &repo.did,
                ListRecordsQuery {
                    collection: collection.clone(),
                    limit: limit.saturating_add(1),
                    cursor,
                    reverse,
                },
            )
            .await?;

        let has_more = rows.len() > limit as usize;
        rows.truncate(limit as usize);

        let mut records = Vec::with_capacity(rows.len());
        let mut last_rkey: Option<String> = None;
        for row in rows {
            let ipld = decode_cbor(&row.body).map_err(|err| {
                CoreError::new(WireError::internal(format!(
                    "stored record CBOR corrupt: {err}"
                )))
            })?;
            let value = ipld_to_json(&ipld);
            last_rkey = Some(row.rkey.as_str().to_owned());
            records.push(json!({
                "uri": format!("at://{}/{}/{}", repo.did, row.collection, row.rkey),
                "cid": row.cid.to_string(),
                "value": value,
            }));
        }

        let mut out = json!({ "records": records });
        if has_more && let Some(cursor_rkey) = last_rkey {
            out["cursor"] = json!(cursor_rkey);
        }
        let resp = CoreResponse::ok_json(&out);
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.repo.describeRepo?repo=...`
    pub(crate) async fn repo_describe_repo(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let raw = req
            .query_param("repo")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing repo parameter")))?;

        if self.is_knot_subject(&raw) {
            let did_doc = knot_did_document(
                &self.knot_id,
                &self.signer.public_key_compressed(),
                &self.config.service_url,
            );
            return Ok(CoreResponse::ok_json(&json!({
                "did": self.knot_id.as_str(),
                "handle": self.config.hostname,
                "handleIsCorrect": false,
                "collections": [],
                "didDoc": did_doc,
            })));
        }

        let (repo, link) = self
            .resolve_readable_pds_repo(req, "repo", "com.atproto.repo.describeRepo")
            .await?;
        let mut collections = self.meta.collections(&repo.did).await?;
        collections.sort();
        let col_names: Vec<&str> = collections.iter().map(RecordCollection::as_str).collect();
        let did_doc = did_document(
            repo.did.as_str(),
            &self.signer.public_key_compressed(),
            &self.config.service_url,
        );
        let resp = CoreResponse::ok_json(&json!({
            "did": repo.did.as_str(),
            "handle": "handle.invalid",
            "handleIsCorrect": false,
            "collections": col_names,
            "didDoc": did_doc,
        }));
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    // -----------------------------------------------------------------------
    // com.atproto.repo.{createRecord,putRecord,deleteRecord,uploadBlob} +
    // submitPatch
    // -----------------------------------------------------------------------

    pub(crate) async fn social_record_write(
        &self,
        req: &CoreRequest,
        nsid: &str,
    ) -> CoreResult<CoreResponse> {
        let input: WriteRecordInput = parse_json_body(&req.body)?;
        let repo_did = input.repo.clone();
        let collection_str = input.collection.clone();

        // Knot-level governance records (`org.tangled.knot.member`,
        // `org.tangled.knot.block`) target the knot's own DID.
        if repo_did.as_str() == self.knot_id.as_str() {
            return self.handle_knot_governance_record(req, nsid, input).await;
        }

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&repo_did),
                &[nsid],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self
            .registry
            .get_repo(&repo_did)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        // Private repositories must never accept social writes from
        // unauthorized outsiders, leased indexers, or spindles.
        self.require_xrpc_member_read(&hosted, Some(&auth.issuer), true)
            .await?;

        // Refuse adding a blocked account as a repository collaborator.
        if collection_str == COLLABORATOR_COLLECTION && nsid == CREATE_RECORD_NSID {
            let subj_raw = input.rkey.as_deref().filter(|s| !s.is_empty()).or_else(|| {
                input
                    .record
                    .as_ref()
                    .and_then(|v| v.get("subject"))
                    .and_then(serde_json::Value::as_str)
            });
            if let Some(raw) = subj_raw
                && let Ok(subject) = AccountDid::new(raw)
                && self.is_account_blocked(&subject).await?
            {
                return Err(CoreError::new(WireError::blocked(
                    "blocked accounts cannot be added as collaborators",
                )));
            }
        }

        let now = self.now_unix_seconds();
        let standing = self
            .resolve_social_standing(&repo_did, &auth.issuer)
            .await?;
        let prepared_write = match nsid {
            CREATE_RECORD_NSID => {
                plan_create_record(
                    input,
                    &auth.issuer,
                    standing,
                    now,
                    || self.next_tid(),
                    self.meta.as_ref(),
                    self.objects.as_ref(),
                )
                .await?
            }
            PUT_RECORD_NSID => {
                plan_put_record(
                    input,
                    &auth.issuer,
                    standing,
                    now,
                    self.meta.as_ref(),
                    self.objects.as_ref(),
                )
                .await?
            }
            DELETE_RECORD_NSID => {
                plan_delete_record(input, &auth.issuer, standing, self.meta.as_ref()).await?
            }
            _ => {
                return Err(CoreError::new(WireError::not_found(
                    "unknown record write procedure",
                )));
            }
        };

        match prepared_write {
            PreparedRecordWrite::NoOpExisting { address, cid } => {
                Ok(CoreResponse::ok_json(&json!({
                    "uri": address.at_uri(&repo_did).as_str(),
                    "cid": cid.to_string(),
                    "validationStatus": "valid",
                })))
            }
            PreparedRecordWrite::Write(plan) => {
                let publish = plan
                    .manifest_effects
                    .as_ref()
                    .is_some_and(|effects| effects.publish);
                let post_visibility = if publish {
                    Visibility::Public
                } else {
                    hosted.visibility
                };

                let writes = vec![plan.write];
                let prepared_commit = self
                    .prepare_at_commit(&repo_did, post_visibility, &writes)
                    .await?;

                let result = self
                    .meta
                    .commit_records(
                        &repo_did,
                        RecordCommitTx {
                            writes,
                            at_commit: prepared_commit.signed,
                            outbox: prepared_commit.notify.outbox.clone(),
                        },
                    )
                    .await?;

                if let Some(effects) = plan.manifest_effects
                    && (effects.policy.is_some()
                        || effects.publish
                        || effects.description.is_some())
                {
                    let patch = RepoPatch {
                        contribution_policy: effects.policy,
                        visibility: effects.publish.then_some(Visibility::Public),
                        description: effects.description,
                        ..RepoPatch::default()
                    };
                    self.meta.update_repo(&repo_did, patch.clone()).await?;
                    self.registry.update_repo(&repo_did, patch).await?;
                }

                if publish {
                    self.emit_public_repo_onboarding(
                        &repo_did,
                        prepared_commit.notify.rev,
                        prepared_commit.notify.car_bytes,
                        prepared_commit.notify.outbox.as_ref(),
                    )
                    .await;
                } else {
                    self.deliver_commit_notifications(
                        &repo_did,
                        post_visibility,
                        &prepared_commit.notify,
                    )
                    .await;
                }

                if nsid == DELETE_RECORD_NSID {
                    if collection_str == COLLABORATOR_COLLECTION {
                        Ok(CoreResponse::ok_json(&json!({})))
                    } else {
                        Ok(CoreResponse::ok_json(&json!({
                            "commit": {
                                "cid": result.head.cid.to_string(),
                                "rev": result.head.rev.as_str(),
                            }
                        })))
                    }
                } else {
                    let cid = plan.cid.ok_or_else(|| {
                        CoreError::new(WireError::internal("missing cid on put/create write"))
                    })?;
                    Ok(CoreResponse::ok_json(&json!({
                        "uri": plan.address.at_uri(&repo_did).as_str(),
                        "cid": cid.to_string(),
                        "commit": {
                            "cid": result.head.cid.to_string(),
                            "rev": result.head.rev.as_str(),
                        },
                        "validationStatus": "valid",
                    })))
                }
            }
        }
    }

    /// `POST /xrpc/com.atproto.repo.uploadBlob` (`SingleUse` JWT, `aud = repo`,
    /// contributor).
    pub(crate) async fn repo_upload_blob(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let auth_hdr = req.header_str(&header::AUTHORIZATION).ok_or_else(|| {
            CoreError::new(WireError::auth_required("missing Authorization header"))
        })?;
        let token = extract_auth_jwt(auth_hdr, false).ok_or_else(|| {
            CoreError::new(WireError::auth_required("invalid Authorization header"))
        })?;
        let parsed_jwt = parse_service_jwt(&token)
            .map_err(|err| CoreError::new(WireError::auth_required(err.to_string())))?;
        let repo_did = match req.query_param("repo").filter(|s| !s.is_empty()) {
            Some(raw) => RepoDid::new(&raw)?,
            None => parsed_jwt
                .audience_repo()
                .map_err(|err| CoreError::new(WireError::auth_required(err.to_string())))?,
        };

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::RepoOnly(&repo_did),
                &[UPLOAD_BLOB_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self
            .registry
            .get_repo(&repo_did)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        self.require_xrpc_member_read(&hosted, Some(&auth.issuer), true)
            .await?;

        let standing = self
            .resolve_social_standing(&repo_did, &auth.issuer)
            .await?;
        let allowed = !standing.blocked
            && (auth.issuer == hosted.owner
                || self.is_admin(&auth.issuer)
                || standing.role.can_push()
                || (hosted.visibility == Visibility::Public
                    && (standing.contribution_policy == ContributionPolicy::Anyone
                        || standing.contribution_policy.allows(standing.role))));
        if !allowed {
            return Err(CoreError::new(WireError::forbidden(
                "actor is not permitted to upload blobs to this repository",
            )));
        }

        self.upload_and_register_blob(&hosted, req).await
    }

    /// `POST /xrpc/org.tangled.review.submitPatch` (`SingleUse` JWT, `aud =
    /// knot | repo`).
    pub(crate) async fn submit_patch(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: SubmitPatchInput = parse_json_body(&req.body)?;
        let repo_did = input.repo.clone();

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&repo_did),
                &[SUBMIT_PATCH_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self.registry.get_repo(&repo_did).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;
        self.require_xrpc_member_read(&hosted, Some(&auth.issuer), false)
            .await?;

        let now = self.now_unix_seconds();
        let standing = self
            .resolve_social_standing(&repo_did, &auth.issuer)
            .await?;

        // Validate ACL, ticket authority, commit existence, ancestry,
        // sourceBranch, and keep-ref plan first so unauthorized callers never
        // probe Git objects.
        let prepared =
            plan_submit_patch(input, &auth.issuer, standing, now, self.meta.as_ref()).await?;

        match prepared {
            PreparedRecordWrite::NoOpExisting { address, cid } => {
                Ok(CoreResponse::ok_json(&json!({
                    "uri": address.at_uri(&repo_did).as_str(),
                    "cid": cid.to_string(),
                    "validationStatus": "valid",
                })))
            }
            PreparedRecordWrite::Write(plan) => {
                let current_refs = self.meta.list_refs(&repo_did).await?;
                let mut ref_updates: Vec<RefUpdate> = Vec::with_capacity(plan.keep_refs.len());
                for (keep_ref, oid) in plan.keep_refs {
                    match current_refs.refs.get(&keep_ref).copied() {
                        Some(existing) if existing == oid => {}
                        Some(existing) => ref_updates.push(RefUpdate {
                            name: keep_ref,
                            transition: RefTransition::Advance {
                                old: existing,
                                new: oid,
                            },
                        }),
                        None => ref_updates.push(RefUpdate {
                            name: keep_ref,
                            transition: RefTransition::Create { new: oid },
                        }),
                    }
                }

                let writes = vec![plan.write];
                let prepared_commit = self
                    .prepare_at_commit(&repo_did, hosted.visibility, &writes)
                    .await?;

                let result = self
                    .meta
                    .commit_push(
                        &repo_did,
                        PushCommitTx {
                            ref_updates,
                            new_default_branch: None,
                            pack: None,
                            objects: Vec::new(),
                            commits: Vec::new(),
                            record_writes: writes,
                            at_commit: Some(prepared_commit.signed),
                            outbox: prepared_commit.notify.outbox.clone(),
                        },
                    )
                    .await?;

                self.deliver_commit_notifications(
                    &repo_did,
                    hosted.visibility,
                    &prepared_commit.notify,
                )
                .await;

                let cid = plan.cid.ok_or_else(|| {
                    CoreError::new(WireError::internal("missing patch record cid"))
                })?;
                let mut out = json!({
                    "uri": plan.address.at_uri(&repo_did).as_str(),
                    "cid": cid.to_string(),
                    "validationStatus": "valid",
                });
                if let Some(head) = result.commit_head {
                    out["commit"] = json!({
                        "cid": head.cid.to_string(),
                        "rev": head.rev.as_str(),
                    });
                }
                Ok(CoreResponse::ok_json(&out))
            }
        }
    }
}
