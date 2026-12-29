//! ATProto PDS Sync (`com.atproto.sync.*`), Repo (`com.atproto.repo.*`), and
//! Tangled `org.tangled.review.submitPatch` endpoints.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use cid::Cid;
use http::{HeaderValue, StatusCode, header};
use prusik_atproto::{extract_auth_jwt, knot_did_document, parse_service_jwt};
use prusik_atrepo::{
    build as build_mst, car, decode as decode_cbor, ipld_to_json, proof as mst_proof,
};
use prusik_ports::{
    BlobListPage, BoxFuture, Clock, CommitGraphPage, CommitGraphQuery, CommitHead, CommitRow,
    CompactionSwapTx, Entropy, FirehoseHub, HandoverRecord, HostedRepo, HttpClient, ImportState,
    ListRecordsQuery, ObjectStore, OutboxEntry, PackLocation, PackMeta, PortError, PrivateOpsPage,
    PushCommitResult, PushCommitTx, PutOptions, RecordCommitResult, RecordCommitTx, RefSnapshot,
    RefUpdate, RegistryStore, RepoGitSnapshot, RepoMetaStore, RepoPatch, SignedAtCommit, Signer,
    SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredRecord,
};
use prusik_social::{
    COLLABORATOR_COLLECTION, CREATE_RECORD_NSID, DELETE_RECORD_NSID, PUT_RECORD_NSID,
    PreparedRecordWrite, SUBMIT_PATCH_NSID, SubmitPatchInput, UPLOAD_BLOB_NSID, WriteRecordInput,
    blob_object_key, plan_create_record, plan_delete_record, plan_put_record, plan_submit_patch,
    validate_upload_blob,
};
use prusik_types::{
    AccountDid, BlobCid, ContributionPolicy, Oid, RecordCid, RecordCollection, RecordRkey,
    RefTransition, RepoDid, RepoRole, StorageUsage, Tid, UnixSeconds, Visibility, WireError,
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

/// Thin [`RepoMetaStore`] view that elevates configured knot administrators
/// and blends knot-wide member/blocklist state from [`RegistryStore`] into
/// [`RepoMetaStore::social_standing`] for `prusik-social` planning.
struct AdminMetaView<M, R> {
    inner: Arc<M>,
    registry: Arc<R>,
    admins: Vec<AccountDid>,
}

impl<M: RepoMetaStore, R: RegistryStore> RepoMetaStore for AdminMetaView<M, R> {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.create_repo(repo)
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        self.inner.get_repo(repo)
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        self.inner.update_repo(repo, patch)
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.delete_repo(repo)
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        self.inner.commit_push(repo, tx)
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        self.inner.commit_records(repo, tx)
    }

    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        self.inner.list_refs(repo)
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        self.inner.lookup_objects(repo, oids)
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        self.inner.list_packs(repo)
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        self.inner.get_commit(repo, oid)
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        self.inner.query_commits(repo, query)
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        self.inner.record(repo, collection, rkey)
    }

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        self.inner.list_records(repo, query)
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        self.inner.all_records(repo)
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        self.inner.collections(repo)
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        self.inner.head(repo)
    }

    fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
        self.inner.heads()
    }

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        self.inner.export_car(repo, path_filter)
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.register_blob(repo, blob)
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        self.inner.get_blob_meta(repo, cid)
    }

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        self.inner.list_blobs(repo, since, cursor, limit)
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        self.inner.admit_jti(repo, issuer, jti, expires_micros)
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        let is_admin = self.admins.iter().any(|admin| admin == actor);
        let inner = Arc::clone(&self.inner);
        let registry = Arc::clone(&self.registry);
        Box::pin(async move {
            let mut standing = inner.social_standing(repo, actor).await?;
            if is_admin {
                standing.blocked = false;
                if matches!(standing.role, RepoRole::Stranger | RepoRole::Member) {
                    standing.role = RepoRole::KnotAdmin { is_member: true };
                }
            } else {
                if let Ok(true) = registry.is_blocked(actor).await {
                    standing.blocked = true;
                }
                if standing.role == RepoRole::Stranger
                    && let Ok(true) = registry.is_member(actor).await
                {
                    standing.role = RepoRole::Member;
                }
            }
            Ok(standing)
        })
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        self.inner.get_social_entry(repo, collection, rkey)
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        self.inner.list_social_entries(repo, collection)
    }

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        self.inner.list_private_ops(repo, since, limit)
    }

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.schedule_compaction(repo, delay_secs)
    }

    fn outbox_pending<'a>(
        &'a self,
        repo: &'a RepoDid,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        self.inner.outbox_pending(repo, limit)
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.mark_outbox_delivered(repo, rev)
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        self.inner.upsert_lease(repo, lease)
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        self.inner.list_leases(repo)
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        self.inner.revoke_expired_leases(repo, now)
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        self.inner.get_import_state(repo)
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.put_import_state(repo, state)
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        self.inner.get_handover(repo)
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.put_handover(repo, record)
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.apply_compaction(repo, tx)
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        self.inner.storage_usage(repo)
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a str,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.record_lfs_object(repo, oid, size)
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a str,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.inner.delete_lfs_object(repo, oid)
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        self.inner.export_git_snapshot(repo)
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
    fn is_knot_subject(&self, raw: &str) -> bool {
        raw == self.knot_id.as_str() || raw.eq_ignore_ascii_case(&self.config.hostname)
    }

    fn admin_meta_view(&self) -> AdminMetaView<M, R> {
        AdminMetaView {
            inner: Arc::clone(&self.meta),
            registry: Arc::clone(&self.registry),
            admins: self.config.admins.clone(),
        }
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

    async fn export_full_car(&self, repo: &RepoDid) -> CoreResult<Bytes> {
        if let Some(exported) = self.meta.export_car(repo, None).await? {
            return Ok(exported);
        }
        let head = self
            .meta
            .head(repo)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        let records = self.meta.all_records(repo).await?;
        let mut map: BTreeMap<String, Cid> = BTreeMap::new();
        for rec in &records {
            map.insert(
                format!("{}/{}", rec.collection.as_str(), rec.rkey.as_str()),
                rec.cid.cid(),
            );
        }
        let tree = build_mst(&map).map_err(|err| {
            CoreError::new(WireError::internal(format!("MST build failed: {err}")))
        })?;
        let root_cid = head.head.cid.cid();
        let rec_blocks: Vec<(Cid, &[u8])> = records
            .iter()
            .map(|r| (r.cid.cid(), r.body.as_ref()))
            .collect();
        let blocks = std::iter::once((&root_cid, head.commit_bytes.as_ref()))
            .chain(tree.nodes.iter().map(|(c, b)| (c, b.as_slice())))
            .chain(rec_blocks.iter().map(|(c, b)| (c, *b)));
        let bytes = car(root_cid, blocks)
            .map_err(|err| CoreError::new(WireError::internal(format!("CAR export: {err}"))))?;
        Ok(Bytes::from(bytes))
    }

    async fn export_record_proof_car(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> CoreResult<Bytes> {
        let key = format!("{}/{}", collection.as_str(), rkey.as_str());
        if let Some(exported) = self.meta.export_car(repo, Some(&key)).await? {
            return Ok(exported);
        }
        let head = self
            .meta
            .head(repo)
            .await?
            .ok_or_else(atproto_repo_not_found)?;
        let records = self.meta.all_records(repo).await?;
        let mut map: BTreeMap<String, Cid> = BTreeMap::new();
        let mut target_block: Option<(Cid, Bytes)> = None;
        for rec in &records {
            let path = format!("{}/{}", rec.collection.as_str(), rec.rkey.as_str());
            if path == key {
                target_block = Some((rec.cid.cid(), rec.body.clone()));
            }
            map.insert(path, rec.cid.cid());
        }
        let proof_nodes = mst_proof(&map, &key).map_err(|err| {
            CoreError::new(WireError::internal(format!("MST proof failed: {err}")))
        })?;
        let root_cid = head.head.cid.cid();
        let blocks = std::iter::once((&root_cid, head.commit_bytes.as_ref()))
            .chain(proof_nodes.nodes.iter().map(|(c, b)| (c, b.as_slice())))
            .chain(target_block.iter().map(|(c, b)| (c, b.as_ref())));
        let bytes = car(root_cid, blocks)
            .map_err(|err| CoreError::new(WireError::internal(format!("CAR proof: {err}"))))?;
        Ok(Bytes::from(bytes))
    }

    // -----------------------------------------------------------------------
    // com.atproto.sync.*
    // -----------------------------------------------------------------------

    /// `GET /xrpc/com.atproto.sync.listRepos`
    pub(crate) async fn handle_sync_list_repos(&self, req: &CoreRequest) -> CoreResponse {
        match self.sync_list_repos_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn sync_list_repos_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
    pub(crate) async fn handle_sync_get_latest_commit(&self, req: &CoreRequest) -> CoreResponse {
        match self.sync_get_latest_commit_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn sync_get_latest_commit_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
    pub(crate) async fn handle_sync_get_repo_status(&self, req: &CoreRequest) -> CoreResponse {
        match self.sync_get_repo_status_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn sync_get_repo_status_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
    pub(crate) async fn handle_sync_get_repo(&self, req: &CoreRequest) -> CoreResponse {
        match self.sync_get_repo_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn sync_get_repo_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let (repo, link) = self
            .resolve_readable_pds_repo(req, "did", "com.atproto.sync.getRepo")
            .await?;
        if let Some(since_raw) = req.query_param("since").filter(|s| !s.is_empty()) {
            let _ = Tid::new(&since_raw).map_err(|_| {
                CoreError::new(WireError::invalid_request("since must be a valid TID"))
            })?;
        }
        let car_bytes = self.export_full_car(&repo.did).await?;
        let resp = CoreResponse::bytes(StatusCode::OK, "application/vnd.ipld.car", car_bytes);
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.sync.getRecord?did=...&collection=...&rkey=...`
    pub(crate) async fn handle_sync_get_record(&self, req: &CoreRequest) -> CoreResponse {
        match self.sync_get_record_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn sync_get_record_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
        let car_bytes = self
            .export_record_proof_car(&repo.did, &collection, &rkey)
            .await?;
        let resp = CoreResponse::bytes(StatusCode::OK, "application/vnd.ipld.car", car_bytes);
        Ok(match link {
            Some(l) => Self::apply_link_headers(resp, &l),
            None => resp,
        })
    }

    /// `GET /xrpc/com.atproto.sync.getBlocks?did=...&cids=...`
    pub(crate) async fn handle_sync_get_blocks(&self, req: &CoreRequest) -> CoreResponse {
        match self.sync_get_blocks_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn sync_get_blocks_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
    pub(crate) async fn handle_sync_list_blobs(&self, req: &CoreRequest) -> CoreResponse {
        match self.sync_list_blobs_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn sync_list_blobs_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
    pub(crate) async fn handle_sync_get_blob(&self, req: &CoreRequest) -> CoreResponse {
        match self.sync_get_blob_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn sync_get_blob_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
    pub(crate) async fn handle_repo_get_record(&self, req: &CoreRequest) -> CoreResponse {
        match self.repo_get_record_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn repo_get_record_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
    pub(crate) async fn handle_repo_list_records(&self, req: &CoreRequest) -> CoreResponse {
        match self.repo_list_records_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn repo_list_records_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
    pub(crate) async fn handle_repo_describe_repo(&self, req: &CoreRequest) -> CoreResponse {
        match self.repo_describe_repo_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn repo_describe_repo_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
        let base = self.config.service_url.as_str().trim_end_matches('/');
        let multikey = prusik_atproto::multikey_secp256k1(&self.signer.public_key_compressed());
        let did_doc = json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1",
                "https://w3id.org/security/suites/secp256k1-2019/v1"
            ],
            "id": repo.did.as_str(),
            "verificationMethod": [{
                "id": format!("{}#atproto", repo.did),
                "type": "Multikey",
                "controller": repo.did.as_str(),
                "publicKeyMultibase": multikey,
            }],
            "service": [{
                "id": "#tangled_knot",
                "type": "TangledKnot",
                "serviceEndpoint": base,
            }, {
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": base,
            }]
        });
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

    pub(crate) async fn handle_social_record_write(
        &self,
        req: &CoreRequest,
        nsid: &str,
    ) -> CoreResponse {
        match self.social_record_write_inner(req, nsid).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn social_record_write_inner(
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
        let social_meta = self.admin_meta_view();
        let prepared_write = match nsid {
            CREATE_RECORD_NSID => {
                plan_create_record(
                    input,
                    &auth.issuer,
                    now,
                    || self.next_tid(),
                    &social_meta,
                    self.objects.as_ref(),
                )
                .await?
            }
            PUT_RECORD_NSID => {
                plan_put_record(
                    input,
                    &auth.issuer,
                    now,
                    &social_meta,
                    self.objects.as_ref(),
                )
                .await?
            }
            DELETE_RECORD_NSID => plan_delete_record(input, &auth.issuer, &social_meta).await?,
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
                            outbox: prepared_commit.outbox.clone(),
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
                        prepared_commit.rev,
                        prepared_commit.car_bytes,
                        prepared_commit.outbox.as_ref(),
                    )
                    .await;
                } else if post_visibility == Visibility::Public
                    && let Some(outbox) = prepared_commit.outbox.as_ref()
                {
                    self.try_deliver_public_outbox(outbox).await;
                } else if post_visibility == Visibility::Private {
                    self.notify_private_write(
                        &repo_did,
                        prepared_commit.rev,
                        prepared_commit.prev_rev,
                        &prepared_commit.ops,
                        &prepared_commit.car_bytes,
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
    pub(crate) async fn handle_repo_upload_blob(&self, req: &CoreRequest) -> CoreResponse {
        match self.repo_upload_blob_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn repo_upload_blob_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
            .admin_meta_view()
            .social_standing(&repo_did, &auth.issuer)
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

        self.enforce_storage_quota(&hosted, req.body.len() as u64)
            .await?;

        let content_type_hint = req.header_str(&header::CONTENT_TYPE);
        let claimed = validate_upload_blob(&req.body, content_type_hint)?;
        let key = blob_object_key(&repo_did, claimed.cid);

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

        let head = self.meta.head(&repo_did).await?;
        self.meta
            .register_blob(
                &repo_did,
                StoredBlobMeta {
                    cid: claimed.cid,
                    mime_type: claimed.mime_type.clone(),
                    size: claimed.size,
                    rev: head.map(|h| h.head.rev),
                    created_at_secs: self.clock.now_unix_seconds(),
                },
            )
            .await?;
        self.sync_repo_storage_bytes(&repo_did).await;

        Ok(CoreResponse::ok_json(&json!({ "blob": claimed })))
    }

    /// `POST /xrpc/org.tangled.review.submitPatch` (`SingleUse` JWT, `aud =
    /// knot | repo`).
    pub(crate) async fn handle_submit_patch(&self, req: &CoreRequest) -> CoreResponse {
        match self.submit_patch_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn submit_patch_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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
        let base_oid = input.patch.base.oid;
        let head_oid = input.patch.head.oid;

        // Validate ACL, ticket authority, commit existence, sourceBranch, and
        // keep-ref plan first so unauthorized callers never probe Git objects.
        let social_meta = self.admin_meta_view();
        let prepared = plan_submit_patch(input, &auth.issuer, now, &social_meta).await?;

        match prepared {
            PreparedRecordWrite::NoOpExisting { address, cid } => {
                Ok(CoreResponse::ok_json(&json!({
                    "uri": address.at_uri(&repo_did).as_str(),
                    "cid": cid.to_string(),
                    "validationStatus": "valid",
                })))
            }
            PreparedRecordWrite::Write(plan) => {
                // Confirm base -> head ancestry via `prusik-git`'s pack-backed
                // ancestry walker.
                let reader = self.pack_reader(&hosted);
                let reaches =
                    prusik_git::ancestry_reaches_with_reader(&reader, base_oid, head_oid).await?;
                if !reaches {
                    return Err(CoreError::new(WireError::invalid_request(format!(
                        "a patch is the range {base_oid}..{head_oid}, and its base isn't an ancestor of its head"
                    ))));
                }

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
                            outbox: prepared_commit.outbox.clone(),
                        },
                    )
                    .await?;

                if hosted.visibility == Visibility::Public
                    && let Some(outbox) = prepared_commit.outbox.as_ref()
                {
                    self.try_deliver_public_outbox(outbox).await;
                } else if hosted.visibility == Visibility::Private {
                    self.notify_private_write(
                        &repo_did,
                        prepared_commit.rev,
                        prepared_commit.prev_rev,
                        &prepared_commit.ops,
                        &prepared_commit.car_bytes,
                    )
                    .await;
                }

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
