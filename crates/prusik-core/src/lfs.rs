//! Git LFS Batch API v1 and direct object GET/PUT route wiring over
//! `prusik-lfs`.

use http::{Method, StatusCode};
use prusik_lfs::{
    BATCH_MEDIA_TYPE, BatchOperation, LfsConfig, get_object, parse_batch_request, plan_batch,
    put_object,
};
use prusik_ports::{
    ByteStream, Clock, Entropy, FirehoseHub, HttpClient, ObjectStore, RegistryStore, RepoMetaStore,
    Signer,
};
use prusik_types::{Visibility, WireError};

use crate::KnotService;
use crate::auth::{AudienceScope, AuthScheme, ReplayMode, ResolvedGitTarget};
use crate::http_types::{CoreRequest, CoreResponse};

const RECEIVE_PACK_NSID: &str = "org.tangled.git.receivePack";
const UPLOAD_PACK_NSID: &str = "org.tangled.git.uploadPack";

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
    fn lfs_audience<'a>(&self, target: &'a ResolvedGitTarget) -> AudienceScope<'a> {
        if target.allow_repo_audience {
            AudienceScope::KnotOrRepo(&target.repo.did)
        } else {
            AudienceScope::KnotOnly
        }
    }

    async fn authorize_lfs_read(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
    ) -> Result<(), CoreResponse> {
        let verified = match self
            .authenticate_optional(
                req,
                AuthScheme::BearerOrBasic,
                self.lfs_audience(target),
                &[UPLOAD_PACK_NSID, RECEIVE_PACK_NSID],
                ReplayMode::ReusableUntilExpiry,
            )
            .await
        {
            Ok(v) => v,
            Err(err) => {
                if err.status == StatusCode::UNAUTHORIZED {
                    return Err(CoreResponse::lfs_unauthorized(&err.message));
                }
                return Err(CoreResponse::core_error(err));
            }
        };
        let actor = verified.map(|v| v.issuer);
        match self
            .can_read_repo_for_method(&target.repo, actor.as_ref(), Some(UPLOAD_PACK_NSID))
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => {
                if actor.is_none() {
                    Err(CoreResponse::lfs_unauthorized(
                        "authentication required for private repository",
                    ))
                } else {
                    Err(CoreResponse::lfs_error(&prusik_lfs::LfsError::NotFound))
                }
            }
            Err(err) => Err(CoreResponse::core_error(err)),
        }
    }

    async fn authorize_lfs_write(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
    ) -> Result<(), CoreResponse> {
        let verified = match self
            .authenticate_required(
                req,
                AuthScheme::BearerOrBasic,
                self.lfs_audience(target),
                &[RECEIVE_PACK_NSID],
                ReplayMode::ReusableUntilExpiry,
            )
            .await
        {
            Ok(v) => v,
            Err(err) => {
                if err.status == StatusCode::UNAUTHORIZED {
                    return Err(CoreResponse::lfs_unauthorized(&err.message));
                }
                return Err(CoreResponse::core_error(err));
            }
        };
        match self.can_push_repo(&target.repo, &verified.issuer).await {
            Ok(true) => Ok(()),
            Ok(false) => {
                if target.repo.visibility == Visibility::Private
                    && !matches!(
                        self.can_read_repo_as_member(&target.repo, Some(&verified.issuer))
                            .await,
                        Ok(true)
                    )
                {
                    return Err(CoreResponse::lfs_error(&prusik_lfs::LfsError::NotFound));
                }
                Err(CoreResponse::bytes(
                    StatusCode::FORBIDDEN,
                    BATCH_MEDIA_TYPE,
                    serde_json::to_vec(&serde_json::json!({
                        "message": "not authorized to upload LFS objects to this repository"
                    }))
                    .unwrap_or_default(),
                ))
            }
            Err(err) => Err(CoreResponse::core_error(err)),
        }
    }

    /// `POST /{did}[/{name}]/info/lfs/objects/batch`
    pub(crate) async fn handle_lfs_batch(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
    ) -> CoreResponse {
        let batch_req = match parse_batch_request(&req.body) {
            Ok(r) => r,
            Err(err) => return CoreResponse::lfs_error(&err),
        };

        match batch_req.operation {
            BatchOperation::Upload => {
                if let Err(resp) = self.authorize_lfs_write(req, &target).await {
                    return resp;
                }
            }
            BatchOperation::Download => {
                if let Err(resp) = self.authorize_lfs_read(req, &target).await {
                    return resp;
                }
            }
        }

        let config = LfsConfig::new(self.config.service_url.clone());
        match plan_batch(
            &config,
            self.objects.as_ref(),
            &target.repo.did,
            &target.route_prefix,
            target.repo.visibility,
            &batch_req,
        )
        .await
        {
            Ok(batch_resp) => match serde_json::to_vec(&batch_resp) {
                Ok(bytes) => CoreResponse::bytes(StatusCode::OK, BATCH_MEDIA_TYPE, bytes),
                Err(err) => CoreResponse::wire_error(&WireError::internal(err.to_string())),
            },
            Err(err) => CoreResponse::lfs_error(&err),
        }
    }

    /// `GET|PUT /{did}[/{name}]/info/lfs/objects/{oid}`
    pub(crate) async fn handle_lfs_object(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
        oid_raw: &str,
    ) -> CoreResponse {
        match req.method {
            Method::GET | Method::HEAD => {
                if let Err(resp) = self.authorize_lfs_read(req, &target).await {
                    return resp;
                }
                match get_object(
                    self.objects.as_ref(),
                    &target.repo.did,
                    oid_raw,
                    target.repo.visibility,
                    &req.headers,
                )
                .await
                {
                    Ok(resp) => {
                        let body = if req.method == Method::HEAD {
                            bytes::Bytes::new()
                        } else {
                            match resp.body.collect().await {
                                Ok(b) => b,
                                Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
                            }
                        };
                        CoreResponse {
                            status: resp.status,
                            headers: resp.headers,
                            body,
                        }
                    }
                    Err(err) => CoreResponse::lfs_error(&err),
                }
            }
            Method::PUT => {
                if let Err(resp) = self.authorize_lfs_write(req, &target).await {
                    return resp;
                }
                let incoming_size = req.body.len() as u64;
                if let Err(err) = self
                    .enforce_storage_quota(&target.repo, incoming_size)
                    .await
                {
                    return CoreResponse::core_error(err);
                }
                let body = req.body.clone();
                let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(body) }));
                let config = LfsConfig::new(self.config.service_url.clone());
                match put_object(
                    self.objects.as_ref(),
                    &target.repo.did,
                    oid_raw,
                    &req.headers,
                    stream,
                    config.max_object_bytes,
                )
                .await
                {
                    Ok(_) => {
                        let _ = self
                            .meta
                            .record_lfs_object(&target.repo.did, oid_raw, incoming_size)
                            .await;
                        self.sync_repo_storage_bytes(&target.repo.did).await;
                        CoreResponse::empty(StatusCode::OK)
                    }
                    Err(err) => CoreResponse::lfs_error(&err),
                }
            }
            _ => CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED),
        }
    }
}
