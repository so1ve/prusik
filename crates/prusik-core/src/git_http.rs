//! Git Smart HTTP endpoints (`info/refs`, `git-upload-pack`,
//! `git-receive-pack`, `git-upload-archive`).

use std::collections::BTreeMap;
use std::io::Read as _;

use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{Method, StatusCode, header};
use prusik_atproto::extract_auth_jwt;
use prusik_atrepo::{PushEventEdit, push_event_frame};
use prusik_git::{
    PackBuildRequest, PackObjectReader, PktLine, ReceiveCaps, RefClassification, RefStatus,
    SidebandChannel, UploadPackRequest, V2FetchResponseOpts, advertise_receive_pack,
    advertise_upload_pack_v1, advertise_upload_pack_v2, build_pack, format_ls_refs_response,
    format_object_info_response, format_receive_pack_report, format_v1_upload_pack_acks_only,
    format_v1_upload_pack_response, format_v2_error, format_v2_fetch_acks_only,
    format_v2_fetch_response, ingest_pack, is_protocol_v2, is_reserved_ref, pack_object_key,
    parse_pkt_lines, parse_receive_pack_request, parse_upload_pack_request, should_compact,
    write_band_chunks, write_flush, write_str,
};
use prusik_ports::{
    Clock, CommitRow, Entropy, FirehoseHub, HeavyIngestRequest, HttpClient, ObjectStore,
    OffloadedReceivePackResult, PackLocation, PackMeta, PackState, PortError, PushCommitTx,
    PutOptions, ReceivePackCapsDto, RecordWrite, RecordWriteKind, RefSnapshot, RefUpdate,
    RegistryStore, RepoMetaStore, Signer, SwapCondition,
};
use prusik_reads::{ArchiveFormat, GetArchiveParams};
use prusik_social::{RefsRecord, git_refs_collection};
use prusik_types::{
    AccountDid, ObjectFormat, Oid, PackLimits, RecordRkey, RefName, RepoDid, Visibility, WireError,
};
use serde::{Deserialize, Serialize};

use crate::KnotService;
use crate::auth::{AudienceScope, AuthScheme, ReplayMode, ResolvedGitTarget};
use crate::http_types::{
    CoreError, CoreRequest, CoreResponse, CoreResult, apply_git_no_cache_headers,
    decode_path_segment, finalize_response,
};
use crate::lifecycle::apply_ref_updates_preview;

const MAX_UPLOAD_PACK_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_WASM_OFFLOAD_DECODE_BYTES: u64 = 64 * 1024 * 1024;
const RECEIVE_PACK_NSID: &str = "org.tangled.git.receivePack";
const UPLOAD_PACK_NSID: &str = "org.tangled.git.uploadPack";

/// Plan returned by [`KnotService::prepare_streaming_receive_pack`] after
/// authenticating the pusher, resolving the target repository, and staging a
/// consistent [`prusik_ports::RepoGitSnapshot`] to [`ObjectStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingReceivePackPlan {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
    pub limits: PackLimits,
    pub max_body_bytes: u64,
}

fn receive_caps_from_dto(dto: &ReceivePackCapsDto) -> ReceiveCaps {
    ReceiveCaps {
        report_status: dto.report_status,
        report_status_v2: dto.report_status_v2,
        side_band: dto.side_band,
        side_band_64k: dto.side_band_64k,
        quiet: dto.quiet,
        atomic: dto.atomic,
        push_options: dto.push_options,
        delete_refs: dto.delete_refs,
        ofs_delta: dto.ofs_delta,
        object_format: dto.object_format,
        agent: dto.agent.clone(),
    }
}

fn receive_pack_report_response(
    unpack_result: Result<(), &str>,
    statuses: &[RefStatus],
    caps: &ReceiveCaps,
) -> CoreResponse {
    let report = format_receive_pack_report(unpack_result, statuses, caps, &[]);
    let mut resp = CoreResponse::bytes(
        StatusCode::OK,
        "application/x-git-receive-pack-result",
        report,
    );
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

fn mark_ok_statuses_ng(statuses: Vec<RefStatus>, reason: &str) -> Vec<RefStatus> {
    statuses
        .into_iter()
        .map(|s| {
            if s.error.is_none() {
                RefStatus::ng(s.ref_name, reason)
            } else {
                s
            }
        })
        .collect()
}

fn gunzip_bounded(input: &[u8], limit: usize) -> CoreResult<Vec<u8>> {
    let mut decoder = GzDecoder::new(input);
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = decoder.read(&mut buf).map_err(|err| {
            CoreError::new(WireError::invalid_request(format!(
                "invalid gzip body: {err}"
            )))
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err(CoreError::new(WireError::request_too_large(format!(
                "decompressed request exceeds {limit} byte limit"
            ))));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn decode_git_request_body(req: &CoreRequest, limit: usize) -> CoreResult<Bytes> {
    let is_gzip = req
        .header_str(&header::CONTENT_ENCODING)
        .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("gzip"));
    if is_gzip {
        Ok(Bytes::from(gunzip_bounded(&req.body, limit)?))
    } else if req.body.len() > limit {
        Err(CoreError::new(WireError::request_too_large(format!(
            "request body exceeds {limit} byte limit"
        ))))
    } else {
        Ok(req.body.clone())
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
    fn git_audience<'a>(&self, target: &'a ResolvedGitTarget) -> AudienceScope<'a> {
        if target.allow_repo_audience {
            AudienceScope::KnotOrRepo(&target.repo.did)
        } else {
            AudienceScope::KnotOnly
        }
    }

    async fn authorize_git_read(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
    ) -> Result<Option<AccountDid>, CoreResponse> {
        // Support short-lived `mintLink` git read tokens
        // (`x-access-token:<jwt>` or Bearer).
        if let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION)
            && let Some(token) = extract_auth_jwt(auth_hdr, true)
            && let Some(member) = self.verify_git_link(&token, &target.repo.did)
        {
            match self
                .can_read_repo_as_member(&target.repo, Some(&member))
                .await
            {
                Ok(true) => return Ok(Some(member)),
                Ok(false) => {
                    return Err(CoreResponse::wire_error(&WireError::repo_not_found(
                        "repository not found on this knot",
                    )));
                }
                Err(err) => return Err(CoreResponse::core_error(err)),
            }
        }

        let audience = self.git_audience(target);
        let verified = match self
            .authenticate_optional(
                req,
                AuthScheme::BearerOrBasic,
                audience,
                &[UPLOAD_PACK_NSID, RECEIVE_PACK_NSID],
                ReplayMode::ReusableUntilExpiry,
            )
            .await
        {
            Ok(v) => v,
            Err(err) => {
                if err.status == StatusCode::UNAUTHORIZED {
                    return Err(CoreResponse::git_unauthorized(&err.message));
                }
                return Err(CoreResponse::core_error(err));
            }
        };
        let actor = verified.map(|v| v.issuer);
        match self
            .can_read_repo_for_method(&target.repo, actor.as_ref(), Some(UPLOAD_PACK_NSID))
            .await
        {
            Ok(true) => Ok(actor),
            Ok(false) => {
                if actor.is_none() {
                    Err(CoreResponse::git_unauthorized(
                        "authentication required for private repository",
                    ))
                } else {
                    Err(CoreResponse::wire_error(&WireError::repo_not_found(
                        "repository not found on this knot",
                    )))
                }
            }
            Err(err) => Err(CoreResponse::core_error(err)),
        }
    }

    async fn authorize_git_write(
        &self,
        req: &CoreRequest,
        target: &ResolvedGitTarget,
    ) -> Result<AccountDid, CoreResponse> {
        let audience = self.git_audience(target);
        let verified = match self
            .authenticate_required(
                req,
                AuthScheme::BearerOrBasic,
                audience,
                &[RECEIVE_PACK_NSID],
                ReplayMode::ReusableUntilExpiry,
            )
            .await
        {
            Ok(v) => v,
            Err(err) => {
                if err.status == StatusCode::UNAUTHORIZED {
                    return Err(CoreResponse::git_unauthorized(&err.message));
                }
                return Err(CoreResponse::core_error(err));
            }
        };
        match self.can_push_repo(&target.repo, &verified.issuer).await {
            Ok(true) => Ok(verified.issuer),
            Ok(false) => {
                if target.repo.visibility == Visibility::Private
                    && !matches!(
                        self.can_read_repo_as_member(&target.repo, Some(&verified.issuer))
                            .await,
                        Ok(true)
                    )
                {
                    return Err(CoreResponse::wire_error(&WireError::repo_not_found(
                        "repository not found on this knot",
                    )));
                }
                Err(CoreResponse::wire_error(&WireError::forbidden(
                    "not authorized to push to this repository",
                )))
            }
            Err(err) => Err(CoreResponse::core_error(err)),
        }
    }

    async fn peel_public_tags(
        &self,
        reader: &PackObjectReader,
        refs: &RefSnapshot,
    ) -> BTreeMap<RefName, Oid> {
        let mut peeled = BTreeMap::new();
        for (name, &oid) in &refs.refs {
            if name.is_tag()
                && let Ok(Some(target)) = reader.peel_tag(oid).await
            {
                peeled.insert(name.clone(), target);
            }
        }
        peeled
    }

    /// `GET /{did}[/{name}]/info/refs?service=git-upload-pack|git-receive-pack`
    pub(crate) async fn handle_git_info_refs(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
    ) -> CoreResponse {
        let Some(service) = req.query_param("service") else {
            return CoreResponse::wire_error(&WireError::invalid_request(
                "missing service query parameter",
            ));
        };

        let (content_type, body) = match service.as_str() {
            "git-upload-pack" => {
                if let Err(resp) = self.authorize_git_read(req, &target).await {
                    return resp;
                }
                let git_proto = req.header_str(&http::HeaderName::from_static("git-protocol"));
                let bytes = if is_protocol_v2(git_proto) {
                    advertise_upload_pack_v2(target.repo.object_format, None)
                } else {
                    let refs = match self.meta.list_refs(&target.repo.did).await {
                        Ok(r) => r,
                        Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
                    };
                    let reader = self.pack_reader(&target.repo);
                    let peeled = self.peel_public_tags(&reader, &refs).await;
                    advertise_upload_pack_v1(target.repo.object_format, &refs, &peeled, None)
                };
                ("application/x-git-upload-pack-advertisement", bytes)
            }
            "git-receive-pack" => {
                if let Err(resp) = self.authorize_git_write(req, &target).await {
                    return resp;
                }
                let refs = match self.meta.list_refs(&target.repo.did).await {
                    Ok(r) => r,
                    Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
                };
                let bytes = advertise_receive_pack(target.repo.object_format, &refs, None);
                ("application/x-git-receive-pack-advertisement", bytes)
            }
            _ => {
                return CoreResponse::wire_error(&WireError::invalid_request(format!(
                    "unsupported git service: {service}"
                )));
            }
        };

        let mut resp = CoreResponse::bytes(StatusCode::OK, content_type, body);
        apply_git_no_cache_headers(&mut resp.headers);
        resp
    }

    /// `POST /{did}[/{name}]/git-upload-pack`
    pub(crate) async fn handle_git_upload_pack(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
    ) -> CoreResponse {
        if let Err(resp) = self.authorize_git_read(req, &target).await {
            return resp;
        }
        let body = match decode_git_request_body(req, MAX_UPLOAD_PACK_REQUEST_BYTES) {
            Ok(b) => b,
            Err(err) => return CoreResponse::core_error(err),
        };
        let parsed = match parse_upload_pack_request(&body, target.repo.object_format) {
            Ok(p) => p,
            Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
        };

        let reader = self.pack_reader(&target.repo);
        let reply = match parsed {
            UploadPackRequest::V2LsRefs(ls_req) => {
                let refs = match self.meta.list_refs(&target.repo.did).await {
                    Ok(r) => r,
                    Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
                };
                let peeled = if ls_req.peel {
                    self.peel_public_tags(&reader, &refs).await
                } else {
                    BTreeMap::new()
                };
                format_ls_refs_response(&ls_req, &refs, &peeled)
            }
            UploadPackRequest::V2ObjectInfo(info_req) => {
                let mut entries = Vec::with_capacity(info_req.oids.len());
                for oid in &info_req.oids {
                    if let Ok(Some((kind, size))) = reader.header(oid).await {
                        entries.push((*oid, kind, size));
                    }
                }
                format_object_info_response(&info_req, &entries)
            }
            UploadPackRequest::V2Fetch(fetch_req) => {
                let common = self.find_common_haves(&reader, &fetch_req.haves).await;
                if !fetch_req.done && (fetch_req.wait_for_done || common.is_empty()) {
                    format_v2_fetch_acks_only(&common, fetch_req.sideband_all)
                } else {
                    let build_req = PackBuildRequest {
                        wants: fetch_req.wants,
                        haves: fetch_req.haves,
                        filter: fetch_req.filter,
                        shallow: fetch_req.shallow,
                        deepen: fetch_req.deepen,
                    };
                    match build_pack(&reader, &build_req).await {
                        Ok(built) => format_v2_fetch_response(
                            &V2FetchResponseOpts {
                                emit_acks_ready: !fetch_req.done,
                                common_haves: &common,
                                shallow: &built.shallow,
                                unshallow: &built.unshallow,
                                sideband_all: fetch_req.sideband_all,
                                no_progress: fetch_req.no_progress,
                                progress_messages: &[],
                            },
                            &built.pack_bytes,
                        ),
                        Err(err) => format_v2_error(&err.to_string()),
                    }
                }
            }
            UploadPackRequest::V1(v1_req) => {
                let common = self.find_common_haves(&reader, &v1_req.haves).await;
                let send_pack = v1_req.done
                    || (v1_req.caps.multi_ack_detailed
                        && v1_req.caps.no_done
                        && !common.is_empty());
                if !send_pack {
                    format_v1_upload_pack_acks_only(&v1_req.caps, &common, false, &[], &[])
                } else {
                    let build_req = PackBuildRequest {
                        wants: v1_req.wants,
                        haves: v1_req.haves,
                        filter: v1_req.filter,
                        shallow: v1_req.shallow,
                        deepen: v1_req.deepen,
                    };
                    match build_pack(&reader, &build_req).await {
                        Ok(built) => format_v1_upload_pack_response(
                            &v1_req.caps,
                            &common,
                            v1_req.done,
                            &built.shallow,
                            &built.unshallow,
                            &built.pack_bytes,
                        ),
                        Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
                    }
                }
            }
        };

        let mut resp = CoreResponse::bytes(
            StatusCode::OK,
            "application/x-git-upload-pack-result",
            reply,
        );
        apply_git_no_cache_headers(&mut resp.headers);
        resp
    }

    async fn find_common_haves(&self, reader: &PackObjectReader, haves: &[Oid]) -> Vec<Oid> {
        if haves.is_empty() {
            return Vec::new();
        }
        let Ok(locs) = self.meta.lookup_objects(reader.repo(), haves).await else {
            return Vec::new();
        };
        haves
            .iter()
            .zip(locs)
            .filter_map(|(&oid, loc)| loc.map(|_| oid))
            .collect()
    }

    fn offload_pack_limits(&self) -> PackLimits {
        if self.config.pack_limits == PackLimits::wasm_fast_path() {
            PackLimits::native_default()
        } else {
            self.config.pack_limits
        }
    }

    fn receive_pack_decode_limit_bytes(&self) -> u64 {
        if self.config.compute_offload.is_some() {
            if self.config.pack_limits == PackLimits::wasm_fast_path() {
                MAX_WASM_OFFLOAD_DECODE_BYTES
            } else {
                self.offload_pack_limits().max_pack_bytes
            }
        } else {
            self.config.pack_limits.max_pack_bytes
        }
    }

    async fn resolve_and_authorize_receive_pack_inner(
        &self,
        req: &CoreRequest,
    ) -> Result<(ResolvedGitTarget, AccountDid), CoreResponse> {
        let trimmed = req.path.trim_start_matches('/');
        let raw_segments: Vec<&str> = trimmed.split('/').collect();
        let mut segments = Vec::with_capacity(raw_segments.len());
        for seg in raw_segments {
            match decode_path_segment(seg) {
                Ok(decoded) => segments.push(decoded),
                Err(err) => return Err(CoreResponse::core_error(err)),
            }
        }
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        let (seg1, seg2) = match segs.as_slice() {
            [s1, "git-receive-pack"] => (*s1, None),
            [s1, s2, "git-receive-pack"] => (*s1, Some(*s2)),
            _ => {
                return Err(CoreResponse::wire_error(&WireError::not_found(
                    "route not found",
                )));
            }
        };
        if req.method != Method::POST {
            return Err(CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED));
        }

        let target = match self.resolve_git_route_repo(seg1, seg2).await {
            Ok(t) => t,
            Err(err) => {
                if !req.has_authorization() {
                    return Err(CoreResponse::git_unauthorized("authentication required"));
                }
                return Err(CoreResponse::core_error(err));
            }
        };
        let pusher = self.authorize_git_write(req, &target).await?;
        Ok((target, pusher))
    }

    /// Authenticates a streaming `POST /{repo}/git-receive-pack` request,
    /// verifies push permission, exports a consistent
    /// [`prusik_ports::RepoGitSnapshot`], and stages it to [`ObjectStore`] at
    /// `staging/snapshots/<repo_did>/<tid>.json`.
    ///
    /// Returns `Err(CoreResponse)` immediately on 401/403/404/405/400 without
    /// waking compute or writing anything to object storage.
    pub async fn prepare_streaming_receive_pack(
        &self,
        req: CoreRequest,
    ) -> Result<StreamingReceivePackPlan, CoreResponse> {
        let had_auth = req.has_authorization();
        let (target, _pusher) = match self.resolve_and_authorize_receive_pack_inner(&req).await {
            Ok(v) => v,
            Err(resp) => return Err(finalize_response(resp, had_auth)),
        };

        let snapshot = match self.meta.export_git_snapshot(&target.repo.did).await {
            Ok(s) => s,
            Err(err) => {
                return Err(finalize_response(
                    CoreResponse::wire_error(&WireError::from(err)),
                    had_auth,
                ));
            }
        };
        let snapshot_bytes = match serde_json::to_vec(&snapshot) {
            Ok(b) => Bytes::from(b),
            Err(err) => {
                return Err(finalize_response(
                    CoreResponse::wire_error(&WireError::internal(format!(
                        "failed to serialize git snapshot: {err}"
                    ))),
                    had_auth,
                ));
            }
        };

        let snapshot_key = format!(
            "staging/snapshots/{}/{}.json",
            target.repo.did,
            self.next_tid()
        );
        if let Err(err) = self
            .objects
            .put(
                &snapshot_key,
                snapshot_bytes,
                PutOptions {
                    content_type: Some("application/json".to_owned()),
                    ..PutOptions::default()
                },
            )
            .await
        {
            return Err(finalize_response(
                CoreResponse::wire_error(&WireError::from(err)),
                had_auth,
            ));
        }

        let limits = self.offload_pack_limits();
        Ok(StreamingReceivePackPlan {
            repo_did: target.repo.did,
            object_format: target.repo.object_format,
            snapshot_key,
            limits,
            max_body_bytes: limits.max_pack_bytes,
        })
    }

    /// Re-verifies push authorization, ref ACLs, and storage quota for an
    /// offloaded streaming `git-receive-pack` result, commits [`PushCommitTx`]
    /// atomically into authoritative `self.meta` (plus ATProto `#commit`,
    /// `pushEvent`, outbox/Firehose, and storage usage accounting), and returns
    /// the standard `application/x-git-receive-pack-result` [`CoreResponse`].
    pub async fn commit_streaming_receive_pack(
        &self,
        req: CoreRequest,
        result: OffloadedReceivePackResult,
    ) -> CoreResponse {
        let had_auth = req.has_authorization();
        let resp = self.commit_streaming_receive_pack_inner(&req, result).await;
        finalize_response(resp, had_auth)
    }

    async fn cleanup_uncommitted_pack_best_effort(
        &self,
        repo_did: &RepoDid,
        pack_id_and_key: Option<(String, String)>,
    ) {
        let Some((pack_id, key)) = pack_id_and_key else {
            return;
        };
        if let Ok(packs) = self.meta.list_packs(repo_did).await
            && !packs.iter().any(|p| p.pack_id == pack_id)
        {
            let _ = self.objects.delete_batch(&[key]).await;
        }
    }

    async fn commit_streaming_receive_pack_inner(
        &self,
        req: &CoreRequest,
        result: OffloadedReceivePackResult,
    ) -> CoreResponse {
        let (target, pusher) = match self.resolve_and_authorize_receive_pack_inner(req).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        let expected_pack_cleanup = result.pack.as_ref().and_then(|summary| {
            let canonical = pack_object_key(&target.repo.did, &summary.pack_id);
            summary
                .pack_key
                .as_deref()
                .filter(|k| *k == canonical)
                .map(|_| (summary.pack_id.clone(), canonical))
        });

        let caps = receive_caps_from_dto(&result.caps);
        let mut statuses = Vec::with_capacity(
            result
                .rejected_commands
                .len()
                .saturating_add(result.ref_updates.len()),
        );
        let mut valid_updates = Vec::with_capacity(result.ref_updates.len());
        let mut required_targets = Vec::new();
        let mut had_rejected_command = false;

        for rej in &result.rejected_commands {
            had_rejected_command = true;
            statuses.push(RefStatus::ng(&rej.raw_ref, &rej.reason));
        }

        for upd in result.ref_updates {
            if is_reserved_ref(upd.name.as_str()) {
                had_rejected_command = true;
                statuses.push(RefStatus::ng(
                    upd.name.as_str(),
                    "ref namespace is reserved by knot",
                ));
                continue;
            }
            let format_mismatch = upd
                .transition
                .old_oid()
                .is_some_and(|oid| oid.format() != target.repo.object_format)
                || upd
                    .transition
                    .new_oid()
                    .is_some_and(|oid| oid.format() != target.repo.object_format);
            if format_mismatch {
                had_rejected_command = true;
                statuses.push(RefStatus::ng(upd.name.as_str(), "mismatched object format"));
                continue;
            }
            if let Some(new_oid) = upd.transition.new_oid() {
                required_targets.push(new_oid);
            }
            statuses.push(RefStatus::ok(upd.name.as_str()));
            valid_updates.push(upd);
        }

        if let Some(err_msg) = result.unpack_error.as_deref() {
            self.cleanup_uncommitted_pack_best_effort(&target.repo.did, expected_pack_cleanup)
                .await;
            let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
            return receive_pack_report_response(Err(err_msg), &fail_statuses, &caps);
        }

        if caps.atomic && had_rejected_command {
            self.cleanup_uncommitted_pack_best_effort(&target.repo.did, expected_pack_cleanup)
                .await;
            let atomic_statuses = mark_ok_statuses_ng(statuses, "atomic push failed");
            return receive_pack_report_response(Ok(()), &atomic_statuses, &caps);
        }

        if valid_updates.is_empty() {
            self.cleanup_uncommitted_pack_best_effort(&target.repo.did, expected_pack_cleanup)
                .await;
            return receive_pack_report_response(Ok(()), &statuses, &caps);
        }

        let (pack_meta, pack_objects, pack_commits, remote_pack_cleanup) = if let Some(summary) =
            result.pack
        {
            if let Err(err) = self
                .enforce_storage_quota(&target.repo, summary.byte_size)
                .await
            {
                self.cleanup_uncommitted_pack_best_effort(&target.repo.did, expected_pack_cleanup)
                    .await;
                return CoreResponse::core_error(err);
            }
            let meta = PackMeta {
                pack_id: summary.pack_id,
                level: 0,
                byte_size: summary.byte_size,
                object_count: summary.object_count,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: self.clock.now_unix_seconds(),
            };
            (
                Some(meta),
                summary.objects,
                summary.commits,
                expected_pack_cleanup,
            )
        } else {
            if !required_targets.is_empty() {
                match self
                    .meta
                    .lookup_objects(&target.repo.did, &required_targets)
                    .await
                {
                    Ok(found) if found.iter().all(Option::is_some) => {}
                    _ => {
                        let fail_statuses: Vec<RefStatus> = statuses
                            .into_iter()
                            .map(|s| RefStatus::ng(s.ref_name, "missing target object"))
                            .collect();
                        return receive_pack_report_response(
                            Err("missing object"),
                            &fail_statuses,
                            &caps,
                        );
                    }
                }
            }
            (None, Vec::new(), Vec::new(), None)
        };

        self.finish_receive_pack_commit(
            &target,
            &pusher,
            valid_updates,
            statuses,
            &caps,
            &result.push_options,
            pack_meta,
            pack_objects,
            pack_commits,
            remote_pack_cleanup,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_receive_pack_commit(
        &self,
        target: &ResolvedGitTarget,
        pusher: &AccountDid,
        valid_updates: Vec<RefUpdate>,
        statuses: Vec<RefStatus>,
        caps: &ReceiveCaps,
        push_options: &[String],
        pack_meta: Option<PackMeta>,
        pack_objects: Vec<PackLocation>,
        pack_commits: Vec<CommitRow>,
        remote_pack_cleanup: Option<(String, String)>,
    ) -> CoreResponse {
        let current_refs = match self.meta.list_refs(&target.repo.did).await {
            Ok(r) => r,
            Err(err) => {
                self.cleanup_uncommitted_pack_best_effort(&target.repo.did, remote_pack_cleanup)
                    .await;
                return CoreResponse::wire_error(&WireError::from(err));
            }
        };
        let next_refs = apply_ref_updates_preview(&current_refs, &valid_updates);
        let refs_record = RefsRecord::from_snapshot(&next_refs);
        let refs_body = match refs_record.to_record_body() {
            Ok(b) => b,
            Err(err) => {
                self.cleanup_uncommitted_pack_best_effort(&target.repo.did, remote_pack_cleanup)
                    .await;
                return CoreResponse::wire_error(&WireError::from(err));
            }
        };
        let writes = vec![RecordWrite {
            collection: git_refs_collection(),
            rkey: RecordRkey::self_key(),
            swap: SwapCondition::Any,
            kind: RecordWriteKind::Put {
                cid: refs_body.cid(),
                body: Bytes::from(refs_body.into_bytes()),
            },
            social: None,
        }];
        let prepared = match self
            .prepare_at_commit(&target.repo.did, target.repo.visibility, &writes)
            .await
        {
            Ok(p) => p,
            Err(err) => {
                self.cleanup_uncommitted_pack_best_effort(&target.repo.did, remote_pack_cleanup)
                    .await;
                return CoreResponse::core_error(err);
            }
        };

        let tx = PushCommitTx {
            ref_updates: valid_updates.clone(),
            new_default_branch: None,
            pack: pack_meta,
            objects: pack_objects,
            commits: pack_commits,
            record_writes: writes,
            at_commit: Some(prepared.signed),
            outbox: prepared.outbox.clone(),
        };

        if let Err(err) = self.meta.commit_push(&target.repo.did, tx).await {
            self.cleanup_uncommitted_pack_best_effort(&target.repo.did, remote_pack_cleanup)
                .await;
            let reason = match err {
                PortError::CasConflict(msg) => msg,
                other => other.to_string(),
            };
            let fail_statuses = mark_ok_statuses_ng(statuses, &reason);
            return receive_pack_report_response(Ok(()), &fail_statuses, caps);
        }

        // Sync owner storage accounting and schedule LSM compaction when L0
        // thresholds are met.
        self.sync_repo_storage_bytes(&target.repo.did).await;
        if let Ok(packs) = self.meta.list_packs(&target.repo.did).await
            && should_compact(&packs, &self.config.compaction_policy)
        {
            let _ = self.meta.schedule_compaction(&target.repo.did, 300).await;
        }

        // Public repos ONLY: emit ATProto `#commit` and signed
        // `org.tangled.git.pushEvent`. Private repos emit notifyWrite only.
        if target.repo.visibility == Visibility::Public {
            if let Some(outbox) = prepared.outbox.as_ref() {
                self.try_deliver_public_outbox(outbox).await;
            }
            let edits: Vec<PushEventEdit> = valid_updates
                .iter()
                .map(|upd| PushEventEdit {
                    name: upd.name.as_str().to_owned(),
                    old: upd.transition.old_oid().map(Oid::to_hex),
                    new: upd.transition.new_oid().map(Oid::to_hex),
                })
                .collect();
            let push_rev = self.next_tid();
            let time = self.now_rfc3339();
            let opts_slice = (!push_options.is_empty()).then_some(push_options);
            if let Ok(frame) = push_event_frame(
                0,
                target.repo.did.as_str(),
                pusher.as_str(),
                &edits,
                &time,
                opts_slice,
                self.signer.as_ref(),
            ) {
                let _ = self
                    .firehose
                    .deliver_public_frame(&target.repo.did, &push_rev, Bytes::from(frame))
                    .await;
            }
        } else {
            self.notify_private_write(
                &target.repo.did,
                prepared.rev,
                prepared.prev_rev,
                &prepared.ops,
                &prepared.car_bytes,
            )
            .await;
        }

        receive_pack_report_response(Ok(()), &statuses, caps)
    }

    /// `POST /{did}[/{name}]/git-receive-pack`
    pub(crate) async fn handle_git_receive_pack(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
    ) -> CoreResponse {
        let pusher = match self.authorize_git_write(req, &target).await {
            Ok(actor) => actor,
            Err(resp) => return resp,
        };
        let decode_limit_u64 = self.receive_pack_decode_limit_bytes();
        let decode_limit = usize::try_from(decode_limit_u64).unwrap_or(usize::MAX);
        let body = match decode_git_request_body(req, decode_limit) {
            Ok(b) => b,
            Err(err) => return CoreResponse::core_error(err),
        };
        let parsed = match parse_receive_pack_request(&body, target.repo.object_format) {
            Ok(p) => p,
            Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
        };

        let mut statuses: Vec<RefStatus> = Vec::with_capacity(parsed.commands.len());
        let mut valid_updates = Vec::new();
        let mut required_targets: Vec<Oid> = Vec::new();
        let mut had_rejected_command = false;

        for cmd in &parsed.commands {
            match &cmd.classification {
                RefClassification::Reserved(_) => {
                    had_rejected_command = true;
                    statuses.push(RefStatus::ng(
                        &cmd.raw_ref,
                        "ref namespace is reserved by knot",
                    ));
                }
                RefClassification::Invalid(_) => {
                    had_rejected_command = true;
                    statuses.push(RefStatus::ng(&cmd.raw_ref, "invalid ref name"));
                }
                RefClassification::Public(_) => {
                    if let Some(upd) = cmd.to_ref_update() {
                        if let Some(new_oid) = upd.transition.new_oid() {
                            required_targets.push(new_oid);
                        }
                        valid_updates.push(upd);
                        statuses.push(RefStatus::ok(&cmd.raw_ref));
                    } else {
                        statuses.push(RefStatus::ng(&cmd.raw_ref, "empty ref transition"));
                    }
                }
            }
        }

        if parsed.caps.atomic && had_rejected_command {
            let atomic_statuses = mark_ok_statuses_ng(statuses, "atomic push failed");
            return receive_pack_report_response(Ok(()), &atomic_statuses, &parsed.caps);
        }

        if valid_updates.is_empty() {
            return receive_pack_report_response(Ok(()), &statuses, &parsed.caps);
        }

        if !parsed.pack.is_empty()
            && let Err(err) = self
                .enforce_storage_quota(&target.repo, parsed.pack.len() as u64)
                .await
        {
            return CoreResponse::core_error(err);
        }

        // Ingest incoming packfile (empty packs allowed for pure ref-delete
        // pushes). Offload heavy packs exceeding
        // `compute_offload_threshold_bytes` when a `ComputeOffload` port is
        // configured.
        let pack_id = self.next_tid().to_string();
        let reader = self.pack_reader(&target.repo);
        let (pack_meta, pack_objects, pack_commits, remote_pack_key) = if !parsed.pack.is_empty() {
            let should_offload = (parsed.pack.len() as u64)
                > self.config.compute_offload_threshold_bytes
                && self.config.compute_offload.is_some();
            if should_offload && let Some(offload) = &self.config.compute_offload {
                let git_snapshot = match self.meta.export_git_snapshot(&target.repo.did).await {
                    Ok(snapshot) => Some(snapshot),
                    Err(PortError::Unsupported(_)) => None,
                    Err(err) => return CoreResponse::wire_error(&WireError::from(err)),
                };
                let staging_key = format!("staging/packs/{}/{pack_id}.pack", target.repo.did);
                if let Err(err) = self
                    .objects
                    .put(
                        &staging_key,
                        Bytes::copy_from_slice(parsed.pack),
                        PutOptions::default(),
                    )
                    .await
                {
                    let fail_statuses: Vec<RefStatus> = statuses
                        .into_iter()
                        .map(|s| RefStatus::ng(s.ref_name, format!("pack staging failed: {err}")))
                        .collect();
                    return receive_pack_report_response(
                        Err("pack storage error"),
                        &fail_statuses,
                        &parsed.caps,
                    );
                }

                let offload_req = HeavyIngestRequest {
                    repo_did: target.repo.did.clone(),
                    object_format: target.repo.object_format,
                    staging_key: Some(staging_key.clone()),
                    pack_bytes: None,
                    ref_commands: valid_updates.clone(),
                    limits: self.offload_pack_limits(),
                    git_snapshot,
                    snapshot_key: None,
                };
                let ingest_res = offload.ingest_heavy_pack(offload_req).await;
                let _ = self.objects.delete_batch(&[staging_key]).await;

                match ingest_res {
                    Ok(summary) => {
                        let canonical_key = pack_object_key(&target.repo.did, &summary.pack_id);
                        let remote_cleanup = summary
                            .pack_key
                            .as_deref()
                            .filter(|k| *k == canonical_key)
                            .map(|_| (summary.pack_id.clone(), canonical_key));
                        if summary.byte_size > parsed.pack.len() as u64
                            && let Err(err) = self
                                .enforce_storage_quota(&target.repo, summary.byte_size)
                                .await
                        {
                            self.cleanup_uncommitted_pack_best_effort(
                                &target.repo.did,
                                remote_cleanup,
                            )
                            .await;
                            return CoreResponse::core_error(err);
                        }
                        let meta = PackMeta {
                            pack_id: summary.pack_id,
                            level: 0,
                            byte_size: summary.byte_size,
                            object_count: summary.object_count,
                            inline_bytes: None,
                            state: PackState::Active,
                            created_at_secs: self.clock.now_unix_seconds(),
                        };
                        (Some(meta), summary.objects, summary.commits, remote_cleanup)
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
                        return receive_pack_report_response(
                            Err(&msg),
                            &fail_statuses,
                            &parsed.caps,
                        );
                    }
                }
            } else {
                match ingest_pack(
                    parsed.pack,
                    &pack_id,
                    target.repo.object_format,
                    self.config.pack_limits,
                    Some(&reader),
                    &required_targets,
                )
                .await
                {
                    Ok(ingested) => {
                        let byte_size = ingested.pack_bytes.len() as u64;
                        if byte_size > parsed.pack.len() as u64
                            && let Err(err) =
                                self.enforce_storage_quota(&target.repo, byte_size).await
                        {
                            return CoreResponse::core_error(err);
                        }
                        let (inline_bytes, remote_key) =
                            if byte_size <= self.config.inline_pack_threshold_bytes {
                                (Some(ingested.pack_bytes), None)
                            } else {
                                let key = pack_object_key(&target.repo.did, &pack_id);
                                if let Err(err) = self
                                    .objects
                                    .put(&key, ingested.pack_bytes, PutOptions::default())
                                    .await
                                {
                                    let fail_statuses: Vec<RefStatus> = statuses
                                        .into_iter()
                                        .map(|s| {
                                            RefStatus::ng(
                                                s.ref_name,
                                                format!("pack upload failed: {err}"),
                                            )
                                        })
                                        .collect();
                                    return receive_pack_report_response(
                                        Err("pack storage error"),
                                        &fail_statuses,
                                        &parsed.caps,
                                    );
                                }
                                (None, Some((pack_id.clone(), key)))
                            };
                        let meta = PackMeta {
                            pack_id: pack_id.clone(),
                            level: 0,
                            byte_size,
                            object_count: ingested.object_count,
                            inline_bytes,
                            state: PackState::Active,
                            created_at_secs: self.clock.now_unix_seconds(),
                        };
                        (Some(meta), ingested.objects, ingested.commits, remote_key)
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
                        return receive_pack_report_response(
                            Err(&msg),
                            &fail_statuses,
                            &parsed.caps,
                        );
                    }
                }
            }
        } else {
            // Pure delete / ref-move push with no trailing pack: verify target
            // objects exist.
            if !required_targets.is_empty() {
                match self
                    .meta
                    .lookup_objects(&target.repo.did, &required_targets)
                    .await
                {
                    Ok(found) if found.iter().all(Option::is_some) => {}
                    _ => {
                        let fail_statuses: Vec<RefStatus> = statuses
                            .into_iter()
                            .map(|s| RefStatus::ng(s.ref_name, "missing target object"))
                            .collect();
                        return receive_pack_report_response(
                            Err("missing object"),
                            &fail_statuses,
                            &parsed.caps,
                        );
                    }
                }
            }
            (None, Vec::new(), Vec::new(), None)
        };

        self.finish_receive_pack_commit(
            &target,
            &pusher,
            valid_updates,
            statuses,
            &parsed.caps,
            &parsed.push_options,
            pack_meta,
            pack_objects,
            pack_commits,
            remote_pack_key,
        )
        .await
    }

    /// `POST /{did}[/{name}]/git-upload-archive`
    pub(crate) async fn handle_git_upload_archive(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
    ) -> CoreResponse {
        if let Err(resp) = self.authorize_git_read(req, &target).await {
            return resp;
        }

        let mut format = ArchiveFormat::Tar;
        let mut prefix = format!("{}-archive", target.repo.name);
        let mut treeish: Option<String> = None;

        for frame in parse_pkt_lines(&req.body, Some(1)) {
            let Ok((pkt, _)) = frame else {
                return archive_nack("malformed pkt-line");
            };
            match pkt {
                PktLine::Data(payload) => {
                    let Ok(line) = std::str::from_utf8(payload) else {
                        return archive_nack("non-UTF-8 argument");
                    };
                    let line = line.strip_suffix('\n').unwrap_or(line);
                    let Some(arg) = line.strip_prefix("argument ") else {
                        continue;
                    };
                    if let Some(fmt) = arg.strip_prefix("--format=") {
                        match ArchiveFormat::parse_git(fmt) {
                            Ok(f) => format = f,
                            Err(err) => return archive_nack(&err.to_string()),
                        }
                    } else if let Some(pfx) = arg.strip_prefix("--prefix=") {
                        let cleaned = pfx.trim_matches('/');
                        if !cleaned.is_empty() {
                            prefix = cleaned.to_owned();
                        }
                    } else if !arg.starts_with('-') && treeish.is_none() {
                        treeish = Some(arg.to_owned());
                    }
                }
                PktLine::Flush => break,
                PktLine::Delim | PktLine::ResponseEnd => {}
            }
        }

        let Some(refspec) = treeish else {
            return archive_nack("missing tree-ish argument");
        };

        let engine = self.read_engine(&target.repo);
        let archive = match engine
            .get_archive(GetArchiveParams {
                refspec,
                prefix,
                format,
                max_archive_bytes: None,
            })
            .await
        {
            Ok(a) => a,
            Err(err) => return archive_nack(&err.to_string()),
        };

        let mut out = Vec::new();
        write_str(&mut out, "ACK\n").expect("short pkt-line");
        write_flush(&mut out);
        write_band_chunks(&mut out, SidebandChannel::Data, &archive.bytes);
        write_flush(&mut out);

        let mut resp = CoreResponse::bytes(
            StatusCode::OK,
            "application/x-git-upload-archive-result",
            out,
        );
        apply_git_no_cache_headers(&mut resp.headers);
        resp
    }
}

fn archive_nack(reason: &str) -> CoreResponse {
    let mut out = Vec::new();
    let clean = reason.replace(['\r', '\n', '\0'], " ");
    let _ = write_str(&mut out, &format!("NACK {clean}\n"));
    write_flush(&mut out);
    let mut resp = CoreResponse::bytes(
        StatusCode::OK,
        "application/x-git-upload-archive-result",
        out,
    );
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}
