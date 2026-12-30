//! Git Smart HTTP endpoints (`info/refs`, `git-upload-pack`,
//! `git-receive-pack`, `git-upload-archive`).

use std::collections::{BTreeMap, HashSet};
use std::future::Future;

use bytes::Bytes;
use http::{Method, StatusCode, header};
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, MAX_PKT_DATA, PackBuildRequest, PackObjectReader, PktLine,
    RefStatus, SidebandChannel, UploadPackRequest, V2FetchResponseOpts, advertise_receive_pack,
    advertise_upload_pack_v1, advertise_upload_pack_v2, build_pack, format_ls_refs_response,
    format_object_info_response, format_receive_pack_report, format_v1_upload_pack_acks_only,
    format_v1_upload_pack_response, format_v2_error, format_v2_fetch_acks_only,
    format_v2_fetch_response, gunzip_bounded, ingest_pack, is_protocol_v2, pack_object_key,
    parse_pkt_lines, parse_receive_pack_request, parse_upload_pack_request, should_compact,
    truncate_utf8, write_band_chunks, write_flush, write_line_truncated,
};
use prusik_ports::{
    CommitRow, HeavyIngestRequest, OffloadedReceivePackResult, PackLocation, PackMeta, PackState,
    PortError, PreparedPackSummary, PutOptions, ReceivePackCaps, RefSnapshot, RefUpdate,
};
use prusik_reads::{ArchiveFormat, GetArchiveParams};
use prusik_types::{
    AccountDid, ObjectFormat, ObjectKind, Oid, PackLimits, RefName, RepoDid, WireError,
};
use serde::{Deserialize, Serialize};

use super::compute::classify_receive_commands;
use crate::atproto::commit::RefsPushCommit;
use crate::auth::{ResolvedGitTarget, TransferAuth, TransferSurface};
use crate::http_types::{
    CoreError, CoreRequest, CoreResponse, CoreResult, apply_git_no_cache_headers, finalize_response,
};
use crate::repo::lifecycle::apply_ref_updates_preview;
use crate::router::{GitLfsRoute, parse_git_lfs_route};
use crate::{KnotService, RuntimeProfile};

const MAX_UPLOAD_PACK_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_WASM_OFFLOAD_DECODE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TAG_PEEL_DEPTH: usize = 16;

/// Plan returned by [`KnotService::prepare_streaming_receive_pack`] after
/// authenticating the pusher, resolving the target repository, and staging a
/// consistent [`prusik_ports::RepoGitSnapshot`] to
/// [`prusik_ports::ObjectStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingReceivePackPlan {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
    pub limits: PackLimits,
}

/// Bundled push artifacts passed into the single-exit receive-pack commit
/// pipeline.
struct PreparedPush {
    ref_updates: Vec<RefUpdate>,
    statuses: Vec<RefStatus>,
    pack: Option<PackMeta>,
    objects: Vec<PackLocation>,
    commits: Vec<CommitRow>,
}

fn receive_pack_report_response(
    unpack_result: Result<(), &str>,
    statuses: &[RefStatus],
    caps: &ReceivePackCaps,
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

fn canonical_remote_pack_cleanup(
    repo_did: &RepoDid,
    summary: &PreparedPackSummary,
) -> Option<(String, String)> {
    let canonical = pack_object_key(repo_did, &summary.pack_id);
    summary
        .pack_key
        .as_deref()
        .filter(|k| *k == canonical)
        .map(|_| (summary.pack_id.clone(), canonical))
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

fn parse_tag_target_oid(bytes: &[u8], format: ObjectFormat) -> Option<Oid> {
    let rest = bytes.strip_prefix(b"object ")?;
    let newline = rest.iter().position(|&b| b == b'\n')?;
    let hex = std::str::from_utf8(&rest[..newline]).ok()?;
    let oid = Oid::from_hex(hex).ok()?;
    (oid.format() == format).then_some(oid)
}

fn check_receive_pack_preconditions(
    caps: &ReceivePackCaps,
    statuses: Vec<RefStatus>,
    valid_updates_empty: bool,
    had_rejected_command: bool,
    unpack_error: Option<&str>,
) -> Result<Vec<RefStatus>, CoreResponse> {
    if let Some(err_msg) = unpack_error {
        let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
        return Err(receive_pack_report_response(
            Err(err_msg),
            &fail_statuses,
            caps,
        ));
    }

    if caps.atomic && had_rejected_command {
        let atomic_statuses = mark_ok_statuses_ng(statuses, "atomic push failed");
        return Err(receive_pack_report_response(Ok(()), &atomic_statuses, caps));
    }

    if valid_updates_empty {
        return Err(receive_pack_report_response(Ok(()), &statuses, caps));
    }

    Ok(statuses)
}

impl KnotService {
    pub(crate) fn make_active_pack_meta(
        &self,
        pack_id: String,
        byte_size: u64,
        object_count: u64,
        inline_bytes: Option<Bytes>,
    ) -> PackMeta {
        PackMeta {
            pack_id,
            level: 0,
            byte_size,
            object_count,
            inline_bytes,
            state: PackState::Active,
            created_at_secs: self.clock.now_unix_seconds(),
        }
    }

    async fn verify_required_targets_exist(
        &self,
        repo_did: &RepoDid,
        required_targets: &[Oid],
        statuses: Vec<RefStatus>,
        caps: &ReceivePackCaps,
    ) -> Result<Vec<RefStatus>, CoreResponse> {
        if required_targets.is_empty() {
            return Ok(statuses);
        }
        let all_present = match self
            .meta
            .lookup_objects(repo_did, required_targets, 0)
            .await
        {
            Ok(found) => {
                let present: HashSet<Oid> = found.into_iter().map(|loc| loc.oid).collect();
                required_targets.iter().all(|oid| present.contains(oid))
            }
            Err(_) => false,
        };
        if all_present {
            Ok(statuses)
        } else {
            let fail_statuses: Vec<RefStatus> = statuses
                .into_iter()
                .map(|s| RefStatus::ng(s.ref_name, "missing target object"))
                .collect();
            Err(receive_pack_report_response(
                Err("missing object"),
                &fail_statuses,
                caps,
            ))
        }
    }

    async fn peel_public_tags(
        &self,
        reader: &PackObjectReader,
        refs: &RefSnapshot,
    ) -> BTreeMap<RefName, Oid> {
        let tag_refs: Vec<(RefName, Oid)> = refs
            .refs
            .iter()
            .filter(|(name, _)| name.is_tag())
            .map(|(name, &oid)| (name.clone(), oid))
            .collect();
        if tag_refs.is_empty() {
            return BTreeMap::new();
        }

        let initial_oids: Vec<Oid> = tag_refs.iter().map(|(_, oid)| *oid).collect();
        let Ok(initial_headers) = reader.headers(&initial_oids).await else {
            return BTreeMap::new();
        };
        let mut active: Vec<(RefName, Oid)> = tag_refs
            .into_iter()
            .filter(|(_, oid)| {
                initial_headers
                    .get(oid)
                    .is_some_and(|&(kind, _)| kind == ObjectKind::Tag)
            })
            .collect();

        let mut peeled = BTreeMap::new();
        for _ in 0..MAX_TAG_PEEL_DEPTH {
            if active.is_empty() {
                break;
            }
            let tag_oids: Vec<Oid> = active.iter().map(|(_, oid)| *oid).collect();
            let Ok(objs) = reader.read_batch(&tag_oids).await else {
                break;
            };

            let mut stepped = Vec::with_capacity(active.len());
            for (name, cur_oid) in active {
                if let Some((ObjectKind::Tag, bytes)) = objs.get(&cur_oid)
                    && let Some(target) = parse_tag_target_oid(bytes, reader.format())
                {
                    stepped.push((name, target));
                }
            }
            if stepped.is_empty() {
                break;
            }

            let target_oids: Vec<Oid> = stepped.iter().map(|(_, oid)| *oid).collect();
            let Ok(target_headers) = reader.headers(&target_oids).await else {
                break;
            };

            let mut next_active = Vec::new();
            for (name, target) in stepped {
                match target_headers.get(&target) {
                    Some(&(ObjectKind::Tag, _)) => next_active.push((name, target)),
                    Some(_) => {
                        peeled.insert(name, target);
                    }
                    None => {}
                }
            }
            active = next_active;
        }
        peeled
    }

    /// `GET /{did}[/{name}]/info/refs?service=git-upload-pack|git-receive-pack`
    pub(crate) async fn handle_git_info_refs(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
        auth: TransferAuth<'_>,
    ) -> CoreResponse {
        let Some(service) = req.query_param("service") else {
            return CoreResponse::wire_error(&WireError::invalid_request(
                "missing service query parameter",
            ));
        };

        let (content_type, body) = match service.as_str() {
            "git-upload-pack" => {
                if let Err(resp) = self
                    .authorize_transfer_read(req, &target, TransferSurface::Git, auth)
                    .await
                {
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
                if let Err(resp) = self
                    .authorize_transfer_write(req, &target, TransferSurface::Git, auth)
                    .await
                {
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
        auth: TransferAuth<'_>,
    ) -> CoreResponse {
        if let Err(resp) = self
            .authorize_transfer_read(req, &target, TransferSurface::Git, auth)
            .await
        {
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
                let headers = match reader.headers(&info_req.oids).await {
                    Ok(h) => h,
                    Err(err) => {
                        tracing::warn!(
                            repo = %target.repo.did,
                            error = %err,
                            "failed to read object headers for v2 object-info"
                        );
                        return CoreResponse::wire_error(&WireError::from(err));
                    }
                };
                let entries: Vec<_> = info_req
                    .oids
                    .iter()
                    .filter_map(|oid| headers.get(oid).map(|&(kind, size)| (*oid, kind, size)))
                    .collect();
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
        let locs = match reader.lookup_locations(haves).await {
            Ok(locs) => locs,
            Err(err) => {
                tracing::warn!(
                    repo = %reader.repo(),
                    error = %err,
                    "failed to look up common haves during upload-pack negotiation"
                );
                return Vec::new();
            }
        };
        haves
            .iter()
            .zip(locs)
            .filter_map(|(&oid, loc)| loc.map(|_| oid))
            .collect()
    }

    fn offload_pack_limits(&self) -> PackLimits {
        if self.config.runtime_profile == RuntimeProfile::Wasm {
            PackLimits::native_default()
        } else {
            self.config.pack_limits
        }
    }

    fn receive_pack_decode_limit_bytes(&self) -> u64 {
        if self.config.compute_offload.is_some() {
            if self.config.runtime_profile == RuntimeProfile::Wasm {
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
        let (seg1, seg2) = match parse_git_lfs_route(&req.path) {
            Ok(Some(GitLfsRoute::ReceivePack { seg1, seg2 })) => (seg1, seg2),
            Ok(_) => {
                return Err(CoreResponse::wire_error(&WireError::not_found(
                    "route not found",
                )));
            }
            Err(err) => return Err(CoreResponse::core_error(err)),
        };
        if req.method != Method::POST {
            return Err(CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED));
        }

        let target = match self.resolve_git_route_repo(&seg1, seg2.as_deref()).await {
            Ok(t) => t,
            Err(err) => {
                if !req.has_authorization() {
                    return Err(CoreResponse::git_unauthorized("authentication required"));
                }
                return Err(CoreResponse::core_error(err));
            }
        };
        let pusher = self
            .authorize_transfer_write(req, &target, TransferSurface::Git, TransferAuth::Http)
            .await?;
        Ok((target, pusher))
    }

    /// Authenticates a streaming `POST /{repo}/git-receive-pack` request,
    /// verifies push permission, exports a consistent
    /// [`prusik_ports::RepoGitSnapshot`], and stages it to
    /// [`prusik_ports::ObjectStore`] at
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

        let snapshot_key = match self.stage_git_snapshot(&target.repo.did).await {
            Ok(key) => key,
            Err(err) => return Err(finalize_response(CoreResponse::core_error(err), had_auth)),
        };

        let limits = self.offload_pack_limits();
        Ok(StreamingReceivePackPlan {
            repo_did: target.repo.did,
            object_format: target.repo.object_format,
            snapshot_key,
            limits,
        })
    }

    /// Re-verifies push authorization and storage quota for an offloaded
    /// streaming `git-receive-pack` result, commits `PushCommitTx` atomically
    /// into authoritative `self.meta` (plus ATProto `#commit`, `pushEvent`,
    /// outbox/Firehose, and storage usage accounting), and returns the standard
    /// `application/x-git-receive-pack-result` [`CoreResponse`].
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
        match self.meta.list_pack_headers(repo_did).await {
            Ok(packs) => {
                if !packs.iter().any(|p| p.pack_id == pack_id) {
                    self.delete_staged_objects_best_effort(repo_did, &[key])
                        .await;
                }
            }
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    pack_id = %pack_id,
                    error = %err,
                    "failed to check committed pack headers before cleaning up uncommitted pack"
                );
            }
        }
    }

    /// Executes `f`, cleaning up any uncommitted remote pack object on any
    /// `Err(CoreResponse)` exit in one single place.
    async fn run_with_pack_cleanup<F, Fut>(
        &self,
        repo_did: &RepoDid,
        remote_pack_cleanup: Option<(String, String)>,
        f: F,
    ) -> CoreResponse
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<CoreResponse, CoreResponse>>,
    {
        match f().await {
            Ok(resp) => resp,
            Err(resp) => {
                self.cleanup_uncommitted_pack_best_effort(repo_did, remote_pack_cleanup)
                    .await;
                resp
            }
        }
    }

    async fn prepare_offloaded_pack_for_commit(
        &self,
        repo: &prusik_ports::HostedRepo,
        summary: PreparedPackSummary,
        already_checked_bytes: u64,
    ) -> Result<(PackMeta, Vec<PackLocation>, Vec<CommitRow>), CoreResponse> {
        if summary.byte_size > already_checked_bytes
            && let Err(err) = self.enforce_storage_quota(repo, summary.byte_size).await
        {
            return Err(CoreResponse::core_error(err));
        }
        let meta = self.make_active_pack_meta(
            summary.pack_id,
            summary.byte_size,
            summary.object_count,
            None,
        );
        Ok((meta, summary.objects, summary.commits))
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

        let remote_pack_cleanup = result
            .pack
            .as_ref()
            .and_then(|summary| canonical_remote_pack_cleanup(&target.repo.did, summary));

        self.run_with_pack_cleanup(&target.repo.did, remote_pack_cleanup, || async {
            let caps = &result.caps;
            let mut statuses = Vec::with_capacity(
                result
                    .rejected_commands
                    .len()
                    .saturating_add(result.ref_updates.len()),
            );
            for rej in &result.rejected_commands {
                statuses.push(RefStatus::ng(&rej.raw_ref, &rej.reason));
            }
            let mut required_targets = Vec::new();
            for upd in &result.ref_updates {
                if let Some(new_oid) = upd.transition.new_oid() {
                    required_targets.push(new_oid);
                }
                statuses.push(RefStatus::ok(upd.name.as_str()));
            }
            let had_rejected_command = !result.rejected_commands.is_empty();

            let mut statuses = check_receive_pack_preconditions(
                caps,
                statuses,
                result.ref_updates.is_empty(),
                had_rejected_command,
                result.unpack_error.as_deref(),
            )?;

            let (pack, objects, commits) = if let Some(summary) = result.pack {
                let (meta, objects, commits) = self
                    .prepare_offloaded_pack_for_commit(&target.repo, summary, 0)
                    .await?;
                (Some(meta), objects, commits)
            } else {
                statuses = self
                    .verify_required_targets_exist(
                        &target.repo.did,
                        &required_targets,
                        statuses,
                        caps,
                    )
                    .await?;
                (None, Vec::new(), Vec::new())
            };

            let push = PreparedPush {
                ref_updates: result.ref_updates,
                statuses,
                pack,
                objects,
                commits,
            };
            self.finish_receive_pack_commit(&target, &pusher, caps, &result.push_options, push)
                .await
        })
        .await
    }

    async fn finish_receive_pack_commit(
        &self,
        target: &ResolvedGitTarget,
        pusher: &AccountDid,
        caps: &ReceivePackCaps,
        push_options: &[String],
        push: PreparedPush,
    ) -> Result<CoreResponse, CoreResponse> {
        let current_refs = self
            .meta
            .list_refs(&target.repo.did)
            .await
            .map_err(|err| CoreResponse::wire_error(&WireError::from(err)))?;
        let next_refs = apply_ref_updates_preview(&current_refs, &push.ref_updates);

        let (_refs_cid, tx, notify) = self
            .prepare_refs_push_tx(
                &target.repo.did,
                target.repo.visibility,
                RefsPushCommit {
                    next_refs,
                    ref_updates: push.ref_updates.clone(),
                    new_default_branch: None,
                    pack: push.pack,
                    objects: push.objects,
                    commits: push.commits,
                },
            )
            .await
            .map_err(CoreResponse::core_error)?;

        if let Err(err) = self.meta.commit_push(&target.repo.did, tx).await {
            let reason = match err {
                PortError::CasConflict(msg) => msg,
                other => other.to_string(),
            };
            let fail_statuses = mark_ok_statuses_ng(push.statuses, &reason);
            return Err(receive_pack_report_response(Ok(()), &fail_statuses, caps));
        }

        // Sync owner storage accounting and schedule LSM compaction when L0
        // thresholds are met.
        self.sync_repo_storage_bytes(&target.repo.did).await;
        match self.meta.list_pack_headers(&target.repo.did).await {
            Ok(packs) if should_compact(&packs, &self.config.compaction_policy) => {
                if let Err(err) = self.meta.schedule_compaction(&target.repo.did, 300).await {
                    tracing::warn!(
                        repo = %target.repo.did,
                        error = %err,
                        "failed to schedule pack compaction after push"
                    );
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    repo = %target.repo.did,
                    error = %err,
                    "failed to inspect pack headers for compaction scheduling after push"
                );
            }
        }

        // Public repos ONLY: emit ATProto `#commit` and signed
        // `org.tangled.git.pushEvent`. Private repos emit notifyWrite only.
        self.deliver_commit_notifications(&target.repo.did, target.repo.visibility, &notify)
            .await;
        self.emit_push_event_best_effort(
            &target.repo.did,
            target.repo.visibility,
            pusher,
            &push.ref_updates,
            push_options,
        )
        .await;

        Ok(receive_pack_report_response(Ok(()), &push.statuses, caps))
    }

    /// `POST /{did}[/{name}]/git-receive-pack`
    pub(crate) async fn handle_git_receive_pack(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
        auth: TransferAuth<'_>,
    ) -> CoreResponse {
        let pusher = match self
            .authorize_transfer_write(req, &target, TransferSurface::Git, auth)
            .await
        {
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

        let classified = classify_receive_commands(&parsed.commands);
        let valid_updates = classified.ref_updates;
        let required_targets = classified.required_targets;
        let mut statuses = match check_receive_pack_preconditions(
            &parsed.caps,
            classified.statuses,
            valid_updates.is_empty(),
            classified.had_rejected_command,
            None,
        ) {
            Ok(s) => s,
            Err(resp) => return resp,
        };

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
        let should_offload = !parsed.pack.is_empty()
            && (parsed.pack.len() as u64) > self.config.compute_offload_threshold_bytes
            && self.config.compute_offload.is_some();

        if should_offload && let Some(offload) = &self.config.compute_offload {
            let snapshot_key = match self.stage_git_snapshot(&target.repo.did).await {
                Ok(key) => key,
                Err(err) => return CoreResponse::core_error(err),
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
                self.delete_staged_objects_best_effort(&target.repo.did, &[snapshot_key])
                    .await;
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
                ref_commands: valid_updates.clone(),
                limits: self.offload_pack_limits(),
                snapshot_key: Some(snapshot_key.clone()),
            };
            let ingest_res = offload.ingest_heavy_pack(offload_req).await;
            self.delete_staged_objects_best_effort(&target.repo.did, &[staging_key, snapshot_key])
                .await;

            let summary = match ingest_res {
                Ok(summary) => summary,
                Err(err) => {
                    let msg = err.to_string();
                    let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
                    return receive_pack_report_response(Err(&msg), &fail_statuses, &parsed.caps);
                }
            };
            let remote_cleanup = canonical_remote_pack_cleanup(&target.repo.did, &summary);
            return self
                .run_with_pack_cleanup(&target.repo.did, remote_cleanup, || async {
                    let (meta, objects, commits) = self
                        .prepare_offloaded_pack_for_commit(
                            &target.repo,
                            summary,
                            parsed.pack.len() as u64,
                        )
                        .await?;
                    let push = PreparedPush {
                        ref_updates: valid_updates,
                        statuses,
                        pack: Some(meta),
                        objects,
                        commits,
                    };
                    self.finish_receive_pack_commit(
                        &target,
                        &pusher,
                        &parsed.caps,
                        &parsed.push_options,
                        push,
                    )
                    .await
                })
                .await;
        }

        let (pack, objects, commits, remote_pack_key) = if !parsed.pack.is_empty() {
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
                        && let Err(err) = self.enforce_storage_quota(&target.repo, byte_size).await
                    {
                        return CoreResponse::core_error(err);
                    }
                    let (inline_bytes, remote_key) = if byte_size
                        <= DEFAULT_INLINE_PACK_THRESHOLD_BYTES
                    {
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
                                    RefStatus::ng(s.ref_name, format!("pack upload failed: {err}"))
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
                    let meta = self.make_active_pack_meta(
                        pack_id,
                        byte_size,
                        ingested.object_count,
                        inline_bytes,
                    );
                    (Some(meta), ingested.objects, ingested.commits, remote_key)
                }
                Err(err) => {
                    let msg = err.to_string();
                    let fail_statuses = mark_ok_statuses_ng(statuses, "unpack failed");
                    return receive_pack_report_response(Err(&msg), &fail_statuses, &parsed.caps);
                }
            }
        } else {
            statuses = match self
                .verify_required_targets_exist(
                    &target.repo.did,
                    &required_targets,
                    statuses,
                    &parsed.caps,
                )
                .await
            {
                Ok(s) => s,
                Err(resp) => return resp,
            };
            (None, Vec::new(), Vec::new(), None)
        };

        let push = PreparedPush {
            ref_updates: valid_updates,
            statuses,
            pack,
            objects,
            commits,
        };
        self.run_with_pack_cleanup(&target.repo.did, remote_pack_key, || async {
            self.finish_receive_pack_commit(
                &target,
                &pusher,
                &parsed.caps,
                &parsed.push_options,
                push,
            )
            .await
        })
        .await
    }

    /// `POST /{did}[/{name}]/git-upload-archive`
    pub(crate) async fn handle_git_upload_archive(
        &self,
        req: &CoreRequest,
        target: ResolvedGitTarget,
        auth: TransferAuth<'_>,
    ) -> CoreResponse {
        if let Err(resp) = self
            .authorize_transfer_read(req, &target, TransferSurface::Git, auth)
            .await
        {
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
        write_line_truncated(&mut out, "ACK");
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
    let clean =
        truncate_utf8(reason, MAX_PKT_DATA - "NACK \n".len()).replace(['\r', '\n', '\0'], " ");
    write_line_truncated(&mut out, &format!("NACK {clean}"));
    write_flush(&mut out);
    let mut resp = CoreResponse::bytes(
        StatusCode::OK,
        "application/x-git-upload-archive-result",
        out,
    );
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

#[cfg(test)]
mod archive_nack_tests {
    use super::*;

    #[test]
    fn archive_nack_truncates_oversized_utf8_reason_instead_of_emitting_empty_flush() {
        let huge_reason = "🦀".repeat(25_000);
        let resp = archive_nack(&huge_reason);
        assert_eq!(resp.status, StatusCode::OK);
        let frames: Vec<PktLine<'_>> =
            parse_pkt_lines(resp.body.as_bytes().expect("NACK body is bytes"), None)
                .map(|r| r.expect("valid archive NACK pkt-line").0)
                .collect();
        assert_eq!(frames.len(), 2);
        let PktLine::Data(payload) = frames[0] else {
            panic!("expected NACK data pkt-line before flush");
        };
        assert!(payload.len() <= MAX_PKT_DATA);
        let text = std::str::from_utf8(payload).expect("valid UTF-8 NACK line");
        assert!(text.starts_with("NACK 🦀"));
        assert!(text.ends_with('\n'));
        assert_eq!(frames[1], PktLine::Flush);
    }
}
