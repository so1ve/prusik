//! Pure HTTP-free stateless compute executors and shared local/offload Git
//! pipelines for `git-receive-pack`, LSM compaction, remote sync, local forks,
//! `git-upload-pack`, and archive generation.
//!
//! Every executor uniformly enforces `ctx.pack_limits` so control-plane WASM
//! fast-path limits never leak into native compute workers.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use prusik_git::{
    CompactedPack, DEFAULT_INLINE_PACK_THRESHOLD_BYTES, DeepenSpec, FetchFilter, FetchNegotiation,
    IngestedPack, MultiAckMode, PackBuildRequest, PackObjectReader, UploadPackRequest,
    V2FetchResponseOpts, build_pack, bundle_object_key, compact_packs, encode_git_bundle,
    format_bundle_uri_response, format_ls_refs_response, format_object_info_response,
    format_v1_upload_pack_acks_only, format_v1_upload_pack_response, format_v2_error,
    format_v2_fetch_acks_only, format_v2_fetch_response, ingest_pack, pack_object_key,
    parse_receive_pack_request, parse_tag_target, parse_upload_pack_request,
};
use prusik_ports::{
    ArchiveComputeRequest, ArchiveWireMode, CommitRow, CompactionIndex, CompactionRequest,
    CompactionSummary, GitMetaReader, GitObjectReader, HostedRepo, LocalForkRequest, ObjectStore,
    OffloadedCompactionResult, OffloadedReceivePackResult, PackIndex, PackLocation, PackState,
    PortError, PreparedPackSummary, PutOptions, RefSnapshot, RemoteSyncRequest, RemoteSyncSummary,
    STAGED_INDEX_SPILL_THRESHOLD, encode_staged_pack_index_ndjson, staged_index_key,
};
use prusik_reads::{ArchiveData, ArchiveFormat, GetArchiveParams, GitReadEngine, ReadBudgets};
use prusik_types::{
    BranchName, ObjectFormat, ObjectKind, Oid, RefName, RepoDid, UnixSeconds, WireError,
};
use url::Url;

use super::{
    ComputeContext, RemoteFetchOptions, classify_receive_commands, fetch_remote_pack_and_refs,
    load_snapshot_reader, repo_exceeds_local_pack_budget, stage_git_snapshot,
};
use crate::KnotService;
use crate::http_types::{ComputeStreamSpec, CoreResult};

const MAX_TAG_PEEL_DEPTH: usize = 16;

// Shared local + offloaded Git execution primitives.

/// Result of running a single LSM compaction pass over active packs.
pub struct CompactPassOutput {
    pub compacted: CompactedPack,
    pub uploaded_pack_key: Option<String>,
    pub summary: CompactionSummary,
}

/// Runs a unified LSM pack compaction pass parameterized over `meta` and
/// `objects` (shared by local [`super::run_compaction`] and offloaded
/// [`execute_compact`]).
pub async fn run_compact_pass(
    meta: &dyn GitMetaReader,
    objects: &dyn ObjectStore,
    repo_did: &RepoDid,
    reader: &PackObjectReader,
    new_pack_id: &str,
) -> CoreResult<Option<CompactPassOutput>> {
    let packs = meta.list_pack_headers(repo_did).await?;
    let mut active_packs = 0usize;
    let mut old_active_bytes = 0u64;
    for pack in &packs {
        if pack.state == PackState::Active {
            active_packs += 1;
            old_active_bytes = old_active_bytes.saturating_add(pack.byte_size);
        }
    }
    if active_packs == 0 {
        return Ok(None);
    }

    let compacted = compact_packs(reader, new_pack_id, &[]).await?;
    let uploaded_pack_key = if compacted.byte_size > DEFAULT_INLINE_PACK_THRESHOLD_BYTES {
        let pack_key = pack_object_key(repo_did, new_pack_id);
        objects
            .put(
                &pack_key,
                compacted.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await?;
        if compacted.clean {
            match meta.list_refs(repo_did).await {
                Ok(refs) => {
                    if let Some(bundle_bytes) =
                        encode_git_bundle(reader.format(), &refs, &compacted.pack_bytes)
                    {
                        let bundle_key = bundle_object_key(repo_did, new_pack_id);
                        if let Err(err) = objects
                            .put(
                                &bundle_key,
                                bundle_bytes,
                                PutOptions {
                                    content_type: Some("application/x-git-bundle".to_owned()),
                                    cache_control: Some(
                                        "public, max-age=31536000, immutable".to_owned(),
                                    ),
                                    if_not_exists: false,
                                },
                            )
                            .await
                        {
                            tracing::warn!(
                                repo = %repo_did,
                                pack_id = %new_pack_id,
                                error = %err,
                                "best-effort L1 Git bundle upload failed during compaction"
                            );
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_did,
                        pack_id = %new_pack_id,
                        error = %err,
                        "failed to list refs for L1 Git bundle generation"
                    );
                }
            }
        }
        Some(pack_key)
    } else {
        None
    };

    let summary = CompactionSummary {
        new_pack_id: Some(new_pack_id.to_owned()),
        packs_retired: compacted.retire_pack_ids.len(),
        objects_kept: compacted.object_count,
        objects_pruned: compacted.pruned_objects,
        bytes_written: compacted.byte_size,
        bytes_reclaimed: old_active_bytes.saturating_sub(compacted.byte_size),
    };

    Ok(Some(CompactPassOutput {
        compacted,
        uploaded_pack_key,
        summary,
    }))
}

/// Output of building a self-contained local-fork pack from a source repo.
pub struct LocalForkPack {
    pub default_branch: BranchName,
    pub public_refs: BTreeMap<RefName, Oid>,
    pub wants: Vec<Oid>,
    pub pack_bytes: Option<Bytes>,
}

/// Extracts public heads/tags and builds a self-contained packfile from a
/// source repository (shared by local forks in `domain/repo/imports.rs` and
/// offloaded [`execute_local_fork`]).
pub async fn build_local_fork_pack(
    meta: &dyn GitMetaReader,
    source_repo_did: &RepoDid,
    reader: &PackObjectReader,
) -> CoreResult<LocalForkPack> {
    let src_refs = meta.list_refs(source_repo_did).await?;
    let public_refs: BTreeMap<RefName, Oid> = src_refs
        .refs
        .into_iter()
        .filter(|(name, _)| name.is_head() || name.is_tag())
        .collect();

    let mut seen_wants = HashSet::new();
    let mut wants = Vec::new();
    for &oid in public_refs.values() {
        if !oid.is_null() && seen_wants.insert(oid) {
            wants.push(oid);
        }
    }

    let pack_bytes = if wants.is_empty() {
        None
    } else {
        let built = build_pack(
            reader,
            &PackBuildRequest {
                wants: wants.clone(),
                haves: Vec::new(),
                filter: FetchFilter::None,
                shallow: Vec::new(),
                deepen: DeepenSpec::default(),
                pack_options: prusik_git::PackTransferOptions {
                    ofs_delta: true,
                    thin_pack: false,
                    include_tag: false,
                },
            },
        )
        .await?;
        Some(built.pack_bytes)
    };

    Ok(LocalForkPack {
        default_branch: src_refs.default_branch,
        public_refs,
        wants,
        pack_bytes,
    })
}

/// Stores `pack_bytes` inline in SQLite when within
/// [`DEFAULT_INLINE_PACK_THRESHOLD_BYTES`], or uploads to `objects` at
/// `packs/<repo>/<pack_id>.pack` and returns the remote object key.
pub async fn store_pack_inline_or_remote(
    objects: &dyn ObjectStore,
    repo_did: &RepoDid,
    pack_id: &str,
    pack_bytes: Bytes,
) -> Result<(Option<Bytes>, Option<String>), PortError> {
    if pack_bytes.len() as u64 <= DEFAULT_INLINE_PACK_THRESHOLD_BYTES {
        Ok((Some(pack_bytes), None))
    } else {
        let key = pack_object_key(repo_did, pack_id);
        objects.put(&key, pack_bytes, PutOptions::default()).await?;
        Ok((None, Some(key)))
    }
}

/// Checks whether a repository archive request should be offloaded to
/// [`prusik_ports::ComputeOffload`], staging a Git snapshot and returning a
/// [`ComputeStreamSpec::Archive`] when applicable.
pub async fn maybe_offload_archive(
    svc: &KnotService,
    repo: &HostedRepo,
    refspec: &str,
    prefix: &str,
    format: ArchiveFormat,
    wire: ArchiveWireMode,
) -> CoreResult<Option<ComputeStreamSpec>> {
    if svc.config.compute_offload.is_none()
        || !repo_exceeds_local_pack_budget(svc, &repo.did).await?
    {
        return Ok(None);
    }

    let snapshot_key = stage_git_snapshot(svc, &repo.did, false).await?;
    Ok(Some(ComputeStreamSpec::Archive(ArchiveComputeRequest {
        repo_did: repo.did.clone(),
        object_format: repo.object_format,
        snapshot_key,
        refspec: refspec.to_owned(),
        prefix: prefix.to_owned(),
        format: format.as_str().to_owned(),
        wire,
    })))
}

/// Result of evaluating a parsed `git-upload-pack` request's negotiation phase.
pub enum UploadPackNegotiation {
    /// Non-pack command (`ls-refs` or `object-info`), handled directly.
    Direct,
    /// Negotiation finished without needing a packfile; reply is ready to send.
    AcksOnly(Bytes),
    /// A packfile build is required (carrying pre-resolved `common` haves when
    /// negotiation already resolved them).
    NeedsPackBuild { common: Option<Vec<Oid>> },
}

/// Returns `true` when `parsed` could potentially require building a packfile
/// (used to avoid querying pack headers for `ls-refs`, `object-info`, or pure
/// `wait-for-done` negotiation rounds).
pub fn upload_pack_may_need_pack_build(parsed: &UploadPackRequest) -> bool {
    match parsed {
        UploadPackRequest::V2Fetch(fetch_req) => {
            !matches!(fetch_req.negotiation, FetchNegotiation::WaitForDone)
        }
        UploadPackRequest::V1(v1_req) => {
            v1_req.done || (v1_req.caps.multi_ack == MultiAckMode::Detailed && v1_req.caps.no_done)
        }
        UploadPackRequest::V2LsRefs(_)
        | UploadPackRequest::V2ObjectInfo(_)
        | UploadPackRequest::V2BundleUri(_) => false,
    }
}

/// Evaluates `git-upload-pack` negotiation once (shared between local replies
/// and offload eligibility checks).
///
/// When `defer_common_on_definite_pack` is `true` (offload eligible), requests
/// that unconditionally build a pack (`V2Fetch(Done)` / `V1(done=true)`) skip
/// local `lookup_locations` and return `NeedsPackBuild { common: None }`.
pub async fn plan_upload_pack_negotiation(
    reader: &PackObjectReader,
    parsed: &UploadPackRequest,
    defer_common_on_definite_pack: bool,
) -> UploadPackNegotiation {
    match parsed {
        UploadPackRequest::V2LsRefs(_)
        | UploadPackRequest::V2ObjectInfo(_)
        | UploadPackRequest::V2BundleUri(_) => UploadPackNegotiation::Direct,
        UploadPackRequest::V2Fetch(fetch_req) => match fetch_req.negotiation {
            FetchNegotiation::Done if defer_common_on_definite_pack => {
                UploadPackNegotiation::NeedsPackBuild { common: None }
            }
            FetchNegotiation::Done => {
                let common = find_common_haves(reader, &fetch_req.haves).await;
                UploadPackNegotiation::NeedsPackBuild {
                    common: Some(common),
                }
            }
            FetchNegotiation::WaitForDone => {
                let common = find_common_haves(reader, &fetch_req.haves).await;
                UploadPackNegotiation::AcksOnly(Bytes::from(format_v2_fetch_acks_only(
                    &common,
                    fetch_req.sideband_all,
                )))
            }
            FetchNegotiation::Continue => {
                let common = find_common_haves(reader, &fetch_req.haves).await;
                if common.is_empty() {
                    UploadPackNegotiation::AcksOnly(Bytes::from(format_v2_fetch_acks_only(
                        &common,
                        fetch_req.sideband_all,
                    )))
                } else {
                    UploadPackNegotiation::NeedsPackBuild {
                        common: Some(common),
                    }
                }
            }
        },
        UploadPackRequest::V1(v1_req) => {
            if v1_req.done {
                if defer_common_on_definite_pack {
                    return UploadPackNegotiation::NeedsPackBuild { common: None };
                }
                let common = find_common_haves(reader, &v1_req.haves).await;
                return UploadPackNegotiation::NeedsPackBuild {
                    common: Some(common),
                };
            }
            let common = find_common_haves(reader, &v1_req.haves).await;
            let send_pack = v1_req.caps.multi_ack == MultiAckMode::Detailed
                && v1_req.caps.no_done
                && !common.is_empty();
            if send_pack {
                UploadPackNegotiation::NeedsPackBuild {
                    common: Some(common),
                }
            } else {
                UploadPackNegotiation::AcksOnly(Bytes::from(format_v1_upload_pack_acks_only(
                    &v1_req.caps,
                    &common,
                    false,
                    &[],
                    &[],
                )))
            }
        }
    }
}

/// Completes a negotiated `git-upload-pack` request locally using an already
/// computed [`UploadPackNegotiation`].
pub async fn execute_upload_pack_plan(
    meta: &dyn GitMetaReader,
    repo_did: &RepoDid,
    reader: &PackObjectReader,
    parsed: UploadPackRequest,
    plan: UploadPackNegotiation,
) -> CoreResult<Bytes> {
    match plan {
        UploadPackNegotiation::AcksOnly(bytes) => Ok(bytes),
        UploadPackNegotiation::Direct => match parsed {
            UploadPackRequest::V2LsRefs(ls_req) => {
                let refs = meta.list_refs(repo_did).await?;
                let peeled = if ls_req.peel {
                    peel_public_tags(reader, &refs).await
                } else {
                    BTreeMap::new()
                };
                Ok(Bytes::from(format_ls_refs_response(
                    &ls_req, &refs, &peeled,
                )))
            }
            UploadPackRequest::V2ObjectInfo(info_req) => {
                let headers = reader.headers(&info_req.oids).await.map_err(|err| {
                    tracing::warn!(
                        repo = %repo_did,
                        error = %err,
                        "failed to read object headers for v2 object-info"
                    );
                    WireError::from(err)
                })?;
                let entries: Vec<_> = info_req
                    .oids
                    .iter()
                    .filter_map(|oid| headers.get(oid).map(|&(kind, size)| (*oid, kind, size)))
                    .collect();
                Ok(Bytes::from(format_object_info_response(
                    &info_req, &entries,
                )))
            }
            UploadPackRequest::V2BundleUri(_) => Ok(Bytes::from(format_bundle_uri_response(&[]))),
            UploadPackRequest::V2Fetch(_) | UploadPackRequest::V1(_) => {
                Err(WireError::internal("unexpected direct upload-pack plan"))
            }
        },
        UploadPackNegotiation::NeedsPackBuild { common } => match parsed {
            UploadPackRequest::V2Fetch(mut fetch_req) => {
                let mut wanted_refs = Vec::new();
                if !fetch_req.want_refs.is_empty() {
                    let refs = meta.list_refs(repo_did).await?;
                    for raw_ref in &fetch_req.want_refs {
                        let resolved = if raw_ref == "HEAD" {
                            refs.refs.get(&refs.default_branch.head_ref()).copied()
                        } else {
                            RefName::new(raw_ref)
                                .ok()
                                .filter(RefName::is_public)
                                .and_then(|name| refs.refs.get(&name).copied())
                        };
                        let Some(oid) = resolved.filter(|oid| !oid.is_null()) else {
                            return Ok(Bytes::from(format_v2_error(&format!(
                                "unknown ref {raw_ref}"
                            ))));
                        };
                        fetch_req.wants.push(oid);
                        wanted_refs.push((oid, raw_ref.clone()));
                    }
                }
                let common = match common {
                    Some(c) => c,
                    None => find_common_haves(reader, &fetch_req.haves).await,
                };
                let build_req = PackBuildRequest {
                    wants: fetch_req.wants,
                    haves: fetch_req.haves,
                    filter: fetch_req.filter,
                    shallow: fetch_req.shallow,
                    deepen: fetch_req.deepen,
                    pack_options: fetch_req.pack_options,
                };
                let reply = match build_pack(reader, &build_req).await {
                    Ok(built) => format_v2_fetch_response(
                        &V2FetchResponseOpts {
                            emit_acks_ready: fetch_req.negotiation != FetchNegotiation::Done,
                            common_haves: &common,
                            shallow: &built.shallow,
                            unshallow: &built.unshallow,
                            wanted_refs: &wanted_refs,
                            sideband_all: fetch_req.sideband_all,
                            no_progress: fetch_req.no_progress,
                            progress_messages: &[],
                        },
                        &built.pack_bytes,
                    ),
                    Err(err) => format_v2_error(&err.to_string()),
                };
                Ok(Bytes::from(reply))
            }
            UploadPackRequest::V1(v1_req) => {
                let common = match common {
                    Some(c) => c,
                    None => find_common_haves(reader, &v1_req.haves).await,
                };
                let build_req = PackBuildRequest {
                    wants: v1_req.wants,
                    haves: v1_req.haves,
                    filter: v1_req.filter,
                    shallow: v1_req.shallow,
                    deepen: v1_req.deepen,
                    pack_options: v1_req.caps.pack_options,
                };
                let built = build_pack(reader, &build_req).await?;
                Ok(Bytes::from(format_v1_upload_pack_response(
                    &v1_req.caps,
                    &common,
                    v1_req.done,
                    &built.shallow,
                    &built.unshallow,
                    &built.pack_bytes,
                )))
            }
            UploadPackRequest::V2LsRefs(_)
            | UploadPackRequest::V2ObjectInfo(_)
            | UploadPackRequest::V2BundleUri(_) => Err(WireError::internal(
                "unexpected pack-build upload-pack plan",
            )),
        },
    }
}

async fn delete_uploaded_pack_best_effort(ctx: &ComputeContext, repo_did: &RepoDid, key: &str) {
    if let Err(err) = ctx.objects.delete_batch(&[key.to_owned()]).await {
        tracing::warn!(
            repo = %repo_did,
            key = %key,
            error = %err,
            "failed to delete uploaded pack after staged index spill error"
        );
    }
}

async fn spill_index_ndjson(
    ctx: &ComputeContext,
    repo_did: &RepoDid,
    pack_id: &str,
    objects: &[PackLocation],
    commits: &[CommitRow],
) -> CoreResult<String> {
    let index_key = staged_index_key(repo_did, pack_id);
    let ndjson = encode_staged_pack_index_ndjson(objects, commits)?;
    ctx.objects
        .put(
            &index_key,
            ndjson,
            PutOptions {
                content_type: Some("application/x-ndjson".to_owned()),
                ..PutOptions::default()
            },
        )
        .await?;

    Ok(index_key)
}

async fn spill_pack_index_if_large(
    ctx: &ComputeContext,
    repo_did: &RepoDid,
    pack_id: &str,
    objects: Vec<PackLocation>,
    commits: Vec<CommitRow>,
) -> CoreResult<PackIndex> {
    if objects.len().saturating_add(commits.len()) <= STAGED_INDEX_SPILL_THRESHOLD {
        return Ok(PackIndex::Inline { objects, commits });
    }
    let index_key = spill_index_ndjson(ctx, repo_did, pack_id, &objects, &commits).await?;

    Ok(PackIndex::Staged { index_key })
}

async fn persist_prepared_pack(
    ctx: &ComputeContext,
    repo_did: &RepoDid,
    pack_id: String,
    ingested: IngestedPack,
) -> CoreResult<PreparedPackSummary> {
    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(repo_did, &pack_id);
    ctx.objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await?;
    let index = match spill_pack_index_if_large(
        ctx,
        repo_did,
        &pack_id,
        ingested.objects,
        ingested.commits,
    )
    .await
    {
        Ok(index) => index,
        Err(err) => {
            delete_uploaded_pack_best_effort(ctx, repo_did, &pack_key).await;
            return Err(err);
        }
    };

    Ok(PreparedPackSummary {
        pack_id,
        byte_size,
        object_count: ingested.object_count,
        index,
    })
}

/// Peels annotated public tag refs up to `MAX_TAG_PEEL_DEPTH` hops to their
/// underlying non-tag target OIDs.
pub async fn peel_public_tags(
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
                && let Some(target) = parse_tag_target(bytes, reader.format())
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

/// Resolves which client `have` OIDs exist in the repository's pack index.
pub async fn find_common_haves(reader: &PackObjectReader, haves: &[Oid]) -> Vec<Oid> {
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

/// Parses a `git-receive-pack` request stream, validates ref commands, unpacks
/// and verifies any trailing packfile against a staged snapshot, and persists
/// the self-contained packfile to shared object storage.
pub async fn execute_receive_pack(
    ctx: &ComputeContext,
    repo_did: RepoDid,
    object_format: ObjectFormat,
    snapshot_key: &str,
    body: Bytes,
) -> CoreResult<OffloadedReceivePackResult> {
    let meta: Arc<dyn GitMetaReader> =
        load_snapshot_reader(ctx, &repo_did, snapshot_key, Some(object_format)).await?;

    let parsed = parse_receive_pack_request(&body, object_format)?;
    let snapshot_refs = meta.list_refs(&repo_did).await?;
    let classified = classify_receive_commands(&parsed.commands, &snapshot_refs.default_branch);

    let caps = parsed.caps;
    let push_options = parsed.push_options;

    if (caps.atomic && !classified.rejected_commands.is_empty())
        || classified.ref_updates.is_empty()
        || parsed.pack.is_empty()
    {
        return Ok(OffloadedReceivePackResult {
            ref_updates: classified.ref_updates,
            rejected_commands: classified.rejected_commands,
            caps,
            push_options,
            pack: None,
            unpack_error: None,
        });
    }

    let pack_bytes = body.slice_ref(parsed.pack);
    let pack_id = ctx.next_pack_id();
    let reader = PackObjectReader::new(
        repo_did.clone(),
        object_format,
        meta,
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );

    let ingested = match ingest_pack(
        pack_bytes,
        &pack_id,
        object_format,
        ctx.pack_limits,
        Some(&reader),
        &classified.required_targets,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            return Ok(OffloadedReceivePackResult {
                ref_updates: classified.ref_updates,
                rejected_commands: classified.rejected_commands,
                caps,
                push_options,
                pack: None,
                unpack_error: Some(err.to_string()),
            });
        }
    };

    let pack = persist_prepared_pack(ctx, &repo_did, pack_id, ingested).await?;

    Ok(OffloadedReceivePackResult {
        ref_updates: classified.ref_updates,
        rejected_commands: classified.rejected_commands,
        caps,
        push_options,
        pack: Some(pack),
        unpack_error: None,
    })
}

/// Executes a stateless LSM packfile compaction + reachability GC pass over a
/// staged [`prusik_ports::RepoGitSnapshot`], uploading the consolidated L1 pack
/// when above [`DEFAULT_INLINE_PACK_THRESHOLD_BYTES`] and returning a
/// [`prusik_ports::CompactionPlan`] for the authoritative metadata store to
/// stamp with `retiring_at` and commit.
pub async fn execute_compact(
    ctx: &ComputeContext,
    req: CompactionRequest,
) -> CoreResult<OffloadedCompactionResult> {
    let meta: Arc<dyn GitMetaReader> = load_snapshot_reader(
        ctx,
        &req.repo_did,
        &req.snapshot_key,
        Some(req.object_format),
    )
    .await?;

    let new_pack_id = format!("l1-{}", ctx.next_pack_id());
    let reader = PackObjectReader::new(
        req.repo_did.clone(),
        req.object_format,
        Arc::clone(&meta),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );

    let Some(pass) = run_compact_pass(
        meta.as_ref(),
        ctx.objects.as_ref(),
        &req.repo_did,
        &reader,
        &new_pack_id,
    )
    .await?
    else {
        return Ok(OffloadedCompactionResult::default());
    };

    let now = UnixSeconds::new(ctx.clock.now_unix_seconds());
    let mut plan = pass
        .compacted
        .into_plan(now, DEFAULT_INLINE_PACK_THRESHOLD_BYTES);

    if let CompactionIndex::Inline { ref objects } = plan.objects
        && objects.len() > STAGED_INDEX_SPILL_THRESHOLD
    {
        let index_key =
            match spill_index_ndjson(ctx, &req.repo_did, &new_pack_id, objects, &[]).await {
                Ok(key) => key,
                Err(err) => {
                    if let Some(pack_key) = pass.uploaded_pack_key.as_deref() {
                        delete_uploaded_pack_best_effort(ctx, &req.repo_did, pack_key).await;
                    }
                    return Err(err);
                }
            };
        plan.objects = CompactionIndex::Staged { index_key };
    }

    Ok(OffloadedCompactionResult {
        summary: pass.summary,
        plan: Some(plan),
    })
}

/// Discovers, fetches, unpacks, and persists a remote Git repository's
/// packfile and public heads/tags for fork or external import offload.
pub async fn execute_remote_sync(
    ctx: &ComputeContext,
    req: RemoteSyncRequest,
) -> CoreResult<RemoteSyncSummary> {
    let url = Url::parse(&req.source_url)
        .map_err(|e| WireError::invalid_request(format!("invalid remote source URL: {e}")))?;

    let fetched = fetch_remote_pack_and_refs(
        ctx.http.as_ref(),
        &url,
        &req.auth,
        RemoteFetchOptions {
            expected_format: req.object_format,
            limits: &ctx.pack_limits,
            prefetched: None,
        },
    )
    .await?;

    let Some(pack_bytes) = fetched.pack_bytes else {
        return Ok(RemoteSyncSummary {
            object_format: fetched.object_format,
            default_branch: fetched.default_branch,
            pack: None,
            refs: fetched.refs,
        });
    };

    let pack_id = ctx.next_pack_id();
    let ingested = ingest_pack(
        pack_bytes,
        &pack_id,
        fetched.object_format,
        ctx.pack_limits,
        None,
        &fetched.wants,
    )
    .await?;

    let pack = persist_prepared_pack(ctx, &req.repo_did, pack_id, ingested).await?;

    Ok(RemoteSyncSummary {
        object_format: fetched.object_format,
        default_branch: fetched.default_branch,
        pack: Some(pack),
        refs: fetched.refs,
    })
}

/// Builds a self-contained packfile for `req.dest_repo_did` from a staged
/// snapshot of `req.source_repo_did` and persists it to shared object storage.
pub async fn execute_local_fork(
    ctx: &ComputeContext,
    req: LocalForkRequest,
) -> CoreResult<RemoteSyncSummary> {
    let meta: Arc<dyn GitMetaReader> = load_snapshot_reader(
        ctx,
        &req.source_repo_did,
        &req.snapshot_key,
        Some(req.object_format),
    )
    .await?;

    let reader = PackObjectReader::new(
        req.source_repo_did.clone(),
        req.object_format,
        Arc::clone(&meta),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );
    reader.prefer_whole_pack_cache();

    let fork = build_local_fork_pack(meta.as_ref(), &req.source_repo_did, &reader).await?;
    let Some(pack_bytes) = fork.pack_bytes else {
        return Ok(RemoteSyncSummary {
            object_format: req.object_format,
            default_branch: Some(fork.default_branch),
            pack: None,
            refs: fork.public_refs,
        });
    };

    let pack_id = ctx.next_pack_id();
    let ingested = ingest_pack(
        pack_bytes,
        &pack_id,
        req.object_format,
        ctx.pack_limits,
        None,
        &fork.wants,
    )
    .await?;

    let pack = persist_prepared_pack(ctx, &req.dest_repo_did, pack_id, ingested).await?;

    Ok(RemoteSyncSummary {
        object_format: req.object_format,
        default_branch: Some(fork.default_branch),
        pack: Some(pack),
        refs: fork.public_refs,
    })
}

/// Executes a `git-upload-pack` request against a staged snapshot and returns
/// raw Git Smart HTTP wire response bytes.
pub async fn execute_upload_pack(
    ctx: &ComputeContext,
    repo_did: RepoDid,
    object_format: ObjectFormat,
    snapshot_key: &str,
    body: &[u8],
) -> CoreResult<Bytes> {
    let meta: Arc<dyn GitMetaReader> =
        load_snapshot_reader(ctx, &repo_did, snapshot_key, Some(object_format)).await?;
    let parsed = parse_upload_pack_request(body, object_format)?;
    let reader = PackObjectReader::new(
        repo_did.clone(),
        object_format,
        Arc::clone(&meta),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );

    let plan = plan_upload_pack_negotiation(&reader, &parsed, false).await;
    execute_upload_pack_plan(meta.as_ref(), &repo_did, &reader, parsed, plan).await
}

/// Executes a repository archive build (`tar.gz`, `zip`, or `tar`) against a
/// staged snapshot using native read budgets.
pub async fn execute_archive(
    ctx: &ComputeContext,
    req: &ArchiveComputeRequest,
) -> CoreResult<ArchiveData> {
    let format = match req.wire {
        ArchiveWireMode::GitUploadArchive => ArchiveFormat::parse_git(&req.format)?,
        ArchiveWireMode::Xrpc { .. } => ArchiveFormat::parse_xrpc(&req.format)?,
    };
    let meta: Arc<dyn GitMetaReader> = load_snapshot_reader(
        ctx,
        &req.repo_did,
        &req.snapshot_key,
        Some(req.object_format),
    )
    .await?;
    let pack_reader = PackObjectReader::new(
        req.repo_did.clone(),
        req.object_format,
        Arc::clone(&meta),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );
    pack_reader.prefer_whole_pack_cache();
    #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
    let reader: Arc<dyn GitObjectReader> = Arc::new(pack_reader);
    let engine = GitReadEngine::new(req.repo_did.clone(), reader, meta)
        .with_clock(Arc::clone(&ctx.clock))
        .with_budgets(ReadBudgets::native_default());

    Ok(engine
        .get_archive(GetArchiveParams {
            refspec: req.refspec.clone(),
            prefix: req.prefix.clone(),
            format,
            max_archive_bytes: None,
        })
        .await?)
}
