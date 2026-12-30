//! Pure HTTP-free compute executors for pack ingestion, `git-receive-pack`,
//! LSM compaction, remote sync, local forks, `git-upload-pack`, and archive
//! generation.
//!
//! Every executor uniformly enforces `ctx.pack_limits` so control-plane WASM
//! fast-path limits never leak into native compute workers.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, DeepenSpec, FetchFilter, FetchNegotiation, MultiAckMode,
    PackBuildRequest, PackObjectReader, UploadPackRequest, V2FetchResponseOpts, build_pack,
    compact_packs, format_ls_refs_response, format_object_info_response,
    format_v1_upload_pack_acks_only, format_v1_upload_pack_response, format_v2_error,
    format_v2_fetch_acks_only, format_v2_fetch_response, ingest_pack, pack_object_key,
    parse_receive_pack_request, parse_upload_pack_request,
};
use prusik_ports::{
    CommitRow, CompactionRequest, CompactionSummary, GitMetaReader, GitObjectReader,
    HeavyIngestRequest, LocalForkRequest, OffloadedReceivePackResult, PackLocation, PackState,
    PreparedPackSummary, PutOptions, RefSnapshot, RemoteSyncRequest, RemoteSyncSummary,
    STAGED_INDEX_SPILL_THRESHOLD, encode_staged_pack_index_ndjson, staged_index_key,
};
use prusik_reads::{ArchiveData, GetArchiveParams, GitReadEngine, ReadBudgets};
use prusik_types::{ObjectFormat, ObjectKind, Oid, RefName, RepoDid, UnixSeconds, WireError};
use url::Url;

use super::{
    ComputeContext, RemoteFetchOptions, ResolvedComputeMeta, apply_compaction_or_cleanup,
    classify_receive_commands, fetch_remote_pack_and_refs, resolve_compute_meta,
    sync_repo_storage_bytes,
};
use crate::http_types::CoreResult;

const MAX_TAG_PEEL_DEPTH: usize = 16;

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

async fn spill_pack_index_if_large(
    ctx: &ComputeContext,
    repo_did: &RepoDid,
    pack_id: &str,
    objects: Vec<PackLocation>,
    commits: Vec<CommitRow>,
) -> CoreResult<(Vec<PackLocation>, Vec<CommitRow>, Option<String>)> {
    if objects.len().saturating_add(commits.len()) <= STAGED_INDEX_SPILL_THRESHOLD {
        return Ok((objects, commits, None));
    }
    let key = staged_index_key(repo_did, pack_id);
    let ndjson = encode_staged_pack_index_ndjson(&objects, &commits)?;
    ctx.objects
        .put(
            &key,
            ndjson,
            PutOptions {
                content_type: Some("application/x-ndjson".to_owned()),
                ..PutOptions::default()
            },
        )
        .await?;

    Ok((Vec::new(), Vec::new(), Some(key)))
}

fn parse_tag_target_oid(bytes: &[u8], format: ObjectFormat) -> Option<Oid> {
    let rest = bytes.strip_prefix(b"object ")?;
    let newline = rest.iter().position(|&b| b == b'\n')?;
    let hex = std::str::from_utf8(&rest[..newline]).ok()?;
    let oid = Oid::from_hex(hex).ok()?;
    (oid.format() == format).then_some(oid)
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

/// Evaluates a parsed `git-upload-pack` v1/v2 request against `meta` and
/// `reader`, returning raw Git Smart HTTP wire response bytes.
pub async fn build_upload_pack_reply(
    meta: &dyn GitMetaReader,
    repo_did: &RepoDid,
    reader: &PackObjectReader,
    parsed: UploadPackRequest,
) -> CoreResult<Bytes> {
    let reply = match parsed {
        UploadPackRequest::V2LsRefs(ls_req) => {
            let refs = meta.list_refs(repo_did).await?;
            let peeled = if ls_req.peel {
                peel_public_tags(reader, &refs).await
            } else {
                BTreeMap::new()
            };
            format_ls_refs_response(&ls_req, &refs, &peeled)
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
            format_object_info_response(&info_req, &entries)
        }
        UploadPackRequest::V2Fetch(fetch_req) => {
            let common = find_common_haves(reader, &fetch_req.haves).await;
            let send_acks_only = match fetch_req.negotiation {
                FetchNegotiation::Done => false,
                FetchNegotiation::WaitForDone => true,
                FetchNegotiation::Continue => common.is_empty(),
            };
            if send_acks_only {
                format_v2_fetch_acks_only(&common, fetch_req.sideband_all)
            } else {
                let build_req = PackBuildRequest {
                    wants: fetch_req.wants,
                    haves: fetch_req.haves,
                    filter: fetch_req.filter,
                    shallow: fetch_req.shallow,
                    deepen: fetch_req.deepen,
                };
                match build_pack(reader, &build_req).await {
                    Ok(built) => format_v2_fetch_response(
                        &V2FetchResponseOpts {
                            emit_acks_ready: fetch_req.negotiation != FetchNegotiation::Done,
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
            let common = find_common_haves(reader, &v1_req.haves).await;
            let send_pack = v1_req.done
                || (v1_req.caps.multi_ack == MultiAckMode::Detailed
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
                let built = build_pack(reader, &build_req).await?;
                format_v1_upload_pack_response(
                    &v1_req.caps,
                    &common,
                    v1_req.done,
                    &built.shallow,
                    &built.unshallow,
                    &built.pack_bytes,
                )
            }
        }
    };

    Ok(Bytes::from(reply))
}

/// Unpacks, repairs (thin-pack resolution), verifies connectivity, and persists
/// a heavy Git packfile to shared object storage.
pub async fn execute_ingest_pack(
    ctx: &ComputeContext,
    req: HeavyIngestRequest,
) -> CoreResult<PreparedPackSummary> {
    let staging_key = req
        .staging_key
        .as_deref()
        .ok_or_else(|| WireError::invalid_request("HeavyIngestRequest requires staging_key"))?;
    let raw_pack = ctx.objects.get(staging_key).await?.ok_or_else(|| {
        WireError::not_found(format!("staged pack object {staging_key:?} not found"))
    })?;

    let resolved = resolve_compute_meta(
        ctx,
        &req.repo_did,
        req.snapshot_key,
        Some(req.object_format),
    )
    .await?;

    let pack_id = ctx.next_pack_id();
    let reader = PackObjectReader::new(
        req.repo_did.clone(),
        req.object_format,
        resolved.reader(),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );
    let required_targets: Vec<Oid> = req
        .ref_commands
        .iter()
        .filter_map(|u| u.transition.new_oid())
        .collect();

    let ingested = ingest_pack(
        &raw_pack,
        &pack_id,
        req.object_format,
        ctx.pack_limits,
        Some(&reader),
        &required_targets,
    )
    .await?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.repo_did, &pack_id);
    ctx.objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await?;
    let (objects, commits, index_key) = match spill_pack_index_if_large(
        ctx,
        &req.repo_did,
        &pack_id,
        ingested.objects,
        ingested.commits,
    )
    .await
    {
        Ok(spilled) => spilled,
        Err(err) => {
            delete_uploaded_pack_best_effort(ctx, &req.repo_did, &pack_key).await;
            return Err(err);
        }
    };

    Ok(PreparedPackSummary {
        pack_id,
        byte_size,
        object_count: ingested.object_count,
        pack_key: Some(pack_key),
        objects,
        commits,
        index_key,
    })
}

/// Parses a `git-receive-pack` request stream, validates ref commands, unpacks
/// and verifies any trailing packfile against a snapshot or local metadata, and
/// persists the self-contained packfile to shared object storage.
pub async fn execute_receive_pack(
    ctx: &ComputeContext,
    repo_did: RepoDid,
    object_format: ObjectFormat,
    snapshot_key: Option<String>,
    body: &[u8],
) -> CoreResult<OffloadedReceivePackResult> {
    let resolved = resolve_compute_meta(ctx, &repo_did, snapshot_key, Some(object_format)).await?;

    let parsed = parse_receive_pack_request(body, object_format)?;
    let classified = classify_receive_commands(&parsed.commands);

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

    let pack_id = ctx.next_pack_id();
    let reader = PackObjectReader::new(
        repo_did.clone(),
        object_format,
        resolved.reader(),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );

    let ingested = match ingest_pack(
        parsed.pack,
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

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&repo_did, &pack_id);
    ctx.objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await?;
    let (objects, commits, index_key) = match spill_pack_index_if_large(
        ctx,
        &repo_did,
        &pack_id,
        ingested.objects,
        ingested.commits,
    )
    .await
    {
        Ok(spilled) => spilled,
        Err(err) => {
            delete_uploaded_pack_best_effort(ctx, &repo_did, &pack_key).await;
            return Err(err);
        }
    };

    Ok(OffloadedReceivePackResult {
        ref_updates: classified.ref_updates,
        rejected_commands: classified.rejected_commands,
        caps,
        push_options,
        pack: Some(PreparedPackSummary {
            pack_id,
            byte_size,
            object_count: ingested.object_count,
            pack_key: Some(pack_key),
            objects,
            commits,
            index_key,
        }),
        unpack_error: None,
    })
}

/// Executes an LSM packfile compaction + reachability GC pass for a repository,
/// uploading the consolidated L1 pack when above
/// [`DEFAULT_INLINE_PACK_THRESHOLD_BYTES`].
///
/// When `req.snapshot_key` is supplied, operates statelessly over
/// [`super::SnapshotGitMetaReader`] without touching `ctx.meta` and returns
/// `swap_tx: Some(...)` so the authoritative caller (`RepoDO` / primary knot)
/// can stamp `retiring_at` and commit the swap atomically. Otherwise applies
/// compaction locally against `ctx.meta` and returns `swap_tx: None`.
pub async fn execute_compact(
    ctx: &ComputeContext,
    req: CompactionRequest,
) -> CoreResult<CompactionSummary> {
    let resolved =
        resolve_compute_meta(ctx, &req.repo_did, req.snapshot_key, req.object_format).await?;
    let meta = resolved.reader();

    let object_format = match (resolved.snapshot_format(), req.object_format) {
        (Some(fmt), _) | (None, Some(fmt)) => fmt,
        (None, None) => {
            let ResolvedComputeMeta::Local { meta: local_meta } = &resolved else {
                unreachable!("snapshot_format() is Some for Stateless");
            };
            let Some(repo) = local_meta.get_repo(&req.repo_did).await? else {
                return Err(WireError::repo_not_found("repository not found"));
            };
            repo.object_format
        }
    };

    let packs = meta.list_pack_headers(&req.repo_did).await?;
    let mut active_packs = 0usize;
    let mut old_active_bytes = 0u64;
    for pack in &packs {
        if pack.state == PackState::Active {
            active_packs += 1;
            old_active_bytes = old_active_bytes.saturating_add(pack.byte_size);
        }
    }
    if active_packs == 0 {
        return Ok(CompactionSummary::default());
    }

    let new_pack_id = format!("l1-{}", ctx.next_pack_id());
    let reader = PackObjectReader::new(
        req.repo_did.clone(),
        object_format,
        Arc::clone(&meta),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );

    let compacted = compact_packs(&reader, &new_pack_id, &[]).await?;

    let uploaded_pack_key = if compacted.byte_size > DEFAULT_INLINE_PACK_THRESHOLD_BYTES {
        let pack_key = pack_object_key(&req.repo_did, &new_pack_id);
        ctx.objects
            .put(
                &pack_key,
                compacted.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await?;
        Some(pack_key)
    } else {
        None
    };

    let objects_kept = compacted.object_count;
    let objects_pruned = compacted.pruned_objects;
    let bytes_written = compacted.byte_size;
    let packs_retired = compacted.retire_pack_ids.len();
    let bytes_reclaimed = old_active_bytes.saturating_sub(bytes_written);

    let now = UnixSeconds::new(ctx.clock.now_unix_seconds());
    let mut swap_tx = compacted.into_swap_tx(
        now,
        &ctx.compaction_policy,
        DEFAULT_INLINE_PACK_THRESHOLD_BYTES,
    );

    let returned_swap_tx = match &resolved {
        ResolvedComputeMeta::Stateless { .. } => {
            if swap_tx.new_objects.len() > STAGED_INDEX_SPILL_THRESHOLD {
                let index_key = staged_index_key(&req.repo_did, &new_pack_id);
                let ndjson = encode_staged_pack_index_ndjson(&swap_tx.new_objects, &[])?;
                if let Err(err) = ctx
                    .objects
                    .put(
                        &index_key,
                        ndjson,
                        PutOptions {
                            content_type: Some("application/x-ndjson".to_owned()),
                            ..PutOptions::default()
                        },
                    )
                    .await
                {
                    if let Some(pack_key) = uploaded_pack_key.as_deref() {
                        delete_uploaded_pack_best_effort(ctx, &req.repo_did, pack_key).await;
                    }
                    return Err(WireError::from(err));
                }
                swap_tx.new_objects.clear();
                swap_tx.index_key = Some(index_key);
            }
            Some(swap_tx)
        }
        ResolvedComputeMeta::Local { meta: local_meta } => {
            apply_compaction_or_cleanup(
                local_meta.as_ref(),
                ctx.objects.as_ref(),
                &req.repo_did,
                swap_tx,
            )
            .await?;
            if let Some(registry) = &ctx.registry {
                sync_repo_storage_bytes(local_meta.as_ref(), registry.as_ref(), &req.repo_did)
                    .await;
            }
            None
        }
    };

    Ok(CompactionSummary {
        new_pack_id: Some(new_pack_id),
        packs_merged: packs_retired,
        packs_retired,
        objects_kept,
        objects_pruned,
        bytes_written,
        bytes_reclaimed,
        swap_tx: returned_swap_tx,
    })
}

/// Discovers, fetches, unpacks, and persists a remote Git repository's
/// packfile and refs for fork or external import offload.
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
            ref_prefixes: &req.ref_prefixes,
            public_heads_and_tags_only: false,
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
        &pack_bytes,
        &pack_id,
        fetched.object_format,
        ctx.pack_limits,
        None,
        &fetched.wants,
    )
    .await?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.repo_did, &pack_id);
    ctx.objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await?;
    let (objects, commits, index_key) = match spill_pack_index_if_large(
        ctx,
        &req.repo_did,
        &pack_id,
        ingested.objects,
        ingested.commits,
    )
    .await
    {
        Ok(spilled) => spilled,
        Err(err) => {
            delete_uploaded_pack_best_effort(ctx, &req.repo_did, &pack_key).await;
            return Err(err);
        }
    };

    Ok(RemoteSyncSummary {
        object_format: fetched.object_format,
        default_branch: fetched.default_branch,
        pack: Some(PreparedPackSummary {
            pack_id,
            byte_size,
            object_count: ingested.object_count,
            pack_key: Some(pack_key),
            objects,
            commits,
            index_key,
        }),
        refs: fetched.refs,
    })
}

/// Builds a self-contained packfile for `req.dest_repo_did` from a staged
/// snapshot of `req.source_repo_did` and persists it to shared object storage.
pub async fn execute_local_fork(
    ctx: &ComputeContext,
    req: LocalForkRequest,
) -> CoreResult<RemoteSyncSummary> {
    let resolved = resolve_compute_meta(
        ctx,
        &req.source_repo_did,
        Some(req.snapshot_key),
        Some(req.object_format),
    )
    .await?;
    let meta = resolved.reader();

    let src_refs = meta.list_refs(&req.source_repo_did).await?;
    let public_refs: BTreeMap<RefName, Oid> = src_refs
        .refs
        .into_iter()
        .filter(|(name, _)| name.is_head() || name.is_tag())
        .collect();

    if public_refs.is_empty() {
        return Ok(RemoteSyncSummary {
            object_format: req.object_format,
            default_branch: Some(src_refs.default_branch),
            pack: None,
            refs: BTreeMap::new(),
        });
    }

    let mut seen_wants = HashSet::new();
    let mut wants = Vec::new();
    for &oid in public_refs.values() {
        if !oid.is_null() && seen_wants.insert(oid) {
            wants.push(oid);
        }
    }
    if wants.is_empty() {
        return Ok(RemoteSyncSummary {
            object_format: req.object_format,
            default_branch: Some(src_refs.default_branch),
            pack: None,
            refs: public_refs,
        });
    }

    let reader = PackObjectReader::new(
        req.source_repo_did,
        req.object_format,
        meta,
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );
    reader.prefer_whole_pack_cache();

    let built = build_pack(
        &reader,
        &PackBuildRequest {
            wants: wants.clone(),
            haves: Vec::new(),
            filter: FetchFilter::None,
            shallow: Vec::new(),
            deepen: DeepenSpec::default(),
        },
    )
    .await?;

    let pack_id = ctx.next_pack_id();
    let ingested = ingest_pack(
        &built.pack_bytes,
        &pack_id,
        req.object_format,
        ctx.pack_limits,
        None,
        &wants,
    )
    .await?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.dest_repo_did, &pack_id);
    ctx.objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await?;
    let (objects, commits, index_key) = match spill_pack_index_if_large(
        ctx,
        &req.dest_repo_did,
        &pack_id,
        ingested.objects,
        ingested.commits,
    )
    .await
    {
        Ok(spilled) => spilled,
        Err(err) => {
            delete_uploaded_pack_best_effort(ctx, &req.dest_repo_did, &pack_key).await;
            return Err(err);
        }
    };

    Ok(RemoteSyncSummary {
        object_format: req.object_format,
        default_branch: Some(src_refs.default_branch),
        pack: Some(PreparedPackSummary {
            pack_id,
            byte_size,
            object_count: ingested.object_count,
            pack_key: Some(pack_key),
            objects,
            commits,
            index_key,
        }),
        refs: public_refs,
    })
}

/// Executes a `git-upload-pack` request against a staged snapshot or local
/// metadata and returns raw Git Smart HTTP wire response bytes.
pub async fn execute_upload_pack(
    ctx: &ComputeContext,
    repo_did: RepoDid,
    object_format: ObjectFormat,
    snapshot_key: Option<String>,
    body: &[u8],
) -> CoreResult<Bytes> {
    let resolved = resolve_compute_meta(ctx, &repo_did, snapshot_key, Some(object_format)).await?;
    let meta = resolved.reader();
    let parsed = parse_upload_pack_request(body, object_format)?;
    let reader = PackObjectReader::new(
        repo_did.clone(),
        object_format,
        Arc::clone(&meta),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    );

    build_upload_pack_reply(meta.as_ref(), &repo_did, &reader, parsed).await
}

/// Executes a repository archive build (`tar.gz`, `zip`, or `tar`) against a
/// staged snapshot or local metadata using native read budgets.
pub async fn execute_archive(
    ctx: &ComputeContext,
    repo_did: RepoDid,
    object_format: ObjectFormat,
    snapshot_key: Option<String>,
    params: GetArchiveParams,
) -> CoreResult<ArchiveData> {
    let resolved = resolve_compute_meta(ctx, &repo_did, snapshot_key, Some(object_format)).await?;
    let meta = resolved.reader();
    #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
    let reader: Arc<dyn GitObjectReader> = Arc::new(PackObjectReader::new(
        repo_did.clone(),
        object_format,
        Arc::clone(&meta),
        Arc::clone(&ctx.objects),
        ctx.pack_limits,
    ));
    let engine = GitReadEngine::new(repo_did, reader, meta)
        .with_clock(Arc::clone(&ctx.clock))
        .with_budgets(ReadBudgets::native_default());

    Ok(engine.get_archive(params).await?)
}
