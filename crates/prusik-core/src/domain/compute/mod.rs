//! Unified Git compute executors shared between [`crate::KnotService`] and
//! stateless/native compute workers (`/_internal/compute/*`).
//!
//! Includes [`SnapshotGitMetaReader`] ([`snapshot`]), snapshot staging, local
//! pack-budget checks, compaction orchestration, ref-update previewing, and
//! shared local/offload domain executors ([`executors`]).

mod executors;
mod snapshot;

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
pub use executors::{
    UploadPackNegotiation, build_local_fork_pack, execute_archive, execute_compact,
    execute_local_fork, execute_receive_pack, execute_remote_sync, execute_upload_pack,
    execute_upload_pack_plan, maybe_offload_archive, peel_public_tags,
    plan_upload_pack_negotiation, run_compact_pass, store_pack_inline_or_remote,
    upload_pack_may_need_pack_build,
};
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, PackObjectReader, ReceiveCommand, RefClassification,
    RefStatus, RemoteDiscovery, bundle_object_key, discover_remote_refs, fetch_remote_pack,
    ingest_pack, pack_object_key,
};
use prusik_ports::{
    Clock, CompactionIndex, CompactionRequest, CompactionSummary, CompactionSwapTx, Entropy,
    GitMetaReader, HostedRepo, HttpClient, ObjectStore, PackIndex, PackMeta, PackState, PushPack,
    RefSnapshot, RefUpdate, RejectedRefCommand, RemoteSyncAuth, RepoMetaStore,
    decode_git_snapshot_ndjson_gz, refs_snapshot_digest, staged_snapshot_key,
};
use prusik_types::{
    BranchName, ObjectFormat, Oid, PackLimits, RefName, RefTransition, RepoDid, Tid, WireError,
};
pub use snapshot::SnapshotGitMetaReader;
use url::Url;

use crate::KnotService;
use crate::http_types::CoreResult;

// Best-effort object cleanup & compaction commit rollback.

/// Best-effort batch deletion of object-store keys, logging a warning on error.
async fn delete_objects_best_effort(
    objects: &dyn ObjectStore,
    repo: &RepoDid,
    keys: &[String],
    context: &str,
) {
    if keys.is_empty() {
        return;
    }

    if let Err(err) = objects.delete_batch(keys).await {
        tracing::warn!(repo = %repo, keys = ?keys, context, error = %err, "failed to delete object-store artifacts");
    }
}

/// Best-effort deletion of temporary staged object-store keys on `svc`.
pub async fn delete_staged_objects_best_effort(svc: &KnotService, repo: &RepoDid, keys: &[String]) {
    delete_objects_best_effort(svc.objects.as_ref(), repo, keys, "staged cleanup").await;
}

/// Applies `swap_tx` via [`RepoMetaStore::apply_compaction`], deleting any
/// newly uploaded remote L1 pack object best-effort if the metadata commit
/// fails.
async fn apply_compaction_or_cleanup(
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
    repo: &RepoDid,
    swap_tx: CompactionSwapTx,
) -> CoreResult<()> {
    let mut cleanup_keys = Vec::new();
    if swap_tx.new_pack.inline_bytes.is_none() {
        cleanup_keys.push(pack_object_key(repo, &swap_tx.new_pack.pack_id));
        if swap_tx.new_pack.clean {
            cleanup_keys.push(bundle_object_key(repo, &swap_tx.new_pack.pack_id));
        }
    }

    if let Err(err) = meta.apply_compaction(repo, swap_tx).await {
        delete_objects_best_effort(objects, repo, &cleanup_keys, "compaction rollback").await;
        return Err(WireError::from(err));
    }

    Ok(())
}

// Stateless ComputeContext & snapshot loading.

/// Pure stateless execution context passed into the unified compute executors
/// by native compute HTTP servers (`/_internal/compute/*`) and SSH backends.
#[derive(Clone)]
pub struct ComputeContext {
    pub objects: Arc<dyn ObjectStore>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub pack_limits: PackLimits,
}

impl ComputeContext {
    /// Generates a fresh monotonic TID for naming newly ingested or compacted
    /// packfiles.
    pub fn next_pack_id(&self) -> String {
        let mut rand_bytes = [0u8; 2];
        if let Err(err) = self.entropy.fill_bytes(&mut rand_bytes) {
            tracing::warn!(
                error = %err,
                "entropy source failed while generating pack ID; falling back to clock-derived seed"
            );
            rand_bytes = (self.clock.now_unix_micros() as u16).to_be_bytes();
        }

        let clock_id = u16::from_be_bytes(rand_bytes) & 0x03ff;

        Tid::from_parts(self.clock.now_unix_micros(), clock_id)
            .map(|t| t.to_string())
            .unwrap_or_else(|_| format!("pack-{}", self.clock.now_unix_micros()))
    }

    async fn load_pack_reader(
        &self,
        repo_did: &RepoDid,
        snapshot_key: &str,
        object_format: ObjectFormat,
    ) -> CoreResult<(Arc<dyn GitMetaReader>, PackObjectReader)> {
        let meta: Arc<dyn GitMetaReader> =
            load_snapshot_reader(self, repo_did, snapshot_key, Some(object_format)).await?;
        let reader = PackObjectReader::new(
            repo_did.clone(),
            object_format,
            Arc::clone(&meta),
            Arc::clone(&self.objects),
            self.pack_limits,
        );

        Ok((meta, reader))
    }
}

/// Loads and validates a staged [`prusik_ports::RepoGitSnapshot`] from object
/// storage into a [`SnapshotGitMetaReader`].
pub async fn load_snapshot_reader(
    ctx: &ComputeContext,
    repo_did: &RepoDid,
    snapshot_key: &str,
    expected_format: Option<ObjectFormat>,
) -> CoreResult<Arc<SnapshotGitMetaReader>> {
    let bytes = ctx.objects.get(snapshot_key).await?.ok_or_else(|| {
        WireError::not_found(format!("git snapshot object {snapshot_key:?} not found"))
    })?;
    let snapshot = decode_git_snapshot_ndjson_gz(&bytes).map_err(|e| {
        WireError::invalid_request(format!("invalid git snapshot at {snapshot_key:?}: {e}"))
    })?;

    if let Some(expected) = expected_format
        && snapshot.object_format != expected
    {
        return Err(WireError::invalid_request(format!(
            "git snapshot object_format {} does not match request format {expected}",
            snapshot.object_format
        )));
    }

    Ok(Arc::new(SnapshotGitMetaReader::new(
        repo_did.clone(),
        snapshot,
    )))
}

// Shared receive-pack classification, pack ingestion, ref preview & remote-sync
// helpers.

pub struct ClassifiedReceiveCommands {
    pub ref_updates: Vec<RefUpdate>,
    pub rejected_commands: Vec<RejectedRefCommand>,
    pub required_targets: Vec<Oid>,
    pub statuses: Vec<RefStatus>,
}

pub fn validate_ref_update_policy(
    default_branch: &BranchName,
    update: &RefUpdate,
) -> Result<(), &'static str> {
    if matches!(update.transition, RefTransition::Delete { .. })
        && update.name == default_branch.head_ref()
    {
        return Err("cannot delete the repository's default branch");
    }

    Ok(())
}

pub fn classify_receive_commands(
    commands: &[ReceiveCommand],
    default_branch: &BranchName,
) -> ClassifiedReceiveCommands {
    let mut ref_updates = Vec::with_capacity(commands.len());
    let mut rejected_commands = Vec::new();
    let mut required_targets = Vec::new();
    let mut statuses = Vec::with_capacity(commands.len());

    for cmd in commands {
        let rejected = match &cmd.classification {
            RefClassification::Reserved(_) => Some("ref namespace is reserved by knot"),
            RefClassification::Invalid(_) => Some("invalid ref name"),
            RefClassification::Public(_) => match cmd.to_ref_update() {
                Some(upd) => match validate_ref_update_policy(default_branch, &upd) {
                    Ok(()) => {
                        if let Some(new_oid) = upd.transition.new_oid() {
                            required_targets.push(new_oid);
                        }
                        ref_updates.push(upd);
                        statuses.push(RefStatus::ok(&cmd.raw_ref));

                        None
                    }
                    Err(reason) => Some(reason),
                },
                None => Some("empty ref transition"),
            },
        };

        if let Some(reason) = rejected {
            rejected_commands.push(RejectedRefCommand {
                raw_ref: cmd.raw_ref.clone(),
                reason: reason.to_owned(),
            });
            statuses.push(RefStatus::ng(&cmd.raw_ref, reason));
        }
    }

    ClassifiedReceiveCommands {
        ref_updates,
        rejected_commands,
        required_targets,
        statuses,
    }
}

/// Applies `updates` in-memory to a [`RefSnapshot`] to compute the post-push
/// ref state.
pub fn apply_ref_updates_preview(snapshot: &RefSnapshot, updates: &[RefUpdate]) -> RefSnapshot {
    let mut next = snapshot.clone();
    for upd in updates {
        match upd.transition {
            RefTransition::Create { new } | RefTransition::Advance { new, .. } => {
                next.refs.insert(upd.name.clone(), new);
            }
            RefTransition::Delete { .. } => {
                next.refs.remove(&upd.name);
            }
        }
    }

    next
}

/// Extracts public head/tag refs and deduplicated non-null target OIDs from a
/// [`RemoteDiscovery`].
pub fn extract_public_refs_and_oids(
    discovery: &RemoteDiscovery,
) -> (BTreeMap<RefName, Oid>, Vec<Oid>) {
    let mut refs = BTreeMap::new();
    let mut seen = HashSet::new();
    let mut oids = Vec::new();

    for remote_ref in &discovery.refs {
        let Some(oid) = remote_ref.oid else { continue };
        let Ok(ref_name) = RefName::new(&remote_ref.name) else {
            continue;
        };
        if !(ref_name.is_head() || ref_name.is_tag()) {
            continue;
        }

        refs.insert(ref_name, oid);

        if !oid.is_null() && seen.insert(oid) {
            oids.push(oid);
        }
    }

    (refs, oids)
}

/// Parameters for [`ingest_and_store_pack`].
pub struct PackIngestSpec<'a> {
    pub object_format: ObjectFormat,
    pub level: u8,
    pub clean_if_remote: bool,
    pub reader: Option<&'a PackObjectReader>,
    pub required_targets: &'a [Oid],
}

/// Phase-tagged error returned by [`ingest_and_store_pack`] so receive-pack
/// maps quota, unpack, and object-storage failures onto their exact wire
/// shapes while other callers convert directly to [`WireError`].
pub enum PackIngestError {
    Quota(WireError),
    Unpack(prusik_git::GitError),
    Storage(prusik_ports::PortError),
}

impl From<PackIngestError> for WireError {
    fn from(err: PackIngestError) -> Self {
        match err {
            PackIngestError::Quota(e) => e,
            PackIngestError::Unpack(e) => Self::from(e),
            PackIngestError::Storage(e) => Self::from(e),
        }
    }
}

/// Ingests `pack_bytes`, checks quota if expanded, persists inline or to
/// object storage, and constructs a [`PushPack`] plus optional remote key.
pub async fn ingest_and_store_pack(
    svc: &KnotService,
    repo: &HostedRepo,
    pack_bytes: Bytes,
    spec: PackIngestSpec<'_>,
) -> Result<(PushPack, Option<String>), PackIngestError> {
    let raw_len = pack_bytes.len() as u64;
    svc.enforce_storage_quota(repo, raw_len)
        .await
        .map_err(PackIngestError::Quota)?;

    let pack_id = svc.next_tid().to_string();
    let ingested = ingest_pack(
        pack_bytes,
        &pack_id,
        spec.object_format,
        svc.config.pack_limits,
        spec.reader,
        spec.required_targets,
    )
    .await
    .map_err(PackIngestError::Unpack)?;

    let byte_size = ingested.pack_bytes.len() as u64;
    if byte_size > raw_len {
        svc.enforce_storage_quota(repo, byte_size)
            .await
            .map_err(PackIngestError::Quota)?;
    }

    let (inline_bytes, remote_key) = store_pack_inline_or_remote(
        svc.objects.as_ref(),
        &repo.did,
        &pack_id,
        ingested.pack_bytes,
    )
    .await
    .map_err(PackIngestError::Storage)?;

    let meta = PackMeta {
        pack_id,
        level: spec.level,
        byte_size,
        object_count: ingested.object_count,
        clean: spec.clean_if_remote && inline_bytes.is_none() && byte_size > 0,
        inline_bytes,
        state: PackState::Active,
        created_at_secs: svc.now_unix_seconds(),
    };

    Ok((
        PushPack {
            meta,
            index: PackIndex::Inline {
                objects: ingested.objects,
                commits: ingested.commits,
            },
        },
        remote_key,
    ))
}

pub struct FetchedRemoteRepo {
    pub object_format: ObjectFormat,
    pub default_branch: Option<BranchName>,
    pub refs: BTreeMap<RefName, Oid>,
    wants: Vec<Oid>,
    pub pack_bytes: Option<Bytes>,
}

pub struct RemoteFetchOptions<'a> {
    pub expected_format: Option<ObjectFormat>,
    pub limits: &'a PackLimits,
    pub prefetched: Option<RemoteDiscovery>,
}

pub async fn fetch_remote_pack_and_refs(
    http: &dyn HttpClient,
    url: &Url,
    auth: &RemoteSyncAuth,
    opts: RemoteFetchOptions<'_>,
) -> CoreResult<FetchedRemoteRepo> {
    let discovery = match opts.prefetched {
        Some(disc) => disc,
        None => discover_remote_refs(http, url, auth).await?,
    };

    if let Some(expected) = opts.expected_format
        && expected != discovery.object_format
    {
        return Err(WireError::invalid_request(format!(
            "remote repository object format ({}) does not match expected format ({expected})",
            discovery.object_format
        )));
    }

    let (refs, wants) = extract_public_refs_and_oids(&discovery);
    let default_branch = discovery.default_branch();

    let pack_bytes = if wants.is_empty() {
        None
    } else {
        Some(fetch_remote_pack(http, url, auth, &discovery, &wants, &[], opts.limits).await?)
    };

    Ok(FetchedRemoteRepo {
        object_format: discovery.object_format,
        default_branch,
        refs,
        wants,
        pack_bytes,
    })
}

// Service snapshot staging, local budget check & compaction orchestration.

pub async fn stage_git_snapshot(
    svc: &KnotService,
    repo: &RepoDid,
    include_commits: bool,
) -> CoreResult<String> {
    let snapshot_key = staged_snapshot_key(repo, &svc.next_tid());
    svc.meta
        .stage_git_snapshot(repo, &snapshot_key, include_commits)
        .await?;

    Ok(snapshot_key)
}

pub async fn repo_exceeds_local_pack_budget(svc: &KnotService, repo: &RepoDid) -> CoreResult<bool> {
    let packs = svc.meta.list_pack_headers(repo).await?;
    let (active_bytes, active_objects) = packs
        .iter()
        .filter(|p| p.state == PackState::Active)
        .fold((0u64, 0u64), |(b, o), p| {
            (
                b.saturating_add(p.byte_size),
                o.saturating_add(p.object_count),
            )
        });

    Ok(active_bytes > svc.config.compute_offload_threshold_bytes
        || active_objects > svc.config.pack_limits.max_objects as u64)
}

fn snapshot_refs_digest(refs: &RefSnapshot) -> String {
    refs_snapshot_digest(refs.refs.iter().map(|(k, v)| (k.as_str(), v)))
}

/// Runs LSM packfile compaction and reachability GC for `repo`.
pub async fn run_compaction(svc: &KnotService, repo: &RepoDid) -> CoreResult<CompactionSummary> {
    let hosted = svc.hosted_repo(repo).await?;
    let expected_refs_digest = snapshot_refs_digest(&svc.meta.list_refs(repo).await?);

    let (summary, swap_tx, staged_index_key) = if let Some(offload) = &svc.config.compute_offload {
        let snapshot_key = stage_git_snapshot(svc, repo, true).await?;
        let offload_res = offload
            .run_compaction(CompactionRequest {
                repo_did: repo.clone(),
                object_format: hosted.object_format,
                snapshot_key: snapshot_key.clone(),
            })
            .await;
        delete_staged_objects_best_effort(svc, repo, &[snapshot_key]).await;
        let res = offload_res?;
        let Some(plan) = res.plan else {
            svc.sync_repo_storage_bytes(repo).await;
            return Ok(res.summary);
        };

        let index_key = match &plan.objects {
            CompactionIndex::Inline { .. } => None,
            CompactionIndex::Staged { index_key } => Some(index_key.clone()),
        };

        let retiring_at = svc
            .now_unix_seconds()
            .saturating_add_secs(svc.config.compaction_policy.retire_grace_secs);

        (res.summary, plan.into_swap_tx(retiring_at), index_key)
    } else {
        let new_pack_id = format!("l1-{}", svc.next_tid());
        let reader = svc.pack_reader(&hosted);

        let Some(pass) = run_compact_pass(
            svc.meta.as_ref(),
            svc.objects.as_ref(),
            repo,
            &reader,
            &new_pack_id,
        )
        .await?
        else {
            return Ok(CompactionSummary::default());
        };

        let now = svc.now_unix_seconds();
        let retiring_at = now.saturating_add_secs(svc.config.compaction_policy.retire_grace_secs);

        (
            pass.summary,
            pass.compacted
                .into_swap_tx(now, retiring_at, DEFAULT_INLINE_PACK_THRESHOLD_BYTES),
            None,
        )
    };

    let mut swap_tx = swap_tx;
    swap_tx.expected_refs_digest = Some(expected_refs_digest);
    let apply_res =
        apply_compaction_or_cleanup(svc.meta.as_ref(), svc.objects.as_ref(), repo, swap_tx).await;

    if let Some(key) = staged_index_key {
        delete_staged_objects_best_effort(svc, repo, &[key]).await;
    }

    apply_res?;
    svc.sync_repo_storage_bytes(repo).await;

    Ok(summary)
}
