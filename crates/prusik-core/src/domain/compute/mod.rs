//! Unified Git compute executors shared between [`crate::KnotService`] and
//! stateless/native compute workers (`/_internal/compute/*`).
//!
//! Includes [`SnapshotGitMetaReader`] (implementing [`GitMetaReader`] over a
//! [`RepoGitSnapshot`]), snapshot staging, local pack-budget checks,
//! compaction orchestration, ref-update previewing, and domain executors in
//! [`executors`].

mod executors;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
pub(crate) use executors::{build_upload_pack_reply, find_common_haves, peel_public_tags};
pub use executors::{
    execute_archive, execute_compact, execute_ingest_pack, execute_local_fork,
    execute_receive_pack, execute_remote_sync, execute_upload_pack,
};
use prusik_git::{
    CompactionPolicy, ReceiveCommand, RefClassification, RefStatus, RemoteDiscovery,
    discover_remote_refs, fetch_remote_pack, pack_object_key,
};
use prusik_ports::{
    Clock, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionRequest, CompactionSummary,
    CompactionSwapTx, Entropy, GitMetaReader, HttpClient, ObjectStore, PackLocation, PackMeta,
    PackState, PortError, PutOptions, RefSnapshot, RefUpdate, RegistryStore, RejectedRefCommand,
    RemoteSyncAuth, RepoGitSnapshot, RepoMetaStore, decode_staged_pack_index_ndjson,
    paginate_commits, portable_async_trait, walk_commit_graph_from_tip,
};
use prusik_types::{
    BranchName, ObjectFormat, Oid, PackLimits, RefName, RefTransition, RepoDid, Tid, UnixSeconds,
    WireError,
};
use url::Url;

use crate::KnotService;
use crate::http_types::CoreResult;

// Read-only GitMetaReader over RepoGitSnapshot.

/// Read-only in-memory [`GitMetaReader`] constructed from a
/// [`RepoGitSnapshot`], allowing compute workers to execute pack ingestion,
/// compaction, forks, upload-pack, and archives statelessly against shared
/// object storage with zero local SQLite state.
pub struct SnapshotGitMetaReader {
    repo_did: RepoDid,
    snapshot: RepoGitSnapshot,
    default_branch: BranchName,
    objects: HashMap<Oid, PackLocation>,
    commits: HashMap<Oid, CommitRow>,
}

impl SnapshotGitMetaReader {
    pub fn new(repo_did: RepoDid, snapshot: RepoGitSnapshot) -> Self {
        let default_branch = snapshot
            .default_branch
            .clone()
            .unwrap_or_else(|| BranchName::new("main").unwrap());
        let mut objects = HashMap::with_capacity(snapshot.objects.len());
        for loc in &snapshot.objects {
            objects.insert(loc.oid, loc.clone());
        }
        let mut commits = HashMap::with_capacity(snapshot.commits.len());
        for row in &snapshot.commits {
            commits.insert(row.oid, row.clone());
        }

        Self {
            repo_did,
            snapshot,
            default_branch,
            objects,
            commits,
        }
    }

    pub const fn object_format(&self) -> ObjectFormat {
        self.snapshot.object_format
    }
}

#[portable_async_trait]
impl GitMetaReader for SnapshotGitMetaReader {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }
        Ok(RefSnapshot {
            default_branch: self.default_branch.clone(),
            refs: self.snapshot.refs.clone(),
        })
    }

    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }
        let mut found = Vec::new();
        let mut seen = HashSet::new();
        let mut frontier = Vec::new();
        for &oid in oids {
            if seen.insert(oid) {
                frontier.push(oid);
            }
        }
        for depth in 0..=max_delta_depth {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for oid in frontier {
                let Some(loc) = self.objects.get(&oid) else {
                    continue;
                };
                if depth < max_delta_depth
                    && let Some(base) = loc.delta_base
                    && seen.insert(base)
                {
                    next.push(base);
                }
                found.push(loc.clone());
            }
            frontier = next;
        }
        Ok(found)
    }

    async fn list_packs(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }
        Ok(self.snapshot.packs.clone())
    }

    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }
        Ok(self
            .snapshot
            .packs
            .iter()
            .map(|p| PackMeta {
                inline_bytes: None,
                ..p.clone()
            })
            .collect())
    }

    async fn prefetch_commit_graph(
        &self,
        repo: &RepoDid,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<Vec<CommitRow>, PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }
        if starts.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let stop_set: HashSet<Oid> = stop_at.iter().copied().collect();
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        for &oid in starts {
            if seen.insert(oid) {
                queue.push_back(oid);
            }
        }
        let mut out = Vec::new();
        while let Some(oid) = queue.pop_front() {
            if out.len() >= limit {
                break;
            }
            let Some(row) = self.commits.get(&oid).cloned() else {
                continue;
            };
            if !stop_set.contains(&oid) {
                for &parent in &row.parents {
                    if seen.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
            out.push(row);
        }
        Ok(out)
    }

    async fn query_commits(
        &self,
        repo: &RepoDid,
        query: CommitGraphQuery,
    ) -> Result<CommitGraphPage, PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }
        if let Some(tip) = query.tip {
            walk_commit_graph_from_tip(tip, query.cursor, query.limit, |oid| {
                Ok(self.commits.get(&oid).cloned())
            })
        } else {
            let mut all: Vec<&CommitRow> = self.commits.values().collect();
            all.sort_by(|a, b| {
                b.committer_time
                    .cmp(&a.committer_time)
                    .then_with(|| a.oid.cmp(&b.oid))
            });
            paginate_commits(
                query.cursor,
                query.limit,
                all.into_iter().map(Ok),
                |row| row.oid,
                Clone::clone,
            )
        }
    }
}

// Shared storage-usage sync & compaction commit rollback helpers.

/// Best-effort sync of a repository's exact `StorageUsage::total_bytes` into
/// [`RegistryStore::update_repo_storage_bytes`].
pub(super) async fn sync_repo_storage_bytes(
    meta: &dyn RepoMetaStore,
    registry: &dyn RegistryStore,
    repo: &RepoDid,
) {
    match meta.storage_usage(repo).await {
        Ok(usage) => {
            if let Err(err) = registry
                .update_repo_storage_bytes(repo, usage.total_bytes())
                .await
            {
                tracing::warn!(
                    repo = %repo,
                    error = %err,
                    "failed to sync repo storage bytes to registry"
                );
            }
        }
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "failed to read repo storage usage for registry sync"
            );
        }
    }
}

/// Applies `swap_tx` via [`RepoMetaStore::apply_compaction`], deleting any
/// newly uploaded remote L1 pack object best-effort if the metadata commit
/// fails.
pub(super) async fn apply_compaction_or_cleanup(
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
    repo: &RepoDid,
    mut swap_tx: CompactionSwapTx,
) -> CoreResult<()> {
    let remote_key = swap_tx
        .new_pack
        .inline_bytes
        .is_none()
        .then(|| pack_object_key(repo, &swap_tx.new_pack.pack_id));

    let res: CoreResult<()> = async {
        if !meta.supports_staged_indexes()
            && let Some(index_key) = swap_tx.index_key.take()
        {
            let bytes = objects.get(&index_key).await?.ok_or_else(|| {
                WireError::not_found(format!("staged pack index object {index_key:?} not found"))
            })?;
            let (new_objects, _) =
                decode_staged_pack_index_ndjson(&swap_tx.new_pack.pack_id, &bytes)?;
            swap_tx.new_objects = new_objects;
        }
        meta.apply_compaction(repo, swap_tx).await?;
        Ok(())
    }
    .await;

    if let Err(err) = res {
        if let Some(key) = remote_key
            && let Err(del_err) = objects.delete_batch(std::slice::from_ref(&key)).await
        {
            tracing::warn!(
                repo = %repo,
                key = %key,
                error = %del_err,
                "failed to delete uncommitted compacted pack after apply_compaction error"
            );
        }
        return Err(err);
    }

    Ok(())
}

// ComputeContext & metadata resolution.

/// Shared execution context passed into the unified compute executors by both
/// [`crate::KnotService`] and native compute HTTP servers.
///
/// Stateless `prusik compute` deployments leave `meta` and `registry` as `None`
/// and operate solely over staged [`RepoGitSnapshot`] objects in `objects`.
#[derive(Clone)]
pub struct ComputeContext {
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Option<Arc<dyn RepoMetaStore>>,
    pub registry: Option<Arc<dyn RegistryStore>>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub compaction_policy: CompactionPolicy,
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
}

/// Builds a [`ComputeContext`] backed by `svc`'s port handles.
pub fn compute_context(svc: &KnotService) -> ComputeContext {
    ComputeContext {
        objects: Arc::clone(&svc.objects),
        meta: Some(Arc::clone(&svc.meta)),
        registry: Some(Arc::clone(&svc.registry)),
        http: Arc::clone(&svc.http),
        clock: Arc::clone(&svc.clock),
        entropy: Arc::clone(&svc.entropy),
        compaction_policy: svc.config.compaction_policy,
        pack_limits: svc.config.pack_limits,
    }
}

pub(super) enum ResolvedComputeMeta {
    Stateless { reader: Arc<SnapshotGitMetaReader> },
    Local { meta: Arc<dyn RepoMetaStore> },
}

impl ResolvedComputeMeta {
    pub(super) fn reader(&self) -> Arc<dyn GitMetaReader> {
        match self {
            Self::Stateless { reader } => Arc::clone(reader) as Arc<dyn GitMetaReader>,
            Self::Local { meta } => Arc::clone(meta) as Arc<dyn GitMetaReader>,
        }
    }

    pub(super) fn snapshot_format(&self) -> Option<ObjectFormat> {
        match self {
            Self::Stateless { reader } => Some(reader.object_format()),
            Self::Local { .. } => None,
        }
    }
}

pub(super) async fn resolve_compute_meta(
    ctx: &ComputeContext,
    repo_did: &RepoDid,
    snapshot_key: Option<String>,
    expected_format: Option<ObjectFormat>,
) -> CoreResult<ResolvedComputeMeta> {
    if let Some(key) = snapshot_key {
        let bytes = ctx.objects.get(&key).await?.ok_or_else(|| {
            WireError::not_found(format!("git snapshot object {key:?} not found"))
        })?;
        let snapshot: RepoGitSnapshot = serde_json::from_slice(&bytes).map_err(|e| {
            WireError::invalid_request(format!("invalid git snapshot JSON at {key:?}: {e}"))
        })?;
        if let Some(expected) = expected_format
            && snapshot.object_format != expected
        {
            return Err(WireError::invalid_request(format!(
                "git snapshot object_format {} does not match request format {expected}",
                snapshot.object_format
            )));
        }

        return Ok(ResolvedComputeMeta::Stateless {
            reader: Arc::new(SnapshotGitMetaReader::new(repo_did.clone(), snapshot)),
        });
    }

    let Some(meta) = &ctx.meta else {
        return Err(WireError::invalid_request(
            "stateless compute request requires a git snapshot_key",
        ));
    };

    Ok(ResolvedComputeMeta::Local {
        meta: Arc::clone(meta),
    })
}

// Shared receive-pack classification, ref preview & remote-sync helpers.

pub(crate) struct ClassifiedReceiveCommands {
    pub(crate) ref_updates: Vec<RefUpdate>,
    pub(crate) rejected_commands: Vec<RejectedRefCommand>,
    pub(crate) required_targets: Vec<Oid>,
    pub(crate) statuses: Vec<RefStatus>,
    pub(crate) had_rejected_command: bool,
}

pub(crate) fn classify_receive_commands(commands: &[ReceiveCommand]) -> ClassifiedReceiveCommands {
    let mut ref_updates = Vec::with_capacity(commands.len());
    let mut rejected_commands = Vec::new();
    let mut required_targets = Vec::new();
    let mut statuses = Vec::with_capacity(commands.len());
    let mut had_rejected_command = false;

    for cmd in commands {
        match &cmd.classification {
            RefClassification::Reserved(_) => {
                had_rejected_command = true;
                let reason = "ref namespace is reserved by knot";
                rejected_commands.push(RejectedRefCommand {
                    raw_ref: cmd.raw_ref.clone(),
                    reason: reason.to_owned(),
                });
                statuses.push(RefStatus::ng(&cmd.raw_ref, reason));
            }
            RefClassification::Invalid(_) => {
                had_rejected_command = true;
                let reason = "invalid ref name";
                rejected_commands.push(RejectedRefCommand {
                    raw_ref: cmd.raw_ref.clone(),
                    reason: reason.to_owned(),
                });
                statuses.push(RefStatus::ng(&cmd.raw_ref, reason));
            }
            RefClassification::Public(_) => {
                if let Some(upd) = cmd.to_ref_update() {
                    if let Some(new_oid) = upd.transition.new_oid() {
                        required_targets.push(new_oid);
                    }
                    ref_updates.push(upd);
                    statuses.push(RefStatus::ok(&cmd.raw_ref));
                } else {
                    let reason = "empty ref transition";
                    rejected_commands.push(RejectedRefCommand {
                        raw_ref: cmd.raw_ref.clone(),
                        reason: reason.to_owned(),
                    });
                    statuses.push(RefStatus::ng(&cmd.raw_ref, reason));
                }
            }
        }
    }

    ClassifiedReceiveCommands {
        ref_updates,
        rejected_commands,
        required_targets,
        statuses,
        had_rejected_command,
    }
}

/// Applies `updates` in-memory to a [`RefSnapshot`] to compute the post-push
/// ref state.
pub(crate) fn apply_ref_updates_preview(
    snapshot: &RefSnapshot,
    updates: &[RefUpdate],
) -> RefSnapshot {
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

pub(crate) struct FetchedRemoteRepo {
    pub(crate) object_format: ObjectFormat,
    pub(crate) default_branch: Option<BranchName>,
    pub(crate) refs: BTreeMap<RefName, Oid>,
    pub(crate) wants: Vec<Oid>,
    pub(crate) pack_bytes: Option<Bytes>,
}

pub(crate) struct RemoteFetchOptions<'a> {
    pub(crate) expected_format: Option<ObjectFormat>,
    pub(crate) ref_prefixes: &'a [String],
    pub(crate) public_heads_and_tags_only: bool,
    pub(crate) limits: &'a PackLimits,
    pub(crate) prefetched: Option<RemoteDiscovery>,
}

pub(crate) async fn fetch_remote_pack_and_refs(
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

    let mut refs = BTreeMap::new();
    let mut seen_wants = HashSet::new();
    let mut wants = Vec::new();
    for remote_ref in &discovery.refs {
        let Some(oid) = remote_ref.oid else {
            continue;
        };
        if !opts.ref_prefixes.is_empty()
            && !opts
                .ref_prefixes
                .iter()
                .any(|prefix| remote_ref.name.starts_with(prefix))
        {
            continue;
        }
        let Ok(ref_name) = RefName::new(&remote_ref.name) else {
            continue;
        };
        if opts.public_heads_and_tags_only && !(ref_name.is_head() || ref_name.is_tag()) {
            continue;
        }
        refs.insert(ref_name, oid);
        if !oid.is_null() && seen_wants.insert(oid) {
            wants.push(oid);
        }
    }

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

/// Exports a repository's Git metadata snapshot and uploads it to
/// [`ObjectStore`] at `staging/snapshots/<repo>/<tid>.json`, preferring
/// [`RepoMetaStore::stage_git_snapshot_direct`] when the metadata backend can
/// stream directly to object storage without crossing an RPC boundary.
pub(crate) async fn stage_git_snapshot(svc: &KnotService, repo: &RepoDid) -> CoreResult<String> {
    let snapshot_key = format!("staging/snapshots/{repo}/{}.json", svc.next_tid());
    if svc
        .meta
        .stage_git_snapshot_direct(repo, &snapshot_key)
        .await?
    {
        return Ok(snapshot_key);
    }
    let snapshot = svc.meta.export_git_snapshot(repo).await?;
    let snapshot_bytes = serde_json::to_vec(&snapshot)
        .map_err(|err| WireError::internal(format!("failed to serialize git snapshot: {err}")))?;
    svc.objects
        .put(
            &snapshot_key,
            Bytes::from(snapshot_bytes),
            PutOptions {
                content_type: Some("application/json".to_owned()),
                ..PutOptions::default()
            },
        )
        .await?;

    Ok(snapshot_key)
}

/// Best-effort deletion of temporary staged object-store keys (such as
/// snapshots or uncommitted offloaded packfiles).
pub(crate) async fn delete_staged_objects_best_effort(
    svc: &KnotService,
    repo: &RepoDid,
    keys: &[String],
) {
    if keys.is_empty() {
        return;
    }
    if let Err(err) = svc.objects.delete_batch(keys).await {
        tracing::warn!(
            repo = %repo,
            keys = ?keys,
            error = %err,
            "failed to clean up staged object-store artifacts"
        );
    }
}

/// Returns `true` when `repo`'s active packs exceed the local offload byte
/// threshold or the configured local `pack_limits.max_objects` ceiling.
pub(crate) async fn repo_exceeds_local_pack_budget(
    svc: &KnotService,
    repo: &RepoDid,
) -> CoreResult<bool> {
    let packs = svc.meta.list_pack_headers(repo).await?;
    let mut active_bytes = 0u64;
    let mut active_objects = 0u64;
    for pack in &packs {
        if pack.state == PackState::Active {
            active_bytes = active_bytes.saturating_add(pack.byte_size);
            active_objects = active_objects.saturating_add(pack.object_count);
        }
    }

    Ok(active_bytes > svc.config.compute_offload_threshold_bytes
        || active_objects > svc.config.pack_limits.max_objects as u64)
}

/// Runs LSM packfile compaction and reachability GC for `repo`.
///
/// Delegates to [`prusik_ports::ComputeOffload::run_compaction`] when
/// configured, or runs [`execute_compact`] locally otherwise. Preserves all
/// refs including `refs/tngl/keep/*`, uploads consolidated L1 packs above
/// [`prusik_git::DEFAULT_INLINE_PACK_THRESHOLD_BYTES`] to [`ObjectStore`],
/// commits the swap atomically via [`RepoMetaStore::apply_compaction`], and
/// runs best-effort unverified and unreferenced Git LFS cleanup sweeps.
pub async fn run_compaction(svc: &KnotService, repo: &RepoDid) -> CoreResult<CompactionSummary> {
    let hosted = svc
        .registry
        .get_repo(repo)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;

    let summary = if let Some(offload) = &svc.config.compute_offload {
        let snapshot_key = stage_git_snapshot(svc, repo).await?;
        let req = CompactionRequest {
            repo_did: repo.clone(),
            object_format: Some(hosted.object_format),
            snapshot_key: Some(snapshot_key.clone()),
        };
        let offload_res = offload.run_compaction(req).await;
        delete_staged_objects_best_effort(svc, repo, &[snapshot_key]).await;
        let mut summary = offload_res?;
        if let Some(mut swap_tx) = summary.swap_tx.take() {
            swap_tx.retiring_at = UnixSeconds::new(
                svc.clock
                    .now_unix_seconds()
                    .saturating_add(svc.config.compaction_policy.retire_grace_secs),
            );
            let index_key = swap_tx.index_key.clone();
            let apply_res =
                apply_compaction_or_cleanup(svc.meta.as_ref(), svc.objects.as_ref(), repo, swap_tx)
                    .await;
            if let Some(key) = index_key {
                delete_staged_objects_best_effort(svc, repo, &[key]).await;
            }
            apply_res?;
        }
        svc.sync_repo_storage_bytes(repo).await;
        summary
    } else {
        let ctx = compute_context(svc);
        execute_compact(
            &ctx,
            CompactionRequest {
                repo_did: repo.clone(),
                object_format: Some(hosted.object_format),
                snapshot_key: None,
            },
        )
        .await?
    };

    match crate::domain::lfs::sweep_unverified_lfs(svc, repo).await {
        Ok(outcome) if outcome.deleted > 0 => {
            tracing::debug!(
                repo = %repo,
                deleted = outcome.deleted,
                next_due_at = ?outcome.next_due_at,
                "swept unverified LFS objects after compaction"
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "best-effort sweep_unverified_lfs failed after compaction"
            );
        }
    }
    match crate::domain::lfs::sweep_unreferenced_lfs(svc, repo).await {
        Ok(outcome) if outcome.deleted > 0 => {
            tracing::debug!(
                repo = %repo,
                deleted = outcome.deleted,
                next_due_at = ?outcome.next_due_at,
                "swept unreferenced LFS objects after compaction"
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                repo = %repo,
                error = %err,
                "best-effort sweep_unreferenced_lfs failed after compaction"
            );
        }
    }

    Ok(summary)
}
