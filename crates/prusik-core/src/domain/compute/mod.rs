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
    execute_archive, execute_compact, execute_local_fork, execute_receive_pack,
    execute_remote_sync, execute_upload_pack,
};
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, ReceiveCommand, RefClassification, RefStatus,
    RemoteDiscovery, compact_packs, discover_remote_refs, fetch_remote_pack, pack_object_key,
};
use prusik_ports::{
    Clock, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionIndex, CompactionRequest,
    CompactionSummary, CompactionSwapTx, Entropy, GitMetaReader, HttpClient, ObjectStore,
    PackLocation, PackMeta, PackState, PortError, PutOptions, RefSnapshot, RefUpdate,
    RejectedRefCommand, RemoteSyncAuth, RepoGitSnapshot, RepoMetaStore,
    decode_git_snapshot_ndjson_gz, paginate_commits, portable_async_trait, refs_snapshot_digest,
    staged_snapshot_key, walk_commit_graph_from_tip,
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
    default_branch: BranchName,
    refs: BTreeMap<RefName, Oid>,
    packs: Vec<PackMeta>,
    objects: HashMap<Oid, PackLocation>,
    commits: HashMap<Oid, CommitRow>,
}

impl SnapshotGitMetaReader {
    pub fn new(repo_did: RepoDid, snapshot: RepoGitSnapshot) -> Self {
        let RepoGitSnapshot {
            object_format: _,
            default_branch,
            refs,
            packs,
            objects: snapshot_objects,
            commits: snapshot_commits,
        } = snapshot;
        let default_branch = default_branch.unwrap_or_else(|| BranchName::new("main").unwrap());
        let mut objects = HashMap::with_capacity(snapshot_objects.len());
        for loc in snapshot_objects {
            objects.insert(loc.oid, loc);
        }
        let mut commits = HashMap::with_capacity(snapshot_commits.len());
        for row in snapshot_commits {
            commits.insert(row.oid, row);
        }

        Self {
            repo_did,
            default_branch,
            refs,
            packs,
            objects,
            commits,
        }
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
            refs: self.refs.clone(),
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
        Ok(self.packs.clone())
    }

    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }
        Ok(self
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

    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError> {
        if repo != &self.repo_did {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        }
        if !self.commits.contains_key(&tip) {
            return Ok(0);
        }
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        seen.insert(tip);
        queue.push_back(tip);
        let mut count = 0u64;
        while let Some(oid) = queue.pop_front() {
            let Some(row) = self.commits.get(&oid) else {
                continue;
            };
            count += 1;
            for &parent in &row.parents {
                if seen.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }
        Ok(count)
    }
}

// Compaction commit rollback helper.

/// Applies `swap_tx` via [`RepoMetaStore::apply_compaction`], deleting any
/// newly uploaded remote L1 pack object best-effort if the metadata commit
/// fails.
async fn apply_compaction_or_cleanup(
    meta: &dyn RepoMetaStore,
    objects: &dyn ObjectStore,
    repo: &RepoDid,
    swap_tx: CompactionSwapTx,
) -> CoreResult<()> {
    let remote_key = swap_tx
        .new_pack
        .inline_bytes
        .is_none()
        .then(|| pack_object_key(repo, &swap_tx.new_pack.pack_id));

    if let Err(err) = meta.apply_compaction(repo, swap_tx).await {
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
        return Err(WireError::from(err));
    }

    Ok(())
}

// Stateless ComputeContext & snapshot loading.

/// Pure stateless execution context passed into the unified compute executors
/// by native compute HTTP servers (`/_internal/compute/*`) and SSH backends.
///
/// Operates solely over staged [`RepoGitSnapshot`] objects and shared object
/// storage without any metadata store or registry dependency.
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
}

/// Loads and validates a staged [`RepoGitSnapshot`] from object storage into a
/// [`SnapshotGitMetaReader`].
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

// Shared receive-pack classification, ref preview & remote-sync helpers.

pub(crate) struct ClassifiedReceiveCommands {
    pub(crate) ref_updates: Vec<RefUpdate>,
    pub(crate) rejected_commands: Vec<RejectedRefCommand>,
    pub(crate) required_targets: Vec<Oid>,
    pub(crate) statuses: Vec<RefStatus>,
}

pub(crate) fn classify_receive_commands(commands: &[ReceiveCommand]) -> ClassifiedReceiveCommands {
    let mut ref_updates = Vec::with_capacity(commands.len());
    let mut rejected_commands = Vec::new();
    let mut required_targets = Vec::new();
    let mut statuses = Vec::with_capacity(commands.len());

    for cmd in commands {
        match &cmd.classification {
            RefClassification::Reserved(_) => {
                let reason = "ref namespace is reserved by knot";
                rejected_commands.push(RejectedRefCommand {
                    raw_ref: cmd.raw_ref.clone(),
                    reason: reason.to_owned(),
                });
                statuses.push(RefStatus::ng(&cmd.raw_ref, reason));
            }
            RefClassification::Invalid(_) => {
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
        let Ok(ref_name) = RefName::new(&remote_ref.name) else {
            continue;
        };
        if !(ref_name.is_head() || ref_name.is_tag()) {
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

/// Stages a consistent point-in-time [`RepoGitSnapshot`] of `repo` into
/// [`ObjectStore`] at `staging/snapshots/<repo>/<tid>.ndjson.gz`.
pub(crate) async fn stage_git_snapshot(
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

fn snapshot_refs_digest(refs: &RefSnapshot) -> String {
    refs_snapshot_digest(refs.refs.iter().map(|(k, v)| (k.as_str(), v)))
}

/// Runs LSM packfile compaction and reachability GC for `repo`.
///
/// Delegates to [`prusik_ports::ComputeOffload::run_compaction`] when
/// configured, or compacts locally against `svc.pack_reader(&hosted)`.
/// Preserves all refs including `refs/tngl/keep/*`, uploads consolidated L1
/// packs above [`DEFAULT_INLINE_PACK_THRESHOLD_BYTES`] to [`ObjectStore`], and
/// commits the swap atomically via [`RepoMetaStore::apply_compaction`].
pub async fn run_compaction(svc: &KnotService, repo: &RepoDid) -> CoreResult<CompactionSummary> {
    let hosted = svc
        .registry
        .get_repo(repo)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;

    if let Some(offload) = &svc.config.compute_offload {
        let expected_refs_digest = snapshot_refs_digest(&svc.meta.list_refs(repo).await?);
        let snapshot_key = stage_git_snapshot(svc, repo, true).await?;
        let req = CompactionRequest {
            repo_did: repo.clone(),
            object_format: hosted.object_format,
            snapshot_key: snapshot_key.clone(),
        };
        let offload_res = offload.run_compaction(req).await;
        delete_staged_objects_best_effort(svc, repo, &[snapshot_key]).await;
        let res = offload_res?;
        if let Some(plan) = res.plan {
            let index_key = match &plan.objects {
                CompactionIndex::Inline { .. } => None,
                CompactionIndex::Staged { index_key } => Some(index_key.clone()),
            };
            let retiring_at = UnixSeconds::new(
                svc.clock
                    .now_unix_seconds()
                    .saturating_add(svc.config.compaction_policy.retire_grace_secs),
            );
            let mut swap_tx = plan.into_swap_tx(retiring_at);
            swap_tx.expected_refs_digest = Some(expected_refs_digest);
            let apply_res =
                apply_compaction_or_cleanup(svc.meta.as_ref(), svc.objects.as_ref(), repo, swap_tx)
                    .await;
            if let Some(key) = index_key {
                delete_staged_objects_best_effort(svc, repo, &[key]).await;
            }
            apply_res?;
        }
        svc.sync_repo_storage_bytes(repo).await;
        return Ok(res.summary);
    }

    let packs = svc.meta.list_pack_headers(repo).await?;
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

    let expected_refs_digest = snapshot_refs_digest(&svc.meta.list_refs(repo).await?);
    let new_pack_id = format!("l1-{}", svc.next_tid());
    let reader = svc.pack_reader(&hosted);
    let compacted = compact_packs(&reader, &new_pack_id, &[]).await?;

    if compacted.byte_size > DEFAULT_INLINE_PACK_THRESHOLD_BYTES {
        let pack_key = pack_object_key(repo, &new_pack_id);
        svc.objects
            .put(
                &pack_key,
                compacted.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await?;
    }

    let objects_kept = compacted.object_count;
    let objects_pruned = compacted.pruned_objects;
    let bytes_written = compacted.byte_size;
    let packs_retired = compacted.retire_pack_ids.len();
    let bytes_reclaimed = old_active_bytes.saturating_sub(bytes_written);

    let now = svc.now_unix_seconds();
    let retiring_at = now.saturating_add_secs(svc.config.compaction_policy.retire_grace_secs);
    let mut swap_tx = compacted.into_swap_tx(now, retiring_at, DEFAULT_INLINE_PACK_THRESHOLD_BYTES);
    swap_tx.expected_refs_digest = Some(expected_refs_digest);

    apply_compaction_or_cleanup(svc.meta.as_ref(), svc.objects.as_ref(), repo, swap_tx).await?;
    svc.sync_repo_storage_bytes(repo).await;

    Ok(CompactionSummary {
        new_pack_id: Some(new_pack_id),
        packs_retired,
        objects_kept,
        objects_pruned,
        bytes_written,
        bytes_reclaimed,
    })
}
