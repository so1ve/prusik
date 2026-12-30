//! Unified Git compute executors shared between [`crate::KnotService`] and
//! stateless/native compute workers (`/_internal/compute/*`).
//!
//! Includes `SnapshotGitMetaReader` (implementing [`GitMetaReader`] over a
//! [`RepoGitSnapshot`]), commit-graph pagination helpers, snapshot staging,
//! compaction orchestration, and domain executors for pack ingestion,
//! `git-receive-pack`, LSM compaction, and remote repository sync.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use prusik_git::{
    CompactionPolicy, DEFAULT_INLINE_PACK_THRESHOLD_BYTES, PackObjectReader, ReceiveCommand,
    RefClassification, RefStatus, RemoteDiscovery, compact_packs, discover_remote_refs,
    fetch_remote_pack, ingest_pack, pack_object_key, parse_receive_pack_request,
};
use prusik_ports::{
    BoxFuture, Clock, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionRequest,
    CompactionSummary, CompactionSwapTx, Entropy, GitMetaReader, HeavyIngestRequest, HttpClient,
    ObjectStore, OffloadedReceivePackResult, PackLocation, PackMeta, PackState, PortError,
    PreparedPackSummary, PutOptions, RefSnapshot, RefUpdate, RegistryStore, RejectedRefCommand,
    RemoteSyncAuth, RemoteSyncRequest, RemoteSyncSummary, RepoGitSnapshot, RepoMetaStore,
};
use prusik_types::{
    BranchName, ObjectFormat, Oid, PackLimits, RefName, RepoDid, Tid, UnixSeconds, WireError,
};
use url::Url;

use crate::KnotService;
use crate::http_types::{CoreError, CoreResult};

// ---------------------------------------------------------------------------
// Commit-graph traversal & cursor pagination helpers
// ---------------------------------------------------------------------------

struct HeapCommit {
    committer_time: i64,
    arrival: u64,
    row: CommitRow,
}

impl PartialEq for HeapCommit {
    fn eq(&self, other: &Self) -> bool {
        self.committer_time == other.committer_time && self.arrival == other.arrival
    }
}

impl Eq for HeapCommit {}

impl PartialOrd for HeapCommit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapCommit {
    fn cmp(&self, other: &Self) -> Ordering {
        self.committer_time
            .cmp(&other.committer_time)
            .then_with(|| other.arrival.cmp(&self.arrival))
    }
}

/// Walks the commit graph backwards from `tip` in reverse committer-time order,
/// returning a single cursor-paginated [`CommitGraphPage`].
pub fn walk_commit_graph_from_tip(
    tip: Oid,
    cursor: Option<Oid>,
    limit: u32,
    mut load: impl FnMut(Oid) -> Result<Option<CommitRow>, PortError>,
) -> Result<CommitGraphPage, PortError> {
    let limit = limit.max(1) as usize;
    let mut heap = BinaryHeap::new();
    let mut visited = HashSet::new();
    let mut arrival = 0u64;

    if let Some(first) = load(tip)? {
        visited.insert(first.oid);
        arrival += 1;
        heap.push(HeapCommit {
            committer_time: first.committer_time,
            arrival,
            row: first,
        });
    }

    let mut past_cursor = cursor.is_none();
    let mut collected = Vec::new();
    while let Some(HeapCommit { row, .. }) = heap.pop() {
        for &parent in &row.parents {
            if visited.insert(parent)
                && let Some(p_row) = load(parent)?
            {
                arrival += 1;
                heap.push(HeapCommit {
                    committer_time: p_row.committer_time,
                    arrival,
                    row: p_row,
                });
            }
        }
        if !past_cursor {
            if cursor == Some(row.oid) {
                past_cursor = true;
            }
            continue;
        }
        collected.push(row);
        if collected.len() > limit {
            break;
        }
    }

    Ok(finish_commit_page(collected, limit))
}

/// Cursor-paginates a pre-ordered stream of commit rows.
pub fn paginate_commits<T>(
    cursor: Option<Oid>,
    limit: u32,
    rows: impl IntoIterator<Item = Result<T, PortError>>,
    oid_of: impl Fn(&T) -> Oid,
    into_row: impl Fn(T) -> CommitRow,
) -> Result<CommitGraphPage, PortError> {
    let limit = limit.max(1) as usize;
    let mut past_cursor = cursor.is_none();
    let mut collected = Vec::new();
    for item in rows {
        let item = item?;
        if !past_cursor {
            if cursor == Some(oid_of(&item)) {
                past_cursor = true;
            }
            continue;
        }
        collected.push(into_row(item));
        if collected.len() > limit {
            break;
        }
    }

    Ok(finish_commit_page(collected, limit))
}

fn finish_commit_page(mut commits: Vec<CommitRow>, limit: usize) -> CommitGraphPage {
    let has_more = commits.len() > limit;
    if has_more {
        commits.truncate(limit);
    }
    let next_cursor = if has_more {
        commits.last().map(|c| c.oid)
    } else {
        None
    };

    CommitGraphPage {
        commits,
        next_cursor,
    }
}

// ---------------------------------------------------------------------------
// SnapshotGitMetaReader (read-only GitMetaReader over RepoGitSnapshot)
// ---------------------------------------------------------------------------

/// Read-only in-memory [`GitMetaReader`] constructed from a
/// [`RepoGitSnapshot`], allowing compute workers to execute pack ingestion and
/// compaction statelessly against shared object storage with zero local SQLite
/// state.
pub(crate) struct SnapshotGitMetaReader {
    repo_did: RepoDid,
    snapshot: RepoGitSnapshot,
    default_branch: BranchName,
    objects: HashMap<Oid, PackLocation>,
    commits: HashMap<Oid, CommitRow>,
}

impl SnapshotGitMetaReader {
    pub(crate) fn new(repo_did: RepoDid, snapshot: RepoGitSnapshot) -> Self {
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

    pub(crate) const fn object_format(&self) -> ObjectFormat {
        self.snapshot.object_format
    }
}

impl GitMetaReader for SnapshotGitMetaReader {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let snapshot = RefSnapshot {
            default_branch: self.default_branch.clone(),
            refs: self.snapshot.refs.clone(),
        };
        Box::pin(async move { Ok(snapshot) })
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
        max_delta_depth: usize,
    ) -> BoxFuture<'a, Result<Vec<PackLocation>, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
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
        Box::pin(async move { Ok(found) })
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let packs = self.snapshot.packs.clone();
        Box::pin(async move { Ok(packs) })
    }

    fn list_pack_headers<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let headers = self
            .snapshot
            .packs
            .iter()
            .map(|p| PackMeta {
                inline_bytes: None,
                ..p.clone()
            })
            .collect();
        Box::pin(async move { Ok(headers) })
    }

    fn prefetch_commit_graph<'a>(
        &'a self,
        repo: &'a RepoDid,
        starts: &'a [Oid],
        stop_at: &'a [Oid],
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<CommitRow>, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        if starts.is_empty() || limit == 0 {
            return Box::pin(async { Ok(Vec::new()) });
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
        Box::pin(async move { Ok(out) })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let page = if let Some(tip) = query.tip {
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
        };
        Box::pin(async move { page })
    }
}

// ---------------------------------------------------------------------------
// Shared storage-usage sync & compaction commit rollback helpers
// ---------------------------------------------------------------------------

/// Best-effort sync of a repository's exact `StorageUsage::total_bytes` into
/// [`RegistryStore::update_repo_storage_bytes`].
pub(crate) async fn sync_repo_storage_bytes(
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
pub(crate) async fn apply_compaction_or_cleanup(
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
        return Err(CoreError::from(err));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ComputeContext & metadata resolution
// ---------------------------------------------------------------------------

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

enum ResolvedComputeMeta {
    Stateless { reader: Arc<SnapshotGitMetaReader> },
    Local { meta: Arc<dyn RepoMetaStore> },
}

impl ResolvedComputeMeta {
    fn reader(&self) -> Arc<dyn GitMetaReader> {
        match self {
            Self::Stateless { reader } => Arc::clone(reader) as Arc<dyn GitMetaReader>,
            Self::Local { meta } => Arc::clone(meta) as Arc<dyn GitMetaReader>,
        }
    }

    fn snapshot_format(&self) -> Option<ObjectFormat> {
        match self {
            Self::Stateless { reader } => Some(reader.object_format()),
            Self::Local { .. } => None,
        }
    }
}

async fn resolve_compute_meta(
    ctx: &ComputeContext,
    repo_did: &RepoDid,
    snapshot_key: Option<String>,
    expected_format: Option<ObjectFormat>,
) -> CoreResult<ResolvedComputeMeta> {
    if let Some(key) = snapshot_key {
        let bytes = ctx.objects.get(&key).await?.ok_or_else(|| {
            CoreError::new(WireError::not_found(format!(
                "git snapshot object {key:?} not found"
            )))
        })?;
        let snapshot: RepoGitSnapshot = serde_json::from_slice(&bytes).map_err(|e| {
            CoreError::new(WireError::invalid_request(format!(
                "invalid git snapshot JSON at {key:?}: {e}"
            )))
        })?;
        if let Some(expected) = expected_format
            && snapshot.object_format != expected
        {
            return Err(CoreError::new(WireError::invalid_request(format!(
                "git snapshot object_format {} does not match request format {expected}",
                snapshot.object_format
            ))));
        }
        return Ok(ResolvedComputeMeta::Stateless {
            reader: Arc::new(SnapshotGitMetaReader::new(repo_did.clone(), snapshot)),
        });
    }

    let Some(meta) = &ctx.meta else {
        return Err(CoreError::new(WireError::invalid_request(
            "stateless compute request requires a git snapshot_key",
        )));
    };
    Ok(ResolvedComputeMeta::Local {
        meta: Arc::clone(meta),
    })
}

// ---------------------------------------------------------------------------
// Shared receive-pack classification & remote-sync helpers
// ---------------------------------------------------------------------------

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
        return Err(CoreError::new(WireError::invalid_request(format!(
            "remote repository object format ({}) does not match expected format ({expected})",
            discovery.object_format
        ))));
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

// ---------------------------------------------------------------------------
// Unified domain executors
// ---------------------------------------------------------------------------

/// Unpacks, repairs (thin-pack resolution), verifies connectivity, and persists
/// a heavy Git packfile to shared object storage.
pub async fn execute_ingest_pack(
    ctx: &ComputeContext,
    req: HeavyIngestRequest,
) -> CoreResult<PreparedPackSummary> {
    let staging_key = req.staging_key.as_deref().ok_or_else(|| {
        CoreError::new(WireError::invalid_request(
            "HeavyIngestRequest requires staging_key",
        ))
    })?;
    let raw_pack = ctx.objects.get(staging_key).await?.ok_or_else(|| {
        CoreError::new(WireError::not_found(format!(
            "staged pack object {staging_key:?} not found"
        )))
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
        req.limits,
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
        req.limits,
        Some(&reader),
        &required_targets,
    )
    .await?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.repo_did, &pack_id);
    ctx.objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await?;

    Ok(PreparedPackSummary {
        pack_id,
        byte_size,
        object_count: ingested.object_count,
        pack_key: Some(pack_key),
        objects: ingested.objects,
        commits: ingested.commits,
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
    limits: PackLimits,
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
        limits,
    );

    let ingested = match ingest_pack(
        parsed.pack,
        &pack_id,
        object_format,
        limits,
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
            objects: ingested.objects,
            commits: ingested.commits,
        }),
        unpack_error: None,
    })
}

/// Executes an LSM packfile compaction + reachability GC pass for a repository,
/// uploading the consolidated L1 pack when above
/// [`DEFAULT_INLINE_PACK_THRESHOLD_BYTES`].
///
/// When `req.snapshot_key` is supplied, operates statelessly over
/// `SnapshotGitMetaReader` without touching `ctx.meta` and returns
/// `swap_tx: Some(...)` so the authoritative caller (`RepoDO` / primary knot)
/// can commit the swap atomically. Otherwise applies compaction locally against
/// `ctx.meta` and returns `swap_tx: None`.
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
                return Err(CoreError::new(WireError::repo_not_found(
                    "repository not found",
                )));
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

    if compacted.byte_size > DEFAULT_INLINE_PACK_THRESHOLD_BYTES {
        let pack_key = pack_object_key(&req.repo_did, &new_pack_id);
        ctx.objects
            .put(
                &pack_key,
                compacted.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await?;
    }

    let mut policy = ctx.compaction_policy;
    if let Some(grace) = req.retire_grace_secs {
        policy.retire_grace_secs = grace;
    }

    let objects_kept = compacted.object_count;
    let objects_pruned = compacted.pruned_objects;
    let bytes_written = compacted.byte_size;
    let packs_retired = compacted.retire_pack_ids.len();
    let bytes_reclaimed = old_active_bytes.saturating_sub(bytes_written);

    let now = UnixSeconds::new(ctx.clock.now_unix_seconds());
    let swap_tx = compacted.into_swap_tx(now, &policy, DEFAULT_INLINE_PACK_THRESHOLD_BYTES);

    let returned_swap_tx = match &resolved {
        ResolvedComputeMeta::Stateless { .. } => Some(swap_tx),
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
    let url = Url::parse(&req.source_url).map_err(|e| {
        CoreError::new(WireError::invalid_request(format!(
            "invalid remote source URL: {e}"
        )))
    })?;

    let fetched = fetch_remote_pack_and_refs(
        ctx.http.as_ref(),
        &url,
        &req.auth,
        RemoteFetchOptions {
            expected_format: req.object_format,
            ref_prefixes: &req.ref_prefixes,
            public_heads_and_tags_only: false,
            limits: &req.limits,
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
        req.limits,
        None,
        &fetched.wants,
    )
    .await?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.repo_did, &pack_id);
    ctx.objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await?;

    Ok(RemoteSyncSummary {
        object_format: fetched.object_format,
        default_branch: fetched.default_branch,
        pack: Some(PreparedPackSummary {
            pack_id,
            byte_size,
            object_count: ingested.object_count,
            pack_key: Some(pack_key),
            objects: ingested.objects,
            commits: ingested.commits,
        }),
        refs: fetched.refs,
    })
}

// ---------------------------------------------------------------------------
// KnotService snapshot staging & compaction orchestration
// ---------------------------------------------------------------------------

impl KnotService {
    /// Builds a [`ComputeContext`] backed by this service's port handles.
    pub(crate) fn compute_context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects),
            meta: Some(Arc::clone(&self.meta)),
            registry: Some(Arc::clone(&self.registry)),
            http: Arc::clone(&self.http),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
            compaction_policy: self.config.compaction_policy,
            pack_limits: self.config.pack_limits,
        }
    }

    /// Exports a repository's Git metadata snapshot and uploads it to
    /// [`ObjectStore`] at `staging/snapshots/<repo>/<tid>.json`.
    pub(crate) async fn stage_git_snapshot(&self, repo: &RepoDid) -> CoreResult<String> {
        let snapshot = self.meta.export_git_snapshot(repo).await?;
        let snapshot_bytes = serde_json::to_vec(&snapshot).map_err(|err| {
            CoreError::new(WireError::internal(format!(
                "failed to serialize git snapshot: {err}"
            )))
        })?;
        let snapshot_key = format!("staging/snapshots/{repo}/{}.json", self.next_tid());
        self.objects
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

    pub(crate) async fn delete_staged_objects_best_effort(&self, repo: &RepoDid, keys: &[String]) {
        if keys.is_empty() {
            return;
        }
        if let Err(err) = self.objects.delete_batch(keys).await {
            tracing::warn!(
                repo = %repo,
                keys = ?keys,
                error = %err,
                "failed to clean up staged object-store artifacts"
            );
        }
    }

    /// Runs LSM packfile compaction and reachability GC for `repo`.
    ///
    /// Delegates to [`prusik_ports::ComputeOffload::run_compaction`] when
    /// configured, or runs [`execute_compact`] locally otherwise. Preserves all
    /// refs including `refs/tngl/keep/*`, uploads consolidated L1 packs above
    /// [`DEFAULT_INLINE_PACK_THRESHOLD_BYTES`] to [`ObjectStore`], and commits
    /// the swap atomically via [`RepoMetaStore::apply_compaction`].
    pub async fn run_compaction(&self, repo: &RepoDid) -> CoreResult<CompactionSummary> {
        let hosted = self.registry.get_repo(repo).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;

        let summary = if let Some(offload) = &self.config.compute_offload {
            let snapshot_key = self.stage_git_snapshot(repo).await?;
            let req = CompactionRequest {
                repo_did: repo.clone(),
                object_format: Some(hosted.object_format),
                retire_grace_secs: Some(self.config.compaction_policy.retire_grace_secs),
                snapshot_key: Some(snapshot_key.clone()),
            };
            let offload_res = offload.run_compaction(req).await;
            self.delete_staged_objects_best_effort(repo, &[snapshot_key])
                .await;
            let mut summary = offload_res?;
            if let Some(swap_tx) = summary.swap_tx.take() {
                apply_compaction_or_cleanup(
                    self.meta.as_ref(),
                    self.objects.as_ref(),
                    repo,
                    swap_tx,
                )
                .await?;
            }
            self.sync_repo_storage_bytes(repo).await;
            summary
        } else {
            let ctx = self.compute_context();
            execute_compact(
                &ctx,
                CompactionRequest {
                    repo_did: repo.clone(),
                    object_format: Some(hosted.object_format),
                    retire_grace_secs: Some(self.config.compaction_policy.retire_grace_secs),
                    snapshot_key: None,
                },
            )
            .await?
        };

        match self.sweep_unverified_lfs(repo).await {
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
        match self.sweep_unreferenced_lfs(repo).await {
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
}
