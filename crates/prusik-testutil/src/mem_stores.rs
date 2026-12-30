use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, BlockRecord, BoxFuture, Clock, CommitGraphPage, CommitGraphQuery, CommitRow,
    CompactionSwapTx, GitMetaReader, HandoverRecord, HistoricalRecordBlock, HostedRepo,
    ImportState, InviteCodeRecord, KeyReservation, ListRecordVersionsQuery, ListRecordsQuery,
    MemberRecord, NotifyRegistration, OutboxEntry, PackLocation, PackMeta, PackState, PortError,
    PrivateOp, PrivateOpsPage, PushCommitResult, PushCommitTx, RecordCidEntry, RecordCommitResult,
    RecordCommitTx, RecordVersionEntry, RecordVersionsPage, RecordWrite, RecordWriteKind,
    RefSnapshot, RegistryStore, RepoGitSnapshot, RepoListPage, RepoMetaStore, RepoPatch,
    SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject,
    StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, ObjectFormat, Oid, RecordCid,
    RecordCollection, RecordRkey, RefName, RefTransition, RepoDid, RepoName, RepoRkey, RepoRole,
    ServiceDid, Sha256Digest, StorageUsage, Tid, UnixSeconds, Visibility,
};

const COLLABORATOR_COLLECTION: &str = "org.tangled.graph.collaborator";

/// Persisted version-chain entry alongside its historical CBOR body (if not a
/// tombstone delete).
pub type StoredVersionEntry = (RecordVersionEntry, Option<Bytes>);

/// Mutable per-repository state stored inside [`MemRepoMetaStore`].
pub struct MemRepoState {
    pub hosted: HostedRepo,
    pub refs: BTreeMap<RefName, Oid>,
    pub packs: Vec<PackMeta>,
    pub objects: HashMap<Oid, PackLocation>,
    pub commits: HashMap<Oid, CommitRow>,
    pub records: BTreeMap<(RecordCollection, RecordRkey), StoredRecord>,
    pub record_versions: BTreeMap<(RecordCollection, RecordRkey), Vec<StoredVersionEntry>>,
    pub social: BTreeMap<(RecordCollection, RecordRkey), SocialIndexEntry>,
    pub standings: HashMap<AccountDid, SocialStanding>,
    pub head: Option<SignedAtCommit>,
    pub blobs: BTreeMap<BlobCid, StoredBlobMeta>,
    pub lfs_objects: BTreeMap<Sha256Digest, (u64, UnixSeconds)>,
    pub outbox: Vec<OutboxEntry>,
    pub jtis: HashMap<(AccountDid, String), u64>,
    pub leases: BTreeMap<ServiceDid, SpaceLease>,
    pub import_state: Option<ImportState>,
    pub handover: Option<HandoverRecord>,
    pub compaction_scheduled: u32,
}

impl MemRepoState {
    fn new(hosted: HostedRepo) -> Self {
        Self {
            hosted,
            refs: BTreeMap::new(),
            packs: Vec::new(),
            objects: HashMap::new(),
            commits: HashMap::new(),
            records: BTreeMap::new(),
            record_versions: BTreeMap::new(),
            social: BTreeMap::new(),
            standings: HashMap::new(),
            head: None,
            blobs: BTreeMap::new(),
            lfs_objects: BTreeMap::new(),
            outbox: Vec::new(),
            jtis: HashMap::new(),
            leases: BTreeMap::new(),
            import_state: None,
            handover: None,
            compaction_scheduled: 0,
        }
    }
}

fn default_hosted_repo(repo: RepoDid, default_branch: &str) -> HostedRepo {
    HostedRepo {
        did: repo,
        owner: AccountDid::new("did:plc:testowner1234567890abcd").expect("valid test owner DID"),
        rkey: RepoRkey::new("test-repo").expect("valid test repo rkey"),
        name: RepoName::new("test-repo").expect("valid test repo name"),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::default(),
        default_branch: BranchName::new(default_branch).expect("valid default branch name"),
        description: None,
        created_at_secs: 0,
    }
}

/// Shared in-memory [`GitMetaReader`] + [`RepoMetaStore`] fake for workspace
/// tests.
#[derive(Default)]
pub struct MemRepoMetaStore {
    repos: Mutex<HashMap<RepoDid, MemRepoState>>,
    lookup_calls: AtomicUsize,
    lookup_with_bases_calls: AtomicUsize,
    prefetch_calls: AtomicUsize,
    query_commits_calls: AtomicUsize,
    all_records_calls: AtomicUsize,
    list_record_cids_calls: AtomicUsize,
    fail_delete_repo: AtomicBool,
    clock: Option<Arc<dyn Clock>>,
}

impl MemRepoMetaStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock: Some(clock),
            ..Self::default()
        }
    }

    /// Creates a store pre-seeded with a minimal repository entry for `repo`
    /// and `default_branch` (convenient for pure Git/read tests).
    pub fn with_repo(repo: RepoDid, default_branch: &str) -> Self {
        let store = Self::new();
        store.add_repo(default_hosted_repo(repo, default_branch));
        store
    }

    pub fn add_repo(&self, repo: HostedRepo) {
        let did = repo.did.clone();
        self.repos
            .lock()
            .unwrap()
            .insert(did, MemRepoState::new(repo));
    }

    /// Ensures a minimal repository entry exists for `repo` (default branch
    /// `"main"`) without overwriting an existing entry.
    pub fn ensure_repo(&self, repo: &RepoDid) {
        let mut guard = self.repos.lock().unwrap();
        Self::ensure_repo_mut(&mut guard, repo);
    }

    fn ensure_repo_mut<'a>(
        repos: &'a mut HashMap<RepoDid, MemRepoState>,
        repo: &RepoDid,
    ) -> &'a mut MemRepoState {
        repos
            .entry(repo.clone())
            .or_insert_with(|| MemRepoState::new(default_hosted_repo(repo.clone(), "main")))
    }

    pub fn with_repo_state<R>(
        &self,
        repo: &RepoDid,
        f: impl FnOnce(&MemRepoState) -> R,
    ) -> Option<R> {
        let guard = self.repos.lock().unwrap();
        guard.get(repo).map(f)
    }

    pub fn with_repo_state_mut<R>(
        &self,
        repo: &RepoDid,
        f: impl FnOnce(&mut MemRepoState) -> R,
    ) -> Option<R> {
        let mut guard = self.repos.lock().unwrap();
        guard.get_mut(repo).map(f)
    }

    /// Seeds a packfile, its object locations, and commit-graph rows for
    /// `repo`, auto-creating a minimal repo entry if absent.
    pub fn add_pack(
        &self,
        repo: &RepoDid,
        meta: PackMeta,
        locations: Vec<PackLocation>,
        commits: Vec<CommitRow>,
    ) {
        let mut guard = self.repos.lock().unwrap();
        let state = Self::ensure_repo_mut(&mut guard, repo);
        state.packs.push(meta);
        for loc in locations {
            state.objects.insert(loc.oid, loc);
        }
        for c in commits {
            state.commits.insert(c.oid, c);
        }
    }

    /// Inserts or updates a Git ref for `repo`, auto-creating a minimal repo
    /// entry if absent.
    pub fn set_ref(&self, repo: &RepoDid, name: RefName, oid: Oid) {
        let mut guard = self.repos.lock().unwrap();
        Self::ensure_repo_mut(&mut guard, repo)
            .refs
            .insert(name, oid);
    }

    /// Inserts or updates a commit-graph row for `repo`, auto-creating a
    /// minimal repo entry if absent.
    pub fn add_commit(&self, repo: &RepoDid, row: CommitRow) {
        let mut guard = self.repos.lock().unwrap();
        Self::ensure_repo_mut(&mut guard, repo)
            .commits
            .insert(row.oid, row);
    }

    /// Sets an explicit [`SocialStanding`] override for `(repo, actor)`.
    pub fn set_standing(&self, repo: &RepoDid, actor: AccountDid, standing: SocialStanding) {
        let mut guard = self.repos.lock().unwrap();
        Self::ensure_repo_mut(&mut guard, repo)
            .standings
            .insert(actor, standing);
    }

    /// Seeds a record and optional social index row directly into `repo`.
    pub fn put_record(
        &self,
        repo: &RepoDid,
        record: StoredRecord,
        social: Option<SocialIndexEntry>,
    ) {
        let mut guard = self.repos.lock().unwrap();
        let state = Self::ensure_repo_mut(&mut guard, repo);
        if let Some(entry) = social {
            state
                .social
                .insert((entry.collection.clone(), entry.rkey.clone()), entry);
        }
        state
            .records
            .insert((record.collection.clone(), record.rkey.clone()), record);
    }

    /// Applies a validated [`RecordWrite`] (updating records, version history,
    /// and social index) directly to `repo`.
    pub fn apply_record_write(&self, repo: &RepoDid, write: RecordWrite) {
        let mut guard = self.repos.lock().unwrap();
        let state = Self::ensure_repo_mut(&mut guard, repo);
        Self::apply_validated_writes(state, vec![write]);
    }

    /// Synchronously registers blob metadata for `repo`.
    pub fn register_blob_sync(&self, repo: &RepoDid, blob: StoredBlobMeta) {
        let mut guard = self.repos.lock().unwrap();
        Self::ensure_repo_mut(&mut guard, repo)
            .blobs
            .insert(blob.cid, blob);
    }

    pub fn lookup_calls(&self) -> usize {
        self.lookup_calls.load(Ordering::SeqCst)
    }

    pub fn lookup_with_bases_calls(&self) -> usize {
        self.lookup_with_bases_calls.load(Ordering::SeqCst)
    }

    pub fn prefetch_calls(&self) -> usize {
        self.prefetch_calls.load(Ordering::SeqCst)
    }

    pub fn query_commits_calls(&self) -> usize {
        self.query_commits_calls.load(Ordering::SeqCst)
    }

    pub fn all_records_calls(&self) -> usize {
        self.all_records_calls.load(Ordering::SeqCst)
    }

    pub fn list_record_cids_calls(&self) -> usize {
        self.list_record_cids_calls.load(Ordering::SeqCst)
    }

    pub fn reset_counts(&self) {
        self.lookup_calls.store(0, Ordering::SeqCst);
        self.lookup_with_bases_calls.store(0, Ordering::SeqCst);
        self.prefetch_calls.store(0, Ordering::SeqCst);
        self.query_commits_calls.store(0, Ordering::SeqCst);
        self.all_records_calls.store(0, Ordering::SeqCst);
        self.list_record_cids_calls.store(0, Ordering::SeqCst);
    }

    pub fn set_fail_delete_repo(&self, fail: bool) {
        self.fail_delete_repo.store(fail, Ordering::SeqCst);
    }

    fn now_micros(&self) -> Option<u64> {
        self.clock.as_ref().map(|c| c.now_unix_micros())
    }

    fn now_unix_secs(&self) -> UnixSeconds {
        UnixSeconds::new(
            self.clock
                .as_ref()
                .map(|c| c.now_unix_seconds())
                .unwrap_or(0),
        )
    }

    fn validate_writes(state: &MemRepoState, writes: &[RecordWrite]) -> Result<(), PortError> {
        let mut simulated: HashMap<(RecordCollection, RecordRkey), Option<RecordCid>> =
            HashMap::new();
        for w in writes {
            let key = (w.collection.clone(), w.rkey.clone());
            let current = match simulated.get(&key) {
                Some(v) => *v,
                None => state.records.get(&key).map(|r| r.cid),
            };
            match w.swap {
                SwapCondition::Any => {}
                SwapCondition::MustNotExist => {
                    if let Some(cur_cid) = current {
                        return Err(PortError::InvalidSwap {
                            uri: format!("at://{}/{}/{}", state.hosted.did, w.collection, w.rkey),
                            current_cid: cur_cid,
                            message: "record already exists".into(),
                        });
                    }
                }
                SwapCondition::Matches(expected) => match current {
                    Some(cur_cid) if cur_cid == expected => {}
                    Some(cur_cid) => {
                        return Err(PortError::InvalidSwap {
                            uri: format!("at://{}/{}/{}", state.hosted.did, w.collection, w.rkey),
                            current_cid: cur_cid,
                            message: "swapRecord CID mismatch".into(),
                        });
                    }
                    None => {
                        return Err(PortError::NotFound("record missing for swap".into()));
                    }
                },
            }
            match w.kind {
                RecordWriteKind::Put { cid, .. } => {
                    simulated.insert(key, Some(cid));
                }
                RecordWriteKind::Delete => {
                    simulated.insert(key, None);
                }
            }
        }
        Ok(())
    }

    fn apply_validated_writes(state: &mut MemRepoState, writes: Vec<RecordWrite>) {
        for w in writes {
            let key = (w.collection.clone(), w.rkey.clone());
            let (version_cid, version_body) = match w.kind {
                RecordWriteKind::Put { cid, body } => {
                    state.records.insert(
                        key.clone(),
                        StoredRecord {
                            collection: w.collection.clone(),
                            rkey: w.rkey.clone(),
                            cid,
                            body: body.clone(),
                        },
                    );
                    (Some(cid), Some(body))
                }
                RecordWriteKind::Delete => {
                    state.records.remove(&key);
                    (None, None)
                }
            };
            if let Some(version) = w.version {
                state.record_versions.entry(key.clone()).or_default().push((
                    RecordVersionEntry {
                        cid: version_cid,
                        change_id: version.change_id,
                        editor: version.editor,
                        created_at: version.created_at,
                    },
                    version_body,
                ));
            }
            if let Some(meta) = w.social {
                state.social.insert(
                    key,
                    SocialIndexEntry {
                        collection: w.collection,
                        rkey: w.rkey,
                        author: meta.author,
                        parent: meta.parent,
                        erased: meta.erased,
                    },
                );
            }
        }
    }
}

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
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapCommit {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.committer_time
            .cmp(&other.committer_time)
            .then_with(|| other.arrival.cmp(&self.arrival))
    }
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

fn walk_commits_from_tip(
    commits: &HashMap<Oid, CommitRow>,
    tip: Oid,
    cursor: Option<Oid>,
    limit: u32,
) -> CommitGraphPage {
    let limit = limit.max(1) as usize;
    let mut heap = BinaryHeap::new();
    let mut visited = HashSet::new();
    let mut arrival = 0u64;

    if let Some(first) = commits.get(&tip).cloned() {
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
                && let Some(p_row) = commits.get(&parent).cloned()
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

    finish_commit_page(collected, limit)
}

impl GitMetaReader for MemRepoMetaStore {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| RefSnapshot {
                default_branch: s.hosted.default_branch.clone(),
                refs: s.refs.clone(),
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
        max_delta_depth: usize,
    ) -> BoxFuture<'a, Result<Vec<PackLocation>, PortError>> {
        self.lookup_calls.fetch_add(1, Ordering::SeqCst);
        if max_delta_depth > 0 {
            self.lookup_with_bases_calls.fetch_add(1, Ordering::SeqCst);
        }
        let guard = self.repos.lock().unwrap();
        let res = match guard.get(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(state) => {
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
                        let Some(loc) = state.objects.get(&oid) else {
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
        };
        drop(guard);
        Box::pin(async move { res })
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.packs.clone())
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn list_pack_headers<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.packs
                    .iter()
                    .map(|p| PackMeta {
                        inline_bytes: None,
                        ..p.clone()
                    })
                    .collect()
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn prefetch_commit_graph<'a>(
        &'a self,
        repo: &'a RepoDid,
        starts: &'a [Oid],
        stop_at: &'a [Oid],
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<CommitRow>, PortError>> {
        self.prefetch_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.repos.lock().unwrap();
        let res = match guard.get(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(state) => {
                if starts.is_empty() || limit == 0 {
                    Ok(Vec::new())
                } else {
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
                        let Some(row) = state.commits.get(&oid).cloned() else {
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
            }
        };
        drop(guard);
        Box::pin(async move { res })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        self.query_commits_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.repos.lock().unwrap();
        let res = match guard.get(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(state) => {
                if let Some(tip) = query.tip {
                    Ok(walk_commits_from_tip(
                        &state.commits,
                        tip,
                        query.cursor,
                        query.limit,
                    ))
                } else {
                    let mut all: Vec<CommitRow> = state.commits.values().cloned().collect();
                    all.sort_by(|a, b| {
                        b.committer_time
                            .cmp(&a.committer_time)
                            .then_with(|| a.oid.cmp(&b.oid))
                    });
                    let limit = query.limit.max(1) as usize;
                    let mut past_cursor = query.cursor.is_none();
                    let mut collected = Vec::new();
                    for row in all {
                        if !past_cursor {
                            if query.cursor == Some(row.oid) {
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
            }
        };
        drop(guard);
        Box::pin(async move { res })
    }
}

impl RepoMetaStore for MemRepoMetaStore {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        self.add_repo(repo);
        Box::pin(async { Ok(()) })
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.hosted.clone());
        Box::pin(async move { Ok(out) })
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(state) => {
                state.hosted.apply_patch(patch);
                Ok(state.hosted.clone())
            }
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        if self.fail_delete_repo.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(PortError::Unavailable(
                    "injected meta delete_repo failure".into(),
                ))
            });
        }
        self.repos.lock().unwrap().remove(repo);
        Box::pin(async { Ok(()) })
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = (|| {
            let state = map
                .get_mut(repo)
                .ok_or_else(|| PortError::NotFound(repo.to_string()))?;

            let mut simulated_refs = state.refs.clone();
            for upd in &tx.ref_updates {
                let current = simulated_refs.get(&upd.name).copied();
                match upd.transition {
                    RefTransition::Create { new } => {
                        if current.is_some() {
                            return Err(PortError::CasConflict(format!(
                                "ref {} already exists",
                                upd.name
                            )));
                        }
                        simulated_refs.insert(upd.name.clone(), new);
                    }
                    RefTransition::Advance { old, new } => {
                        if current != Some(old) {
                            return Err(PortError::CasConflict(format!(
                                "ref {} CAS mismatch",
                                upd.name
                            )));
                        }
                        simulated_refs.insert(upd.name.clone(), new);
                    }
                    RefTransition::Delete { old } => {
                        if current != Some(old) {
                            return Err(PortError::CasConflict(format!(
                                "ref {} CAS mismatch",
                                upd.name
                            )));
                        }
                        simulated_refs.remove(&upd.name);
                    }
                }
            }
            Self::validate_writes(state, &tx.record_writes)?;

            state.refs = simulated_refs;
            if let Some(branch) = tx.new_default_branch {
                state.hosted.default_branch = branch;
            }
            if let Some(pack) = tx.pack {
                if let Some(existing) = state.packs.iter_mut().find(|p| p.pack_id == pack.pack_id) {
                    *existing = pack;
                } else {
                    state.packs.push(pack);
                }
            }
            for loc in tx.objects {
                state.objects.entry(loc.oid).or_insert(loc);
            }
            for row in tx.commits {
                state.commits.entry(row.oid).or_insert(row);
            }
            Self::apply_validated_writes(state, tx.record_writes);
            let commit_head = if let Some(at_commit) = tx.at_commit {
                let h = at_commit.head.clone();
                state.head = Some(at_commit);
                Some(h)
            } else {
                None
            };
            if let Some(entry) = tx.outbox {
                state.outbox.push(entry);
            }
            Ok(PushCommitResult {
                refs: RefSnapshot {
                    default_branch: state.hosted.default_branch.clone(),
                    refs: state.refs.clone(),
                },
                commit_head,
            })
        })();
        drop(map);
        Box::pin(async move { res })
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = (|| {
            let state = map
                .get_mut(repo)
                .ok_or_else(|| PortError::NotFound(repo.to_string()))?;
            Self::validate_writes(state, &tx.writes)?;
            Self::apply_validated_writes(state, tx.writes);
            let head = tx.at_commit.head.clone();
            state.head = Some(tx.at_commit);
            if let Some(entry) = tx.outbox {
                state.outbox.push(entry);
            }
            Ok(RecordCommitResult { head })
        })();
        drop(map);
        Box::pin(async move { res })
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.records.get(&(collection.clone(), rkey.clone())).cloned());
        Box::pin(async move { Ok(out) })
    }

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        let mut out: Vec<StoredRecord> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.records
                    .values()
                    .filter(|r| r.collection == query.collection)
                    .filter(|r| {
                        query.cursor.as_deref().is_none_or(|cursor| {
                            if query.reverse {
                                r.rkey.as_str() > cursor
                            } else {
                                r.rkey.as_str() < cursor
                            }
                        })
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if !query.reverse {
            out.reverse();
        }
        out.truncate(query.limit as usize);
        Box::pin(async move { Ok(out) })
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        self.all_records_calls.fetch_add(1, Ordering::SeqCst);
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.records.values().cloned().collect())
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn list_record_cids<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCidEntry>, PortError>> {
        self.list_record_cids_calls.fetch_add(1, Ordering::SeqCst);
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.records
                    .values()
                    .map(|rec| RecordCidEntry {
                        collection: rec.collection.clone(),
                        rkey: rec.rkey.clone(),
                        cid: rec.cid,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn list_record_versions<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordVersionsQuery,
    ) -> BoxFuture<'a, Result<RecordVersionsPage, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| {
                s.record_versions
                    .get(&(query.collection.clone(), query.rkey.clone()))
            })
            .map(|list| {
                let total = list.len();
                let limit = query.limit as usize;
                let end = query.offset.saturating_add(limit).min(total);
                let versions = if query.offset >= total || limit == 0 {
                    Vec::new()
                } else {
                    (query.offset..end)
                        .map(|i| {
                            let idx = if query.newest_first { total - 1 - i } else { i };
                            list[idx].0.clone()
                        })
                        .collect()
                };
                RecordVersionsPage { total, versions }
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn historical_record_blocks<'a>(
        &'a self,
        repo: &'a RepoDid,
        cids: &'a [RecordCid],
    ) -> BoxFuture<'a, Result<Vec<HistoricalRecordBlock>, PortError>> {
        let wanted: HashSet<RecordCid> = cids.iter().copied().collect();
        let mut seen: HashSet<RecordCid> = HashSet::new();
        let mut out = Vec::new();
        if let Some(state) = self.repos.lock().unwrap().get(repo) {
            for list in state.record_versions.values() {
                for (entry, body) in list {
                    if let (Some(cid), Some(body)) = (entry.cid, body.as_ref())
                        && wanted.contains(&cid)
                        && seen.insert(cid)
                    {
                        out.push(HistoricalRecordBlock {
                            cid,
                            body: body.clone(),
                        });
                    }
                }
            }
        }
        Box::pin(async move { Ok(out) })
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        let cols: Vec<RecordCollection> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                let set: BTreeSet<RecordCollection> =
                    s.records.keys().map(|(c, _)| c.clone()).collect();
                set.into_iter().collect()
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(cols) })
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.head.clone());
        Box::pin(async move { Ok(out) })
    }

    fn export_car<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async { Ok(None) })
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.blobs.insert(blob.cid, blob);
        }
        Box::pin(async { Ok(()) })
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.blobs.get(&cid).cloned());
        Box::pin(async move { Ok(out) })
    }

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        let limit_usize = limit.max(1) as usize;
        let mut entries: Vec<(String, BlobCid)> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.blobs
                    .values()
                    .filter(|b| {
                        since.is_none_or(|rev| b.rev.is_some_and(|r| r > *rev))
                            && cursor.is_none_or(|c| b.cid.to_string().as_str() > c)
                    })
                    .map(|b| (b.cid.to_string(), b.cid))
                    .collect()
            })
            .unwrap_or_default();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let has_more = entries.len() > limit_usize;
        if has_more {
            entries.truncate(limit_usize);
        }
        let next_cursor = if has_more {
            entries.last().map(|(s, _)| s.clone())
        } else {
            None
        };
        let cids = entries.into_iter().map(|(_, cid)| cid).collect();
        Box::pin(async move { Ok(BlobListPage { cids, next_cursor }) })
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(s) => {
                if let Some(now) = self.now_micros() {
                    s.jtis.retain(|_, exp| *exp > now);
                }
                let key = (issuer.clone(), jti.to_owned());
                if let std::collections::hash_map::Entry::Vacant(e) = s.jtis.entry(key) {
                    e.insert(expires_micros);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        let standing = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                if let Some(&explicit) = s.standings.get(actor) {
                    return explicit;
                }
                let role = if actor == &s.hosted.owner {
                    RepoRole::Owner
                } else {
                    let col = RecordCollection::new(COLLABORATOR_COLLECTION)
                        .expect("valid collaborator collection NSID");
                    let is_collab = RecordRkey::new(actor.as_str())
                        .ok()
                        .is_some_and(|rk| s.records.contains_key(&(col, rk)));
                    if is_collab {
                        RepoRole::Collaborator
                    } else {
                        RepoRole::Stranger
                    }
                };
                SocialStanding {
                    role,
                    blocked: false,
                    contribution_policy: s.hosted.contribution_policy,
                }
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(standing) })
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.social.get(&(collection.clone(), rkey.clone())).cloned());
        Box::pin(async move { Ok(out) })
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.social
                    .values()
                    .filter(|e| &e.collection == collection)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        let mut ops: Vec<PrivateOp> = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.outbox
                    .iter()
                    .filter(|e| {
                        e.visibility == Visibility::Private
                            && since.is_none_or(|cursor| e.rev > *cursor)
                    })
                    .map(|e| PrivateOp {
                        rev: e.rev,
                        frame: e.frame.clone(),
                        created_at_secs: e.next_retry_at_secs,
                    })
                    .collect()
            })
            .unwrap_or_default();
        ops.sort_by_key(|op| op.rev);
        let has_more = ops.len() > limit as usize;
        ops.truncate(limit as usize);
        let next_cursor = if has_more {
            ops.last().map(|o| o.rev)
        } else {
            None
        };
        Box::pin(async move { Ok(PrivateOpsPage { ops, next_cursor }) })
    }

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        _delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.compaction_scheduled += 1;
        }
        Box::pin(async { Ok(()) })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            for e in &mut s.outbox {
                if &e.rev == rev {
                    e.delivered = true;
                }
            }
        }
        Box::pin(async { Ok(()) })
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(s) => {
                s.leases.insert(lease.indexer.clone(), lease.clone());
                Ok(lease)
            }
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.leases.values().cloned().collect())
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let mut revoked = 0u64;
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            let before = s.leases.len();
            s.leases.retain(|_, l| l.expires_at > now);
            revoked = (before - s.leases.len()) as u64;
        }
        Box::pin(async move { Ok(revoked) })
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.import_state.clone());
        Box::pin(async move { Ok(out) })
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.import_state = Some(state);
        }
        Box::pin(async { Ok(()) })
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.handover.clone());
        Box::pin(async move { Ok(out) })
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.handover = Some(record);
        }
        Box::pin(async { Ok(()) })
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(s) => {
                let new_pack_id = tx.new_pack.pack_id.clone();
                if let Some(existing) = s.packs.iter_mut().find(|p| p.pack_id == new_pack_id) {
                    *existing = tx.new_pack;
                } else {
                    s.packs.push(tx.new_pack);
                }

                for loc in tx.new_objects {
                    s.objects.insert(loc.oid, loc);
                }

                for retire_id in &tx.retire_pack_ids {
                    if retire_id == &new_pack_id {
                        continue;
                    }
                    s.objects.retain(|_, loc| loc.pack_id != *retire_id);
                    for p in &mut s.packs {
                        if p.pack_id == *retire_id {
                            p.state = PackState::Retiring {
                                retiring_at_secs: tx.retiring_at.get(),
                            };
                        }
                    }
                }

                s.commits.retain(|oid, _| s.objects.contains_key(oid));
                s.compaction_scheduled = 0;
                Ok(())
            }
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| StorageUsage {
                pack_bytes: s
                    .packs
                    .iter()
                    .filter(|p| p.state == PackState::Active)
                    .fold(0u64, |acc, p| acc.saturating_add(p.byte_size)),
                lfs_bytes: s
                    .lfs_objects
                    .values()
                    .fold(0u64, |acc, &(sz, _)| acc.saturating_add(sz)),
                blob_bytes: s
                    .blobs
                    .values()
                    .fold(0u64, |acc, b| acc.saturating_add(b.size)),
            })
            .unwrap_or_default();
        Box::pin(async move { Ok(out) })
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let now = self.now_unix_secs();
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(s) => {
                s.lfs_objects.insert(*oid, (size, now));
                Ok(())
            }
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn lookup_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Sha256Digest],
    ) -> BoxFuture<'a, Result<HashMap<Sha256Digest, u64>, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                let mut found = HashMap::with_capacity(oids.len().min(s.lfs_objects.len()));
                for oid in oids {
                    if let Some(&(size, _)) = s.lfs_objects.get(oid) {
                        found.insert(*oid, size);
                    }
                }
                found
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn list_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredLfsObject>, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                s.lfs_objects
                    .iter()
                    .map(|(&oid, &(size, created_at))| StoredLfsObject {
                        oid,
                        size,
                        created_at,
                    })
                    .collect()
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }

    fn delete_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Sha256Digest],
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get_mut(repo) {
            None => Err(PortError::NotFound(repo.to_string())),
            Some(s) => {
                let mut deleted = 0u64;
                for oid in oids {
                    if s.lfs_objects.remove(oid).is_some() {
                        deleted += 1;
                    }
                }
                Ok(deleted)
            }
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        let res = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| RepoGitSnapshot {
                object_format: s.hosted.object_format,
                default_branch: Some(s.hosted.default_branch.clone()),
                refs: s.refs.clone(),
                packs: s.packs.clone(),
                objects: s.objects.values().cloned().collect(),
                commits: s.commits.values().cloned().collect(),
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()));
        Box::pin(async move { res })
    }
}

/// Shared in-memory [`RegistryStore`] fake for workspace tests.
#[derive(Default)]
pub struct MemRegistry {
    repos: Mutex<BTreeMap<RepoDid, HostedRepo>>,
    deleted: Mutex<HashSet<RepoDid>>,
    jtis: Mutex<HashMap<(AccountDid, String), u64>>,
    invites: Mutex<BTreeMap<String, InviteCodeRecord>>,
    members: Mutex<BTreeMap<AccountDid, MemberRecord>>,
    blocked: Mutex<BTreeMap<AccountDid, BlockRecord>>,
    reservations: Mutex<BTreeMap<RepoDid, KeyReservation>>,
    notify_targets: Mutex<Vec<NotifyRegistration>>,
    repo_bytes: Mutex<BTreeMap<RepoDid, u64>>,
    lease_version: Mutex<Option<u64>>,
    is_blocked_calls: AtomicUsize,
    fail_is_blocked_from_call: Mutex<Option<usize>>,
    fail_is_member: AtomicBool,
    clock: Option<Arc<dyn Clock>>,
}

impl MemRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock: Some(clock),
            ..Self::default()
        }
    }

    pub fn is_blocked_calls(&self) -> usize {
        self.is_blocked_calls.load(Ordering::SeqCst)
    }

    pub fn reset_is_blocked_calls(&self) {
        self.is_blocked_calls.store(0, Ordering::SeqCst);
    }

    pub fn set_fail_is_blocked_from_call(&self, from_call: Option<usize>) {
        *self.fail_is_blocked_from_call.lock().unwrap() = from_call;
    }

    pub fn set_fail_is_member(&self, fail: bool) {
        self.fail_is_member.store(fail, Ordering::SeqCst);
    }

    fn now_micros(&self) -> Option<u64> {
        self.clock.as_ref().map(|c| c.now_unix_micros())
    }
}

impl RegistryStore for MemRegistry {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let repo = self.repos.lock().unwrap().get(did).cloned();
        Box::pin(async move { Ok(repo) })
    }

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let repo = self
            .repos
            .lock()
            .unwrap()
            .values()
            .filter(|r| &r.owner == owner)
            .filter_map(|r| {
                let rank = if r.rkey.as_str() == name_or_rkey {
                    0u8
                } else if r.rkey.as_str().eq_ignore_ascii_case(name_or_rkey) {
                    1u8
                } else if r.name.as_str() == name_or_rkey {
                    2u8
                } else {
                    return None;
                };
                Some((rank, r))
            })
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, r)| r.clone());
        Box::pin(async move { Ok(repo) })
    }

    fn list_repos<'a>(
        &'a self,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
        let limit_usize = limit.max(1) as usize;
        let mut repos: Vec<HostedRepo> = self
            .repos
            .lock()
            .unwrap()
            .values()
            .filter(|r| cursor.is_none_or(|c| r.did.as_str() > c))
            .take(limit_usize + 1)
            .cloned()
            .collect();
        let has_more = repos.len() > limit_usize;
        if has_more {
            repos.truncate(limit_usize);
        }
        let next_cursor = if has_more {
            repos.last().map(|r| r.did.as_str().to_owned())
        } else {
            None
        };
        Box::pin(async move { Ok(RepoListPage { repos, next_cursor }) })
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        if self.deleted.lock().unwrap().contains(&repo.did) {
            return Box::pin(async move {
                Err(PortError::AlreadyExists(format!(
                    "repository DID {} was deleted and cannot be reused",
                    repo.did
                )))
            });
        }

        let mut map = self.repos.lock().unwrap();
        let res = if map.contains_key(&repo.did) {
            Err(PortError::AlreadyExists(repo.did.to_string()))
        } else if map
            .values()
            .any(|existing| existing.owner == repo.owner && existing.rkey == repo.rkey)
        {
            Err(PortError::AlreadyExists(format!(
                "repository ({}, {}) already exists",
                repo.owner, repo.rkey
            )))
        } else {
            map.insert(repo.did.clone(), repo);
            Ok(())
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let mut map = self.repos.lock().unwrap();
        let res = match map.get(did).cloned() {
            None => Err(PortError::NotFound(did.to_string())),
            Some(mut updated) => {
                updated.apply_patch(patch);
                let collides = map.values().any(|other| {
                    other.did != updated.did
                        && other.owner == updated.owner
                        && other.rkey == updated.rkey
                });
                if collides {
                    Err(PortError::AlreadyExists(format!(
                        "repository ({}, {}) already exists",
                        updated.owner, updated.rkey
                    )))
                } else {
                    map.insert(did.clone(), updated.clone());
                    Ok(updated)
                }
            }
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        if self.repos.lock().unwrap().remove(did).is_some() {
            self.deleted.lock().unwrap().insert(did.clone());
        }
        self.repo_bytes.lock().unwrap().remove(did);
        Box::pin(async { Ok(()) })
    }

    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let flag = self.deleted.lock().unwrap().contains(did);
        Box::pin(async move { Ok(flag) })
    }

    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let mut jtis = self.jtis.lock().unwrap();
        if let Some(now) = self.now_micros() {
            jtis.retain(|_, exp| *exp > now);
        }
        let key = (issuer.clone(), jti.to_owned());
        let admitted = if let std::collections::hash_map::Entry::Vacant(e) = jtis.entry(key) {
            e.insert(expires_micros);
            true
        } else {
            false
        };
        drop(jtis);
        Box::pin(async move { Ok(admitted) })
    }

    fn create_invite_code<'a>(
        &'a self,
        record: InviteCodeRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.invites
            .lock()
            .unwrap()
            .insert(record.code.clone(), record);
        Box::pin(async { Ok(()) })
    }

    fn redeem_invite_code<'a>(
        &'a self,
        code: &'a str,
        redeemed_by: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
        let mut invites = self.invites.lock().unwrap();
        let res = match invites.get_mut(code) {
            None => Err(PortError::NotFound("invite not found".into())),
            Some(rec) => {
                let expired = rec.expires_at.is_some_and(|e| e <= now);
                if rec.revoked || expired || rec.uses >= rec.max_uses {
                    Err(PortError::InvalidInput("invite invalid".into()))
                } else {
                    rec.uses += 1;
                    let out = rec.clone();
                    let mut members = self.members.lock().unwrap();
                    members
                        .entry(redeemed_by.clone())
                        .or_insert_with(|| MemberRecord {
                            did: redeemed_by.clone(),
                            invited_by: Some(out.created_by.clone()),
                            created_at: now,
                        });
                    Ok(out)
                }
            }
        };
        drop(invites);
        Box::pin(async move { res })
    }

    fn add_member<'a>(&'a self, member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        self.members
            .lock()
            .unwrap()
            .entry(member.did.clone())
            .or_insert(member);
        Box::pin(async { Ok(()) })
    }

    fn remove_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        self.members.lock().unwrap().remove(did);
        Box::pin(async { Ok(()) })
    }

    fn is_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        if self.fail_is_member.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(PortError::Unavailable(
                    "registry is_member temporarily unavailable".into(),
                ))
            });
        }
        let flag = self.members.lock().unwrap().contains_key(did);
        Box::pin(async move { Ok(flag) })
    }

    fn block_account<'a>(&'a self, record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        self.blocked
            .lock()
            .unwrap()
            .insert(record.did.clone(), record);
        Box::pin(async { Ok(()) })
    }

    fn unblock_account<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        self.blocked.lock().unwrap().remove(did);
        Box::pin(async { Ok(()) })
    }

    fn is_blocked<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let call = self.is_blocked_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(threshold) = *self.fail_is_blocked_from_call.lock().unwrap()
            && call >= threshold
        {
            return Box::pin(async {
                Err(PortError::Unavailable(
                    "registry is_blocked temporarily unavailable".into(),
                ))
            });
        }
        let flag = self.blocked.lock().unwrap().contains_key(did);
        Box::pin(async move { Ok(flag) })
    }

    fn put_reservation<'a>(
        &'a self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.reservations.lock().unwrap();
        map.retain(|_, r| r.expires_at > now);
        let res = if let Some(existing) = map.get(&reservation.repo_did)
            && existing.owner != reservation.owner
            && existing.expires_at > now
        {
            Err(PortError::AlreadyExists("reserved by another owner".into()))
        } else {
            map.insert(reservation.repo_did.clone(), reservation);
            Ok(())
        };
        drop(map);
        Box::pin(async move { res })
    }

    fn take_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        owner: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        let mut map = self.reservations.lock().unwrap();
        map.retain(|_, r| r.expires_at > now);
        let matches = map
            .get(repo_did)
            .is_some_and(|r| &r.owner == owner && r.expires_at > now);
        let out = if matches { map.remove(repo_did) } else { None };
        drop(map);
        Box::pin(async move { Ok(out) })
    }

    fn get_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        let out = self
            .reservations
            .lock()
            .unwrap()
            .get(repo_did)
            .filter(|r| r.expires_at > now)
            .cloned();
        Box::pin(async move { Ok(out) })
    }

    fn register_notify<'a>(
        &'a self,
        registration: NotifyRegistration,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let mut targets = self.notify_targets.lock().unwrap();
        if let Some(existing) = targets
            .iter_mut()
            .find(|t| t.service == registration.service && t.endpoint == registration.endpoint)
        {
            if existing.token_hash == registration.token_hash {
                return Box::pin(async { Ok(false) });
            }
            *existing = registration;
            return Box::pin(async { Ok(true) });
        }
        targets.push(registration);
        drop(targets);
        Box::pin(async { Ok(true) })
    }

    fn list_notify_targets<'a>(
        &'a self,
        service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        let out = self
            .notify_targets
            .lock()
            .unwrap()
            .iter()
            .filter(|t| service.is_none_or(|s| &t.service == s))
            .cloned()
            .collect();
        Box::pin(async move { Ok(out) })
    }

    fn owner_storage_bytes<'a>(
        &'a self,
        owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let repos = self.repos.lock().unwrap();
        let bytes = self.repo_bytes.lock().unwrap();
        let total = repos
            .values()
            .filter(|r| &r.owner == owner)
            .fold(0u64, |acc, r| {
                acc.saturating_add(bytes.get(&r.did).copied().unwrap_or(0))
            });
        drop(bytes);
        drop(repos);
        Box::pin(async move { Ok(total) })
    }

    fn update_repo_storage_bytes<'a>(
        &'a self,
        repo: &'a RepoDid,
        total_bytes: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.repo_bytes
            .lock()
            .unwrap()
            .insert(repo.clone(), total_bytes);
        Box::pin(async { Ok(()) })
    }

    fn current_lease_version<'a>(
        &'a self,
        min_floor: u64,
        initial_floor: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let mut guard = self.lease_version.lock().unwrap();
        let out = match *guard {
            None => {
                let init = initial_floor.max(min_floor).max(1);
                *guard = Some(init);
                init
            }
            Some(current) if current < min_floor => {
                *guard = Some(min_floor);
                min_floor
            }
            Some(current) => current,
        };
        drop(guard);
        Box::pin(async move { Ok(out) })
    }

    fn advance_lease_version<'a>(
        &'a self,
        min_version: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let mut guard = self.lease_version.lock().unwrap();
        let current = guard.unwrap_or(0);
        let next = current.saturating_add(1).max(min_version).max(1);
        *guard = Some(next);
        drop(guard);
        Box::pin(async move { Ok(next) })
    }
}

#[cfg(test)]
mod tests {
    use prusik_types::ObjectKind;

    use super::*;
    use crate::ManualClock;
    use crate::git_fixtures::compute_object_oid;

    #[test]
    fn mem_repo_meta_lookup_delta_chains_and_commit_graph_queries() {
        futures::executor::block_on(async {
            let repo = RepoDid::new("did:plc:repo11111111111111111111").unwrap();
            let meta = MemRepoMetaStore::with_repo(repo.clone(), "main");

            let base_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"base");
            let d1_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"d1");
            let d2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"d2");
            let loc = |oid: Oid, delta_base: Option<Oid>| PackLocation {
                oid,
                kind: ObjectKind::Blob,
                pack_id: "p1".into(),
                pack_offset: 12,
                compressed_len: 10,
                uncompressed_len: 4,
                delta_base,
            };
            meta.add_pack(
                &repo,
                PackMeta {
                    pack_id: "p1".into(),
                    level: 0,
                    byte_size: 64,
                    object_count: 3,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: 1,
                },
                vec![
                    loc(base_oid, None),
                    loc(d1_oid, Some(base_oid)),
                    loc(d2_oid, Some(d1_oid)),
                ],
                Vec::new(),
            );

            // Depth 0 returns only direct OIDs; depth 2 follows the full chain.
            let direct = meta.lookup_objects(&repo, &[d2_oid], 0).await.unwrap();
            assert_eq!(direct.len(), 1);
            assert_eq!(direct[0].oid, d2_oid);
            let chain = meta.lookup_objects(&repo, &[d2_oid], 2).await.unwrap();
            assert_eq!(chain.len(), 3);
            assert_eq!(meta.lookup_calls(), 2);
            assert_eq!(meta.lookup_with_bases_calls(), 1);

            // Commit-graph prefetch + tip-based cursor pagination.
            let c1 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, b"c1");
            let c2 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, b"c2");
            let c3 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, b"c3");
            let mk = |oid: Oid, parents: Vec<Oid>, t: i64| CommitRow {
                oid,
                tree_oid: ObjectFormat::Sha1.empty_tree(),
                parents,
                author_time: t,
                committer_time: t,
                author_line: "alice <a@example.com>".into(),
                summary: "msg".into(),
            };
            meta.add_commit(&repo, mk(c1, vec![], 10));
            meta.add_commit(&repo, mk(c2, vec![c1], 20));
            meta.add_commit(&repo, mk(c3, vec![c2], 30));

            let prefetched = meta
                .prefetch_commit_graph(&repo, &[c3], &[c2], 10)
                .await
                .unwrap();
            assert_eq!(prefetched.len(), 2);
            assert_eq!(meta.get_commit(&repo, c1).await.unwrap().unwrap().oid, c1);

            let page1 = meta
                .query_commits(
                    &repo,
                    CommitGraphQuery {
                        tip: Some(c3),
                        cursor: None,
                        limit: 2,
                    },
                )
                .await
                .unwrap();
            assert_eq!(page1.commits.len(), 2);
            assert_eq!(page1.commits[0].oid, c3);
            assert_eq!(page1.next_cursor, Some(c2));

            let page2 = meta
                .query_commits(
                    &repo,
                    CommitGraphQuery {
                        tip: Some(c3),
                        cursor: page1.next_cursor,
                        limit: 2,
                    },
                )
                .await
                .unwrap();
            assert_eq!(page2.commits.len(), 1);
            assert_eq!(page2.commits[0].oid, c1);
            assert_eq!(page2.next_cursor, None);
        });
    }

    #[test]
    fn mem_registry_lease_version_and_jti_expiry() {
        futures::executor::block_on(async {
            let clock = Arc::new(ManualClock::new(10_000_000));
            let reg = MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);

            assert_eq!(reg.current_lease_version(1, 5).await.unwrap(), 5);
            assert_eq!(reg.current_lease_version(7, 1).await.unwrap(), 7);
            assert_eq!(reg.advance_lease_version(0).await.unwrap(), 8);

            let alice = AccountDid::new("did:plc:alice1111111111111111111").unwrap();
            assert!(
                reg.admit_knot_jti(&alice, "jti-1", 15_000_000)
                    .await
                    .unwrap()
            );
            assert!(
                !reg.admit_knot_jti(&alice, "jti-1", 15_000_000)
                    .await
                    .unwrap()
            );
            clock.advance_secs(6);
            assert!(
                reg.admit_knot_jti(&alice, "jti-1", 25_000_000)
                    .await
                    .unwrap()
            );
        });
    }

    #[test]
    fn mem_repo_meta_lfs_objects_lifecycle_and_not_found() {
        futures::executor::block_on(async {
            let repo = RepoDid::new("did:plc:repo22222222222222222222").unwrap();
            let missing = RepoDid::new("did:plc:missing22222222222222222").unwrap();
            let clock = Arc::new(ManualClock::new(1_700_000_000_000_000));
            let meta = MemRepoMetaStore::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
            meta.add_repo(default_hosted_repo(repo.clone(), "main"));

            let oid_a = Sha256Digest::hash(b"alpha");
            let oid_b = Sha256Digest::hash(b"beta");
            let oid_c = Sha256Digest::hash(b"gamma");

            meta.record_lfs_object(&repo, &oid_a, 100).await.unwrap();
            clock.advance_secs(42);
            meta.record_lfs_object(&repo, &oid_b, 250).await.unwrap();

            assert_eq!(meta.storage_usage(&repo).await.unwrap().lfs_bytes, 350);

            let found = meta
                .lookup_lfs_objects(&repo, &[oid_a, oid_c, oid_a, oid_b])
                .await
                .unwrap();
            assert_eq!(found.len(), 2);
            assert_eq!(found.get(&oid_a), Some(&100));
            assert_eq!(found.get(&oid_b), Some(&250));
            assert!(
                meta.lookup_lfs_objects(&repo, &[])
                    .await
                    .unwrap()
                    .is_empty()
            );

            let listed = meta.list_lfs_objects(&repo).await.unwrap();
            let mut expected = vec![
                StoredLfsObject {
                    oid: oid_a,
                    size: 100,
                    created_at: UnixSeconds::new(1_700_000_000),
                },
                StoredLfsObject {
                    oid: oid_b,
                    size: 250,
                    created_at: UnixSeconds::new(1_700_000_042),
                },
            ];
            expected.sort_by_key(|obj| obj.oid);
            assert_eq!(listed, expected);

            let deleted = meta
                .delete_lfs_objects(&repo, &[oid_a, oid_a, oid_c])
                .await
                .unwrap();
            assert_eq!(deleted, 1);
            assert_eq!(meta.storage_usage(&repo).await.unwrap().lfs_bytes, 250);
            assert_eq!(
                meta.list_lfs_objects(&repo).await.unwrap(),
                vec![StoredLfsObject {
                    oid: oid_b,
                    size: 250,
                    created_at: UnixSeconds::new(1_700_000_042),
                }]
            );

            assert!(matches!(
                meta.record_lfs_object(&missing, &oid_a, 10).await,
                Err(PortError::NotFound(_))
            ));
            assert!(matches!(
                meta.lookup_lfs_objects(&missing, &[oid_a]).await,
                Err(PortError::NotFound(_))
            ));
            assert!(matches!(
                meta.list_lfs_objects(&missing).await,
                Err(PortError::NotFound(_))
            ));
            assert!(matches!(
                meta.delete_lfs_objects(&missing, &[oid_a]).await,
                Err(PortError::NotFound(_))
            ));
        });
    }
}
