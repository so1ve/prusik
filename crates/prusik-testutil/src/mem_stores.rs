use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, BlockRecord, Clock, CommitGraphPage, CommitGraphQuery, CommitRow,
    CompactionIndex, CompactionSwapTx, GitMetaReader, HandoverRecord, HistoricalRecordBlock,
    HostedRepo, ImportState, InviteCodeRecord, KeyReservation, ListRecordVersionsQuery,
    ListRecordsQuery, MemberRecord, NotifyRegistration, ObjectStore, OutboxEntry, PackIndex,
    PackLocation, PackMeta, PackState, PortError, PrivateOp, PrivateOpsPage, PushCommitTx,
    PushPack, PutOptions, RecordCidEntry, RecordCommitTx, RecordVersionEntry, RecordVersionsPage,
    RecordWrite, RecordWriteKind, RefSnapshot, RegistryStore, RepoGitSnapshot, RepoListPage,
    RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease,
    StoredBlobMeta, StoredLfsObject, StoredRecord, SwapCondition, paginate_commits,
    portable_async_trait, refs_snapshot_digest, walk_commit_graph_from_tip,
};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, ObjectFormat, Oid, RecordCid,
    RecordCollection, RecordRkey, RefName, RefTransition, RepoDid, RepoName, RepoRkey, RepoRole,
    ServiceDid, Sha256Digest, StorageUsage, Tid, UnixSeconds, Visibility,
};

use crate::compute_codecs::{decode_staged_pack_index_ndjson, encode_git_snapshot_ndjson_gz};

const COLLABORATOR_COLLECTION: &str = "org.tangled.graph.collaborator";
const EXPORT_FRAME_WINDOW: usize = 5_000;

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
    outbox_created_at: HashMap<Tid, i64>,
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
            outbox_created_at: HashMap::new(),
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
        owner: AccountDid::new("did:plc:testowner1234567890abcd").unwrap(),
        rkey: RepoRkey::new("test-repo").unwrap(),
        name: RepoName::new("test-repo").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::default(),
        default_branch: BranchName::new(default_branch).unwrap(),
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
    fail_delete_repo: AtomicBool,
    clock: Option<Arc<dyn Clock>>,
    objects: Option<Arc<dyn ObjectStore>>,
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

    #[must_use]
    pub fn with_objects(mut self, objects: Arc<dyn ObjectStore>) -> Self {
        self.objects = Some(objects);
        self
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
        mut meta: PackMeta,
        locations: Vec<PackLocation>,
        commits: Vec<CommitRow>,
    ) {
        meta.clean = meta.clean && meta.inline_bytes.is_none();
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

    pub fn reset_counts(&self) {
        self.lookup_calls.store(0, Ordering::SeqCst);
        self.lookup_with_bases_calls.store(0, Ordering::SeqCst);
        self.prefetch_calls.store(0, Ordering::SeqCst);
        self.query_commits_calls.store(0, Ordering::SeqCst);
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

    fn insert_outbox(state: &mut MemRepoState, entry: OutboxEntry, now_secs: i64) {
        if state
            .outbox
            .iter()
            .any(|existing| existing.rev == entry.rev)
        {
            return;
        }
        let rev = entry.rev;
        let is_private = entry.visibility == Visibility::Private;
        state.outbox.push(entry);
        state.outbox_created_at.insert(rev, now_secs);
        if is_private {
            let mut private_revs: Vec<Tid> = state
                .outbox
                .iter()
                .filter(|e| e.visibility == Visibility::Private)
                .map(|e| e.rev)
                .collect();
            if private_revs.len() > EXPORT_FRAME_WINDOW {
                private_revs.sort_unstable();
                let drop_count = private_revs.len() - EXPORT_FRAME_WINDOW;
                let cutoff = private_revs[drop_count - 1];
                state.outbox.retain(|e| {
                    let keep = !(e.visibility == Visibility::Private && e.rev <= cutoff);
                    if !keep {
                        state.outbox_created_at.remove(&e.rev);
                    }
                    keep
                });
            }
        }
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

#[portable_async_trait]
impl GitMetaReader for MemRepoMetaStore {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError> {
        self.repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| RefSnapshot {
                default_branch: s.hosted.default_branch.clone(),
                refs: s.refs.clone(),
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()))
    }

    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError> {
        self.lookup_calls.fetch_add(1, Ordering::SeqCst);
        if max_delta_depth > 0 {
            self.lookup_with_bases_calls.fetch_add(1, Ordering::SeqCst);
        }
        let guard = self.repos.lock().unwrap();
        let Some(state) = guard.get(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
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

    async fn list_packs(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                let mut packs = s.packs.clone();
                packs.sort_by_key(|p| p.created_at_secs);
                packs
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()))
    }

    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                let mut packs: Vec<PackMeta> = s
                    .packs
                    .iter()
                    .map(|p| PackMeta {
                        inline_bytes: None,
                        ..p.clone()
                    })
                    .collect();
                packs.sort_by_key(|p| p.created_at_secs);
                packs
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()))
    }

    async fn prefetch_commit_graph(
        &self,
        repo: &RepoDid,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<Vec<CommitRow>, PortError> {
        self.prefetch_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.repos.lock().unwrap();
        let Some(state) = guard.get(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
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

    async fn query_commits(
        &self,
        repo: &RepoDid,
        query: CommitGraphQuery,
    ) -> Result<CommitGraphPage, PortError> {
        self.query_commits_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.repos.lock().unwrap();
        let Some(state) = guard.get(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
        if let Some(tip) = query.tip {
            return walk_commit_graph_from_tip(tip, query.cursor, query.limit, |oid| {
                Ok(state.commits.get(&oid).cloned())
            });
        }
        let mut all: Vec<&CommitRow> = state.commits.values().collect();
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

    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError> {
        let guard = self.repos.lock().unwrap();
        let Some(state) = guard.get(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
        if !state.commits.contains_key(&tip) {
            return Ok(0);
        }
        let mut visited: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        visited.insert(tip);
        queue.push_back(tip);
        let mut count = 0u64;
        while let Some(oid) = queue.pop_front() {
            let Some(row) = state.commits.get(&oid) else {
                continue;
            };
            count += 1;
            for &parent in &row.parents {
                if visited.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }
        Ok(count)
    }
}

#[portable_async_trait]
impl RepoMetaStore for MemRepoMetaStore {
    async fn create_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        let mut map = self.repos.lock().unwrap();
        if map.contains_key(&repo.did) {
            return Err(PortError::AlreadyExists(repo.did.as_str().to_owned()));
        }
        map.insert(repo.did.clone(), MemRepoState::new(repo));
        Ok(())
    }

    async fn get_repo(&self, repo: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.hosted.clone());
        Ok(out)
    }

    async fn update_repo(&self, repo: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        let mut map = self.repos.lock().unwrap();
        let Some(state) = map.get_mut(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
        state.hosted.apply_patch(patch);
        Ok(state.hosted.clone())
    }

    async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError> {
        if self.fail_delete_repo.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected meta delete_repo failure".into(),
            ));
        }
        self.repos.lock().unwrap().remove(repo);
        Ok(())
    }

    async fn commit_push(&self, repo: &RepoDid, tx: PushCommitTx) -> Result<(), PortError> {
        let resolved_pack = match tx.pack {
            Some(PushPack { meta, index }) => {
                let (objects, commits) = match index {
                    PackIndex::Inline { objects, commits } => (objects, commits),
                    PackIndex::Staged { index_key } => {
                        let Some(objects_store) = self.objects.as_deref() else {
                            return Err(PortError::Unsupported(
                                "staged pack index resolution requires MemRepoMetaStore::with_objects"
                                    .into(),
                            ));
                        };
                        let raw = objects_store.get(&index_key).await?.ok_or_else(|| {
                            PortError::NotFound(format!("staged pack index {index_key}"))
                        })?;
                        decode_staged_pack_index_ndjson(&meta.pack_id, &raw)?
                    }
                };
                Some((meta, objects, commits))
            }
            None => None,
        };

        let mut map = self.repos.lock().unwrap();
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
        let existing_active_packs = state
            .packs
            .iter()
            .filter(|p| p.state == PackState::Active)
            .count();
        let has_dirty_ref_op = tx.ref_updates.iter().any(|u| {
            !(u.name.is_head() || u.name.is_tag())
                || matches!(
                    u.transition,
                    RefTransition::Delete { .. } | RefTransition::Advance { .. }
                )
        });
        if has_dirty_ref_op || (resolved_pack.is_some() && existing_active_packs > 0) {
            for p in &mut state.packs {
                if p.state == PackState::Active {
                    p.clean = false;
                }
            }
        }
        if let Some((mut pack, objects, commits)) = resolved_pack {
            let has_non_public_refs = state.refs.keys().any(|r| !(r.is_head() || r.is_tag()));
            pack.clean = pack.clean
                && pack.inline_bytes.is_none()
                && existing_active_packs == 0
                && !has_dirty_ref_op
                && !has_non_public_refs;
            if let Some(existing) = state.packs.iter_mut().find(|p| p.pack_id == pack.pack_id) {
                *existing = pack;
            } else {
                state.packs.push(pack);
            }
            for loc in objects {
                match state.objects.entry(loc.oid) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(loc);
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        if entry.get().delta_base.is_some() && loc.delta_base.is_none() {
                            entry.insert(loc);
                        }
                    }
                }
            }
            for row in commits {
                state.commits.entry(row.oid).or_insert(row);
            }
        }
        Self::apply_validated_writes(state, tx.record_writes);
        if let Some(at_commit) = tx.at_commit {
            state.head = Some(at_commit);
        }
        if let Some(entry) = tx.outbox {
            Self::insert_outbox(state, entry, self.now_unix_secs().get());
        }
        Ok(())
    }

    async fn commit_records(&self, repo: &RepoDid, tx: RecordCommitTx) -> Result<(), PortError> {
        let now_secs = self.now_unix_secs().get();
        let mut map = self.repos.lock().unwrap();
        let state = map
            .get_mut(repo)
            .ok_or_else(|| PortError::NotFound(repo.to_string()))?;
        Self::validate_writes(state, &tx.writes)?;
        Self::apply_validated_writes(state, tx.writes);
        state.head = Some(tx.at_commit);
        if let Some(entry) = tx.outbox {
            Self::insert_outbox(state, entry, now_secs);
        }
        Ok(())
    }

    async fn record(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<StoredRecord>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.records.get(&(collection.clone(), rkey.clone())).cloned());
        Ok(out)
    }

    async fn list_records(
        &self,
        repo: &RepoDid,
        query: ListRecordsQuery,
    ) -> Result<Vec<StoredRecord>, PortError> {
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
        Ok(out)
    }

    async fn all_records(&self, repo: &RepoDid) -> Result<Vec<StoredRecord>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.records.values().cloned().collect())
            .unwrap_or_default();
        Ok(out)
    }

    async fn list_record_cids(&self, repo: &RepoDid) -> Result<Vec<RecordCidEntry>, PortError> {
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
        Ok(out)
    }

    async fn list_record_versions(
        &self,
        repo: &RepoDid,
        query: ListRecordVersionsQuery,
    ) -> Result<RecordVersionsPage, PortError> {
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
        Ok(out)
    }

    async fn historical_record_blocks(
        &self,
        repo: &RepoDid,
        cids: &[RecordCid],
    ) -> Result<Vec<HistoricalRecordBlock>, PortError> {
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
        Ok(out)
    }

    async fn collections(&self, repo: &RepoDid) -> Result<Vec<RecordCollection>, PortError> {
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
        Ok(cols)
    }

    async fn head(&self, repo: &RepoDid) -> Result<Option<SignedAtCommit>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.head.clone());
        Ok(out)
    }

    async fn export_car(
        &self,
        repo: &RepoDid,
        path_filter: Option<&str>,
    ) -> Result<Option<Bytes>, PortError> {
        let guard = self.repos.lock().unwrap();
        let Some(state) = guard.get(repo) else {
            return Ok(None);
        };
        let Some(commit) = state.head.as_ref() else {
            return Ok(None);
        };
        let records: Vec<StoredRecord> = state.records.values().cloned().collect();
        let car_bytes = prusik_atrepo::export_repo_car(
            commit.head.cid.cid(),
            &commit.commit_bytes,
            &records,
            path_filter,
        )
        .map_err(|e| PortError::Internal(e.to_string()))?;
        Ok(Some(Bytes::from(car_bytes)))
    }

    async fn register_blob(&self, repo: &RepoDid, blob: StoredBlobMeta) -> Result<(), PortError> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.blobs.insert(blob.cid, blob);
        }
        Ok(())
    }

    async fn get_blob_meta(
        &self,
        repo: &RepoDid,
        cid: BlobCid,
    ) -> Result<Option<StoredBlobMeta>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.blobs.get(&cid).cloned());
        Ok(out)
    }

    async fn list_blobs(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<BlobListPage, PortError> {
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
        Ok(BlobListPage { cids, next_cursor })
    }

    async fn admit_jti(
        &self,
        repo: &RepoDid,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
        let mut map = self.repos.lock().unwrap();
        let Some(s) = map.get_mut(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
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

    async fn social_standing(
        &self,
        repo: &RepoDid,
        actor: &AccountDid,
    ) -> Result<SocialStanding, PortError> {
        self.repos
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
                    let col = RecordCollection::new(COLLABORATOR_COLLECTION).unwrap();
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
            .ok_or_else(|| PortError::NotFound(repo.to_string()))
    }

    async fn get_social_entry(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<SocialIndexEntry>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.social.get(&(collection.clone(), rkey.clone())).cloned());
        Ok(out)
    }

    async fn list_social_entries(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<Vec<SocialIndexEntry>, PortError> {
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
        Ok(out)
    }

    async fn max_numeric_social_rkey(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<u32, PortError> {
        let max_num = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| {
                s.social
                    .values()
                    .filter(|e| &e.collection == collection)
                    .filter_map(|e| {
                        let raw = e.rkey.as_str();
                        raw.bytes()
                            .all(|b| b.is_ascii_digit())
                            .then(|| raw.parse::<u32>().ok())
                            .flatten()
                    })
                    .max()
            })
            .unwrap_or(0);
        Ok(max_num)
    }

    async fn list_private_ops(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        limit: u32,
    ) -> Result<PrivateOpsPage, PortError> {
        let limit_usize = limit.max(1) as usize;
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
                        created_at_secs: s.outbox_created_at.get(&e.rev).copied().unwrap_or(0),
                    })
                    .collect()
            })
            .unwrap_or_default();
        ops.sort_by_key(|op| op.rev);
        let has_more = ops.len() > limit_usize;
        ops.truncate(limit_usize);
        let next_cursor = if has_more {
            ops.last().map(|o| o.rev)
        } else {
            None
        };
        Ok(PrivateOpsPage { ops, next_cursor })
    }

    async fn schedule_compaction(&self, repo: &RepoDid, _delay_secs: u64) -> Result<(), PortError> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.compaction_scheduled += 1;
        }
        Ok(())
    }

    async fn mark_outbox_delivered(&self, repo: &RepoDid, rev: &Tid) -> Result<(), PortError> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.outbox.retain(|e| {
                let remove = e.rev == *rev && e.visibility == Visibility::Public;
                if remove {
                    s.outbox_created_at.remove(&e.rev);
                }
                !remove
            });
        }
        Ok(())
    }

    async fn upsert_lease(
        &self,
        repo: &RepoDid,
        lease: SpaceLease,
    ) -> Result<SpaceLease, PortError> {
        let mut map = self.repos.lock().unwrap();
        let Some(s) = map.get_mut(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
        s.leases.insert(lease.indexer.clone(), lease.clone());
        Ok(lease)
    }

    async fn list_leases(&self, repo: &RepoDid) -> Result<Vec<SpaceLease>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| s.leases.values().cloned().collect())
            .unwrap_or_default();
        Ok(out)
    }

    async fn revoke_expired_leases(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<u64, PortError> {
        let mut revoked = 0u64;
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            let before = s.leases.len();
            s.leases.retain(|_, l| l.expires_at > now);
            revoked = (before - s.leases.len()) as u64;
        }
        Ok(revoked)
    }

    async fn get_import_state(&self, repo: &RepoDid) -> Result<Option<ImportState>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.import_state.clone());
        Ok(out)
    }

    async fn put_import_state(&self, repo: &RepoDid, state: ImportState) -> Result<(), PortError> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.import_state = Some(state);
        }
        Ok(())
    }

    async fn get_handover(&self, repo: &RepoDid) -> Result<Option<HandoverRecord>, PortError> {
        let out = self
            .repos
            .lock()
            .unwrap()
            .get(repo)
            .and_then(|s| s.handover.clone());
        Ok(out)
    }

    async fn put_handover(&self, repo: &RepoDid, record: HandoverRecord) -> Result<(), PortError> {
        if let Some(s) = self.repos.lock().unwrap().get_mut(repo) {
            s.handover = Some(record);
        }
        Ok(())
    }

    async fn apply_compaction(
        &self,
        repo: &RepoDid,
        tx: CompactionSwapTx,
    ) -> Result<(), PortError> {
        let new_objects = match tx.objects {
            CompactionIndex::Inline { objects } => objects,
            CompactionIndex::Staged { index_key } => {
                let Some(objects_store) = self.objects.as_deref() else {
                    return Err(PortError::Unsupported(
                        "staged compaction index resolution requires MemRepoMetaStore::with_objects"
                            .into(),
                    ));
                };
                let raw = objects_store.get(&index_key).await?.ok_or_else(|| {
                    PortError::NotFound(format!("staged compaction index {index_key}"))
                })?;
                let (objects, _) = decode_staged_pack_index_ndjson(&tx.new_pack.pack_id, &raw)?;
                objects
            }
        };

        let mut map = self.repos.lock().unwrap();
        let Some(s) = map.get_mut(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
        let new_pack_id = tx.new_pack.pack_id.clone();
        let mut new_pack = tx.new_pack;
        new_pack.clean = new_pack.clean && new_pack.inline_bytes.is_none();
        if let Some(existing) = s.packs.iter_mut().find(|p| p.pack_id == new_pack_id) {
            *existing = new_pack;
        } else {
            s.packs.push(new_pack);
        }

        for loc in new_objects {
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

        let active_count = s
            .packs
            .iter()
            .filter(|p| p.state == PackState::Active)
            .count();
        let has_non_public_refs = s.refs.keys().any(|r| !(r.is_head() || r.is_tag()));
        let refs_changed = tx.expected_refs_digest.as_deref().is_some_and(|expected| {
            let live = refs_snapshot_digest(s.refs.iter().map(|(name, oid)| (name.as_str(), oid)));
            live != expected
        });
        if active_count != 1 || has_non_public_refs || refs_changed {
            for p in &mut s.packs {
                if p.state == PackState::Active {
                    p.clean = false;
                }
            }
        }

        s.commits.retain(|oid, _| s.objects.contains_key(oid));
        s.compaction_scheduled = 0;
        Ok(())
    }

    async fn storage_usage(&self, repo: &RepoDid) -> Result<StorageUsage, PortError> {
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
        Ok(out)
    }

    async fn record_lfs_object(
        &self,
        repo: &RepoDid,
        oid: &Sha256Digest,
        size: u64,
    ) -> Result<(), PortError> {
        let now = self.now_unix_secs();
        let mut map = self.repos.lock().unwrap();
        let Some(s) = map.get_mut(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
        s.lfs_objects.insert(*oid, (size, now));
        Ok(())
    }

    async fn lookup_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<HashMap<Sha256Digest, u64>, PortError> {
        self.repos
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
            .ok_or_else(|| PortError::NotFound(repo.to_string()))
    }

    async fn list_lfs_objects(&self, repo: &RepoDid) -> Result<Vec<StoredLfsObject>, PortError> {
        self.repos
            .lock()
            .unwrap()
            .get(repo)
            .map(|s| {
                let mut out: Vec<StoredLfsObject> = s
                    .lfs_objects
                    .iter()
                    .map(|(&oid, &(size, created_at))| StoredLfsObject {
                        oid,
                        size,
                        created_at,
                    })
                    .collect();
                out.sort_by_key(|obj| (obj.created_at, obj.oid));
                out
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()))
    }

    async fn delete_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<u64, PortError> {
        let mut map = self.repos.lock().unwrap();
        let Some(s) = map.get_mut(repo) else {
            return Err(PortError::NotFound(repo.to_string()));
        };
        let mut deleted = 0u64;
        for oid in oids {
            if s.lfs_objects.remove(oid).is_some() {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    async fn stage_git_snapshot(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
        include_commits: bool,
    ) -> Result<(), PortError> {
        let Some(objects_store) = self.objects.as_deref() else {
            return Err(PortError::Unsupported(
                "git snapshot staging requires MemRepoMetaStore::with_objects".into(),
            ));
        };
        let snapshot = self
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
                commits: if include_commits {
                    s.commits.values().cloned().collect()
                } else {
                    Vec::new()
                },
            })
            .ok_or_else(|| PortError::NotFound(repo.to_string()))?;
        let body = encode_git_snapshot_ndjson_gz(&snapshot)?;
        objects_store
            .put(
                snapshot_key,
                body,
                PutOptions {
                    content_type: Some("application/gzip".to_owned()),
                    ..PutOptions::default()
                },
            )
            .await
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

#[portable_async_trait]
impl RegistryStore for MemRegistry {
    async fn get_repo(&self, did: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        Ok(self.repos.lock().unwrap().get(did).cloned())
    }

    async fn get_repo_by_name(
        &self,
        owner: &AccountDid,
        name_or_rkey: &str,
    ) -> Result<Option<HostedRepo>, PortError> {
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
        Ok(repo)
    }

    async fn list_repos(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<RepoListPage, PortError> {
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
        Ok(RepoListPage { repos, next_cursor })
    }

    async fn register_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        if self.deleted.lock().unwrap().contains(&repo.did) {
            return Err(PortError::AlreadyExists(format!(
                "repository DID {} was deleted and cannot be reused",
                repo.did
            )));
        }

        let mut map = self.repos.lock().unwrap();
        if map.contains_key(&repo.did) {
            return Err(PortError::AlreadyExists(repo.did.to_string()));
        }
        if map
            .values()
            .any(|existing| existing.owner == repo.owner && existing.rkey == repo.rkey)
        {
            return Err(PortError::AlreadyExists(format!(
                "repository ({}, {}) already exists",
                repo.owner, repo.rkey
            )));
        }
        map.insert(repo.did.clone(), repo);
        Ok(())
    }

    async fn update_repo(&self, did: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        let mut map = self.repos.lock().unwrap();
        let Some(mut updated) = map.get(did).cloned() else {
            return Err(PortError::NotFound(did.to_string()));
        };
        updated.apply_patch(patch);
        let collides = map.values().any(|other| {
            other.did != updated.did && other.owner == updated.owner && other.rkey == updated.rkey
        });
        if collides {
            return Err(PortError::AlreadyExists(format!(
                "repository ({}, {}) already exists",
                updated.owner, updated.rkey
            )));
        }
        map.insert(did.clone(), updated.clone());
        Ok(updated)
    }

    async fn delete_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        if self.repos.lock().unwrap().remove(did).is_some() {
            self.deleted.lock().unwrap().insert(did.clone());
        }
        self.repo_bytes.lock().unwrap().remove(did);
        Ok(())
    }

    async fn unregister_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        self.repos.lock().unwrap().remove(did);
        self.repo_bytes.lock().unwrap().remove(did);
        Ok(())
    }

    async fn is_deleted(&self, did: &RepoDid) -> Result<bool, PortError> {
        Ok(self.deleted.lock().unwrap().contains(did))
    }

    async fn admit_knot_jti(
        &self,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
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
        Ok(admitted)
    }

    async fn create_invite_code(&self, record: InviteCodeRecord) -> Result<(), PortError> {
        self.invites
            .lock()
            .unwrap()
            .insert(record.code.clone(), record);
        Ok(())
    }

    async fn redeem_invite_code(
        &self,
        code: &str,
        redeemed_by: &AccountDid,
        now: UnixSeconds,
    ) -> Result<(), PortError> {
        let mut invites = self.invites.lock().unwrap();
        let Some(rec) = invites.get_mut(code) else {
            return Err(PortError::NotFound("invite not found".into()));
        };
        let expired = rec.expires_at.is_some_and(|e| e <= now);
        if rec.revoked || expired || rec.uses >= rec.max_uses {
            return Err(PortError::NotFound(
                "invite code not found, expired, revoked, or exhausted".into(),
            ));
        }
        rec.uses += 1;
        let created_by = rec.created_by.clone();
        let mut members = self.members.lock().unwrap();
        members
            .entry(redeemed_by.clone())
            .or_insert_with(|| MemberRecord {
                did: redeemed_by.clone(),
                invited_by: Some(created_by),
                created_at: now,
            });
        Ok(())
    }

    async fn add_member(&self, member: MemberRecord) -> Result<(), PortError> {
        self.members
            .lock()
            .unwrap()
            .entry(member.did.clone())
            .or_insert(member);
        Ok(())
    }

    async fn remove_member(&self, did: &AccountDid) -> Result<(), PortError> {
        self.members.lock().unwrap().remove(did);
        Ok(())
    }

    async fn is_member(&self, did: &AccountDid) -> Result<bool, PortError> {
        if self.fail_is_member.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "registry is_member temporarily unavailable".into(),
            ));
        }
        Ok(self.members.lock().unwrap().contains_key(did))
    }

    async fn block_account(&self, record: BlockRecord) -> Result<(), PortError> {
        self.blocked
            .lock()
            .unwrap()
            .insert(record.did.clone(), record);
        Ok(())
    }

    async fn unblock_account(&self, did: &AccountDid) -> Result<(), PortError> {
        self.blocked.lock().unwrap().remove(did);
        Ok(())
    }

    async fn is_blocked(&self, did: &AccountDid) -> Result<bool, PortError> {
        let call = self.is_blocked_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(threshold) = *self.fail_is_blocked_from_call.lock().unwrap()
            && call >= threshold
        {
            return Err(PortError::Unavailable(
                "registry is_blocked temporarily unavailable".into(),
            ));
        }
        Ok(self.blocked.lock().unwrap().contains_key(did))
    }

    async fn put_reservation(
        &self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> Result<(), PortError> {
        let mut map = self.reservations.lock().unwrap();
        map.retain(|_, r| r.expires_at > now);
        if let Some(existing) = map.get(&reservation.repo_did)
            && existing.owner != reservation.owner
            && existing.expires_at > now
        {
            return Err(PortError::AlreadyExists("reserved by another owner".into()));
        }
        map.insert(reservation.repo_did.clone(), reservation);
        Ok(())
    }

    async fn take_reservation(
        &self,
        repo_did: &RepoDid,
        owner: &AccountDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        let mut map = self.reservations.lock().unwrap();
        map.retain(|_, r| r.expires_at > now);
        let matches = map
            .get(repo_did)
            .is_some_and(|r| &r.owner == owner && r.expires_at > now);
        let out = if matches { map.remove(repo_did) } else { None };
        Ok(out)
    }

    async fn get_reservation(
        &self,
        repo_did: &RepoDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        let out = self
            .reservations
            .lock()
            .unwrap()
            .get(repo_did)
            .filter(|r| r.expires_at > now)
            .cloned();
        Ok(out)
    }

    async fn register_notify(&self, registration: NotifyRegistration) -> Result<bool, PortError> {
        let mut targets = self.notify_targets.lock().unwrap();
        if let Some(existing) = targets
            .iter_mut()
            .find(|t| t.service == registration.service && t.endpoint == registration.endpoint)
        {
            if existing.token_hash == registration.token_hash {
                return Ok(false);
            }
            *existing = registration;
            return Ok(true);
        }
        targets.push(registration);
        Ok(true)
    }

    async fn list_notify_targets(
        &self,
        service: &str,
    ) -> Result<Vec<NotifyRegistration>, PortError> {
        let out = self
            .notify_targets
            .lock()
            .unwrap()
            .iter()
            .filter(|t| t.service.as_str() == service)
            .cloned()
            .collect();
        Ok(out)
    }

    async fn owner_storage_bytes(&self, owner: &AccountDid) -> Result<u64, PortError> {
        let repos = self.repos.lock().unwrap();
        let bytes = self.repo_bytes.lock().unwrap();
        let total = repos
            .values()
            .filter(|r| &r.owner == owner)
            .fold(0u64, |acc, r| {
                acc.saturating_add(bytes.get(&r.did).copied().unwrap_or(0))
            });
        Ok(total)
    }

    async fn update_repo_storage_bytes(
        &self,
        repo: &RepoDid,
        total_bytes: u64,
    ) -> Result<(), PortError> {
        self.repo_bytes
            .lock()
            .unwrap()
            .insert(repo.clone(), total_bytes);
        Ok(())
    }

    async fn current_lease_version(
        &self,
        min_floor: u64,
        initial_floor: u64,
    ) -> Result<u64, PortError> {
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
        Ok(out)
    }

    async fn advance_lease_version(&self, min_version: u64) -> Result<u64, PortError> {
        let mut guard = self.lease_version.lock().unwrap();
        let current = guard.unwrap_or(0);
        let next = current.saturating_add(1).max(min_version).max(1);
        *guard = Some(next);
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use prusik_types::ObjectKind;

    use super::*;
    use crate::ManualClock;
    use crate::git_fixtures::compute_object_oid;

    #[test]
    fn mem_repo_meta_delta_chain_lookup_and_base_promotion() {
        futures::executor::block_on(async {
            let repo = RepoDid::new("did:plc:repo11111111111111111111").unwrap();
            let meta = MemRepoMetaStore::with_repo(repo.clone(), "main");

            let base_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"base");
            let d1_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"d1");
            let d2_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"d2");
            let loc = |oid: Oid, pack_id: &str, delta_base: Option<Oid>| PackLocation {
                oid,
                kind: ObjectKind::Blob,
                pack_id: pack_id.into(),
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
                    clean: false,
                },
                vec![
                    loc(base_oid, "p1", None),
                    loc(d1_oid, "p1", Some(base_oid)),
                    loc(d2_oid, "p1", Some(d1_oid)),
                ],
                Vec::new(),
            );

            assert_eq!(
                meta.lookup_objects(&repo, &[d2_oid], 0)
                    .await
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(
                meta.lookup_objects(&repo, &[d2_oid], 2)
                    .await
                    .unwrap()
                    .len(),
                3
            );

            // commit_push promotes an existing delta row to a standalone base,
            // while never downgrading an existing base row back to a delta.
            meta.commit_push(
                &repo,
                PushCommitTx {
                    ref_updates: vec![],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: "p2".into(),
                            level: 0,
                            byte_size: 32,
                            object_count: 2,
                            inline_bytes: None,
                            state: PackState::Active,
                            created_at_secs: 2,
                            clean: false,
                        },
                        index: PackIndex::Inline {
                            objects: vec![
                                loc(d1_oid, "p2", None),
                                loc(base_oid, "p2", Some(d2_oid)),
                            ],
                            commits: vec![],
                        },
                    }),
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();

            let d1 = meta.lookup_objects(&repo, &[d1_oid], 0).await.unwrap();
            assert_eq!(d1[0].pack_id, "p2");
            assert_eq!(d1[0].delta_base, None);

            let base = meta.lookup_objects(&repo, &[base_oid], 0).await.unwrap();
            assert_eq!(base[0].pack_id, "p1");
            assert_eq!(base[0].delta_base, None);
        });
    }

    #[test]
    fn mem_repo_meta_staged_ndjson_and_snapshot_roundtrip() {
        futures::executor::block_on(async {
            let repo = RepoDid::new("did:plc:repo55555555555555555555").unwrap();
            let objects = Arc::new(crate::MemObjectStore::new());
            let meta = MemRepoMetaStore::with_repo(repo.clone(), "main")
                .with_objects(Arc::clone(&objects) as Arc<dyn ObjectStore>);

            let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, b"hello");
            let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, b"c1");
            let loc = PackLocation {
                oid: blob_oid,
                kind: ObjectKind::Blob,
                pack_id: "p-staged".into(),
                pack_offset: 12,
                compressed_len: 10,
                uncompressed_len: 5,
                delta_base: None,
            };
            let crow = CommitRow {
                oid: commit_oid,
                tree_oid: ObjectFormat::Sha1.empty_tree(),
                parents: Vec::new(),
                author_time: 100,
                committer_time: 100,
                author_line: "alice <a@example.com>".into(),
                summary: "init".into(),
            };
            let idx_key = prusik_ports::staged_index_key(&repo, "p-staged");
            let ndjson = prusik_ports::encode_staged_pack_index_ndjson(
                std::slice::from_ref(&loc),
                std::slice::from_ref(&crow),
            )
            .unwrap();
            objects.insert(&idx_key, ndjson);

            meta.commit_push(
                &repo,
                PushCommitTx {
                    ref_updates: vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: commit_oid },
                    }],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: "p-staged".into(),
                            level: 0,
                            byte_size: 64,
                            object_count: 1,
                            inline_bytes: None,
                            state: PackState::Active,
                            created_at_secs: 100,
                            clean: true,
                        },
                        index: PackIndex::Staged { index_key: idx_key },
                    }),
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();

            let rev = Tid::from_parts(1_700_000_000_000_000, 1).unwrap();
            let snap_key = prusik_ports::staged_snapshot_key(&repo, &rev);
            meta.stage_git_snapshot(&repo, &snap_key, true)
                .await
                .unwrap();
            let snap_bytes = objects.get(&snap_key).await.unwrap().unwrap();
            let snap = prusik_ports::decode_git_snapshot_ndjson_gz(&snap_bytes).unwrap();
            assert_eq!(snap.packs.len(), 1);
            assert!(snap.packs[0].clean);
            assert_eq!(snap.objects, vec![loc]);
            assert_eq!(snap.commits, vec![crow]);

            let l1_loc = PackLocation {
                oid: blob_oid,
                kind: ObjectKind::Blob,
                pack_id: "l1-staged".into(),
                pack_offset: 12,
                compressed_len: 10,
                uncompressed_len: 5,
                delta_base: None,
            };
            let l1_idx_key = prusik_ports::staged_index_key(&repo, "l1-staged");
            objects.insert(
                &l1_idx_key,
                prusik_ports::encode_staged_pack_index_ndjson(std::slice::from_ref(&l1_loc), &[])
                    .unwrap(),
            );
            meta.apply_compaction(
                &repo,
                CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "l1-staged".into(),
                        level: 1,
                        byte_size: 48,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 200,
                        clean: true,
                    },
                    objects: CompactionIndex::Staged {
                        index_key: l1_idx_key,
                    },
                    retire_pack_ids: vec!["p-staged".into()],
                    retiring_at: UnixSeconds::new(1_100),
                    expected_refs_digest: Some(refs_snapshot_digest(
                        snap.refs.iter().map(|(n, o)| (n.as_str(), o)),
                    )),
                },
            )
            .await
            .unwrap();
            assert_eq!(
                meta.lookup_objects(&repo, &[blob_oid], 0).await.unwrap(),
                vec![l1_loc]
            );
        });
    }

    #[test]
    fn mem_repo_meta_mirrors_pack_clean_and_expected_refs_digest_invariants() {
        futures::executor::block_on(async {
            let repo = RepoDid::new("did:plc:repo77777777777777777777").unwrap();
            let meta = MemRepoMetaStore::with_repo(repo.clone(), "main");
            let c1 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, b"c1");
            let c2 = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, b"c2");

            let mk_pack = |id: &str, created_at_secs: i64, clean: bool| PushPack {
                meta: PackMeta {
                    pack_id: id.into(),
                    level: 0,
                    byte_size: 128,
                    object_count: 1,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs,
                    clean,
                },
                index: PackIndex::Inline {
                    objects: vec![],
                    commits: vec![],
                },
            };
            let push =
                |ref_updates: Vec<prusik_ports::RefUpdate>, pack: Option<PushPack>| PushCommitTx {
                    ref_updates,
                    new_default_branch: None,
                    pack,
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                };

            meta.commit_push(
                &repo,
                push(
                    vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: c1 },
                    }],
                    Some(mk_pack("p1", 10, true)),
                ),
            )
            .await
            .unwrap();
            assert!(meta.list_pack_headers(&repo).await.unwrap()[0].clean);

            // Second pack clears clean; compaction with stale
            // `expected_refs_digest` forces clean = false even when retiring
            // every old pack.
            meta.commit_push(
                &repo,
                push(
                    vec![prusik_ports::RefUpdate {
                        name: RefName::new("refs/heads/dev").unwrap(),
                        transition: RefTransition::Create { new: c2 },
                    }],
                    Some(mk_pack("p2", 20, true)),
                ),
            )
            .await
            .unwrap();
            let stale_digest = refs_snapshot_digest([("refs/heads/main", &c1)]);
            meta.apply_compaction(
                &repo,
                CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "l1-stale-refs".into(),
                        level: 1,
                        byte_size: 128,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 30,
                        clean: true,
                    },
                    objects: CompactionIndex::Inline { objects: vec![] },
                    retire_pack_ids: vec!["p1".into(), "p2".into()],
                    retiring_at: UnixSeconds::new(930),
                    expected_refs_digest: Some(stale_digest),
                },
            )
            .await
            .unwrap();
            let active: Vec<PackMeta> = meta
                .list_pack_headers(&repo)
                .await
                .unwrap()
                .into_iter()
                .filter(|p| p.state == PackState::Active)
                .collect();
            assert_eq!(active.len(), 1);
            assert!(!active[0].clean);

            // Matching `expected_refs_digest` preserves clean = true.
            let live_digest =
                refs_snapshot_digest([("refs/heads/main", &c1), ("refs/heads/dev", &c2)]);
            meta.apply_compaction(
                &repo,
                CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "l1-clean".into(),
                        level: 1,
                        byte_size: 128,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 40,
                        clean: true,
                    },
                    objects: CompactionIndex::Inline { objects: vec![] },
                    retire_pack_ids: vec!["l1-stale-refs".into()],
                    retiring_at: UnixSeconds::new(940),
                    expected_refs_digest: Some(live_digest),
                },
            )
            .await
            .unwrap();
            let active: Vec<PackMeta> = meta
                .list_pack_headers(&repo)
                .await
                .unwrap()
                .into_iter()
                .filter(|p| p.state == PackState::Active)
                .collect();
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].pack_id, "l1-clean");
            assert!(active[0].clean);
        });
    }

    #[test]
    fn mem_stores_enforce_sqlite_contract_parity() {
        futures::executor::block_on(async {
            let repo = RepoDid::new("did:plc:repo22222222222222222222").unwrap();
            let missing = RepoDid::new("did:plc:missing22222222222222222").unwrap();
            let actor = AccountDid::new("did:plc:alice1111111111111111111").unwrap();
            let clock = Arc::new(ManualClock::new(1_700_000_000_000_000));
            let meta = MemRepoMetaStore::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);

            // 1. create_repo rejects duplicates with AlreadyExists; missing
            //    repo social_standing returns NotFound.
            meta.create_repo(default_hosted_repo(repo.clone(), "main"))
                .await
                .unwrap();
            assert!(matches!(
                meta.create_repo(default_hosted_repo(repo.clone(), "main"))
                    .await,
                Err(PortError::AlreadyExists(_))
            ));
            assert!(matches!(
                meta.social_standing(&missing, &actor).await,
                Err(PortError::NotFound(_))
            ));

            // 2. list_lfs_objects sorts by (created_at ASC, oid ASC).
            let mut oids = [
                Sha256Digest::hash(b"alpha"),
                Sha256Digest::hash(b"beta"),
                Sha256Digest::hash(b"gamma"),
            ];
            oids.sort();
            let [low_oid, mid_oid, high_oid] = oids;
            // Insert high_oid first at t0, then mid_oid at t0, then low_oid at
            // t0 + 10.
            meta.record_lfs_object(&repo, &high_oid, 10).await.unwrap();
            meta.record_lfs_object(&repo, &mid_oid, 20).await.unwrap();
            clock.advance_secs(10);
            meta.record_lfs_object(&repo, &low_oid, 30).await.unwrap();
            let listed_oids: Vec<Sha256Digest> = meta
                .list_lfs_objects(&repo)
                .await
                .unwrap()
                .into_iter()
                .map(|o| o.oid)
                .collect();
            assert_eq!(listed_oids, vec![mid_oid, high_oid, low_oid]);

            // 3. list_packs / list_pack_headers sort by created_at_secs ASC.
            for (id, ts) in [("p-late", 300), ("p-early", 100), ("p-mid", 200)] {
                meta.add_pack(
                    &repo,
                    PackMeta {
                        pack_id: id.into(),
                        level: 0,
                        byte_size: 16,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: ts,
                        clean: false,
                    },
                    vec![],
                    vec![],
                );
            }
            let pack_ids: Vec<String> = meta
                .list_pack_headers(&repo)
                .await
                .unwrap()
                .into_iter()
                .map(|p| p.pack_id)
                .collect();
            assert_eq!(pack_ids, vec!["p-early", "p-mid", "p-late"]);

            // 4. list_private_ops clamps limit == 0 to 1, preserves real
            //    created_at_secs, deduplicates by rev, and prunes to
            //    EXPORT_FRAME_WINDOW.
            let rev1 = Tid::from_parts(1_700_000_000_000_000, 1).unwrap();
            let rev2 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
            let push_outbox = |rev: Tid, next_retry: i64, frame: &'static [u8]| PushCommitTx {
                ref_updates: vec![],
                new_default_branch: None,
                pack: None,
                record_writes: vec![],
                at_commit: None,
                outbox: Some(OutboxEntry {
                    repo_did: repo.clone(),
                    rev,
                    visibility: Visibility::Private,
                    frame: Bytes::from_static(frame),
                    delivered: false,
                    attempts: 0,
                    next_retry_at_secs: next_retry,
                }),
            };
            let created_t1 = clock.now_unix_secs();
            meta.commit_push(&repo, push_outbox(rev1, 9_999, b"f1"))
                .await
                .unwrap();
            // Duplicate rev is ignored.
            meta.commit_push(&repo, push_outbox(rev1, 8_888, b"dup"))
                .await
                .unwrap();
            clock.advance_secs(5);
            meta.commit_push(&repo, push_outbox(rev2, 7_777, b"f2"))
                .await
                .unwrap();

            let clamped = meta.list_private_ops(&repo, None, 0).await.unwrap();
            assert_eq!(clamped.ops.len(), 1);
            assert_eq!(clamped.ops[0].rev, rev1);
            assert_eq!(clamped.ops[0].frame.as_ref(), b"f1");
            assert_eq!(clamped.ops[0].created_at_secs, created_t1);
            assert_eq!(clamped.next_cursor, Some(rev1));

            // Seed EXPORT_FRAME_WINDOW private entries + 1 via commit_push to
            // verify private outbox pruning retains exactly
            // EXPORT_FRAME_WINDOW.
            meta.with_repo_state_mut(&repo, |state| {
                for i in 2..=EXPORT_FRAME_WINDOW as u64 {
                    let rev = Tid::from_parts(1_700_000_000_000_000 + i, 1).unwrap();
                    state.outbox.push(OutboxEntry {
                        repo_did: repo.clone(),
                        rev,
                        visibility: Visibility::Private,
                        frame: Bytes::from_static(b"seed"),
                        delivered: false,
                        attempts: 0,
                        next_retry_at_secs: 0,
                    });
                }
            });
            let overflow_rev =
                Tid::from_parts(1_700_000_000_000_000 + EXPORT_FRAME_WINDOW as u64 + 1, 1).unwrap();
            meta.commit_push(&repo, push_outbox(overflow_rev, 0, b"newest"))
                .await
                .unwrap();
            let private_count = meta
                .with_repo_state(&repo, |state| {
                    state
                        .outbox
                        .iter()
                        .filter(|e| e.visibility == Visibility::Private)
                        .count()
                })
                .unwrap();
            assert_eq!(private_count, EXPORT_FRAME_WINDOW);
            let earliest = meta.list_private_ops(&repo, None, 1).await.unwrap();
            assert_eq!(
                earliest.ops[0].rev,
                Tid::from_parts(1_700_000_000_000_002, 1).unwrap()
            );

            // 5. MemRegistry::redeem_invite_code returns NotFound for
            //    expired/revoked/exhausted invites.
            let reg = MemRegistry::new();
            let now = UnixSeconds::new(1_700_000_000);
            reg.create_invite_code(InviteCodeRecord {
                code: "INV-1".into(),
                created_by: actor.clone(),
                created_at: now,
                expires_at: Some(now.saturating_add_secs(10)),
                max_uses: 1,
                uses: 0,
                revoked: false,
            })
            .await
            .unwrap();
            assert!(matches!(
                reg.redeem_invite_code("INV-1", &actor, now.saturating_add_secs(10))
                    .await,
                Err(PortError::NotFound(_))
            ));
            reg.redeem_invite_code("INV-1", &actor, now).await.unwrap();
            assert!(matches!(
                reg.redeem_invite_code("INV-1", &actor, now).await,
                Err(PortError::NotFound(_))
            ));
        });
    }
}
