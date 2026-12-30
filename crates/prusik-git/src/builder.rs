use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use bytes::Bytes;
use gix_object::tree::EntryKind;
use prusik_ports::{CommitRow, PackLocation};
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimits};

use crate::delta::apply_delta;
use crate::error::GitError;
use crate::filter::{FetchFilter, NormalizedFilter};
use crate::pack::{
    RawEntryKind, begin_pack, compress_entry, decode_entry_header, empty_pack, encode_entry_header,
    estimate_pack_capacity, extract_commit_row, finish_pack, inflate_bounded,
};
use crate::reader::PackObjectReader;
use crate::wire::DeepenSpec;

const MAX_TREE_NESTING: usize = 4096;
const COMMIT_PREFETCH_LIMIT: usize = 4096;

/// Input specification for [`build_pack`].
#[derive(Debug, Clone, Default)]
pub struct PackBuildRequest {
    pub wants: Vec<Oid>,
    pub haves: Vec<Oid>,
    pub filter: FetchFilter,
    pub shallow: Vec<Oid>,
    pub deepen: DeepenSpec,
}

/// Output produced by [`build_pack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltPack {
    pub pack_bytes: Bytes,
    pub object_count: u32,
    pub checksum: Oid,
    pub shallow: Vec<Oid>,
    pub unshallow: Vec<Oid>,
}

/// Builds a self-contained Git PACK v2 satisfying `req` (`wants`, `haves`,
/// `filter`, and optional shallow/deepen boundaries) using `RepoMetaStore`
/// commit-graph + [`PackObjectReader`].
///
/// Uses a zero-recompression raw entry fast path for stored non-delta bases
/// and in-pack deltas (copying matching `REF_DELTA` entries verbatim and
/// re-headering `OFS_DELTA` entries as `REF_DELTA` up to
/// `limits.max_delta_depth`), reconstructing deltas only when their base is
/// excluded from the emitted pack or when breaking chains exceeding
/// `limits.max_delta_depth`.
pub async fn build_pack(
    reader: &PackObjectReader,
    req: &PackBuildRequest,
) -> Result<BuiltPack, GitError> {
    let format = reader.format();
    if req.wants.is_empty() {
        let (pack_bytes, checksum) = empty_pack(format);

        return Ok(BuiltPack {
            pack_bytes,
            object_count: 0,
            checksum,
            shallow: Vec::new(),
            unshallow: Vec::new(),
        });
    }

    reader.prefer_whole_pack_cache();

    let filter = req.filter.normalize();
    let mut commit_cache = CommitCache::default();

    // Step 1: Classify wanted OIDs (commits, annotated tags, or directly wanted
    // trees/blobs).
    let mut want_commits = Vec::new();
    let mut want_tags = Vec::new();
    let mut direct_trees = Vec::new();
    let mut direct_blobs = Vec::new();

    let mut unique_wants = req.wants.clone();
    unique_wants.sort_unstable();
    unique_wants.dedup();

    let want_locs = reader.lookup_locations(&unique_wants).await?;
    for (oid, loc) in unique_wants.into_iter().zip(want_locs) {
        let Some(loc) = loc else {
            return Err(GitError::MissingObject(oid));
        };
        match loc.kind {
            ObjectKind::Commit => want_commits.push(oid),
            ObjectKind::Tree => direct_trees.push(oid),
            ObjectKind::Blob => direct_blobs.push(oid),
            ObjectKind::Tag => {
                let Some((tags, target_kind, target_oid)) = reader.peel_tag_chain(oid).await?
                else {
                    return Err(GitError::MissingObject(oid));
                };
                want_tags.extend(tags);
                match target_kind {
                    ObjectKind::Commit => want_commits.push(target_oid),
                    ObjectKind::Tree => direct_trees.push(target_oid),
                    ObjectKind::Blob => direct_blobs.push(target_oid),
                    ObjectKind::Tag => unreachable!("peel_tag_chain always returns a non-tag"),
                }
            }
        }
    }

    // Step 2: Resolve existing `haves`, separating commit haves from non-commit
    // haves so non-commit objects never trigger repeated commit-graph / pack
    // lookups during commit traversal or boundary tree exclusion.
    let mut excluded_objects: HashSet<Oid> = HashSet::new();
    let mut have_commits = Vec::new();
    if !req.haves.is_empty() {
        let have_locs = reader.lookup_locations(&req.haves).await?;
        for (&oid, loc) in req.haves.iter().zip(have_locs) {
            if let Some(loc) = loc
                && excluded_objects.insert(oid)
                && loc.kind == ObjectKind::Commit
            {
                have_commits.push(oid);
            }
        }
    }

    let client_shallow: HashSet<Oid> = req.shallow.iter().copied().collect();
    let (selected_commits, boundary_haves, shallow_out, unshallow_out) = if !req.deepen.is_empty() {
        walk_commits_shallow(
            reader,
            &want_commits,
            &have_commits,
            &client_shallow,
            &req.deepen,
            &mut commit_cache,
        )
        .await?
    } else {
        let (selected, boundary) = walk_commits_standard(
            reader,
            &want_commits,
            &have_commits,
            &client_shallow,
            &mut commit_cache,
        )
        .await?;
        (selected, boundary, Vec::new(), Vec::new())
    };

    // Step 3: Collect uninteresting trees/blobs from boundary `have` commits
    // (only when trees are needed).
    if !boundary_haves.is_empty()
        && (!filter.excludes_all_trees() || !direct_trees.is_empty() || !direct_blobs.is_empty())
    {
        let mut excluded_tree_roots = Vec::new();
        commit_cache
            .prefetch(
                reader,
                &boundary_haves,
                &boundary_haves,
                boundary_haves.len(),
            )
            .await?;
        for &oid in &boundary_haves {
            if let Some(row) = commit_cache.load(reader, oid, &boundary_haves, 1).await? {
                excluded_tree_roots.push(row.tree_oid);
            }
        }
        collect_excluded_tree_objects(reader, excluded_tree_roots, &mut excluded_objects).await?;
    }

    // Step 4: Collect final object set (tags, commits, filtered trees, filtered
    // blobs).
    let mut selected_set: HashSet<Oid> = HashSet::new();
    let mut selected_oids: Vec<Oid> = Vec::new();
    let mut push_selected = |oid: Oid| {
        if !excluded_objects.contains(&oid) && selected_set.insert(oid) {
            selected_oids.push(oid);
        }
    };

    for oid in want_tags {
        push_selected(oid);
    }
    for &oid in &selected_commits {
        push_selected(oid);
    }
    for oid in direct_blobs {
        push_selected(oid);
    }

    // Collect root trees to traverse according to `FetchFilter`.
    let mut tree_frontier: Vec<(Oid, Option<u32>)> = Vec::new();
    if !filter.excludes_all_trees() {
        for &commit_oid in &selected_commits {
            if let Some(row) = commit_cache.rows.get(&commit_oid) {
                tree_frontier.push((row.tree_oid, filter.tree_depth));
            }
        }
    }
    // Directly wanted trees (partial clone lazy fetch) get depth + 1 so the
    // wanted tree itself is sent.
    let direct_tree_depth = filter.tree_depth.map(|d| d.saturating_add(1));
    for tree_oid in direct_trees {
        tree_frontier.push((tree_oid, direct_tree_depth));
    }

    if !tree_frontier.is_empty() {
        walk_filtered_trees(
            reader,
            tree_frontier,
            filter,
            &excluded_objects,
            &mut selected_set,
            &mut selected_oids,
        )
        .await?;
    }

    // Step 5: Emit valid PACK v2 using raw-entry fast path for stored bases
    // and bounded-depth in-pack deltas.
    let (pack_bytes, checksum) = emit_pack_for_oids(reader, &selected_oids).await?;
    let object_count = u32::try_from(selected_oids.len())
        .map_err(|_| GitError::Pack("pack object count overflows u32".into()))?;

    Ok(BuiltPack {
        pack_bytes,
        object_count,
        checksum,
        shallow: shallow_out,
        unshallow: unshallow_out,
    })
}

#[derive(Default)]
struct CommitCache {
    rows: HashMap<Oid, CommitRow>,
    /// OIDs already queried against the commit-graph index and confirmed
    /// absent, preventing repeated `prefetch_commit_graph` RPCs for unindexed
    /// commits or non-commit OIDs.
    unindexed: HashSet<Oid>,
}

impl CommitCache {
    async fn prefetch(
        &mut self,
        reader: &PackObjectReader,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<(), GitError> {
        if limit == 0 {
            return Ok(());
        }
        let mut missing: Vec<Oid> = starts
            .iter()
            .copied()
            .filter(|oid| !self.rows.contains_key(oid) && !self.unindexed.contains(oid))
            .collect();
        missing.sort_unstable();
        missing.dedup();
        if missing.is_empty() {
            return Ok(());
        }

        let rows = reader
            .meta()
            .prefetch_commit_graph(reader.repo(), &missing, stop_at, limit)
            .await?;
        let exhausted = rows.len() < limit;
        for row in rows {
            self.rows.entry(row.oid).or_insert(row);
        }

        // `prefetch_commit_graph` traverses starts in BFS order before parents,
        // so any start within `limit` (or all starts when `exhausted`) that was
        // not returned is absent from the commit-graph index.
        let checked = if exhausted {
            missing.as_slice()
        } else {
            &missing[..missing.len().min(limit)]
        };
        for &oid in checked {
            if !self.rows.contains_key(&oid) {
                self.unindexed.insert(oid);
            }
        }

        Ok(())
    }

    async fn load(
        &mut self,
        reader: &PackObjectReader,
        oid: Oid,
        stop_at: &[Oid],
        prefetch_limit: usize,
    ) -> Result<Option<CommitRow>, GitError> {
        if let Some(row) = self.rows.get(&oid) {
            return Ok(Some(row.clone()));
        }
        if !self.unindexed.contains(&oid) {
            self.prefetch(reader, &[oid], stop_at, prefetch_limit)
                .await?;
            if let Some(row) = self.rows.get(&oid) {
                return Ok(Some(row.clone()));
            }
        }
        let Some((kind, bytes)) = reader.read(&oid, reader.limits().max_object_bytes).await? else {
            return Ok(None);
        };
        if kind != ObjectKind::Commit {
            return Ok(None);
        }
        let row = extract_commit_row(oid, &bytes, reader.format())?;
        self.rows.insert(oid, row.clone());

        Ok(Some(row))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Paint {
    Interesting,
    Uninteresting,
}

#[derive(Default)]
struct StandardCommitWalk {
    paint: HashMap<Oid, Paint>,
    in_heap: HashSet<Oid>,
    heap: BinaryHeap<(i64, Oid)>,
    interesting_in_heap: usize,
    boundary_haves: Vec<Oid>,
    boundary_seen: HashSet<Oid>,
}

impl StandardCommitWalk {
    fn mark_boundary(&mut self, oid: Oid) {
        if self.boundary_seen.insert(oid) {
            self.boundary_haves.push(oid);
        }
    }

    fn enqueue(&mut self, oid: Oid, committer_time: i64, state: Paint) {
        self.paint.insert(oid, state);
        self.in_heap.insert(oid);
        self.heap.push((committer_time, oid));
        if state == Paint::Interesting {
            self.interesting_in_heap += 1;
        }
    }

    async fn expand_interesting(
        &mut self,
        reader: &PackObjectReader,
        parents: Vec<Oid>,
        stops: &[Oid],
        cache: &mut CommitCache,
    ) -> Result<(), GitError> {
        for parent in parents {
            match self.paint.get(&parent).copied() {
                Some(Paint::Uninteresting) => self.mark_boundary(parent),
                Some(Paint::Interesting) => {}
                None => {
                    if let Some(parent_row) = cache
                        .load(reader, parent, stops, COMMIT_PREFETCH_LIMIT)
                        .await?
                    {
                        self.enqueue(parent, parent_row.committer_time, Paint::Interesting);
                    }
                }
            }
        }

        Ok(())
    }

    async fn expand_uninteresting(
        &mut self,
        reader: &PackObjectReader,
        parents: Vec<Oid>,
        stops: &[Oid],
        cache: &mut CommitCache,
    ) -> Result<(), GitError> {
        for parent in parents {
            match self.paint.get(&parent).copied() {
                Some(Paint::Uninteresting) => {}
                Some(Paint::Interesting) => {
                    self.paint.insert(parent, Paint::Uninteresting);
                    if self.in_heap.contains(&parent) {
                        self.interesting_in_heap = self.interesting_in_heap.saturating_sub(1);
                    } else if let Some(parent_row) = cache
                        .load(reader, parent, stops, COMMIT_PREFETCH_LIMIT)
                        .await?
                    {
                        // Re-queue already-popped skewed commit so its parents
                        // are painted too.
                        self.in_heap.insert(parent);
                        self.heap.push((parent_row.committer_time, parent));
                    }
                    self.mark_boundary(parent);
                }
                None => {
                    if let Some(parent_row) = cache
                        .load(reader, parent, stops, COMMIT_PREFETCH_LIMIT)
                        .await?
                    {
                        self.enqueue(parent, parent_row.committer_time, Paint::Uninteresting);
                    }
                }
            }
        }

        Ok(())
    }
}

async fn walk_commits_standard(
    reader: &PackObjectReader,
    wants: &[Oid],
    have_commits: &[Oid],
    client_shallow: &HashSet<Oid>,
    cache: &mut CommitCache,
) -> Result<(Vec<Oid>, Vec<Oid>), GitError> {
    let shallow_stops: Vec<Oid> = client_shallow.iter().copied().collect();
    let mut interesting_stops: Vec<Oid> =
        Vec::with_capacity(have_commits.len() + shallow_stops.len());
    interesting_stops.extend_from_slice(have_commits);
    interesting_stops.extend_from_slice(&shallow_stops);

    let mut initial_starts: Vec<Oid> = Vec::with_capacity(wants.len() + have_commits.len());
    initial_starts.extend_from_slice(wants);
    initial_starts.extend_from_slice(have_commits);
    cache
        .prefetch(
            reader,
            &initial_starts,
            &interesting_stops,
            COMMIT_PREFETCH_LIMIT,
        )
        .await?;

    let mut walk = StandardCommitWalk {
        boundary_haves: Vec::with_capacity(have_commits.len()),
        boundary_seen: HashSet::with_capacity(have_commits.len()),
        ..StandardCommitWalk::default()
    };

    for &oid in have_commits {
        let Some(row) = cache
            .load(reader, oid, &shallow_stops, COMMIT_PREFETCH_LIMIT)
            .await?
        else {
            continue;
        };
        if walk.paint.contains_key(&oid) {
            continue;
        }
        walk.mark_boundary(oid);
        walk.enqueue(oid, row.committer_time, Paint::Uninteresting);
    }

    for &oid in wants {
        if walk.paint.contains_key(&oid) {
            continue;
        }
        let Some(row) = cache
            .load(reader, oid, &interesting_stops, COMMIT_PREFETCH_LIMIT)
            .await?
        else {
            return Err(GitError::MissingObject(oid));
        };
        walk.enqueue(oid, row.committer_time, Paint::Interesting);
    }

    let mut selected = Vec::new();

    while walk.interesting_in_heap > 0 {
        let Some((_, oid)) = walk.heap.pop() else {
            break;
        };
        if !walk.in_heap.remove(&oid) {
            continue;
        }
        let state = *walk.paint.get(&oid).expect("queued commit is painted");
        let parents = cache
            .rows
            .get(&oid)
            .map(|r| r.parents.clone())
            .unwrap_or_default();

        match state {
            Paint::Interesting => {
                walk.interesting_in_heap -= 1;
                selected.push(oid);
                if client_shallow.contains(&oid) {
                    continue;
                }
                walk.expand_interesting(reader, parents, &interesting_stops, cache)
                    .await?;
            }
            Paint::Uninteresting => {
                walk.expand_uninteresting(reader, parents, &shallow_stops, cache)
                    .await?;
            }
        }
    }

    // Filter out any commits that were re-painted uninteresting after being
    // selected (rare skew).
    selected.retain(|oid| walk.paint.get(oid) == Some(&Paint::Interesting));

    Ok((selected, walk.boundary_haves))
}

async fn walk_commits_shallow(
    reader: &PackObjectReader,
    wants: &[Oid],
    have_commits: &[Oid],
    client_shallow: &HashSet<Oid>,
    deepen: &DeepenSpec,
    cache: &mut CommitCache,
) -> Result<(Vec<Oid>, Vec<Oid>, Vec<Oid>, Vec<Oid>), GitError> {
    let shallow_stops: Vec<Oid> = client_shallow.iter().copied().collect();

    // 1. Collect `deepen-not` commits and all their ancestors (excluded from
    //    the shallow walk).
    let mut excluded: HashSet<Oid> = HashSet::new();
    if !deepen.not.is_empty() {
        let refs = reader.meta().list_refs(reader.repo()).await?;
        let mut not_queue: VecDeque<Oid> = VecDeque::new();
        for spec in &deepen.not {
            if let Ok(oid) = Oid::from_hex(spec) {
                if excluded.insert(oid) {
                    not_queue.push_back(oid);
                }
            } else {
                for (name, &oid) in &refs.refs {
                    if (name.as_str() == spec
                        || name.as_str().strip_prefix("refs/heads/") == Some(spec)
                        || name.as_str().strip_prefix("refs/tags/") == Some(spec))
                        && excluded.insert(oid)
                    {
                        not_queue.push_back(oid);
                    }
                }
            }
        }
        let not_starts: Vec<Oid> = not_queue.iter().copied().collect();
        cache
            .prefetch(reader, &not_starts, &[], COMMIT_PREFETCH_LIMIT)
            .await?;
        while let Some(oid) = not_queue.pop_front() {
            if let Some(row) = cache.load(reader, oid, &[], COMMIT_PREFETCH_LIMIT).await? {
                for parent in row.parents {
                    if excluded.insert(parent) {
                        not_queue.push_back(parent);
                    }
                }
            }
        }
    }

    // 2. Compute the shallow subgraph from `wants` (depth 1) and, under
    //    `deepen-relative`, from `client_shallow` (depth 0 so `deepen 1` walks
    //    1 generation of parents). Do NOT stop at `haves` here — deepening an
    //    existing shallow commit sends it as both `shallow` and `have`.
    let mut queue: VecDeque<(Oid, u32)> = wants.iter().map(|&oid| (oid, 1u32)).collect();
    if deepen.relative {
        for &oid in client_shallow {
            queue.push_back((oid, 0u32));
        }
    }
    let walk_starts: Vec<Oid> = queue.iter().map(|(oid, _)| *oid).collect();
    let excluded_stops: Vec<Oid> = excluded.iter().copied().collect();

    // Bound commit-graph prefetch size for small shallow depths (`--depth=1`
    // only needs the `walk_starts` commits themselves, never 4,096 ancestors).
    let (walk_prefetch_stops, walk_prefetch_limit) = match deepen.depth {
        Some(1) if !deepen.relative => (
            walk_starts.clone(),
            walk_starts.len().clamp(1, COMMIT_PREFETCH_LIMIT),
        ),
        Some(depth) => {
            let levels = if deepen.relative {
                depth.saturating_add(1)
            } else {
                depth
            } as usize;
            let limit = walk_starts
                .len()
                .saturating_mul(levels)
                .saturating_mul(4)
                .clamp(1, COMMIT_PREFETCH_LIMIT);
            (excluded_stops.clone(), limit)
        }
        None => (excluded_stops.clone(), COMMIT_PREFETCH_LIMIT),
    };
    cache
        .prefetch(
            reader,
            &walk_starts,
            &walk_prefetch_stops,
            walk_prefetch_limit,
        )
        .await?;

    let mut min_depth: HashMap<Oid, u32> = HashMap::new();
    let mut parents_of: HashMap<Oid, Vec<Oid>> = HashMap::new();
    let mut visit_order: Vec<Oid> = Vec::new();

    while let Some((oid, depth)) = queue.pop_front() {
        if excluded.contains(&oid) || deepen.depth.is_some_and(|max| depth > max) {
            continue;
        }
        if min_depth.get(&oid).is_some_and(|&seen| seen <= depth) {
            continue;
        }
        let Some(row) = cache
            .load(reader, oid, &walk_prefetch_stops, walk_prefetch_limit)
            .await?
        else {
            continue;
        };
        if deepen.since.is_some_and(|since| row.committer_time < since) {
            continue;
        }
        if min_depth.insert(oid, depth).is_none() {
            visit_order.push(oid);
        }
        for &parent in &row.parents {
            queue.push_back((parent, depth.saturating_add(1)));
        }
        parents_of.insert(oid, row.parents);
    }

    let boundary: HashSet<Oid> = min_depth
        .keys()
        .copied()
        .filter(|oid| {
            parents_of
                .get(oid)
                .is_some_and(|parents| parents.iter().any(|p| !min_depth.contains_key(p)))
        })
        .collect();

    let mut unshallow: Vec<Oid> = client_shallow
        .iter()
        .copied()
        .filter(|oid| min_depth.contains_key(oid) && !boundary.contains(oid))
        .collect();
    unshallow.sort_unstable();

    let mut shallow_out: Vec<Oid> = boundary.into_iter().collect();
    shallow_out.sort_unstable();

    // 3. Apply commit `haves` only to exclude commits already held by the
    //    client from the emitted pack. Stop walking `have` ancestors at
    //    `client_shallow` commits (the client lacks their parents).
    let mut client_held: HashSet<Oid> = HashSet::new();
    let mut have_queue: VecDeque<Oid> = VecDeque::new();
    for &oid in have_commits {
        if client_held.insert(oid) {
            have_queue.push_back(oid);
        }
    }
    cache
        .prefetch(reader, have_commits, &shallow_stops, COMMIT_PREFETCH_LIMIT)
        .await?;
    while let Some(oid) = have_queue.pop_front() {
        if client_shallow.contains(&oid) {
            continue;
        }
        if let Some(row) = cache
            .load(reader, oid, &shallow_stops, COMMIT_PREFETCH_LIMIT)
            .await?
        {
            for parent in row.parents {
                if client_held.insert(parent) {
                    have_queue.push_back(parent);
                }
            }
        }
    }

    let selected: Vec<Oid> = visit_order
        .into_iter()
        .filter(|oid| !client_held.contains(oid))
        .collect();
    let boundary_haves: Vec<Oid> = client_held.into_iter().collect();

    Ok((selected, boundary_haves, shallow_out, unshallow))
}

async fn collect_excluded_tree_objects(
    reader: &PackObjectReader,
    initial_trees: Vec<Oid>,
    excluded: &mut HashSet<Oid>,
) -> Result<(), GitError> {
    let format = reader.format();
    let mut frontier: Vec<Oid> = initial_trees
        .into_iter()
        .filter(|oid| excluded.insert(*oid))
        .collect();

    for _ in 0..MAX_TREE_NESTING {
        if frontier.is_empty() {
            break;
        }
        let fetched = reader.read_batch(&frontier).await?;
        let mut next = Vec::new();
        for tree_oid in frontier {
            let Some((kind, bytes)) = fetched.get(&tree_oid) else {
                continue;
            };
            if *kind != ObjectKind::Tree {
                continue;
            }
            for entry in gix_object::TreeRefIter::from_bytes(bytes, format.kind()) {
                let entry = entry.map_err(|e| GitError::CorruptObject {
                    oid: Some(tree_oid),
                    message: format!("invalid tree entry: {e}"),
                })?;
                let child = Oid::from(entry.oid.to_owned());
                match entry.mode.kind() {
                    EntryKind::Commit => {}
                    EntryKind::Tree => {
                        if excluded.insert(child) {
                            next.push(child);
                        }
                    }
                    EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                        excluded.insert(child);
                    }
                }
            }
        }
        frontier = next;
    }

    Ok(())
}

async fn walk_filtered_trees(
    reader: &PackObjectReader,
    initial: Vec<(Oid, Option<u32>)>,
    filter: NormalizedFilter,
    excluded: &HashSet<Oid>,
    selected_set: &mut HashSet<Oid>,
    selected_oids: &mut Vec<Oid>,
) -> Result<(), GitError> {
    let format = reader.format();
    let mut expanded: HashMap<Oid, u32> = HashMap::new();
    let mut frontier: Vec<(Oid, Option<u32>)> = Vec::new();
    let mut blob_candidates: Vec<Oid> = Vec::new();
    let mut blob_seen: HashSet<Oid> = HashSet::new();

    for (tree_oid, rem) in initial {
        let budget = rem.unwrap_or(u32::MAX);
        if budget == 0 || excluded.contains(&tree_oid) {
            continue;
        }
        if expanded.get(&tree_oid).is_some_and(|&prev| prev >= budget) {
            continue;
        }
        expanded.insert(tree_oid, budget);
        if selected_set.insert(tree_oid) {
            selected_oids.push(tree_oid);
        }
        frontier.push((tree_oid, rem));
    }

    for _depth in 0..MAX_TREE_NESTING {
        if frontier.is_empty() {
            break;
        }
        let tree_oids: Vec<Oid> = frontier.iter().map(|(oid, _)| *oid).collect();
        let fetched = reader.read_batch(&tree_oids).await?;
        let mut next_frontier: Vec<(Oid, Option<u32>)> = Vec::new();

        for (tree_oid, rem) in frontier {
            let next_rem = rem.map(|d| d.saturating_sub(1));
            let next_budget = next_rem.unwrap_or(u32::MAX);
            // If next_budget == 0, neither child subtrees nor child blobs at
            // depth+1 are permitted.
            if next_budget == 0 {
                continue;
            }
            let Some((kind, bytes)) = fetched.get(&tree_oid) else {
                return Err(GitError::MissingObject(tree_oid));
            };
            if *kind != ObjectKind::Tree {
                return Err(GitError::ObjectTypeMismatch {
                    oid: tree_oid,
                    expected: ObjectKind::Tree,
                    actual: *kind,
                });
            }

            let takes_blobs = !filter.excludes_all_blobs();
            for entry in gix_object::TreeRefIter::from_bytes(bytes, format.kind()) {
                let entry = entry.map_err(|e| GitError::CorruptObject {
                    oid: Some(tree_oid),
                    message: format!("invalid tree entry: {e}"),
                })?;
                let child = Oid::from(entry.oid.to_owned());
                if excluded.contains(&child) {
                    continue;
                }
                match entry.mode.kind() {
                    EntryKind::Commit => {}
                    EntryKind::Tree => {
                        if expanded
                            .get(&child)
                            .is_some_and(|&prev| prev >= next_budget)
                        {
                            continue;
                        }
                        expanded.insert(child, next_budget);
                        if selected_set.insert(child) {
                            selected_oids.push(child);
                        }
                        next_frontier.push((child, next_rem));
                    }
                    EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                        if !takes_blobs || selected_set.contains(&child) || !blob_seen.insert(child)
                        {
                            continue;
                        }
                        if filter.blob_limit.is_some() {
                            blob_candidates.push(child);
                        } else {
                            selected_set.insert(child);
                            selected_oids.push(child);
                        }
                    }
                }
            }
        }
        frontier = next_frontier;
    }

    // For `blob:limit=<N>`, batch-check uncompressed sizes from `RepoMetaStore`
    // (0 object-store reads).
    if !blob_candidates.is_empty() {
        let locs = reader.lookup_locations(&blob_candidates).await?;
        for (oid, loc) in blob_candidates.into_iter().zip(locs) {
            let Some(loc) = loc else {
                return Err(GitError::MissingObject(oid));
            };
            if filter.allows_blob(loc.uncompressed_len) && selected_set.insert(oid) {
                selected_oids.push(oid);
            }
        }
    }

    Ok(())
}

/// Orders `oids` so every in-pack delta base precedes its dependents, tracking
/// emitted delta chain depth and breaking cycles or chains exceeding
/// `max_delta_depth`.
///
/// Returns `(ordered, cycle_breaks, depth_breaks)`:
/// - `cycle_breaks`: OIDs whose in-pack `delta_base` edge closes a metadata
///   cycle and must be reconstructed via `reader.read_batch`.
/// - `depth_breaks`: OIDs whose in-pack delta chain would exceed
///   `max_delta_depth`; reconstructing them as full base entries resets their
///   emitted depth to 0 so downstream deltas stay within `max_delta_depth`.
fn order_oids_base_first(
    oids: &[Oid],
    loc_by_oid: &HashMap<Oid, PackLocation>,
    max_delta_depth: usize,
) -> (Vec<Oid>, HashSet<Oid>, HashSet<Oid>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Visit {
        Visiting,
        Done(usize),
    }

    let mut state: HashMap<Oid, Visit> = HashMap::with_capacity(oids.len());
    let mut ordered: Vec<Oid> = Vec::with_capacity(oids.len());
    let mut cycle_breaks: HashSet<Oid> = HashSet::new();
    let mut depth_breaks: HashSet<Oid> = HashSet::new();

    for &start in oids {
        if state.contains_key(&start) {
            continue;
        }
        let mut chain = Vec::new();
        let mut cur = start;
        let mut base_depth: Option<usize> = None;

        loop {
            match state.get(&cur) {
                Some(&Visit::Done(depth)) => {
                    base_depth = Some(depth);
                    break;
                }
                Some(Visit::Visiting) => {
                    if let Some(&prev) = chain.last() {
                        cycle_breaks.insert(prev);
                    }
                    break;
                }
                None => {
                    state.insert(cur, Visit::Visiting);
                    chain.push(cur);
                    let next = loc_by_oid
                        .get(&cur)
                        .and_then(|l| l.delta_base)
                        .filter(|base| *base != cur && loc_by_oid.contains_key(base));
                    match next {
                        Some(base) => cur = base,
                        None => break,
                    }
                }
            }
        }

        while let Some(oid) = chain.pop() {
            let emitted_depth = match base_depth {
                None => 0,
                Some(prev_depth) => {
                    let next_depth = prev_depth.saturating_add(1);
                    if next_depth > max_delta_depth {
                        depth_breaks.insert(oid);
                        0
                    } else {
                        next_depth
                    }
                }
            };
            state.insert(oid, Visit::Done(emitted_depth));
            ordered.push(oid);
            base_depth = Some(emitted_depth);
        }
    }

    (ordered, cycle_breaks, depth_breaks)
}

struct UnwoundDeltaChain {
    base: (ObjectKind, Bytes),
    deltas: Vec<(Oid, Vec<u8>)>,
}

struct DepthBreakMaterializer<'a> {
    loc_by_oid: &'a HashMap<Oid, PackLocation>,
    raw_entries: &'a HashMap<Oid, Bytes>,
    reconstructed: &'a mut HashMap<Oid, (ObjectKind, Bytes)>,
    materialized: HashMap<Oid, (ObjectKind, Bytes)>,
    total_inflated: u64,
    format: ObjectFormat,
    limits: PackLimits,
}

impl DepthBreakMaterializer<'_> {
    fn materialize_all(
        &mut self,
        ordered: &[Oid],
        depth_breaks: &HashSet<Oid>,
    ) -> Result<(), GitError> {
        for &target in ordered {
            if !depth_breaks.contains(&target) || self.reconstructed.contains_key(&target) {
                continue;
            }
            let UnwoundDeltaChain {
                base: mut current_obj,
                deltas: mut delta_stack,
            } = self.unwind_delta_chain(target)?;
            while let Some((oid, delta)) = delta_stack.pop() {
                let data = apply_delta(&current_obj.1, &delta, self.limits)?;
                self.total_inflated = self.total_inflated.saturating_add(data.len() as u64);
                self.limits
                    .check_total_inflated_bytes(self.total_inflated)?;
                current_obj = (current_obj.0, Bytes::from(data));
                self.materialized.insert(oid, current_obj.clone());
            }
            self.reconstructed.insert(target, current_obj);
        }

        Ok(())
    }

    /// Walks backwards from `target` to the nearest already-materialized or
    /// raw base object.
    fn unwind_delta_chain(&mut self, target: Oid) -> Result<UnwoundDeltaChain, GitError> {
        let max_hops = self.limits.max_delta_depth.saturating_add(1);
        let mut delta_stack: Vec<(Oid, Vec<u8>)> = Vec::new();
        let mut cur = target;

        loop {
            if let Some(obj) = self
                .reconstructed
                .get(&cur)
                .or_else(|| self.materialized.get(&cur))
                .cloned()
            {
                return Ok(UnwoundDeltaChain {
                    base: obj,
                    deltas: delta_stack,
                });
            }

            let raw = self
                .raw_entries
                .get(&cur)
                .ok_or(GitError::MissingObject(cur))?;
            let (entry_kind, declared_size, hdr_len) = decode_entry_header(raw, self.format)?;
            let (payload, _) = inflate_bounded(
                &raw[hdr_len..],
                declared_size,
                self.limits,
                &mut self.total_inflated,
            )?;

            if let RawEntryKind::Base(kind) = entry_kind {
                let obj = (kind, Bytes::from(payload));
                self.materialized.insert(cur, obj.clone());

                return Ok(UnwoundDeltaChain {
                    base: obj,
                    deltas: delta_stack,
                });
            }

            let base_oid = validate_delta_base(cur, entry_kind, self.loc_by_oid)?;
            delta_stack.push((cur, payload));
            if delta_stack.len() > max_hops {
                return Err(GitError::CorruptObject {
                    oid: Some(target),
                    message: "in-pack delta chain exceeded depth-break bound".into(),
                });
            }
            cur = base_oid;
        }
    }
}

fn validate_delta_base(
    oid: Oid,
    entry_kind: RawEntryKind,
    loc_by_oid: &HashMap<Oid, PackLocation>,
) -> Result<Oid, GitError> {
    let base_oid = loc_by_oid
        .get(&oid)
        .and_then(|l| l.delta_base)
        .ok_or_else(|| GitError::CorruptObject {
            oid: Some(oid),
            message: "on-disk delta contradicts metadata delta_base=None".into(),
        })?;
    if let RawEntryKind::RefDelta { base_oid: raw_base } = entry_kind
        && raw_base != base_oid
    {
        return Err(GitError::CorruptObject {
            oid: Some(oid),
            message: format!("on-disk REF_DELTA base {raw_base} contradicts metadata {base_oid}"),
        });
    }

    Ok(base_oid)
}

/// Reconstructs `depth_breaks` objects from already-fetched `raw_entries` and
/// `reconstructed` objects in base-first `ordered` sequence.
///
/// Each broken node is at most `limits.max_delta_depth + 1` hops from an
/// already-materialized base or prior depth-break node, so this avoids both
/// redundant storage RPCs and `DeltaDepth` failures on cross-pack chains whose
/// raw metadata depth exceeds `limits.max_delta_depth`.
fn materialize_depth_breaks(
    ordered: &[Oid],
    depth_breaks: &HashSet<Oid>,
    loc_by_oid: &HashMap<Oid, PackLocation>,
    raw_entries: &HashMap<Oid, Bytes>,
    reconstructed: &mut HashMap<Oid, (ObjectKind, Bytes)>,
    format: ObjectFormat,
    limits: PackLimits,
) -> Result<(), GitError> {
    let mut materializer = DepthBreakMaterializer {
        loc_by_oid,
        raw_entries,
        reconstructed,
        materialized: HashMap::new(),
        total_inflated: 0,
        format,
        limits,
    };

    materializer.materialize_all(ordered, depth_breaks)
}

async fn emit_pack_for_oids(
    reader: &PackObjectReader,
    oids: &[Oid],
) -> Result<(Bytes, Oid), GitError> {
    let format = reader.format();
    let limits = reader.limits();
    if oids.is_empty() {
        return Ok(empty_pack(format));
    }

    let count = u32::try_from(oids.len())
        .map_err(|_| GitError::Pack("pack object count overflows u32".into()))?;
    let locs = reader.lookup_locations(oids).await?;

    let mut loc_by_oid: HashMap<Oid, PackLocation> = HashMap::with_capacity(oids.len());
    for (&oid, maybe_loc) in oids.iter().zip(locs) {
        let Some(loc) = maybe_loc else {
            return Err(GitError::MissingObject(oid));
        };
        loc_by_oid.insert(oid, loc);
    }

    let (ordered, cycle_breaks, depth_breaks) =
        order_oids_base_first(oids, &loc_by_oid, limits.max_delta_depth);

    let mut raw_copy_locs: Vec<PackLocation> = Vec::with_capacity(ordered.len());
    let mut external_reconstruct_oids: Vec<Oid> = Vec::new();
    for &oid in &ordered {
        let loc = loc_by_oid.get(&oid).ok_or(GitError::MissingObject(oid))?;
        let has_in_pack_base = loc.delta_base.is_some_and(|base| {
            base != oid && loc_by_oid.contains_key(&base) && !cycle_breaks.contains(&oid)
        });
        if loc.delta_base.is_none() || has_in_pack_base {
            raw_copy_locs.push(loc.clone());
        } else {
            external_reconstruct_oids.push(oid);
        }
    }

    let raw_entries = if !raw_copy_locs.is_empty() {
        reader.read_raw_entries(&raw_copy_locs).await?
    } else {
        HashMap::new()
    };

    let mut reconstructed = if !external_reconstruct_oids.is_empty() {
        reader.read_batch(&external_reconstruct_oids).await?
    } else {
        HashMap::new()
    };

    if !depth_breaks.is_empty() {
        materialize_depth_breaks(
            &ordered,
            &depth_breaks,
            &loc_by_oid,
            &raw_entries,
            &mut reconstructed,
            format,
            limits,
        )?;
    }

    let capacity =
        estimate_pack_capacity(ordered.iter().filter_map(|oid| loc_by_oid.get(oid)), format);
    let mut out = begin_pack(count, capacity);

    for &oid in &ordered {
        if let Some((kind, bytes)) = reconstructed.get(&oid) {
            compress_entry(*kind, bytes, &mut out)?;
            continue;
        }
        let loc = loc_by_oid.get(&oid).ok_or(GitError::MissingObject(oid))?;
        let raw = raw_entries.get(&oid).ok_or(GitError::MissingObject(oid))?;
        let Some(base_oid) = loc.delta_base else {
            // Fast-path: verbatim copy of raw compressed non-delta base entry
            // (zero inflate/deflate, no entry-header re-decode).
            out.extend_from_slice(raw);
            continue;
        };

        let (raw_kind, declared_size, hdr_len) = decode_entry_header(raw, format)?;
        match raw_kind {
            RawEntryKind::Base(_) => {
                out.extend_from_slice(raw);
            }
            RawEntryKind::RefDelta { base_oid: raw_base } if raw_base == base_oid => {
                out.extend_from_slice(raw);
            }
            RawEntryKind::OfsDelta { .. } => {
                // Fast-path: re-header in-pack OFS_DELTA as REF_DELTA reusing
                // the raw compressed zlib delta stream (zero inflate/deflate).
                encode_entry_header(7, declared_size, &mut out);
                out.extend_from_slice(base_oid.as_bytes());
                out.extend_from_slice(&raw[hdr_len..]);
            }
            RawEntryKind::RefDelta { base_oid: raw_base } => {
                return Err(GitError::CorruptObject {
                    oid: Some(oid),
                    message: format!(
                        "on-disk REF_DELTA base {raw_base} contradicts metadata {base_oid}"
                    ),
                });
            }
        }
    }

    finish_pack(format, out)
}
