use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use bytes::Bytes;
use prusik_ports::PackLocation;
use prusik_types::{ObjectKind, Oid};

use crate::commit_cache::{COMMIT_PREFETCH_LIMIT, CommitCache};
use crate::emit::{EmitPackOptions, emit_pack_from_locations};
use crate::error::GitError;
use crate::filter::{FetchFilter, NormalizedFilter};
use crate::object::{dedup_oids, iter_tree_children};
use crate::pack_format::empty_pack;
use crate::reader::PackObjectReader;
use crate::wire::{DeepenSpec, PackTransferOptions};

const MAX_TREE_NESTING: usize = 4096;

/// Input specification for [`build_pack`].
#[derive(Debug, Clone, Default)]
pub struct PackBuildRequest {
    pub wants: Vec<Oid>,
    pub haves: Vec<Oid>,
    pub filter: FetchFilter,
    pub shallow: Vec<Oid>,
    pub deepen: DeepenSpec,
    pub pack_options: PackTransferOptions,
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

#[derive(Default)]
struct ClassifiedWants {
    commits: Vec<Oid>,
    tags: Vec<Oid>,
    direct_trees: Vec<Oid>,
    direct_blobs: Vec<Oid>,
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

    let wants = classify_wants(reader, &req.wants).await?;
    let (mut excluded_objects, have_commits) = classify_haves(reader, &req.haves).await?;

    let client_shallow: HashSet<Oid> = req.shallow.iter().copied().collect();
    let (selected_commits, boundary_haves, shallow_out, unshallow_out) = if !req.deepen.is_empty() {
        walk_commits_shallow(
            reader,
            &wants.commits,
            &have_commits,
            &client_shallow,
            &req.deepen,
            &mut commit_cache,
        )
        .await?
    } else {
        let (selected, boundary) = walk_commits_standard(
            reader,
            &wants.commits,
            &have_commits,
            &client_shallow,
            &mut commit_cache,
        )
        .await?;
        (selected, boundary, Vec::new(), Vec::new())
    };

    // Collect uninteresting trees/blobs from boundary `have` commits (only
    // when trees are needed).
    if !boundary_haves.is_empty()
        && (!filter.excludes_all_trees()
            || !wants.direct_trees.is_empty()
            || !wants.direct_blobs.is_empty())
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

    let mut selected = collect_selected_objects(
        reader,
        wants,
        &selected_commits,
        &commit_cache,
        filter,
        &excluded_objects,
    )
    .await?;

    if req.pack_options.include_tag && !selected.oids.is_empty() {
        append_reachable_public_tags(reader, &excluded_objects, &mut selected).await?;
    }

    let thin_bases = (req.pack_options.thin_pack
        && req.filter == FetchFilter::None
        && !excluded_objects.is_empty())
    .then_some(&excluded_objects);

    let (pack_bytes, checksum) = emit_pack_for_oids(
        reader,
        &selected.oids,
        req.pack_options.ofs_delta,
        thin_bases,
    )
    .await?;
    let object_count = u32::try_from(selected.oids.len())
        .map_err(|_| GitError::Pack("pack object count overflows u32".into()))?;

    Ok(BuiltPack {
        pack_bytes,
        object_count,
        checksum,
        shallow: shallow_out,
        unshallow: unshallow_out,
    })
}

/// Classifies wanted OIDs into commits, annotated tags (peeled), and directly
/// wanted trees/blobs.
async fn classify_wants(
    reader: &PackObjectReader,
    wants: &[Oid],
) -> Result<ClassifiedWants, GitError> {
    let mut classified = ClassifiedWants::default();
    let mut unique_wants = wants.to_vec();
    dedup_oids(&mut unique_wants);

    let want_locs = reader.lookup_locations(&unique_wants).await?;
    for (oid, loc) in unique_wants.into_iter().zip(want_locs) {
        let Some(loc) = loc else {
            return Err(GitError::MissingObject(oid));
        };
        match loc.kind {
            ObjectKind::Commit => classified.commits.push(oid),
            ObjectKind::Tree => classified.direct_trees.push(oid),
            ObjectKind::Blob => classified.direct_blobs.push(oid),
            ObjectKind::Tag => {
                let Some((tags, target_kind, target_oid)) = reader.peel_tag_chain(oid).await?
                else {
                    return Err(GitError::MissingObject(oid));
                };
                classified.tags.extend(tags);
                match target_kind {
                    ObjectKind::Commit => classified.commits.push(target_oid),
                    ObjectKind::Tree => classified.direct_trees.push(target_oid),
                    ObjectKind::Blob => classified.direct_blobs.push(target_oid),
                    ObjectKind::Tag => unreachable!("peel_tag_chain always returns a non-tag"),
                }
            }
        }
    }

    Ok(classified)
}

/// Resolves existing `haves`, separating commit haves from non-commit haves so
/// non-commit objects never trigger commit-graph or pack lookups during commit
/// traversal or boundary tree exclusion.
async fn classify_haves(
    reader: &PackObjectReader,
    haves: &[Oid],
) -> Result<(HashSet<Oid>, Vec<Oid>), GitError> {
    let mut excluded_objects: HashSet<Oid> = HashSet::new();
    let mut have_commits = Vec::new();
    if !haves.is_empty() {
        let have_locs = reader.lookup_locations(haves).await?;
        for (&oid, loc) in haves.iter().zip(have_locs) {
            if let Some(loc) = loc
                && excluded_objects.insert(oid)
                && loc.kind == ObjectKind::Commit
            {
                have_commits.push(oid);
            }
        }
    }

    Ok((excluded_objects, have_commits))
}

#[derive(Default)]
struct SelectedObjects {
    set: HashSet<Oid>,
    oids: Vec<Oid>,
}

impl SelectedObjects {
    fn insert(&mut self, oid: Oid) -> bool {
        let added = self.set.insert(oid);
        if added {
            self.oids.push(oid);
        }
        added
    }

    fn contains(&self, oid: &Oid) -> bool {
        self.set.contains(oid)
    }
}

/// Collects the final object set (tags, commits, filtered trees, and filtered
/// blobs) excluding any object already held by the client.
async fn collect_selected_objects(
    reader: &PackObjectReader,
    wants: ClassifiedWants,
    selected_commits: &[Oid],
    commit_cache: &CommitCache,
    filter: NormalizedFilter,
    excluded_objects: &HashSet<Oid>,
) -> Result<SelectedObjects, GitError> {
    let mut selected = SelectedObjects::default();
    for oid in wants
        .tags
        .into_iter()
        .chain(selected_commits.iter().copied())
        .chain(wants.direct_blobs)
    {
        if !excluded_objects.contains(&oid) {
            selected.insert(oid);
        }
    }

    let mut tree_frontier: Vec<(Oid, Option<u32>)> = Vec::new();
    if !filter.excludes_all_trees() {
        for &commit_oid in selected_commits {
            if let Some(row) = commit_cache.get(&commit_oid) {
                tree_frontier.push((row.tree_oid, filter.tree_depth));
            }
        }
    }
    // Directly wanted trees (partial clone lazy fetch) get depth + 1 so the
    // wanted tree itself is sent.
    let direct_tree_depth = filter.tree_depth.map(|d| d.saturating_add(1));
    for tree_oid in wants.direct_trees {
        tree_frontier.push((tree_oid, direct_tree_depth));
    }

    if !tree_frontier.is_empty() {
        walk_filtered_trees(
            reader,
            tree_frontier,
            filter,
            excluded_objects,
            &mut selected,
        )
        .await?;
    }

    Ok(selected)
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
                if client_shallow.contains(&oid) {
                    continue;
                }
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
    let excluded = resolve_deepen_not_excluded(reader, &deepen.not, cache).await?;
    let (visit_order, shallow_out, unshallow) =
        walk_shallow_subgraph(reader, wants, client_shallow, deepen, &excluded, cache).await?;
    let client_held =
        collect_client_held_haves(reader, have_commits, client_shallow, cache).await?;

    let selected: Vec<Oid> = visit_order
        .into_iter()
        .filter(|oid| !client_held.contains(oid))
        .collect();
    let boundary_haves: Vec<Oid> = client_held.into_iter().collect();

    Ok((selected, boundary_haves, shallow_out, unshallow))
}

/// Resolves `deepen-not` refs/OIDs (peeling annotated tags to commits) and
/// walks all of their ancestors to build the excluded commit set.
async fn resolve_deepen_not_excluded(
    reader: &PackObjectReader,
    not_specs: &[String],
    cache: &mut CommitCache,
) -> Result<HashSet<Oid>, GitError> {
    if not_specs.is_empty() {
        return Ok(HashSet::new());
    }

    let refs = reader.meta().list_refs(reader.repo()).await?;
    let mut raw_not_oids: Vec<Oid> = Vec::new();
    for spec in not_specs {
        if let Ok(oid) = Oid::from_hex(spec) {
            raw_not_oids.push(oid);
        } else {
            for (name, &oid) in &refs.refs {
                if name.as_str() == spec
                    || name.as_str().strip_prefix("refs/heads/") == Some(spec)
                    || name.as_str().strip_prefix("refs/tags/") == Some(spec)
                {
                    raw_not_oids.push(oid);
                }
            }
        }
    }
    dedup_oids(&mut raw_not_oids);

    let mut not_starts = Vec::new();
    let not_locs = reader.lookup_locations(&raw_not_oids).await?;
    for (oid, loc) in raw_not_oids.into_iter().zip(not_locs) {
        let Some(loc) = loc else {
            continue;
        };
        let target_oid = match loc.kind {
            ObjectKind::Commit => oid,
            ObjectKind::Tag => match reader.peel_tag_chain(oid).await? {
                Some((_, ObjectKind::Commit, target)) => target,
                Some(_) | None => continue,
            },
            ObjectKind::Tree | ObjectKind::Blob => continue,
        };
        not_starts.push(target_oid);
    }

    walk_commit_ancestors(reader, &not_starts, &HashSet::new(), cache).await
}

/// Computes the shallow commit subgraph from `wants` (depth 1) and, under
/// `deepen-relative`, from `client_shallow` (depth 0 so `deepen 1` walks 1
/// generation of parents).
///
/// Does NOT stop at `haves` — deepening an existing shallow commit sends it as
/// both `shallow` and `have`.
async fn walk_shallow_subgraph(
    reader: &PackObjectReader,
    wants: &[Oid],
    client_shallow: &HashSet<Oid>,
    deepen: &DeepenSpec,
    excluded: &HashSet<Oid>,
    cache: &mut CommitCache,
) -> Result<(Vec<Oid>, Vec<Oid>, Vec<Oid>), GitError> {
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
            (excluded_stops, limit)
        }
        None => (excluded_stops, COMMIT_PREFETCH_LIMIT),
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

    Ok((visit_order, shallow_out, unshallow))
}

/// Walks commit `haves` and their ancestors already held by the client,
/// stopping at `client_shallow` commits (since the client lacks their parents).
async fn collect_client_held_haves(
    reader: &PackObjectReader,
    have_commits: &[Oid],
    client_shallow: &HashSet<Oid>,
    cache: &mut CommitCache,
) -> Result<HashSet<Oid>, GitError> {
    walk_commit_ancestors(reader, have_commits, client_shallow, cache).await
}

/// BFS-walks commits starting at `starts`, collecting every reachable ancestor
/// without traversing parents past commits in `stop_at`.
async fn walk_commit_ancestors(
    reader: &PackObjectReader,
    starts: &[Oid],
    stop_at: &HashSet<Oid>,
    cache: &mut CommitCache,
) -> Result<HashSet<Oid>, GitError> {
    let mut visited: HashSet<Oid> = HashSet::new();
    let mut queue: VecDeque<Oid> = VecDeque::new();
    for &oid in starts {
        if visited.insert(oid) {
            queue.push_back(oid);
        }
    }
    if queue.is_empty() {
        return Ok(visited);
    }

    let stops: Vec<Oid> = stop_at.iter().copied().collect();
    cache
        .prefetch(reader, starts, &stops, COMMIT_PREFETCH_LIMIT)
        .await?;
    while let Some(oid) = queue.pop_front() {
        if stop_at.contains(&oid) {
            continue;
        }
        if let Some(row) = cache
            .load(reader, oid, &stops, COMMIT_PREFETCH_LIMIT)
            .await?
        {
            for parent in row.parents {
                if visited.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }
    }

    Ok(visited)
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
            for child in iter_tree_children(tree_oid, bytes, format) {
                let (child_oid, child_kind) = child?;
                if excluded.insert(child_oid) && child_kind == ObjectKind::Tree {
                    next.push(child_oid);
                }
            }
        }
        frontier = next;
    }

    Ok(())
}

fn enqueue_filtered_tree(
    tree_oid: Oid,
    rem: Option<u32>,
    excluded: &HashSet<Oid>,
    expanded: &mut HashMap<Oid, u32>,
    selected: &mut SelectedObjects,
    frontier: &mut Vec<(Oid, Option<u32>)>,
) {
    let budget = rem.unwrap_or(u32::MAX);
    if budget == 0
        || excluded.contains(&tree_oid)
        || expanded.get(&tree_oid).is_some_and(|&prev| prev >= budget)
    {
        return;
    }
    expanded.insert(tree_oid, budget);
    selected.insert(tree_oid);
    // Leaf-depth trees (`rem == Some(1)`) are included in the pack, but neither
    // their child subtrees nor child blobs are permitted, so do not fetch and
    // discard their bytes.
    if budget > 1 {
        frontier.push((tree_oid, rem));
    }
}

async fn walk_filtered_trees(
    reader: &PackObjectReader,
    initial: Vec<(Oid, Option<u32>)>,
    filter: NormalizedFilter,
    excluded: &HashSet<Oid>,
    selected: &mut SelectedObjects,
) -> Result<(), GitError> {
    let format = reader.format();
    let mut expanded: HashMap<Oid, u32> = HashMap::new();
    let mut frontier: Vec<(Oid, Option<u32>)> = Vec::new();
    let mut blob_candidates: Vec<Oid> = Vec::new();
    let mut blob_seen: HashSet<Oid> = HashSet::new();

    for (tree_oid, rem) in initial {
        enqueue_filtered_tree(
            tree_oid,
            rem,
            excluded,
            &mut expanded,
            selected,
            &mut frontier,
        );
    }

    let takes_blobs = !filter.excludes_all_blobs();
    for _depth in 0..MAX_TREE_NESTING {
        if frontier.is_empty() {
            break;
        }
        let tree_oids: Vec<Oid> = frontier.iter().map(|(oid, _)| *oid).collect();
        let fetched = reader.read_batch(&tree_oids).await?;
        let mut next_frontier: Vec<(Oid, Option<u32>)> = Vec::new();

        for (tree_oid, rem) in frontier {
            let next_rem = rem.map(|d| d.saturating_sub(1));
            debug_assert!(
                next_rem.unwrap_or(u32::MAX) > 0,
                "leaf-depth trees are not pushed to frontier"
            );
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

            for child in iter_tree_children(tree_oid, bytes, format) {
                let (child_oid, child_kind) = child?;
                if excluded.contains(&child_oid) {
                    continue;
                }
                match child_kind {
                    ObjectKind::Tree => enqueue_filtered_tree(
                        child_oid,
                        next_rem,
                        excluded,
                        &mut expanded,
                        selected,
                        &mut next_frontier,
                    ),
                    ObjectKind::Blob => {
                        if !takes_blobs
                            || selected.contains(&child_oid)
                            || !blob_seen.insert(child_oid)
                        {
                            continue;
                        }
                        if filter.blob_limit.is_some() {
                            blob_candidates.push(child_oid);
                        } else {
                            selected.insert(child_oid);
                        }
                    }
                    ObjectKind::Commit | ObjectKind::Tag => {
                        unreachable!("iter_tree_children only yields trees and blobs");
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
            if filter.allows_blob(loc.uncompressed_len) {
                selected.insert(oid);
            }
        }
    }

    Ok(())
}

async fn append_reachable_public_tags(
    reader: &PackObjectReader,
    excluded_objects: &HashSet<Oid>,
    selected: &mut SelectedObjects,
) -> Result<(), GitError> {
    let refs = reader.meta().list_refs(reader.repo()).await?;
    let mut candidate_oids = Vec::new();
    for (name, &oid) in &refs.refs {
        if name.is_tag()
            && !oid.is_null()
            && !excluded_objects.contains(&oid)
            && !selected.contains(&oid)
        {
            candidate_oids.push(oid);
        }
    }
    if candidate_oids.is_empty() {
        return Ok(());
    }
    dedup_oids(&mut candidate_oids);

    let headers = reader.headers(&candidate_oids).await?;
    for tag_oid in candidate_oids {
        if !headers
            .get(&tag_oid)
            .is_some_and(|&(kind, _)| kind == ObjectKind::Tag)
        {
            continue;
        }
        let Some((chain, _target_kind, target_oid)) = reader.peel_tag_chain(tag_oid).await? else {
            continue;
        };
        if selected.contains(&target_oid) {
            for oid in chain {
                if !excluded_objects.contains(&oid) {
                    selected.insert(oid);
                }
            }
        }
    }

    Ok(())
}

async fn emit_pack_for_oids(
    reader: &PackObjectReader,
    oids: &[Oid],
    allow_ofs_delta: bool,
    thin_bases: Option<&HashSet<Oid>>,
) -> Result<(Bytes, Oid), GitError> {
    if oids.is_empty() {
        return Ok(empty_pack(reader.format()));
    }

    let locs = reader.lookup_locations(oids).await?;
    let mut loc_by_oid: HashMap<Oid, PackLocation> = HashMap::with_capacity(oids.len());
    for (&oid, maybe_loc) in oids.iter().zip(locs) {
        let Some(loc) = maybe_loc else {
            return Err(GitError::MissingObject(oid));
        };
        loc_by_oid.insert(oid, loc);
    }

    let emitted = emit_pack_from_locations(
        reader,
        oids,
        &loc_by_oid,
        EmitPackOptions {
            record_pack_id: None,
            allow_ofs_delta,
            thin_bases,
        },
    )
    .await?;
    Ok((emitted.pack_bytes, emitted.checksum))
}
