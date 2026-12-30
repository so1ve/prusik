use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use bytes::Bytes;
use gix_object::tree::EntryKind;
use prusik_ports::{CommitRow, PackLocation};
use prusik_types::{ObjectFormat, ObjectKind, Oid};

use crate::error::GitError;
use crate::filter::{FetchFilter, NormalizedFilter};
use crate::hash::PackHasher;
use crate::pack::{
    PACK_MAGIC, PACK_VERSION, RawEntryKind, compress_entry, decode_entry_header, empty_pack,
    encode_entry_header, extract_commit_row,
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
    pub included_oids: Vec<Oid>,
    pub shallow: Vec<Oid>,
    pub unshallow: Vec<Oid>,
}

/// Pure helper that writes a self-contained Git PACK v2 from raw `(ObjectKind,
/// bytes)` objects.
pub fn write_pack_from_objects(
    format: ObjectFormat,
    objects: &[(ObjectKind, &[u8])],
) -> Result<(Bytes, Oid), GitError> {
    let count = u32::try_from(objects.len())
        .map_err(|_| GitError::Pack("pack object count overflows u32".into()))?;
    let mut out = Vec::new();
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for &(kind, data) in objects {
        compress_entry(kind, data, &mut out)?;
    }
    let mut hasher = PackHasher::new(format);
    hasher.update(&out);
    let checksum = hasher.try_finalize()?;
    out.extend_from_slice(checksum.as_bytes());
    Ok((Bytes::from(out), checksum))
}

/// Builds a self-contained Git PACK v2 satisfying `req` (`wants`, `haves`,
/// `filter`, and optional shallow/deepen boundaries) using `RepoMetaStore`
/// commit-graph + [`PackObjectReader`].
///
/// Uses a zero-recompression raw entry fast path whenever a selected object is
/// stored as a non-delta base entry, falling back to reconstruction + zlib
/// encoding for stored deltas.
pub async fn build_pack(
    reader: &PackObjectReader,
    req: &PackBuildRequest,
) -> Result<BuiltPack, GitError> {
    let format = reader.format();
    if req.wants.is_empty() {
        let pack_bytes = empty_pack(format);
        let checksum = Oid::from_bytes(&pack_bytes[pack_bytes.len() - format.hash_len()..])
            .expect("empty pack has valid checksum");
        return Ok(BuiltPack {
            pack_bytes,
            object_count: 0,
            checksum,
            included_oids: Vec::new(),
            shallow: Vec::new(),
            unshallow: Vec::new(),
        });
    }

    reader.prefer_whole_pack_cache();

    let filter = req.filter.normalize();
    let mut commit_cache: HashMap<Oid, CommitRow> = HashMap::new();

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
                want_tags.push(oid);
                let mut cur = oid;
                for _ in 0..16 {
                    let Some((k, data)) =
                        reader.read(&cur, reader.limits().max_object_bytes).await?
                    else {
                        return Err(GitError::MissingObject(cur));
                    };
                    if k != ObjectKind::Tag {
                        match k {
                            ObjectKind::Commit => want_commits.push(cur),
                            ObjectKind::Tree => direct_trees.push(cur),
                            ObjectKind::Blob => direct_blobs.push(cur),
                            ObjectKind::Tag => unreachable!(),
                        }
                        break;
                    }
                    if cur != oid {
                        want_tags.push(cur);
                    }
                    let tag =
                        gix_object::TagRef::from_bytes(&data, format.kind()).map_err(|e| {
                            GitError::CorruptObject {
                                oid: Some(cur),
                                message: format!("invalid tag: {e}"),
                            }
                        })?;
                    cur = Oid::from(tag.target());
                }
            }
        }
    }

    // Step 2: Resolve existing `haves` and compute commit reachability /
    // shallow boundaries.
    let mut valid_haves = Vec::new();
    if !req.haves.is_empty() {
        let have_locs = reader.lookup_locations(&req.haves).await?;
        for (oid, loc) in req.haves.iter().zip(have_locs) {
            if loc.is_some() {
                valid_haves.push(*oid);
            }
        }
    }

    let client_shallow: HashSet<Oid> = req.shallow.iter().copied().collect();
    let (selected_commits, boundary_haves, shallow_out, unshallow_out) = if !req.deepen.is_empty() {
        walk_commits_shallow(
            reader,
            &want_commits,
            &valid_haves,
            &client_shallow,
            &req.deepen,
            &mut commit_cache,
        )
        .await?
    } else {
        let (selected, boundary) = walk_commits_standard(
            reader,
            &want_commits,
            &valid_haves,
            &client_shallow,
            &mut commit_cache,
        )
        .await?;
        (selected, boundary, Vec::new(), Vec::new())
    };

    // Step 3: Collect uninteresting trees/blobs from boundary `have` commits
    // (only when trees are needed).
    let mut excluded_objects: HashSet<Oid> = valid_haves.iter().copied().collect();
    if !boundary_haves.is_empty()
        && (!filter.excludes_all_trees() || !direct_trees.is_empty() || !direct_blobs.is_empty())
    {
        let mut excluded_tree_roots = Vec::new();
        prefetch_commits(reader, &boundary_haves, &boundary_haves, &mut commit_cache).await?;
        for oid in &boundary_haves {
            if let Some(row) = load_commit(reader, *oid, &boundary_haves, &mut commit_cache).await?
            {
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
            if let Some(row) = commit_cache.get(&commit_oid) {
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

    // Step 5: Emit valid PACK v2 using raw-entry fast path for non-delta
    // objects.
    let (pack_bytes, checksum) = emit_pack_for_oids(reader, &selected_oids).await?;
    let object_count = u32::try_from(selected_oids.len())
        .map_err(|_| GitError::Pack("pack object count overflows u32".into()))?;

    Ok(BuiltPack {
        pack_bytes,
        object_count,
        checksum,
        included_oids: selected_oids,
        shallow: shallow_out,
        unshallow: unshallow_out,
    })
}

async fn prefetch_commits(
    reader: &PackObjectReader,
    starts: &[Oid],
    stop_at: &[Oid],
    cache: &mut HashMap<Oid, CommitRow>,
) -> Result<(), GitError> {
    let missing: Vec<Oid> = starts
        .iter()
        .copied()
        .filter(|oid| !cache.contains_key(oid))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let rows = reader
        .meta()
        .prefetch_commit_graph(reader.repo(), &missing, stop_at, COMMIT_PREFETCH_LIMIT)
        .await?;
    for row in rows {
        cache.entry(row.oid).or_insert(row);
    }
    Ok(())
}

async fn load_commit(
    reader: &PackObjectReader,
    oid: Oid,
    stop_at: &[Oid],
    cache: &mut HashMap<Oid, CommitRow>,
) -> Result<Option<CommitRow>, GitError> {
    if let Some(row) = cache.get(&oid) {
        return Ok(Some(row.clone()));
    }
    prefetch_commits(reader, &[oid], stop_at, cache).await?;
    if let Some(row) = cache.get(&oid) {
        return Ok(Some(row.clone()));
    }
    let Some((kind, bytes)) = reader.read(&oid, reader.limits().max_object_bytes).await? else {
        return Ok(None);
    };
    if kind != ObjectKind::Commit {
        return Ok(None);
    }
    let row = extract_commit_row(oid, &bytes, reader.format())?;
    cache.insert(oid, row.clone());
    Ok(Some(row))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Paint {
    Interesting,
    Uninteresting,
}

async fn walk_commits_standard(
    reader: &PackObjectReader,
    wants: &[Oid],
    haves: &[Oid],
    client_shallow: &HashSet<Oid>,
    cache: &mut HashMap<Oid, CommitRow>,
) -> Result<(Vec<Oid>, Vec<Oid>), GitError> {
    let mut paint: HashMap<Oid, Paint> = HashMap::new();
    let mut in_heap: HashSet<Oid> = HashSet::new();
    let mut heap: BinaryHeap<(i64, Oid)> = BinaryHeap::new();
    let mut interesting_in_heap = 0usize;

    let shallow_stops: Vec<Oid> = client_shallow.iter().copied().collect();
    let mut interesting_stops: Vec<Oid> = Vec::with_capacity(haves.len() + shallow_stops.len());
    interesting_stops.extend_from_slice(haves);
    interesting_stops.extend_from_slice(&shallow_stops);

    let mut initial_starts: Vec<Oid> = Vec::with_capacity(wants.len() + haves.len());
    initial_starts.extend_from_slice(wants);
    initial_starts.extend_from_slice(haves);
    prefetch_commits(reader, &initial_starts, &interesting_stops, cache).await?;

    for &oid in haves {
        if let Some(row) = load_commit(reader, oid, &shallow_stops, cache).await?
            && paint.insert(oid, Paint::Uninteresting).is_none()
        {
            in_heap.insert(oid);
            heap.push((row.committer_time, oid));
        }
    }
    for &oid in wants {
        if paint.contains_key(&oid) {
            continue;
        }
        let Some(row) = load_commit(reader, oid, &interesting_stops, cache).await? else {
            return Err(GitError::MissingObject(oid));
        };
        paint.insert(oid, Paint::Interesting);
        in_heap.insert(oid);
        heap.push((row.committer_time, oid));
        interesting_in_heap += 1;
    }

    let mut selected = Vec::new();
    let mut boundary_haves: Vec<Oid> = haves.to_vec();
    let mut boundary_seen: HashSet<Oid> = haves.iter().copied().collect();

    while interesting_in_heap > 0 {
        let Some((_, oid)) = heap.pop() else {
            break;
        };
        if !in_heap.remove(&oid) {
            continue;
        }
        let state = *paint.get(&oid).expect("queued commit is painted");
        match state {
            Paint::Interesting => {
                interesting_in_heap -= 1;
                selected.push(oid);
                if client_shallow.contains(&oid) {
                    continue;
                }
                let parents = cache
                    .get(&oid)
                    .map(|r| r.parents.clone())
                    .unwrap_or_default();
                for parent in parents {
                    match paint.get(&parent).copied() {
                        Some(Paint::Uninteresting) => {
                            if boundary_seen.insert(parent) {
                                boundary_haves.push(parent);
                            }
                        }
                        Some(Paint::Interesting) => {}
                        None => {
                            if let Some(parent_row) =
                                load_commit(reader, parent, &interesting_stops, cache).await?
                            {
                                paint.insert(parent, Paint::Interesting);
                                in_heap.insert(parent);
                                heap.push((parent_row.committer_time, parent));
                                interesting_in_heap += 1;
                            }
                        }
                    }
                }
            }
            Paint::Uninteresting => {
                let parents = cache
                    .get(&oid)
                    .map(|r| r.parents.clone())
                    .unwrap_or_default();
                for parent in parents {
                    match paint.get(&parent).copied() {
                        Some(Paint::Uninteresting) => {}
                        Some(Paint::Interesting) => {
                            paint.insert(parent, Paint::Uninteresting);
                            if in_heap.contains(&parent) {
                                interesting_in_heap = interesting_in_heap.saturating_sub(1);
                            } else if let Some(parent_row) =
                                load_commit(reader, parent, &shallow_stops, cache).await?
                            {
                                // Re-queue already-popped skewed commit so its
                                // parents are painted too.
                                in_heap.insert(parent);
                                heap.push((parent_row.committer_time, parent));
                            }
                            if boundary_seen.insert(parent) {
                                boundary_haves.push(parent);
                            }
                        }
                        None => {
                            if let Some(parent_row) =
                                load_commit(reader, parent, &shallow_stops, cache).await?
                            {
                                paint.insert(parent, Paint::Uninteresting);
                                in_heap.insert(parent);
                                heap.push((parent_row.committer_time, parent));
                            }
                        }
                    }
                }
            }
        }
    }

    // Filter out any commits that were re-painted uninteresting after being
    // selected (rare skew).
    selected.retain(|oid| paint.get(oid) == Some(&Paint::Interesting));
    Ok((selected, boundary_haves))
}

async fn walk_commits_shallow(
    reader: &PackObjectReader,
    wants: &[Oid],
    haves: &[Oid],
    client_shallow: &HashSet<Oid>,
    deepen: &DeepenSpec,
    cache: &mut HashMap<Oid, CommitRow>,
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
        prefetch_commits(reader, &not_starts, &[], cache).await?;
        while let Some(oid) = not_queue.pop_front() {
            if let Some(row) = load_commit(reader, oid, &[], cache).await? {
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
    prefetch_commits(reader, &walk_starts, &excluded_stops, cache).await?;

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
        let Some(row) = load_commit(reader, oid, &excluded_stops, cache).await? else {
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

    // 3. Apply `haves` only to exclude commits already held by the client from
    //    the emitted pack. Stop walking `have` ancestors at `client_shallow`
    //    commits (the client lacks their parents).
    let mut client_held: HashSet<Oid> = HashSet::new();
    let mut have_queue: VecDeque<Oid> = VecDeque::new();
    for &oid in haves {
        if client_held.insert(oid) {
            have_queue.push_back(oid);
        }
    }
    prefetch_commits(reader, haves, &shallow_stops, cache).await?;
    while let Some(oid) = have_queue.pop_front() {
        if client_shallow.contains(&oid) {
            continue;
        }
        if let Some(row) = load_commit(reader, oid, &shallow_stops, cache).await? {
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
                        if takes_blobs && !selected_set.contains(&child) && blob_seen.insert(child)
                        {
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
        }
        frontier = next_frontier;
    }

    // For `blob:limit=<N>`, batch-check uncompressed sizes from `RepoMetaStore`
    // (0 R2 reads!).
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

fn order_oids_base_first(
    oids: &[Oid],
    oid_set: &HashSet<Oid>,
    loc_by_oid: &HashMap<Oid, PackLocation>,
) -> (Vec<Oid>, HashSet<Oid>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Visit {
        Visiting,
        Done,
    }

    let mut state: HashMap<Oid, Visit> = HashMap::with_capacity(oids.len());
    let mut ordered: Vec<Oid> = Vec::with_capacity(oids.len());
    let mut cycle_breaks: HashSet<Oid> = HashSet::new();

    for &start in oids {
        if state.contains_key(&start) {
            continue;
        }
        let mut chain = Vec::new();
        let mut cur = start;
        loop {
            match state.get(&cur) {
                Some(Visit::Done) => break,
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
                        .filter(|base| *base != cur && oid_set.contains(base));
                    match next {
                        Some(base) => cur = base,
                        None => break,
                    }
                }
            }
        }
        while let Some(oid) = chain.pop() {
            state.insert(oid, Visit::Done);
            ordered.push(oid);
        }
    }

    (ordered, cycle_breaks)
}

enum RawEmit {
    Verbatim,
    OfsAsRefDelta {
        base_oid: Oid,
        declared_size: u64,
        hdr_len: usize,
    },
}

async fn emit_pack_for_oids(
    reader: &PackObjectReader,
    oids: &[Oid],
) -> Result<(Bytes, Oid), GitError> {
    let format = reader.format();
    if oids.is_empty() {
        let bytes = empty_pack(format);
        let checksum = Oid::from_bytes(&bytes[bytes.len() - format.hash_len()..])
            .expect("empty pack has valid checksum");
        return Ok((bytes, checksum));
    }

    let count = u32::try_from(oids.len())
        .map_err(|_| GitError::Pack("pack object count overflows u32".into()))?;
    let locs = reader.lookup_locations(oids).await?;

    let mut loc_by_oid: HashMap<Oid, PackLocation> = HashMap::with_capacity(oids.len());
    let mut oid_set: HashSet<Oid> = HashSet::with_capacity(oids.len());
    for (&oid, maybe_loc) in oids.iter().zip(locs) {
        let Some(loc) = maybe_loc else {
            return Err(GitError::MissingObject(oid));
        };
        oid_set.insert(oid);
        loc_by_oid.insert(oid, loc);
    }

    let (ordered, cycle_breaks) = order_oids_base_first(oids, &oid_set, &loc_by_oid);

    let mut raw_copy_locs: Vec<PackLocation> = Vec::new();
    let mut reconstruct_oids: Vec<Oid> = Vec::new();
    for &oid in &ordered {
        let loc = loc_by_oid.get(&oid).ok_or(GitError::MissingObject(oid))?;
        let can_emit_raw_delta = loc.delta_base.is_some_and(|base| {
            base != oid && oid_set.contains(&base) && !cycle_breaks.contains(&oid)
        });
        if loc.delta_base.is_none() || can_emit_raw_delta {
            raw_copy_locs.push(loc.clone());
        } else {
            reconstruct_oids.push(oid);
        }
    }

    let raw_entries = if !raw_copy_locs.is_empty() {
        reader.read_raw_entries(&raw_copy_locs).await?
    } else {
        HashMap::new()
    };

    let mut verified_raw: HashMap<Oid, RawEmit> = HashMap::with_capacity(raw_copy_locs.len());
    for loc in &raw_copy_locs {
        let oid = loc.oid;
        let raw = raw_entries.get(&oid).ok_or(GitError::MissingObject(oid))?;
        let (raw_kind, declared_size, hdr_len) = decode_entry_header(raw, format)?;
        match (loc.delta_base, raw_kind) {
            (_, RawEntryKind::Base(_)) => {
                verified_raw.insert(oid, RawEmit::Verbatim);
            }
            (Some(base_oid), RawEntryKind::RefDelta { base_oid: raw_base })
                if raw_base == base_oid =>
            {
                verified_raw.insert(oid, RawEmit::Verbatim);
            }
            (Some(base_oid), RawEntryKind::OfsDelta { .. }) => {
                verified_raw.insert(
                    oid,
                    RawEmit::OfsAsRefDelta {
                        base_oid,
                        declared_size,
                        hdr_len,
                    },
                );
            }
            // Metadata lacked `delta_base` (or disagreed with the on-disk delta
            // header): fall back to full reconstruction so we never emit a
            // dangling OFS_DELTA/REF_DELTA entry.
            _ => {
                reconstruct_oids.push(oid);
            }
        }
    }

    let reconstructed = if !reconstruct_oids.is_empty() {
        reader.read_batch(&reconstruct_oids).await?
    } else {
        HashMap::new()
    };

    let mut out = Vec::new();
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());

    for &oid in &ordered {
        if let Some((kind, bytes)) = reconstructed.get(&oid) {
            compress_entry(*kind, bytes, &mut out)?;
            continue;
        }
        let raw = raw_entries.get(&oid).ok_or(GitError::MissingObject(oid))?;
        match verified_raw.get(&oid).ok_or(GitError::MissingObject(oid))? {
            RawEmit::Verbatim => {
                // Fast-path: copy raw compressed base or matching REF_DELTA
                // PACK v2 entry bytes verbatim (0 inflate/deflate).
                out.extend_from_slice(raw);
            }
            RawEmit::OfsAsRefDelta {
                base_oid,
                declared_size,
                hdr_len,
            } => {
                // Fast-path: re-header in-pack OFS_DELTA as REF_DELTA reusing
                // the raw compressed zlib delta stream (0 inflate/deflate).
                encode_entry_header(7, *declared_size, &mut out);
                out.extend_from_slice(base_oid.as_bytes());
                out.extend_from_slice(&raw[*hdr_len..]);
            }
        }
    }

    let mut hasher = PackHasher::new(format);
    hasher.update(&out);
    let checksum = hasher.try_finalize()?;
    out.extend_from_slice(checksum.as_bytes());

    Ok((Bytes::from(out), checksum))
}
