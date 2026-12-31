use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use gix_object::tree::EntryKind;
use prusik_ports::{
    CommitRow, CompactionIndex, CompactionPlan, CompactionSwapTx, PackLocation, PackMeta, PackState,
};
use prusik_types::{ObjectFormat, ObjectKind, Oid, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::emit::emit_pack_from_locations;
use crate::error::GitError;
use crate::hash::kind_from_gix;
use crate::pack::{empty_pack, extract_commit_row};
use crate::reader::PackObjectReader;

/// Default minimum number of active L0 packs required to trigger compaction.
pub const DEFAULT_MIN_L0_PACKS: usize = 16;

/// Default aggregate active L0 pack byte threshold (32 MiB) that triggers
/// compaction.
pub const DEFAULT_MAX_L0_BYTES: u64 = 32 * 1024 * 1024;

/// Default tombstone grace period in seconds (15 minutes) before retired packs
/// may be deleted from object storage, protecting in-flight clones.
pub const DEFAULT_RETIRE_GRACE_SECS: i64 = 900;

/// Default maximum packfile size kept inline in metadata storage (64 KiB).
pub const DEFAULT_INLINE_PACK_THRESHOLD_BYTES: u64 = 64 * 1024;

const LOOKUP_BATCH_SIZE: usize = 512;
const COMMIT_PREFETCH_LIMIT: usize = 4096;

/// Policy thresholds and retirement grace period governing LSM packfile
/// compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionPolicy {
    /// Minimum active L0 pack count that triggers compaction (default: 16).
    pub min_l0_packs: usize,
    /// Aggregate active L0 pack byte size that triggers compaction (default:
    /// 32 MiB).
    pub max_l0_bytes: u64,
    /// Grace window in seconds after compaction before retired packs may be
    /// removed from object storage (default: 900s / 15 min).
    pub retire_grace_secs: i64,
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl CompactionPolicy {
    pub const DEFAULT: Self = Self {
        min_l0_packs: DEFAULT_MIN_L0_PACKS,
        max_l0_bytes: DEFAULT_MAX_L0_BYTES,
        retire_grace_secs: DEFAULT_RETIRE_GRACE_SECS,
    };
}

/// Consolidated L1 packfile plan produced by [`compact_packs`].
///
/// This struct intentionally does NOT mutate metadata or delete old packs.
/// The caller uploads `pack_bytes` to `ObjectStore` (or keeps it inline if
/// below the hot-pack threshold) and commits the swap atomically via
/// `RepoMetaStore::apply_compaction`, marking `retire_pack_ids` with
/// `retiring_at = now + policy.retire_grace_secs` so in-flight clones complete
/// safely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactedPack {
    /// Identifier assigned to the new consolidated L1 packfile.
    pub pack_id: String,
    /// Self-contained valid Git PACK v2 bytes with verified trailing checksum.
    pub pack_bytes: Bytes,
    /// Exact byte locations of every retained reachable object inside
    /// `pack_bytes` (preserving `delta_base: Some(base_oid)` for
    /// zero-decompress intra-pack deltas and `delta_base: None` for base or
    /// reconstructed entries).
    pub objects: Vec<PackLocation>,
    /// Number of reachable objects encoded in `pack_bytes`.
    pub object_count: u64,
    /// Total byte length of `pack_bytes`.
    pub byte_size: u64,
    /// Number of pack entries eliminated by compaction (unreachable objects
    /// plus duplicate entries across merged active packs).
    pub pruned_objects: u64,
    /// Active pack IDs superseded by this compacted L1 pack.
    pub retire_pack_ids: Vec<String>,
    /// Whether this compacted pack contains only objects reachable from public
    /// `refs/heads/*` and `refs/tags/*` refs (no internal refs, no
    /// `extra_roots`, and at least one object).
    pub clean: bool,
}

impl CompactedPack {
    /// Constructs the L1 [`PackMeta`] descriptor for committing this compacted
    /// pack.
    ///
    /// When `byte_size <= inline_threshold_bytes`, `inline_bytes` is populated
    /// so small repositories remain zero-object-store on reads.
    pub fn to_pack_meta(&self, created_at_secs: i64, inline_threshold_bytes: u64) -> PackMeta {
        let inline_bytes = if self.byte_size <= inline_threshold_bytes {
            Some(self.pack_bytes.clone())
        } else {
            None
        };
        let clean = self.clean && inline_bytes.is_none();
        PackMeta {
            pack_id: self.pack_id.clone(),
            level: 1,
            byte_size: self.byte_size,
            object_count: self.object_count,
            inline_bytes,
            state: PackState::Active,
            created_at_secs,
            clean,
        }
    }

    /// Consumes this compacted pack to produce a stateless [`CompactionPlan`]
    /// carrying inline object locations.
    pub fn into_plan(self, now: UnixSeconds, inline_threshold_bytes: u64) -> CompactionPlan {
        let new_pack = self.to_pack_meta(now.get(), inline_threshold_bytes);
        CompactionPlan {
            new_pack,
            objects: CompactionIndex::Inline {
                objects: self.objects,
            },
            retire_pack_ids: self.retire_pack_ids,
        }
    }

    /// Consumes this plan to produce an atomic [`CompactionSwapTx`] for
    /// [`prusik_ports::RepoMetaStore::apply_compaction`], scheduling
    /// `retire_pack_ids` for tombstone removal at `retiring_at`.
    pub fn into_swap_tx(
        self,
        now: UnixSeconds,
        retiring_at: UnixSeconds,
        inline_threshold_bytes: u64,
    ) -> CompactionSwapTx {
        self.into_plan(now, inline_threshold_bytes)
            .into_swap_tx(retiring_at)
    }
}

/// Returns `true` when active L0 packs meet or exceed `policy` thresholds.
///
/// Retiring packs and already-compacted L1+ packs are ignored when deciding
/// whether to schedule a compaction pass.
pub fn should_compact(packs: &[PackMeta], policy: &CompactionPolicy) -> bool {
    let mut l0_count = 0usize;
    let mut l0_bytes = 0u64;
    for pack in packs {
        if pack.state == PackState::Active && pack.level == 0 {
            l0_count += 1;
            l0_bytes = l0_bytes.saturating_add(pack.byte_size);
        }
    }
    l0_count > 0 && (l0_count >= policy.min_l0_packs || l0_bytes >= policy.max_l0_bytes)
}

/// Compacts all active packs of `reader.repo()` into a single self-contained
/// L1 Git PACK v2 while performing full reachability garbage collection.
///
/// Reachability roots include:
/// - **Every** ref returned by `RepoMetaStore::list_refs` (`refs/heads/*`,
///   `refs/tags/*`, **`refs/tngl/keep/*`**, and any other internal ref so open
///   PR patches and leases are never garbage-collected), plus
/// - Any caller-supplied `extra_roots` (such as in-flight leases or pinned
///   patch tips).
///
/// Non-delta base entries and surviving intra-pack deltas within
/// `reader.limits().max_delta_depth` are copied verbatim without zlib
/// inflate/deflate (`OFS_DELTA` entries re-headered as `REF_DELTA` reusing the
/// raw compressed stream), emitting bases before dependents; deltas whose base
/// was pruned or whose chain depth exceeds `max_delta_depth` are reconstructed
/// and written as standalone base entries so the resulting L1 pack is 100%
/// self-contained.
pub async fn compact_packs(
    reader: &PackObjectReader,
    new_pack_id: &str,
    extra_roots: &[Oid],
) -> Result<CompactedPack, GitError> {
    if new_pack_id.is_empty() {
        return Err(GitError::Pack(
            "compaction pack_id must not be empty".into(),
        ));
    }

    let format = reader.format();
    let limits = reader.limits();
    reader.prefer_whole_pack_cache();

    let (retire_pack_ids, active_pack_objects) = collect_active_packs(reader, new_pack_id).await?;
    let reachable = ReachabilityWalker::new(format)
        .walk(reader, extra_roots)
        .await?;

    let total_objects = reachable.emit_order.len();
    limits.check_objects(total_objects)?;

    if total_objects == 0 {
        let (pack_bytes, _) = empty_pack(format);
        let byte_size = pack_bytes.len() as u64;
        limits.check_pack_bytes(byte_size)?;

        return Ok(CompactedPack {
            pack_id: new_pack_id.to_string(),
            pack_bytes,
            objects: Vec::new(),
            object_count: 0,
            byte_size,
            pruned_objects: active_pack_objects,
            retire_pack_ids,
            clean: false,
        });
    }

    let emitted = emit_pack_from_locations(
        reader,
        &reachable.emit_order,
        &reachable.locations,
        Some(new_pack_id),
    )
    .await?;
    let byte_size = emitted.pack_bytes.len() as u64;
    limits.check_pack_bytes(byte_size)?;

    let object_count = total_objects as u64;
    let pruned_objects = active_pack_objects.saturating_sub(object_count);

    Ok(CompactedPack {
        pack_id: new_pack_id.to_string(),
        pack_bytes: emitted.pack_bytes,
        objects: emitted.locations,
        object_count,
        byte_size,
        pruned_objects,
        retire_pack_ids,
        clean: reachable.all_refs_public && total_objects > 0,
    })
}

async fn collect_active_packs(
    reader: &PackObjectReader,
    new_pack_id: &str,
) -> Result<(Vec<String>, u64), GitError> {
    let all_packs = reader.meta().list_pack_headers(reader.repo()).await?;
    let mut retire_pack_ids = Vec::new();
    let mut active_pack_objects = 0u64;

    for pack in all_packs {
        if pack.state != PackState::Active {
            continue;
        }
        if pack.pack_id == new_pack_id {
            return Err(GitError::Pack(format!(
                "compaction pack_id {new_pack_id:?} collides with an active pack"
            )));
        }
        active_pack_objects = active_pack_objects.saturating_add(pack.object_count);
        retire_pack_ids.push(pack.pack_id);
    }

    Ok((retire_pack_ids, active_pack_objects))
}

struct ReachableObjects {
    emit_order: Vec<Oid>,
    locations: HashMap<Oid, PackLocation>,
    all_refs_public: bool,
}

#[derive(Default)]
struct FrontierBatch {
    commits: Vec<Oid>,
    tags: Vec<Oid>,
    trees: Vec<Oid>,
}

struct ReachabilityWalker {
    format: ObjectFormat,
    visited: HashSet<Oid>,
    expected_kinds: HashMap<Oid, ObjectKind>,
    locations: HashMap<Oid, PackLocation>,
    commit_cache: HashMap<Oid, CommitRow>,
    commits: Vec<Oid>,
    tags: Vec<Oid>,
    trees: Vec<Oid>,
    blobs: Vec<Oid>,
}

impl ReachabilityWalker {
    fn new(format: ObjectFormat) -> Self {
        Self {
            format,
            visited: HashSet::new(),
            expected_kinds: HashMap::new(),
            locations: HashMap::new(),
            commit_cache: HashMap::new(),
            commits: Vec::new(),
            tags: Vec::new(),
            trees: Vec::new(),
            blobs: Vec::new(),
        }
    }

    async fn walk(
        mut self,
        reader: &PackObjectReader,
        extra_roots: &[Oid],
    ) -> Result<ReachableObjects, GitError> {
        let (mut frontier, all_refs_public) =
            self.collect_initial_frontier(reader, extra_roots).await?;

        // Iterative BFS reachability walk (no recursion, safe on WASM stacks).
        while !frontier.is_empty() {
            let batch = self.classify_frontier(reader, &frontier).await?;
            let mut next_frontier = Vec::new();

            self.expand_commits(reader, batch.commits, &mut next_frontier)
                .await?;
            self.expand_tags(reader, batch.tags, &mut next_frontier)
                .await?;
            self.expand_trees(reader, batch.trees, &mut next_frontier)
                .await?;

            frontier = next_frontier;
        }

        // Group emitted objects by kind (commits -> tags -> trees -> blobs) to
        // maximize coalesced range-read locality on subsequent reads and
        // clones.
        let total = self.commits.len() + self.tags.len() + self.trees.len() + self.blobs.len();
        let mut emit_order = Vec::with_capacity(total);
        emit_order.extend(self.commits);
        emit_order.extend(self.tags);
        emit_order.extend(self.trees);
        emit_order.extend(self.blobs);

        Ok(ReachableObjects {
            emit_order,
            locations: self.locations,
            all_refs_public,
        })
    }

    async fn collect_initial_frontier(
        &mut self,
        reader: &PackObjectReader,
        extra_roots: &[Oid],
    ) -> Result<(Vec<Oid>, bool), GitError> {
        // Collect EVERY ref in the repository — intentionally NOT filtering out
        // reserved namespaces so `refs/tngl/keep/*` and internal refs always
        // pin their reachable subgraphs against GC.
        let ref_snapshot = reader.meta().list_refs(reader.repo()).await?;
        let all_refs_public = !ref_snapshot.refs.is_empty()
            && extra_roots.is_empty()
            && ref_snapshot.refs.keys().all(|r| r.is_head() || r.is_tag());
        let mut frontier = Vec::new();

        for &oid in ref_snapshot.refs.values().chain(extra_roots.iter()) {
            if oid.is_null() {
                continue;
            }
            if oid.format() != self.format {
                return Err(GitError::UnsupportedObjectFormat {
                    expected: self.format,
                    actual: oid.format(),
                });
            }
            if self.visited.insert(oid) {
                frontier.push(oid);
            }
        }

        Ok((frontier, all_refs_public))
    }

    async fn classify_frontier(
        &mut self,
        reader: &PackObjectReader,
        frontier: &[Oid],
    ) -> Result<FrontierBatch, GitError> {
        let mut batch = FrontierBatch::default();

        for chunk in frontier.chunks(LOOKUP_BATCH_SIZE) {
            let found = reader.lookup_locations(chunk).await?;
            for (&oid, maybe_loc) in chunk.iter().zip(found) {
                let Some(loc) = maybe_loc else {
                    return Err(GitError::MissingObject(oid));
                };
                if let Some(&expected) = self.expected_kinds.get(&oid)
                    && loc.kind != expected
                {
                    return Err(GitError::ObjectTypeMismatch {
                        oid,
                        expected,
                        actual: loc.kind,
                    });
                }

                match loc.kind {
                    ObjectKind::Commit => {
                        self.commits.push(oid);
                        batch.commits.push(oid);
                    }
                    ObjectKind::Tag => {
                        self.tags.push(oid);
                        batch.tags.push(oid);
                    }
                    ObjectKind::Tree => {
                        self.trees.push(oid);
                        batch.trees.push(oid);
                    }
                    ObjectKind::Blob => {
                        self.blobs.push(oid);
                    }
                }
                self.locations.insert(oid, loc);
            }
        }

        Ok(batch)
    }

    /// Expands commits via batched commit-graph prefetch first (zero
    /// ObjectStore reads), falling back to pack reads only for unindexed
    /// commits.
    async fn expand_commits(
        &mut self,
        reader: &PackObjectReader,
        commits: Vec<Oid>,
        next_frontier: &mut Vec<Oid>,
    ) -> Result<(), GitError> {
        if commits.is_empty() {
            return Ok(());
        }

        let uncached: Vec<Oid> = commits
            .iter()
            .copied()
            .filter(|oid| !self.commit_cache.contains_key(oid))
            .collect();
        if !uncached.is_empty() {
            let limit = COMMIT_PREFETCH_LIMIT.max(uncached.len());
            let rows = reader
                .meta()
                .prefetch_commit_graph(reader.repo(), &uncached, &[], limit)
                .await?;
            for row in rows {
                self.commit_cache.entry(row.oid).or_insert(row);
            }
        }

        let mut unindexed_commits = Vec::new();
        for commit_oid in commits {
            if let Some(row) = self.commit_cache.get(&commit_oid).cloned() {
                self.enqueue_commit_children(&row, next_frontier)?;
            } else {
                unindexed_commits.push(commit_oid);
            }
        }

        if unindexed_commits.is_empty() {
            return Ok(());
        }

        let fetched = reader.read_batch(&unindexed_commits).await?;
        for commit_oid in unindexed_commits {
            let Some((kind, bytes)) = fetched.get(&commit_oid) else {
                return Err(GitError::MissingObject(commit_oid));
            };
            if *kind != ObjectKind::Commit {
                return Err(GitError::ObjectTypeMismatch {
                    oid: commit_oid,
                    expected: ObjectKind::Commit,
                    actual: *kind,
                });
            }
            let row = extract_commit_row(commit_oid, bytes, self.format)?;
            self.enqueue_commit_children(&row, next_frontier)?;
            self.commit_cache.insert(commit_oid, row);
        }

        Ok(())
    }

    /// Expands annotated tags (including chained tags).
    async fn expand_tags(
        &mut self,
        reader: &PackObjectReader,
        tags: Vec<Oid>,
        next_frontier: &mut Vec<Oid>,
    ) -> Result<(), GitError> {
        if tags.is_empty() {
            return Ok(());
        }

        let fetched = reader.read_batch(&tags).await?;
        for tag_oid in tags {
            let Some((kind, bytes)) = fetched.get(&tag_oid) else {
                return Err(GitError::MissingObject(tag_oid));
            };
            if *kind != ObjectKind::Tag {
                return Err(GitError::ObjectTypeMismatch {
                    oid: tag_oid,
                    expected: ObjectKind::Tag,
                    actual: *kind,
                });
            }
            let tag = gix_object::TagRef::from_bytes(bytes, self.format.kind()).map_err(|e| {
                GitError::CorruptObject {
                    oid: Some(tag_oid),
                    message: format!("invalid tag object: {e}"),
                }
            })?;
            let target = Oid::from(tag.target());
            let target_kind = kind_from_gix(tag.target_kind);
            self.enqueue_child(target, target_kind, next_frontier)?;
        }

        Ok(())
    }

    /// Expands trees into subtrees and blobs, skipping submodule gitlinks
    /// (160000).
    async fn expand_trees(
        &mut self,
        reader: &PackObjectReader,
        trees: Vec<Oid>,
        next_frontier: &mut Vec<Oid>,
    ) -> Result<(), GitError> {
        if trees.is_empty() {
            return Ok(());
        }

        let fetched = reader.read_batch(&trees).await?;
        for tree_oid in trees {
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
            for entry in gix_object::TreeRefIter::from_bytes(bytes, self.format.kind()) {
                let entry = entry.map_err(|e| GitError::CorruptObject {
                    oid: Some(tree_oid),
                    message: format!("invalid tree entry: {e}"),
                })?;
                let child_kind = match entry.mode.kind() {
                    EntryKind::Commit => continue, // Submodule gitlink (160000)
                    EntryKind::Tree => ObjectKind::Tree,
                    EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                        ObjectKind::Blob
                    }
                };
                let child_oid = Oid::from(entry.oid.to_owned());
                self.enqueue_child(child_oid, child_kind, next_frontier)?;
            }
        }

        Ok(())
    }

    fn enqueue_commit_children(
        &mut self,
        row: &CommitRow,
        next_frontier: &mut Vec<Oid>,
    ) -> Result<(), GitError> {
        self.enqueue_child(row.tree_oid, ObjectKind::Tree, next_frontier)?;
        for &parent in &row.parents {
            self.enqueue_child(parent, ObjectKind::Commit, next_frontier)?;
        }

        Ok(())
    }

    fn enqueue_child(
        &mut self,
        oid: Oid,
        expected: ObjectKind,
        next_frontier: &mut Vec<Oid>,
    ) -> Result<(), GitError> {
        if oid.format() != self.format {
            return Err(GitError::UnsupportedObjectFormat {
                expected: self.format,
                actual: oid.format(),
            });
        }
        if let Some(loc) = self.locations.get(&oid) {
            if loc.kind != expected {
                return Err(GitError::ObjectTypeMismatch {
                    oid,
                    expected,
                    actual: loc.kind,
                });
            }

            return Ok(());
        }
        if let Some(&prev_expected) = self.expected_kinds.get(&oid)
            && prev_expected != expected
        {
            return Err(GitError::ObjectTypeMismatch {
                oid,
                expected,
                actual: prev_expected,
            });
        }
        self.expected_kinds.insert(oid, expected);
        if self.visited.insert(oid) {
            next_frontier.push(oid);
        }

        Ok(())
    }
}
