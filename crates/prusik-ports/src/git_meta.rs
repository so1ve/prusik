use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};

use bytes::Bytes;
use prusik_types::{
    BranchName, ObjectKind, Oid, RecordCid, RefName, RefTransition, RepoDid, Tid, UnixSeconds,
};
use serde::{Deserialize, Serialize};
use serde_with::base64::Base64;
use serde_with::serde_as;
use sha2::{Digest, Sha256};

use crate::{MaybeSend, PortError, portable_async_trait};

/// Lifecycle state of a stored packfile for tombstone grace-period cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackState {
    Active,
    Retiring { retiring_at_secs: UnixSeconds },
}

/// Metadata for a Git packfile tracked in the repository's SQLite index.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMeta {
    pub pack_id: String,
    pub level: u8,
    pub byte_size: u64,
    pub object_count: u64,
    /// Optional raw bytes for small inline hot packs (<64 KiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<Base64>")]
    pub inline_bytes: Option<Bytes>,
    pub state: PackState,
    pub created_at_secs: UnixSeconds,
    /// Whether this packfile is a single self-contained, non-inline pack whose
    /// objects are exclusively reachable from public `refs/heads/*` and
    /// `refs/tags/*` refs.
    #[serde(default)]
    pub clean: bool,
}

/// Byte location of a single Git object within a stored packfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackLocation {
    pub oid: Oid,
    pub kind: ObjectKind,
    pub pack_id: String,
    pub pack_offset: u64,
    pub compressed_len: u64,
    pub uncompressed_len: u64,
    pub delta_base: Option<Oid>,
}

/// Indexed commit-graph metadata row enabling zero-object-store log/ancestry
/// queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRow {
    pub oid: Oid,
    pub tree_oid: Oid,
    pub parents: Vec<Oid>,
    pub author_time: i64,
    pub committer_time: i64,
    pub author_line: String,
    pub summary: String,
}

/// Query parameters for paginated commit-graph traversal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitGraphQuery {
    #[serde(default)]
    pub tip: Option<Oid>,
    #[serde(default)]
    pub cursor: Option<Oid>,
    pub limit: u32,
}

/// Paginated commit-graph query result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitGraphPage {
    pub commits: Vec<CommitRow>,
    #[serde(default)]
    pub next_cursor: Option<Oid>,
}

impl CommitGraphPage {
    /// Builds a paginated commit page from an over-fetched (`limit + 1`) list
    /// of commits, truncating to `limit` and setting `next_cursor` when more
    /// commits remain.
    pub fn from_overfetched(mut commits: Vec<CommitRow>, limit: usize) -> Self {
        let has_more = commits.len() > limit;
        if has_more {
            commits.truncate(limit);
        }
        let next_cursor = if has_more {
            commits.last().map(|c| c.oid)
        } else {
            None
        };

        Self {
            commits,
            next_cursor,
        }
    }
}

/// Consistent point-in-time snapshot of all Git refs and the default branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefSnapshot {
    pub default_branch: BranchName,
    pub refs: BTreeMap<RefName, Oid>,
}

/// A single ref compare-and-swap command inside a push transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefUpdate {
    pub name: RefName,
    pub transition: RefTransition,
}

/// Summary pointer to the repository's latest signed ATProto commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitHead {
    pub cid: RecordCid,
    pub rev: Tid,
    pub data_cid: RecordCid,
}

/// Pack object and commit index carried either inline or spilled out-of-band
/// to shared object storage as NDJSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackIndex {
    Inline {
        #[serde(default)]
        objects: Vec<PackLocation>,
        #[serde(default)]
        commits: Vec<CommitRow>,
    },
    Staged {
        index_key: String,
    },
}

/// Self-contained packfile metadata and object/commit index committed as part
/// of a Git push transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushPack {
    pub meta: PackMeta,
    pub index: PackIndex,
}

/// Compacted pack object index carried either inline or spilled out-of-band to
/// shared object storage as NDJSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompactionIndex {
    Inline {
        #[serde(default)]
        objects: Vec<PackLocation>,
    },
    Staged {
        index_key: String,
    },
}

/// Stateless LSM packfile compaction plan produced before the authoritative
/// metadata store assigns a retirement deadline and commits the swap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionPlan {
    pub new_pack: PackMeta,
    pub objects: CompactionIndex,
    pub retire_pack_ids: Vec<String>,
}

impl CompactionPlan {
    pub fn into_swap_tx(self, retiring_at: UnixSeconds) -> CompactionSwapTx {
        CompactionSwapTx {
            new_pack: self.new_pack,
            objects: self.objects,
            retire_pack_ids: self.retire_pack_ids,
            retiring_at,
            expected_refs_digest: None,
        }
    }
}

/// Computes a deterministic lowercase SHA-256 hex digest over a repository's
/// `(ref_name, oid)` entries so `apply_compaction` can detect concurrent ref
/// mutations since the compaction snapshot was taken.
pub fn refs_snapshot_digest<'a>(refs: impl IntoIterator<Item = (&'a str, &'a Oid)>) -> String {
    let mut sorted: Vec<(&'a str, &'a Oid)> = refs.into_iter().collect();
    sorted.sort_unstable_by(|(a_name, a_oid), (b_name, b_oid)| {
        a_name.cmp(b_name).then_with(|| a_oid.cmp(b_oid))
    });

    let mut hasher = Sha256::new();
    for (name, oid) in sorted {
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(oid.to_hex().as_bytes());
        hasher.update(b"\n");
    }
    let digest: [u8; 32] = hasher.finalize().into();
    prusik_types::lowercase_hex(&digest)
}

/// Atomic LSM packfile compaction swap: installs a consolidated L1 pack,
/// re-indexes surviving object locations, and marks superseded L0 packs as
/// [`PackState::Retiring`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSwapTx {
    pub new_pack: PackMeta,
    pub objects: CompactionIndex,
    pub retire_pack_ids: Vec<String>,
    pub retiring_at: UnixSeconds,
    /// Optional SHA-256 digest of the repository's `git_refs` snapshot from
    /// [`refs_snapshot_digest`]; when present and mismatched against live
    /// `git_refs` during `apply_compaction`, `clean` is forced to `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_refs_digest: Option<String>,
}

/// Read-only Git metadata index port consumed by pack readers, read engines,
/// and stateless compute workers.
#[portable_async_trait]
pub trait GitMetaReader: MaybeSend + 'static {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError>;

    /// Resolves `oids` and (when `max_delta_depth > 0`) their transitive
    /// `delta_base` chains up to `max_delta_depth` hops in a single round trip,
    /// returning every found [`PackLocation`] deduplicated by OID.
    ///
    /// - `max_delta_depth == 0`: fetches direct locations for `oids` only.
    /// - `max_delta_depth > 0`: follows transitive `delta_base` chains up to
    ///   `max_delta_depth` delta hops.
    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError>;

    async fn list_packs(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError>;

    /// Lists packfile metadata headers for `repo` without loading
    /// `inline_bytes`.
    ///
    /// Storage backends should override this with a metadata-only projection
    /// omitting `inline_bytes` to avoid reading inline pack payloads on
    /// compaction/cleanup checks.
    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        let mut packs = self.list_packs(repo).await?;
        for pack in &mut packs {
            pack.inline_bytes = None;
        }
        Ok(packs)
    }

    /// Walks the commit graph inside the metadata store starting at `starts`,
    /// stopping parent expansion at any commit in `stop_at` (still returning
    /// `stop_at` commits themselves when present) and capping the returned set
    /// at `limit` rows.
    async fn prefetch_commit_graph(
        &self,
        repo: &RepoDid,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<Vec<CommitRow>, PortError>;

    /// Convenience lookup for a single indexed commit row via
    /// [`Self::prefetch_commit_graph`].
    async fn get_commit(&self, repo: &RepoDid, oid: Oid) -> Result<Option<CommitRow>, PortError> {
        let oids = [oid];
        Ok(self
            .prefetch_commit_graph(repo, &oids, &oids, 1)
            .await?
            .into_iter()
            .next())
    }

    async fn query_commits(
        &self,
        repo: &RepoDid,
        query: CommitGraphQuery,
    ) -> Result<CommitGraphPage, PortError>;

    /// Counts distinct commits reachable from `tip` (inclusive) in the
    /// commit-graph index without transferring full commit metadata across RPC
    /// boundaries. Returns `0` when `tip` is not present.
    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError>;
}

/// Object kind and uncompressed byte size returned by
/// [`GitObjectReader::header`] and [`GitObjectReader::headers`].
pub type ObjectHeader = (ObjectKind, u64);

/// Object kind and uncompressed payload bytes returned by
/// [`GitObjectReader::read`] and [`GitObjectReader::read_batch`].
pub type ObjectData = (ObjectKind, Bytes);

/// Async read-only Git object store abstraction implemented by packfile/storage
/// readers (such as `prusik_git::PackObjectReader`) and consumed by
/// `prusik-reads`.
#[portable_async_trait]
pub trait GitObjectReader: MaybeSend + 'static {
    /// Returns the object kind and uncompressed byte size for `oid`, or `None`
    /// if absent.
    async fn header(&self, oid: &Oid) -> Result<Option<ObjectHeader>, PortError>;

    /// Returns object headers (`(kind, uncompressed_size)`) for all present
    /// OIDs in `oids`. Missing OIDs are omitted from the returned map.
    async fn headers(&self, oids: &[Oid]) -> Result<HashMap<Oid, ObjectHeader>, PortError> {
        let mut out = HashMap::with_capacity(oids.len());
        for oid in oids {
            if out.contains_key(oid) {
                continue;
            }
            if let Some(hdr) = self.header(oid).await? {
                out.insert(*oid, hdr);
            }
        }
        Ok(out)
    }

    /// Reads the object kind and uncompressed bytes for `oid`, enforcing
    /// `max_bytes`.
    async fn read(&self, oid: &Oid, max_bytes: u64) -> Result<Option<ObjectData>, PortError>;

    /// Reads and reconstructs a batch of Git objects, enforcing `max_bytes`
    /// per object. Missing OIDs are omitted from the returned map.
    async fn read_batch(
        &self,
        oids: &[Oid],
        max_bytes: u64,
    ) -> Result<HashMap<Oid, ObjectData>, PortError> {
        let mut out = HashMap::with_capacity(oids.len());
        for oid in oids {
            if out.contains_key(oid) {
                continue;
            }
            if let Some(obj) = self.read(oid, max_bytes).await? {
                out.insert(*oid, obj);
            }
        }
        Ok(out)
    }

    /// Hints that this reader will scan many objects across packs, allowing
    /// pack-backed readers to eagerly cache small remote packfiles.
    fn prefer_whole_pack_cache(&self) {}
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

/// Walks the commit graph backwards from `tip` in reverse committer-time order
/// (`committer_time DESC, arrival ASC`), returning a single cursor-paginated
/// [`CommitGraphPage`].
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

    Ok(CommitGraphPage::from_overfetched(collected, limit))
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

    Ok(CommitGraphPage::from_overfetched(collected, limit))
}

#[cfg(test)]
mod tests {
    use prusik_types::ObjectFormat;

    use super::*;

    fn oid(ch: &str) -> Oid {
        Oid::from_hex(&ch.repeat(40)).unwrap()
    }

    fn commit(id: Oid, parents: Vec<Oid>, committer_time: i64) -> CommitRow {
        CommitRow {
            oid: id,
            tree_oid: ObjectFormat::Sha1.empty_tree(),
            parents,
            author_time: committer_time,
            committer_time,
            author_line: "alice <a@example.com>".into(),
            summary: "msg".into(),
        }
    }

    #[test]
    fn walk_commit_graph_orders_by_time_desc_then_arrival_asc_and_paginates() {
        let base = oid("1");
        let left = oid("2");
        let right = oid("3");
        let merge = oid("4");

        // `left` and `right` share committer_time=20; `merge` lists `[left,
        // right]` so `left` arrives first and must precede `right`.
        let rows: HashMap<Oid, CommitRow> = [
            (base, commit(base, vec![], 10)),
            (left, commit(left, vec![base], 20)),
            (right, commit(right, vec![base], 20)),
            (merge, commit(merge, vec![left, right], 30)),
        ]
        .into_iter()
        .collect();

        let page1 =
            walk_commit_graph_from_tip(merge, None, 2, |id| Ok(rows.get(&id).cloned())).unwrap();
        let oids1: Vec<Oid> = page1.commits.iter().map(|c| c.oid).collect();
        assert_eq!(oids1, vec![merge, left]);
        assert_eq!(page1.next_cursor, Some(left));

        let page2 = walk_commit_graph_from_tip(merge, page1.next_cursor, 2, |id| {
            Ok(rows.get(&id).cloned())
        })
        .unwrap();
        let oids2: Vec<Oid> = page2.commits.iter().map(|c| c.oid).collect();
        assert_eq!(oids2, vec![right, base]);
        assert_eq!(page2.next_cursor, None);

        // Missing tip returns empty page; limit=0 clamps to 1.
        let empty = walk_commit_graph_from_tip(oid("f"), None, 5, |_| Ok(None)).unwrap();
        assert!(empty.commits.is_empty());
        assert_eq!(empty.next_cursor, None);

        let clamped =
            walk_commit_graph_from_tip(merge, None, 0, |id| Ok(rows.get(&id).cloned())).unwrap();
        assert_eq!(clamped.commits.len(), 1);
        assert_eq!(clamped.next_cursor, Some(merge));
    }

    #[test]
    fn paginate_commits_advances_cursor_and_propagates_errors() {
        let c1 = commit(oid("a"), vec![], 30);
        let c2 = commit(oid("b"), vec![], 20);
        let c3 = commit(oid("c"), vec![], 10);

        let p1 = paginate_commits(
            None,
            2,
            [Ok(c1.clone()), Ok(c2.clone()), Ok(c3.clone())],
            |r| r.oid,
            |r| r,
        )
        .unwrap();
        assert_eq!(p1.commits, vec![c1.clone(), c2.clone()]);
        assert_eq!(p1.next_cursor, Some(c2.oid));

        let p2 = paginate_commits(
            p1.next_cursor,
            2,
            [Ok(c1.clone()), Ok(c2), Ok(c3.clone())],
            |r| r.oid,
            |r| r,
        )
        .unwrap();
        assert_eq!(p2.commits, vec![c3]);
        assert_eq!(p2.next_cursor, None);

        let err = paginate_commits(
            None,
            2,
            [Ok(c1), Err(PortError::Unavailable("boom".into()))],
            |r| r.oid,
            |r| r,
        )
        .unwrap_err();
        assert!(matches!(err, PortError::Unavailable(_)));
    }

    #[test]
    fn refs_snapshot_digest_is_order_independent_and_sensitive_to_changes() {
        let a = oid("a");
        let b = oid("b");

        let d1 = refs_snapshot_digest([("refs/heads/main", &a), ("refs/tags/v1", &b)]);
        let d2 = refs_snapshot_digest([("refs/tags/v1", &b), ("refs/heads/main", &a)]);
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
        assert!(d1.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));

        let moved = refs_snapshot_digest([("refs/heads/main", &b), ("refs/tags/v1", &b)]);
        let deleted = refs_snapshot_digest([("refs/heads/main", &a)]);
        let renamed = refs_snapshot_digest([("refs/heads/trunk", &a), ("refs/tags/v1", &b)]);
        assert_ne!(d1, moved);
        assert_ne!(d1, deleted);
        assert_ne!(d1, renamed);
    }
}
