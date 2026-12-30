use std::collections::{BTreeMap, HashMap};

use bytes::Bytes;
pub use prusik_types::RefTransition;
use prusik_types::{BranchName, ObjectKind, Oid, RecordCid, RefName, RepoDid, Tid, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::{BoxFuture, MaybeSend, PortError};

/// Lifecycle state of a stored packfile for tombstone grace-period cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackState {
    Active,
    Retiring { retiring_at_secs: i64 },
}

/// Metadata for a Git packfile tracked in the repository's SQLite index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMeta {
    pub pack_id: String,
    pub level: u8,
    pub byte_size: u64,
    pub object_count: u64,
    /// Optional raw bytes for small inline hot packs (<64 KiB).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_helpers::opt_base64_bytes"
    )]
    pub inline_bytes: Option<Bytes>,
    pub state: PackState,
    pub created_at_secs: i64,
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

/// Atomic LSM packfile compaction swap: installs a consolidated L1 pack,
/// re-indexes surviving object locations, and marks superseded L0 packs as
/// [`PackState::Retiring`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSwapTx {
    pub new_pack: PackMeta,
    pub new_objects: Vec<PackLocation>,
    pub retire_pack_ids: Vec<String>,
    pub retiring_at: UnixSeconds,
}

/// Read-only Git metadata index port consumed by pack readers, read engines,
/// and stateless compute workers.
pub trait GitMetaReader: MaybeSend + 'static {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>>;

    /// Resolves `oids` and (when `max_delta_depth > 0`) their transitive
    /// `delta_base` chains up to `max_delta_depth` hops in a single round trip,
    /// returning every found [`PackLocation`] deduplicated by OID.
    ///
    /// - `max_delta_depth == 0`: fetches direct locations for `oids` only.
    /// - `max_delta_depth > 0`: follows transitive `delta_base` chains up to
    ///   `max_delta_depth` delta hops.
    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
        max_delta_depth: usize,
    ) -> BoxFuture<'a, Result<Vec<PackLocation>, PortError>>;

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>>;

    /// Lists packfile metadata headers for `repo` without loading
    /// `inline_bytes`.
    ///
    /// Storage backends should override this with a metadata-only projection
    /// omitting `inline_bytes` to avoid reading inline pack payloads on
    /// compaction/cleanup checks.
    fn list_pack_headers<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        Box::pin(async move {
            let mut packs = self.list_packs(repo).await?;
            for pack in &mut packs {
                pack.inline_bytes = None;
            }
            Ok(packs)
        })
    }

    /// Walks the commit graph inside the metadata store starting at `starts`,
    /// stopping parent expansion at any commit in `stop_at` (still returning
    /// `stop_at` commits themselves when present) and capping the returned set
    /// at `limit` rows.
    fn prefetch_commit_graph<'a>(
        &'a self,
        repo: &'a RepoDid,
        starts: &'a [Oid],
        stop_at: &'a [Oid],
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<CommitRow>, PortError>>;

    /// Convenience lookup for a single indexed commit row via
    /// [`Self::prefetch_commit_graph`].
    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        Box::pin(async move {
            let oids = [oid];
            Ok(self
                .prefetch_commit_graph(repo, &oids, &oids, 1)
                .await?
                .into_iter()
                .next())
        })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>>;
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
pub trait GitObjectReader: MaybeSend + 'static {
    /// Returns the object kind and uncompressed byte size for `oid`, or `None`
    /// if absent.
    fn header<'a>(&'a self, oid: &'a Oid)
    -> BoxFuture<'a, Result<Option<ObjectHeader>, PortError>>;

    /// Returns object headers (`(kind, uncompressed_size)`) for all present
    /// OIDs in `oids`. Missing OIDs are omitted from the returned map.
    fn headers<'a>(
        &'a self,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<HashMap<Oid, ObjectHeader>, PortError>> {
        Box::pin(async move {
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
        })
    }

    /// Reads the object kind and uncompressed bytes for `oid`, enforcing
    /// `max_bytes`.
    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<ObjectData>, PortError>>;

    /// Reads and reconstructs a batch of Git objects, enforcing `max_bytes`
    /// per object. Missing OIDs are omitted from the returned map.
    fn read_batch<'a>(
        &'a self,
        oids: &'a [Oid],
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<HashMap<Oid, ObjectData>, PortError>> {
        Box::pin(async move {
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
        })
    }

    /// Hints that this reader will scan many objects across packs, allowing
    /// pack-backed readers to eagerly cache small remote packfiles.
    fn prefer_whole_pack_cache(&self) {}
}
