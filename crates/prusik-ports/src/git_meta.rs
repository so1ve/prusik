use std::collections::BTreeMap;
use std::sync::Arc;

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

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>>;

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>>;

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>>;

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>>;
}

impl<T: GitMetaReader + ?Sized> GitMetaReader for Arc<T> {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        (**self).list_refs(repo)
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        (**self).lookup_objects(repo, oids)
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        (**self).list_packs(repo)
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        (**self).get_commit(repo, oid)
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        (**self).query_commits(repo, query)
    }
}

/// Async read-only Git object store abstraction implemented by packfile/storage
/// readers (such as `prusik_git::PackObjectReader`) and consumed by
/// `prusik-reads`.
pub trait GitObjectReader: MaybeSend + 'static {
    /// Returns the object kind and uncompressed byte size for `oid`, or `None`
    /// if absent.
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>>;

    /// Reads the object kind and uncompressed bytes for `oid`, enforcing
    /// `max_bytes`.
    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>>;
}

impl<T: GitObjectReader + ?Sized> GitObjectReader for Arc<T> {
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
        (**self).header(oid)
    }

    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
        (**self).read(oid, max_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubGitMeta;

    impl GitMetaReader for StubGitMeta {
        fn list_refs<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
            Box::pin(async {
                Ok(RefSnapshot {
                    default_branch: BranchName::new("main").unwrap(),
                    refs: BTreeMap::new(),
                })
            })
        }

        fn lookup_objects<'a>(
            &'a self,
            _repo: &'a RepoDid,
            oids: &'a [Oid],
        ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
            let len = oids.len();
            Box::pin(async move { Ok(vec![None; len]) })
        }

        fn list_packs<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn get_commit<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _oid: Oid,
        ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
            Box::pin(async { Ok(None) })
        }

        fn query_commits<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _query: CommitGraphQuery,
        ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
            Box::pin(async { Ok(CommitGraphPage::default()) })
        }
    }

    struct StubObjectReader;

    impl GitObjectReader for StubObjectReader {
        fn header<'a>(
            &'a self,
            _oid: &'a Oid,
        ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
            Box::pin(async { Ok(Some((ObjectKind::Blob, 5))) })
        }

        fn read<'a>(
            &'a self,
            _oid: &'a Oid,
            _max_bytes: u64,
        ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
            Box::pin(async { Ok(Some((ObjectKind::Blob, Bytes::from_static(b"hello")))) })
        }
    }

    #[test]
    fn arc_forwards_git_meta_and_object_readers() {
        let repo = RepoDid::new("did:plc:squid").unwrap();
        let oid = Oid::null_sha1();

        let meta = Arc::new(StubGitMeta);
        let dyn_meta: Arc<dyn GitMetaReader> = meta;
        assert_eq!(
            futures::executor::block_on(dyn_meta.list_refs(&repo))
                .unwrap()
                .default_branch
                .as_str(),
            "main"
        );
        assert_eq!(
            futures::executor::block_on(dyn_meta.lookup_objects(&repo, &[oid])).unwrap(),
            vec![None]
        );
        assert!(
            futures::executor::block_on(dyn_meta.list_packs(&repo))
                .unwrap()
                .is_empty()
        );
        assert!(
            futures::executor::block_on(dyn_meta.get_commit(&repo, oid))
                .unwrap()
                .is_none()
        );
        assert!(
            futures::executor::block_on(dyn_meta.query_commits(&repo, CommitGraphQuery::default()))
                .unwrap()
                .commits
                .is_empty()
        );

        let reader: Arc<dyn GitObjectReader> = Arc::new(StubObjectReader);
        assert_eq!(
            futures::executor::block_on(reader.header(&oid)).unwrap(),
            Some((ObjectKind::Blob, 5))
        );
        assert_eq!(
            futures::executor::block_on(reader.read(&oid, 16)).unwrap(),
            Some((ObjectKind::Blob, Bytes::from_static(b"hello")))
        );
    }
}
