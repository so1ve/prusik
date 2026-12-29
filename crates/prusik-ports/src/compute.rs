use std::collections::BTreeMap;
use std::fmt;

use bytes::Bytes;
use prusik_types::{BranchName, ObjectFormat, Oid, PackLimits, RefName, RepoDid, RepoPath};
use serde::{Deserialize, Serialize};

use crate::{
    BoxFuture, ByteStream, CommitRow, CompactionSwapTx, MaybeSend, PackLocation, PackMeta,
    PortError, RefUpdate,
};

/// Point-in-time read-only snapshot of a repository's Git metadata and
/// pack/object/commit-graph index, enabling stateless remote compute workers
/// (Cloudflare Containers, Cloud Run, AWS Lambda) to unpack thin packs,
/// compact packs, and serve heavy reads directly against shared object storage
/// without local SQLite state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoGitSnapshot {
    pub object_format: ObjectFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<BranchName>,
    pub refs: BTreeMap<RefName, Oid>,
    pub packs: Vec<PackMeta>,
    pub objects: Vec<PackLocation>,
    pub commits: Vec<CommitRow>,
}

/// Offloaded heavy packfile ingestion request (e.g., packs exceeding Worker
/// isolate memory), executable by Cloudflare Containers or external HTTP
/// compute workers (Cloud Run / AWS Lambda).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeavyIngestRequest {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    /// Optional object-store staging key containing the raw incoming packfile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_key: Option<String>,
    /// Optional raw incoming Git PACK bytes (standard padded Base64 in JSON).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_helpers::opt_base64_bytes"
    )]
    pub pack_bytes: Option<Bytes>,
    /// Ref compare-and-swap commands accompanying this push.
    #[serde(default)]
    pub ref_commands: Vec<RefUpdate>,
    /// Resource limits enforced while unpacking and verifying the packfile.
    #[serde(default)]
    pub limits: PackLimits,
    /// Optional inline Git metadata snapshot enabling stateless thin-pack
    /// delta resolution and commit connectivity checks without local SQLite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_snapshot: Option<RepoGitSnapshot>,
    /// Optional object-store key containing a JSON-encoded
    /// [`RepoGitSnapshot`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_key: Option<String>,
}

/// Summary returned after an offloaded pack ingest writes a self-contained
/// packfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedPackSummary {
    pub pack_id: String,
    pub byte_size: u64,
    pub object_count: u64,
    /// Object-store key where the self-contained packfile was persisted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_key: Option<String>,
    /// Indexed object locations inside the persisted packfile.
    #[serde(default)]
    pub objects: Vec<PackLocation>,
    /// Indexed commit-graph rows parsed from commits in the packfile.
    #[serde(default)]
    pub commits: Vec<CommitRow>,
}

/// Negotiated capabilities parsed from a `git-receive-pack` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct ReceivePackCaps {
    pub report_status: bool,
    pub report_status_v2: bool,
    pub side_band: bool,
    pub side_band_64k: bool,
    pub quiet: bool,
    pub atomic: bool,
    pub push_options: bool,
    pub delete_refs: bool,
    pub ofs_delta: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_format: Option<ObjectFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

impl ReceivePackCaps {
    pub const fn uses_sideband(&self) -> bool {
        self.side_band_64k || self.side_band
    }

    pub const fn wants_report(&self) -> bool {
        self.report_status || self.report_status_v2
    }
}

/// A ref command from a `git-receive-pack` request rejected during ref-name or
/// reserved-namespace validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedRefCommand {
    pub raw_ref: String,
    pub reason: String,
}

/// Result returned by `POST /_internal/compute/receive-pack` after parsing
/// the streaming `git-receive-pack` body, unpacking/verifying any trailing
/// packfile against a [`RepoGitSnapshot`], and persisting the self-contained
/// packfile to shared object storage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OffloadedReceivePackResult {
    pub ref_updates: Vec<RefUpdate>,
    pub rejected_commands: Vec<RejectedRefCommand>,
    pub caps: ReceivePackCaps,
    pub push_options: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack: Option<PreparedPackSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unpack_error: Option<String>,
}

/// Request dispatched to a compute worker/container for LSM packfile
/// compaction and reachability GC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionRequest {
    pub repo_did: RepoDid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_format: Option<ObjectFormat>,
    #[serde(default)]
    pub extra_roots: Vec<Oid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_threshold_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_grace_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_snapshot: Option<RepoGitSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_key: Option<String>,
}

/// Summary returned after LSM packfile compaction and reachability GC.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSummary {
    /// Identifier of the newly consolidated L1 packfile (`None` when compaction
    /// was skipped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_pack_id: Option<String>,
    pub packs_merged: usize,
    pub packs_retired: usize,
    pub objects_kept: u64,
    #[serde(default)]
    pub objects_pruned: u64,
    pub bytes_written: u64,
    /// Estimated bytes reclaimed once retired packs expire past their grace
    /// window.
    #[serde(default)]
    pub bytes_reclaimed: u64,
    /// Atomic compaction swap returned when compaction ran statelessly against
    /// a supplied [`RepoGitSnapshot`], allowing the authoritative metadata
    /// store (`RepoDO` / primary knot) to commit the swap transactionally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_tx: Option<CompactionSwapTx>,
}

/// Heavy read operation eligible for compute offload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HeavyReadKind {
    Archive {
        commit: Oid,
        format: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    Blame {
        commit: Oid,
        path: RepoPath,
    },
    Diff {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<Oid>,
        head: Oid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<RepoPath>,
    },
    UploadPack {
        wants: Vec<Oid>,
        #[serde(default)]
        haves: Vec<Oid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deepen: Option<u32>,
    },
}

/// Request dispatched to an external compute worker/container for heavy read
/// streaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeavyReadRequest {
    pub repo_did: RepoDid,
    #[serde(default)]
    pub object_format: ObjectFormat,
    pub kind: HeavyReadKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<u64>,
    /// Optional inline Git metadata snapshot enabling stateless heavy reads
    /// without local SQLite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_snapshot: Option<RepoGitSnapshot>,
    /// Optional object-store key containing a JSON-encoded
    /// [`RepoGitSnapshot`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_key: Option<String>,
}

/// Whether a remote repository sync represents a fork or an external import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteSyncKind {
    Fork,
    #[default]
    Import,
}

/// Optional HTTP authentication credentials for a remote Git fetch during fork
/// or import.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scheme", rename_all = "snake_case")]
pub enum RemoteSyncAuth {
    #[default]
    None,
    Bearer {
        token: String,
    },
    Basic {
        username: String,
        password: String,
    },
}

impl fmt::Debug for RemoteSyncAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("RemoteSyncAuth::None"),
            Self::Bearer { .. } => f.write_str("RemoteSyncAuth::Bearer { token: \"<redacted>\" }"),
            Self::Basic { username, .. } => f
                .debug_struct("RemoteSyncAuth::Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

/// Offloaded remote Git fetch and pack indexing request for asynchronous fork
/// or import jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSyncRequest {
    pub repo_did: RepoDid,
    pub source_url: String,
    pub kind: RemoteSyncKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_format: Option<ObjectFormat>,
    #[serde(default)]
    pub auth: RemoteSyncAuth,
    #[serde(default)]
    pub ref_prefixes: Vec<String>,
    #[serde(default)]
    pub limits: PackLimits,
}

/// Result returned after fetching and indexing a remote repository for a fork
/// or import operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSyncSummary {
    pub object_format: ObjectFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<BranchName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PreparedPackSummary>,
    #[serde(default)]
    pub refs: BTreeMap<RefName, Oid>,
}

/// Optional escape-hatch port for offloading memory- or CPU-intensive Git
/// workloads (Cloudflare Containers, Cloud Run, AWS Lambda, or local native
/// execution).
pub trait ComputeOffload: MaybeSend + 'static {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>>;

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>>;

    fn run_heavy_read<'a>(
        &'a self,
        req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>>;

    /// Offloads a remote Git smart-HTTP fetch and pack indexing job for fork or
    /// import workflows.
    fn run_remote_sync<'a>(
        &'a self,
        _req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "remote sync compute offload not supported".into(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_sync_auth_debug_redacts_secrets() {
        let basic = RemoteSyncAuth::Basic {
            username: "git".into(),
            password: "super-secret-password".into(),
        };
        let basic_dbg = format!("{basic:?}");
        assert!(basic_dbg.contains("git"));
        assert!(!basic_dbg.contains("super-secret-password"));

        let bearer = RemoteSyncAuth::Bearer {
            token: "secret-jwt-token".into(),
        };
        let bearer_dbg = format!("{bearer:?}");
        assert!(!bearer_dbg.contains("secret-jwt-token"));
        assert!(bearer_dbg.contains("<redacted>"));
    }
}
