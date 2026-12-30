use std::collections::BTreeMap;
use std::fmt;

use prusik_types::{BranchName, ObjectFormat, Oid, RefName, RepoDid};
use serde::{Deserialize, Serialize};

use crate::{
    CommitRow, CompactionSwapTx, MaybeSend, PackLocation, PackMeta, PortError, RefUpdate,
    portable_async_trait,
};

/// Point-in-time read-only snapshot of a repository's Git metadata and
/// pack/object/commit-graph index, enabling stateless remote compute workers
/// (Cloudflare Containers, Cloud Run, AWS Lambda) to unpack thin packs and
/// compact packs directly against shared object storage without local SQLite
/// state.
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
    /// Ref compare-and-swap commands accompanying this push.
    #[serde(default)]
    pub ref_commands: Vec<RefUpdate>,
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

/// Negotiated `report-status` capability mode in `git-receive-pack`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatusMode {
    #[default]
    None,
    V1,
    V2,
}

/// Negotiated `side-band` framing mode in `git-receive-pack`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideBandMode {
    #[default]
    None,
    Standard,
    Large64k,
}

/// Negotiated capabilities parsed from a `git-receive-pack` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReceivePackCaps {
    pub report_status: ReportStatusMode,
    pub side_band: SideBandMode,
    pub quiet: bool,
    pub atomic: bool,
    pub push_options: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_format: Option<ObjectFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

impl ReceivePackCaps {
    pub const fn uses_sideband(&self) -> bool {
        !matches!(self.side_band, SideBandMode::None)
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_format: Option<ObjectFormat>,
    #[serde(default)]
    pub auth: RemoteSyncAuth,
    #[serde(default)]
    pub ref_prefixes: Vec<String>,
}

/// Offloaded local repository fork request: builds a self-contained packfile
/// for `dest_repo_did` from a staged [`RepoGitSnapshot`] of `source_repo_did`
/// without performing a remote HTTP fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalForkRequest {
    pub source_repo_did: RepoDid,
    pub dest_repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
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
#[portable_async_trait]
pub trait ComputeOffload: MaybeSend + 'static {
    async fn ingest_heavy_pack(
        &self,
        req: HeavyIngestRequest,
    ) -> Result<PreparedPackSummary, PortError>;

    async fn run_compaction(&self, req: CompactionRequest) -> Result<CompactionSummary, PortError>;

    /// Offloads a remote Git smart-HTTP fetch and pack indexing job for fork or
    /// import workflows.
    async fn run_remote_sync(&self, req: RemoteSyncRequest)
    -> Result<RemoteSyncSummary, PortError>;

    /// Offloads a local repository fork from a staged source snapshot.
    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError>;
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

    #[test]
    fn receive_pack_caps_modes_round_trip_and_report_sideband() {
        let default = ReceivePackCaps::default();
        assert_eq!(default.report_status, ReportStatusMode::None);
        assert_eq!(default.side_band, SideBandMode::None);
        assert!(!default.uses_sideband());

        let caps = ReceivePackCaps {
            report_status: ReportStatusMode::V2,
            side_band: SideBandMode::Large64k,
            quiet: false,
            atomic: true,
            push_options: true,
            object_format: Some(ObjectFormat::Sha256),
            agent: Some("git/2.47".into()),
        };
        assert!(caps.uses_sideband());

        let json = serde_json::to_value(&caps).unwrap();
        assert_eq!(json["report_status"], "v2");
        assert_eq!(json["side_band"], "large64k");
        assert_eq!(
            serde_json::from_value::<ReceivePackCaps>(json).unwrap(),
            caps
        );

        let standard = ReceivePackCaps {
            side_band: SideBandMode::Standard,
            ..ReceivePackCaps::default()
        };
        assert!(standard.uses_sideband());
    }

    #[test]
    fn local_fork_request_round_trips_json() {
        let req = LocalForkRequest {
            source_repo_did: RepoDid::new("did:plc:src111111111111111111111").unwrap(),
            dest_repo_did: RepoDid::new("did:plc:dst222222222222222222222").unwrap(),
            object_format: ObjectFormat::Sha256,
            snapshot_key: "snapshots/fork-1.json".into(),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(
            serde_json::from_value::<LocalForkRequest>(json).unwrap(),
            req
        );
    }
}
