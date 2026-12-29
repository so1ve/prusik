use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use prusik_types::{BranchName, ObjectFormat, Oid, PackLimits, RefName, RepoDid, RepoPath};
use serde::{Deserialize, Serialize};

use crate::{
    BoxFuture, ByteStream, CommitRow, CompactionSwapTx, MaybeSend, PackLocation, PackMeta,
    PortError, RefUpdate,
};

pub(crate) mod opt_base64_bytes {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Option<Bytes>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => {
                if serializer.is_human_readable() {
                    serializer.serialize_some(&STANDARD.encode(bytes))
                } else {
                    serializer.serialize_some(bytes)
                }
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Bytes>, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let encoded = Option::<String>::deserialize(deserializer)?;
            match encoded {
                Some(raw) => STANDARD
                    .decode(raw)
                    .map(|vec| Some(Bytes::from(vec)))
                    .map_err(serde::de::Error::custom),
                None => Ok(None),
            }
        } else {
            Option::<Bytes>::deserialize(deserializer)
        }
    }
}

/// Point-in-time read-only snapshot of a repository's Git metadata and
/// pack/object/commit-graph index, enabling stateless remote compute workers
/// (Cloudflare Containers, Cloud Run, AWS Lambda) to unpack thin packs,
/// compact packs, and serve heavy reads directly against shared object storage
/// without local SQLite state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoGitSnapshot {
    pub object_format: ObjectFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<BranchName>,
    #[serde(default)]
    pub refs: BTreeMap<RefName, Oid>,
    #[serde(default)]
    pub packs: Vec<PackMeta>,
    #[serde(default)]
    pub objects: Vec<PackLocation>,
    #[serde(default)]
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
        with = "opt_base64_bytes"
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
#[allow(clippy::struct_excessive_bools)]
pub struct ReceivePackCapsDto {
    #[serde(default)]
    pub report_status: bool,
    #[serde(default)]
    pub report_status_v2: bool,
    #[serde(default)]
    pub side_band: bool,
    #[serde(default)]
    pub side_band_64k: bool,
    #[serde(default)]
    pub quiet: bool,
    #[serde(default)]
    pub atomic: bool,
    #[serde(default)]
    pub push_options: bool,
    #[serde(default)]
    pub delete_refs: bool,
    #[serde(default)]
    pub ofs_delta: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_format: Option<ObjectFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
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
pub struct OffloadedReceivePackResult {
    #[serde(default)]
    pub ref_updates: Vec<RefUpdate>,
    #[serde(default)]
    pub rejected_commands: Vec<RejectedRefCommand>,
    #[serde(default)]
    pub caps: ReceivePackCapsDto,
    #[serde(default)]
    pub push_options: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PreparedPackSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpack_error: Option<String>,
}

/// Request dispatched to a compute worker/container for LSM packfile
/// compaction and reachability GC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionRequest {
    pub repo_did: RepoDid,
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

impl<T: ComputeOffload + ?Sized> ComputeOffload for Arc<T> {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        (**self).ingest_heavy_pack(req)
    }

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        (**self).run_compaction(req)
    }

    fn run_heavy_read<'a>(
        &'a self,
        req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        (**self).run_heavy_read(req)
    }

    fn run_remote_sync<'a>(
        &'a self,
        req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
        (**self).run_remote_sync(req)
    }
}

#[cfg(test)]
mod tests {
    use prusik_types::{ObjectKind, RefTransition, UnixSeconds};

    use super::*;
    use crate::PackState;

    struct TestCompute;

    impl ComputeOffload for TestCompute {
        fn ingest_heavy_pack<'a>(
            &'a self,
            _req: HeavyIngestRequest,
        ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
            Box::pin(async {
                Ok(PreparedPackSummary {
                    pack_id: "pack-1".into(),
                    byte_size: 128,
                    object_count: 1,
                    pack_key: Some("repos/did/packs/pack-1.pack".into()),
                    objects: Vec::new(),
                    commits: Vec::new(),
                })
            })
        }

        fn run_compaction<'a>(
            &'a self,
            _req: CompactionRequest,
        ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
            Box::pin(async { Ok(CompactionSummary::default()) })
        }

        fn run_heavy_read<'a>(
            &'a self,
            _req: HeavyReadRequest,
        ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
            Box::pin(async { Err(PortError::Unsupported("not tested".into())) })
        }

        fn run_remote_sync<'a>(
            &'a self,
            req: RemoteSyncRequest,
        ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
            Box::pin(async move {
                Ok(RemoteSyncSummary {
                    object_format: req.object_format.unwrap_or(ObjectFormat::Sha1),
                    default_branch: Some(BranchName::new("main").unwrap()),
                    pack: None,
                    refs: BTreeMap::new(),
                })
            })
        }
    }

    struct DefaultOnlyCompute;

    impl ComputeOffload for DefaultOnlyCompute {
        fn ingest_heavy_pack<'a>(
            &'a self,
            _req: HeavyIngestRequest,
        ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
            Box::pin(async { Err(PortError::Unsupported("stub".into())) })
        }

        fn run_compaction<'a>(
            &'a self,
            _req: CompactionRequest,
        ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
            Box::pin(async { Err(PortError::Unsupported("stub".into())) })
        }

        fn run_heavy_read<'a>(
            &'a self,
            _req: HeavyReadRequest,
        ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
            Box::pin(async { Err(PortError::Unsupported("stub".into())) })
        }
    }

    #[test]
    fn compute_dtos_serialize_cleanly_as_json() {
        let repo_did = RepoDid::new("did:plc:squid").unwrap();
        let oid = Oid::from_hex("0123456789abcdef0123456789abcdef01234567").unwrap();
        let ref_name = RefName::new("refs/heads/main").unwrap();

        let mut snap_refs = BTreeMap::new();
        snap_refs.insert(ref_name.clone(), oid);
        let snapshot = RepoGitSnapshot {
            object_format: ObjectFormat::Sha1,
            default_branch: Some(BranchName::new("main").unwrap()),
            refs: snap_refs,
            packs: vec![PackMeta {
                pack_id: "p0".into(),
                level: 0,
                byte_size: 8,
                object_count: 1,
                inline_bytes: Some(Bytes::from_static(b"PACK\x00\x00\x00\x02")),
                state: PackState::Active,
                created_at_secs: 1_700_000_000,
            }],
            objects: vec![PackLocation {
                oid,
                kind: ObjectKind::Commit,
                pack_id: "p0".into(),
                pack_offset: 12,
                compressed_len: 100,
                uncompressed_len: 180,
                delta_base: None,
            }],
            commits: Vec::new(),
        };
        let snap_json = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(snap_json["packs"][0]["inline_bytes"], "UEFDSwAAAAI=");
        assert_eq!(
            serde_json::from_value::<RepoGitSnapshot>(snap_json).unwrap(),
            snapshot
        );

        let ingest = HeavyIngestRequest {
            repo_did: repo_did.clone(),
            object_format: ObjectFormat::Sha1,
            staging_key: None,
            pack_bytes: Some(Bytes::from_static(b"PACK\x00\x00\x00\x02")),
            ref_commands: vec![RefUpdate {
                name: ref_name.clone(),
                transition: RefTransition::Create { new: oid },
            }],
            limits: PackLimits::wasm_fast_path(),
            git_snapshot: Some(snapshot.clone()),
            snapshot_key: None,
        };
        let ingest_json = serde_json::to_value(&ingest).unwrap();
        assert_eq!(ingest_json["pack_bytes"], "UEFDSwAAAAI=");
        assert!(ingest_json.get("staging_key").is_none());
        assert!(ingest_json.get("snapshot_key").is_none());
        let decoded: HeavyIngestRequest = serde_json::from_value(ingest_json).unwrap();
        assert_eq!(decoded, ingest);

        let prepared = PreparedPackSummary {
            pack_id: "p1".into(),
            byte_size: 4096,
            object_count: 12,
            pack_key: Some("repos/did:plc:squid/packs/p1.pack".into()),
            objects: vec![PackLocation {
                oid,
                kind: ObjectKind::Commit,
                pack_id: "p1".into(),
                pack_offset: 12,
                compressed_len: 100,
                uncompressed_len: 180,
                delta_base: None,
            }],
            commits: Vec::new(),
        };
        let prepared_json = serde_json::to_string(&prepared).unwrap();
        assert_eq!(
            serde_json::from_str::<PreparedPackSummary>(&prepared_json).unwrap(),
            prepared
        );

        let offloaded = OffloadedReceivePackResult {
            ref_updates: vec![RefUpdate {
                name: ref_name.clone(),
                transition: RefTransition::Create { new: oid },
            }],
            rejected_commands: vec![RejectedRefCommand {
                raw_ref: "refs/tngl/bad".into(),
                reason: "ref namespace is reserved by knot".into(),
            }],
            caps: ReceivePackCapsDto {
                report_status: true,
                side_band_64k: true,
                atomic: false,
                object_format: Some(ObjectFormat::Sha1),
                ..ReceivePackCapsDto::default()
            },
            push_options: vec!["ci.skip".into()],
            pack: Some(prepared.clone()),
            unpack_error: None,
        };
        let offloaded_json = serde_json::to_string(&offloaded).unwrap();
        assert_eq!(
            serde_json::from_str::<OffloadedReceivePackResult>(&offloaded_json).unwrap(),
            offloaded
        );

        let compact_req = CompactionRequest {
            repo_did: repo_did.clone(),
            extra_roots: vec![oid],
            inline_threshold_bytes: Some(65_536),
            retire_grace_secs: Some(900),
            git_snapshot: Some(snapshot.clone()),
            snapshot_key: None,
        };
        let compact_req_json = serde_json::to_string(&compact_req).unwrap();
        assert_eq!(
            serde_json::from_str::<CompactionRequest>(&compact_req_json).unwrap(),
            compact_req
        );

        let compaction = CompactionSummary {
            new_pack_id: Some("l1-001".into()),
            packs_merged: 16,
            packs_retired: 16,
            objects_kept: 420,
            objects_pruned: 17,
            bytes_written: 1_048_576,
            bytes_reclaimed: 256_000,
            swap_tx: Some(CompactionSwapTx {
                new_pack: PackMeta {
                    pack_id: "l1-001".into(),
                    level: 1,
                    byte_size: 16,
                    object_count: 1,
                    inline_bytes: Some(Bytes::from_static(b"PACK\x00\x00\x00\x02")),
                    state: PackState::Active,
                    created_at_secs: 1_700_000_000,
                },
                new_objects: Vec::new(),
                retire_pack_ids: vec!["p0".into()],
                retiring_at: UnixSeconds::new(1_700_000_900),
            }),
        };
        let compaction_json = serde_json::to_value(&compaction).unwrap();
        assert_eq!(
            compaction_json["swap_tx"]["new_pack"]["inline_bytes"],
            "UEFDSwAAAAI="
        );
        assert_eq!(
            serde_json::from_value::<CompactionSummary>(compaction_json).unwrap(),
            compaction
        );

        for kind in [
            HeavyReadKind::Archive {
                commit: oid,
                format: "tar.gz".into(),
                prefix: Some("prusik-main/".into()),
            },
            HeavyReadKind::Blame {
                commit: oid,
                path: RepoPath::new("src/lib.rs").unwrap(),
            },
            HeavyReadKind::Diff {
                base: None,
                head: oid,
                path: None,
            },
            HeavyReadKind::UploadPack {
                wants: vec![oid],
                haves: Vec::new(),
                filter: Some("blob:none".into()),
                deepen: Some(1),
            },
        ] {
            let read_req = HeavyReadRequest {
                repo_did: repo_did.clone(),
                object_format: ObjectFormat::Sha1,
                kind,
                max_response_bytes: Some(16 * 1024 * 1024),
                git_snapshot: Some(snapshot.clone()),
                snapshot_key: None,
            };
            let json = serde_json::to_string(&read_req).unwrap();
            assert_eq!(
                serde_json::from_str::<HeavyReadRequest>(&json).unwrap(),
                read_req
            );
        }

        let auth = RemoteSyncAuth::Basic {
            username: "git".into(),
            password: "super-secret-password".into(),
        };
        assert!(!format!("{auth:?}").contains("super-secret-password"));
        let bearer = RemoteSyncAuth::Bearer {
            token: "secret-jwt-token".into(),
        };
        assert!(!format!("{bearer:?}").contains("secret-jwt-token"));

        let sync_req = RemoteSyncRequest {
            repo_did,
            source_url: "https://example.com/org/repo.git".into(),
            kind: RemoteSyncKind::Fork,
            object_format: Some(ObjectFormat::Sha256),
            auth,
            ref_prefixes: vec!["HEAD".into(), "refs/heads/".into()],
            limits: PackLimits::native_default(),
        };
        let sync_json = serde_json::to_string(&sync_req).unwrap();
        assert_eq!(
            serde_json::from_str::<RemoteSyncRequest>(&sync_json).unwrap(),
            sync_req
        );

        let mut refs = BTreeMap::new();
        refs.insert(ref_name, oid);
        let summary = RemoteSyncSummary {
            object_format: ObjectFormat::Sha1,
            default_branch: Some(BranchName::new("main").unwrap()),
            pack: Some(prepared),
            refs,
        };
        let summary_json = serde_json::to_string(&summary).unwrap();
        assert_eq!(
            serde_json::from_str::<RemoteSyncSummary>(&summary_json).unwrap(),
            summary
        );
    }

    #[test]
    fn arc_compute_offload_forwards_remote_sync_and_default_is_unsupported() {
        let req = RemoteSyncRequest {
            repo_did: RepoDid::new("did:plc:squid").unwrap(),
            source_url: "https://example.com/repo.git".into(),
            kind: RemoteSyncKind::Import,
            object_format: Some(ObjectFormat::Sha256),
            auth: RemoteSyncAuth::None,
            ref_prefixes: Vec::new(),
            limits: PackLimits::default(),
        };

        let forwarded = Arc::new(TestCompute);
        let out = futures::executor::block_on(forwarded.run_remote_sync(req.clone())).unwrap();
        assert_eq!(out.object_format, ObjectFormat::Sha256);

        let fallback = Arc::new(DefaultOnlyCompute);
        let err = futures::executor::block_on(fallback.run_remote_sync(req)).unwrap_err();
        assert!(matches!(err, PortError::Unsupported(_)));
    }
}
