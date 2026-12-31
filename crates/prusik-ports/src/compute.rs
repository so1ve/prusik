use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read};

use bytes::Bytes;
use flate2::read::GzDecoder;
use prusik_types::{BranchName, ObjectFormat, ObjectKind, Oid, RefName, RepoDid, Tid, Visibility};
use serde::{Deserialize, Serialize};

use crate::{
    CommitRow, CompactionPlan, MaybeSend, PackIndex, PackLocation, PackMeta, PortError, RefUpdate,
    portable_async_trait,
};

/// Canonical stateless compute HTTP endpoint paths shared between
/// `prusik compute` and `prusik-wasm`.
pub const COMPUTE_ENDPOINT_RECEIVE_PACK: &str = "/_internal/compute/receive-pack";
pub const COMPUTE_ENDPOINT_COMPACT: &str = "/_internal/compute/compact";
pub const COMPUTE_ENDPOINT_REMOTE_SYNC: &str = "/_internal/compute/remote-sync";
pub const COMPUTE_ENDPOINT_LOCAL_FORK: &str = "/_internal/compute/local-fork";
pub const COMPUTE_ENDPOINT_UPLOAD_PACK: &str = "/_internal/compute/upload-pack";
pub const COMPUTE_ENDPOINT_ARCHIVE: &str = "/_internal/compute/archive";

/// Header carrying the target repository DID on streaming binary compute
/// endpoints (`receive-pack`, `upload-pack`).
pub const COMPUTE_HEADER_REPO_DID: &str = "x-prusik-repo-did";
/// Header carrying the repository Git object format (`sha1` or `sha256`) on
/// streaming binary compute endpoints (`receive-pack`, `upload-pack`).
pub const COMPUTE_HEADER_OBJECT_FORMAT: &str = "x-prusik-object-format";
/// Required header carrying the shared object-store key of a gzip-compressed
/// NDJSON `RepoGitSnapshot` on streaming binary compute endpoints.
pub const COMPUTE_HEADER_SNAPSHOT_KEY: &str = "x-prusik-snapshot-key";
/// Structured header carrying the violated byte limit on HTTP `413` responses.
pub const COMPUTE_HEADER_SIZE_LIMIT: &str = "x-prusik-size-limit";

/// Row count (`objects.len() + commits.len()` for pack ingestion/sync/fork, or
/// `new_objects.len()` for stateless compaction) above which compute executors
/// spill pack index rows out-of-band as NDJSON to shared object storage
/// instead of returning them inline over RPC.
pub const STAGED_INDEX_SPILL_THRESHOLD: usize = 2_000;

/// Maximum decompressed byte size accepted when decoding a staged
/// gzip-compressed NDJSON [`RepoGitSnapshot`].
const MAX_SNAPSHOT_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Canonical object-store key for a spilled NDJSON pack index belonging to
/// `repo` and `pack_id`.
pub fn staged_index_key(repo: &RepoDid, pack_id: &str) -> String {
    format!("staging/indexes/{repo}/{pack_id}.ndjson")
}

/// Canonical object-store key for a staged gzip-compressed NDJSON
/// [`RepoGitSnapshot`] belonging to `repo` and `tid`.
pub fn staged_snapshot_key(repo: &RepoDid, tid: &Tid) -> String {
    format!("staging/snapshots/{repo}/{tid}.ndjson.gz")
}

/// Appends one compact 8-element `["o", ...]` snapshot object line (with
/// `pack_id`) to `out`.
pub fn write_snapshot_object_line(out: &mut Vec<u8>, loc: &PackLocation) -> Result<(), PortError> {
    serde_json::to_writer(
        &mut *out,
        &(
            "o",
            loc.oid,
            loc.kind.as_u8(),
            loc.pack_id.as_str(),
            loc.pack_offset,
            loc.compressed_len,
            loc.uncompressed_len,
            loc.delta_base,
        ),
    )
    .map_err(|err| PortError::Internal(format!("encode git snapshot object row: {err}")))?;
    out.push(b'\n');
    Ok(())
}

/// Appends one compact 8-element `["c", ...]` commit-graph line (shared by
/// both repository snapshots and out-of-band staged pack indexes) to `out`.
pub fn write_commit_line(out: &mut Vec<u8>, row: &CommitRow) -> Result<(), PortError> {
    serde_json::to_writer(
        &mut *out,
        &(
            "c",
            row.oid,
            row.tree_oid,
            &row.parents,
            row.author_time,
            row.committer_time,
            row.author_line.as_str(),
            row.summary.as_str(),
        ),
    )
    .map_err(|err| PortError::Internal(format!("encode git commit row: {err}")))?;
    out.push(b'\n');
    Ok(())
}

/// Encodes pack object locations and commit-graph rows into compact
/// streaming-friendly NDJSON lines suitable for out-of-band staging in object
/// storage.
///
/// Wire line format:
/// - Object row: `["o","<oid_hex>",<kind_u8>,<pack_offset>,<compressed_len>,
///   <uncompressed_len>,"<delta_base_hex>"|null]\n`
/// - Commit row:
///   `["c","<oid_hex>","<tree_oid_hex>",["<parent_hex>",...],<author_time>,
///   <committer_time>,"<author_line>","<summary>"]\n`
pub fn encode_staged_pack_index_ndjson(
    objects: &[PackLocation],
    commits: &[CommitRow],
) -> Result<Bytes, PortError> {
    let estimated_bytes = objects
        .len()
        .saturating_mul(96)
        .saturating_add(commits.len().saturating_mul(192));
    let mut out = Vec::with_capacity(estimated_bytes);

    for loc in objects {
        serde_json::to_writer(
            &mut out,
            &(
                "o",
                loc.oid,
                loc.kind.as_u8(),
                loc.pack_offset,
                loc.compressed_len,
                loc.uncompressed_len,
                loc.delta_base,
            ),
        )
        .map_err(|err| {
            PortError::Internal(format!("failed to encode staged pack object row: {err}"))
        })?;
        out.push(b'\n');
    }

    for row in commits {
        write_commit_line(&mut out, row)?;
    }

    Ok(Bytes::from(out))
}

/// Staged object row decoded from an out-of-band NDJSON pack index (pack ID is
/// supplied by the owning `commitPush` / `applyCompaction` transaction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedObjectRow {
    pub oid: Oid,
    pub kind: ObjectKind,
    pub pack_offset: u64,
    pub compressed_len: u64,
    pub uncompressed_len: u64,
    pub delta_base: Option<Oid>,
}

/// One decoded line from an out-of-band staged pack index NDJSON stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedIndexRow {
    Object(StagedObjectRow),
    Commit(CommitRow),
}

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

#[derive(Deserialize)]
#[serde(try_from = "u8")]
struct WireObjectKind(ObjectKind);

impl TryFrom<u8> for WireObjectKind {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        ObjectKind::from_u8(value)
            .map(Self)
            .ok_or_else(|| format!("invalid git object kind: {value}"))
    }
}

enum SnapshotBodyRow {
    Object(PackLocation),
    Commit(CommitRow),
}

fn next_seq_field<'de, A, T, V>(seq: &mut A, index: usize, expecting: &V) -> Result<T, A::Error>
where
    A: serde::de::SeqAccess<'de>,
    T: Deserialize<'de>,
    V: serde::de::Expected,
{
    seq.next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(index, expecting))
}

fn decode_commit_seq<'de, A, V>(seq: &mut A, expecting: &V) -> Result<CommitRow, A::Error>
where
    A: serde::de::SeqAccess<'de>,
    V: serde::de::Expected,
{
    Ok(CommitRow {
        oid: next_seq_field(seq, 1, expecting)?,
        tree_oid: next_seq_field(seq, 2, expecting)?,
        parents: next_seq_field(seq, 3, expecting)?,
        author_time: next_seq_field(seq, 4, expecting)?,
        committer_time: next_seq_field(seq, 5, expecting)?,
        author_line: next_seq_field(seq, 6, expecting)?,
        summary: next_seq_field(seq, 7, expecting)?,
    })
}

impl<'de> Deserialize<'de> for SnapshotBodyRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RowVisitor;

        impl<'de> serde::de::Visitor<'de> for RowVisitor {
            type Value = SnapshotBodyRow;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an 8-element [\"o\", ...] or [\"c\", ...] snapshot row")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let tag: Cow<'de, str> = next_seq_field(&mut seq, 0, &self)?;
                let row = match tag.as_ref() {
                    "o" => {
                        let oid = next_seq_field(&mut seq, 1, &self)?;
                        let WireObjectKind(kind) = next_seq_field(&mut seq, 2, &self)?;
                        let pack_id = next_seq_field(&mut seq, 3, &self)?;
                        let pack_offset = next_seq_field(&mut seq, 4, &self)?;
                        let compressed_len = next_seq_field(&mut seq, 5, &self)?;
                        let uncompressed_len = next_seq_field(&mut seq, 6, &self)?;
                        let delta_base = next_seq_field(&mut seq, 7, &self)?;
                        SnapshotBodyRow::Object(PackLocation {
                            oid,
                            kind,
                            pack_id,
                            pack_offset,
                            compressed_len,
                            uncompressed_len,
                            delta_base,
                        })
                    }
                    "c" => SnapshotBodyRow::Commit(decode_commit_seq(&mut seq, &self)?),
                    other => {
                        return Err(serde::de::Error::unknown_variant(other, &["o", "c"]));
                    }
                };
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(9, &self));
                }
                Ok(row)
            }
        }

        deserializer.deserialize_seq(RowVisitor)
    }
}

impl<'de> Deserialize<'de> for StagedIndexRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RowVisitor;

        impl<'de> serde::de::Visitor<'de> for RowVisitor {
            type Value = StagedIndexRow;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 7-element [\"o\", ...] or 8-element [\"c\", ...] staged index row")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let tag: Cow<'de, str> = next_seq_field(&mut seq, 0, &self)?;
                let (row, expected_len) = match tag.as_ref() {
                    "o" => {
                        let oid = next_seq_field(&mut seq, 1, &self)?;
                        let WireObjectKind(kind) = next_seq_field(&mut seq, 2, &self)?;
                        let pack_offset = next_seq_field(&mut seq, 3, &self)?;
                        let compressed_len = next_seq_field(&mut seq, 4, &self)?;
                        let uncompressed_len = next_seq_field(&mut seq, 5, &self)?;
                        let delta_base = next_seq_field(&mut seq, 6, &self)?;
                        (
                            StagedIndexRow::Object(StagedObjectRow {
                                oid,
                                kind,
                                pack_offset,
                                compressed_len,
                                uncompressed_len,
                                delta_base,
                            }),
                            7usize,
                        )
                    }
                    "c" => (
                        StagedIndexRow::Commit(decode_commit_seq(&mut seq, &self)?),
                        8usize,
                    ),
                    other => {
                        return Err(serde::de::Error::unknown_variant(other, &["o", "c"]));
                    }
                };
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(expected_len + 1, &self));
                }
                Ok(row)
            }
        }

        deserializer.deserialize_seq(RowVisitor)
    }
}

/// Decodes a single NDJSON line emitted by [`encode_staged_pack_index_ndjson`].
pub fn decode_staged_index_row(line: &str) -> Result<StagedIndexRow, PortError> {
    serde_json::from_str(line)
        .map_err(|err| PortError::Corrupt(format!("invalid staged pack index NDJSON row: {err}")))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line: &mut String,
    total_bytes: &mut u64,
    max_decompressed_bytes: u64,
    err_context: impl FnOnce(std::io::Error) -> String,
) -> Result<bool, PortError> {
    line.clear();
    let n = reader
        .read_line(line)
        .map_err(|err| PortError::Corrupt(err_context(err)))?;
    *total_bytes = total_bytes.saturating_add(n as u64);
    if *total_bytes > max_decompressed_bytes {
        return Err(PortError::Corrupt(format!(
            "decompressed git snapshot exceeds limit of {max_decompressed_bytes} bytes"
        )));
    }
    Ok(n > 0)
}

fn strip_line_ending(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

type RawSnapshotHeader<'a> = (
    Cow<'a, str>,
    ObjectFormat,
    Option<BranchName>,
    BTreeMap<RefName, Oid>,
    Vec<PackMeta>,
);

/// Decodes a gzip-compressed compact NDJSON [`RepoGitSnapshot`].
///
/// Streams decompressed lines through a bounded reader (512 MiB decompressed
/// ceiling) and strictly requires line 1 to be a `"h"` header row followed by
/// `"o"` (8 elements) or `"c"` (8 elements) rows.
pub fn decode_git_snapshot_ndjson_gz(bytes: &[u8]) -> Result<RepoGitSnapshot, PortError> {
    decode_git_snapshot_ndjson_gz_bounded(bytes, MAX_SNAPSHOT_DECOMPRESSED_BYTES)
}

fn decode_git_snapshot_ndjson_gz_bounded(
    bytes: &[u8],
    max_decompressed_bytes: u64,
) -> Result<RepoGitSnapshot, PortError> {
    let mut reader =
        BufReader::new(GzDecoder::new(bytes).take(max_decompressed_bytes.saturating_add(1)));
    let mut line = String::new();
    let mut total_bytes: u64 = 0;

    if !read_bounded_line(
        &mut reader,
        &mut line,
        &mut total_bytes,
        max_decompressed_bytes,
        |err| format!("failed to decompress git snapshot header: {err}"),
    )? {
        return Err(PortError::Corrupt(
            "git snapshot is empty (missing header line)".into(),
        ));
    }

    let header_line = strip_line_ending(&line);
    let (tag, object_format, default_branch, refs, packs): RawSnapshotHeader<'_> =
        serde_json::from_str(header_line).map_err(|err| {
            PortError::Corrupt(format!("malformed git snapshot header line 1: {err}"))
        })?;
    if tag != "h" {
        return Err(PortError::Corrupt(format!(
            "malformed git snapshot header line 1: unexpected tag {tag:?}"
        )));
    }

    let mut objects = Vec::new();
    let mut commits = Vec::new();
    let mut line_number: usize = 1;

    while read_bounded_line(
        &mut reader,
        &mut line,
        &mut total_bytes,
        max_decompressed_bytes,
        |err| {
            format!(
                "failed to decompress git snapshot at line {}: {err}",
                line_number + 1
            )
        },
    )? {
        line_number += 1;
        let trimmed = strip_line_ending(&line);
        if trimmed.is_empty() {
            continue;
        }

        let row: SnapshotBodyRow = serde_json::from_str(trimmed).map_err(|err| {
            PortError::Corrupt(format!("malformed git snapshot line {line_number}: {err}"))
        })?;
        match row {
            SnapshotBodyRow::Object(loc) => objects.push(loc),
            SnapshotBodyRow::Commit(commit) => commits.push(commit),
        }
    }

    Ok(RepoGitSnapshot {
        object_format,
        default_branch,
        refs,
        packs,
        objects,
        commits,
    })
}

/// Summary returned after an offloaded pack ingest writes a self-contained
/// packfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedPackSummary {
    pub pack_id: String,
    pub byte_size: u64,
    pub object_count: u64,
    pub index: PackIndex,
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

/// Request dispatched to a stateless compute worker/container for LSM packfile
/// compaction and reachability GC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionRequest {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
}

/// Summary returned after LSM packfile compaction and reachability GC.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSummary {
    /// Identifier of the newly consolidated L1 packfile (`None` when compaction
    /// was skipped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_pack_id: Option<String>,
    pub packs_retired: usize,
    pub objects_kept: u64,
    #[serde(default)]
    pub objects_pruned: u64,
    pub bytes_written: u64,
    /// Estimated bytes reclaimed once retired packs expire past their grace
    /// window.
    #[serde(default)]
    pub bytes_reclaimed: u64,
}

/// Result returned by an offloaded stateless compaction worker, pairing
/// human-readable metrics with an optional [`CompactionPlan`] for the
/// authoritative metadata store to commit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffloadedCompactionResult {
    pub summary: CompactionSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<CompactionPlan>,
}

/// Wire framing mode for an offloaded archive compute request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ArchiveWireMode {
    GitUploadArchive,
    Xrpc {
        visibility: Visibility,
        service_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        if_match: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        if_none_match: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        if_range: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        range: Option<String>,
    },
}

/// Request dispatched to a stateless compute worker/container to build and
/// stream a Git archive over either `git-upload-archive` or XRPC
/// `org.tangled.git.getArchive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveComputeRequest {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
    pub refspec: String,
    pub prefix: String,
    pub format: String,
    #[serde(flatten)]
    pub wire: ArchiveWireMode,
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

impl RemoteSyncAuth {
    pub const fn scheme(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bearer { .. } => "bearer",
            Self::Basic { .. } => "basic",
        }
    }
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
    async fn run_compaction(
        &self,
        req: CompactionRequest,
    ) -> Result<OffloadedCompactionResult, PortError>;

    /// Offloads a remote Git smart-HTTP fetch and pack indexing job for fork or
    /// import workflows.
    async fn run_remote_sync(&self, req: RemoteSyncRequest)
    -> Result<RemoteSyncSummary, PortError>;

    /// Offloads a local repository fork from a staged source snapshot.
    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError>;
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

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
    fn git_snapshot_ndjson_gz_decodes_header_objects_commits_and_crlf() {
        let empty_gz = gzip_bytes(b"[\"h\",\"sha1\",null,{},[]]\n");
        assert_eq!(
            decode_git_snapshot_ndjson_gz(&empty_gz).unwrap(),
            RepoGitSnapshot::default()
        );

        let oid_a = "a".repeat(40);
        let oid_b = "b".repeat(40);
        let raw = format!(
            "[\"h\",\"sha1\",\"main\",{{\"refs/heads/main\":\"{oid_a}\"}},[]]\r\n\r\n\
             [\"o\",\"{oid_a}\",1,\"p1\",12,100,200,null]\r\n\
             [\"c\",\"{oid_a}\",\"{oid_b}\",[],10,20,\"Alice <a@example.com>\",\"init\"]\r\n"
        );
        let decoded = decode_git_snapshot_ndjson_gz(&gzip_bytes(raw.as_bytes())).unwrap();
        assert_eq!(decoded.object_format, ObjectFormat::Sha1);
        assert_eq!(
            decoded.default_branch.as_ref().map(BranchName::as_str),
            Some("main")
        );
        assert_eq!(decoded.refs.len(), 1);
        assert_eq!(decoded.objects.len(), 1);
        assert_eq!(decoded.objects[0].pack_id, "p1");
        assert_eq!(decoded.objects[0].kind, ObjectKind::Commit);
        assert_eq!(decoded.commits.len(), 1);
        assert_eq!(decoded.commits[0].summary, "init");
    }

    #[test]
    fn git_snapshot_ndjson_gz_rejects_malformed_gzip_headers_rows_and_oversized_payloads() {
        let valid_oid = "a".repeat(40);
        let valid_header = r#"["h","sha1","main",{},[]]"#;

        let valid_gz = gzip_bytes(b"[\"h\",\"sha1\",null,{},[]]\n");
        let mut truncated_gz = valid_gz.clone();
        truncated_gz.truncate(truncated_gz.len().saturating_sub(4));

        let mut bad_crc_gz = valid_gz;
        let crc_idx = bad_crc_gz.len() - 6;
        bad_crc_gz[crc_idx] ^= 0xff;

        let raw_json = serde_json::to_vec(&RepoGitSnapshot::default()).unwrap();
        let raw_json_gz = gzip_bytes(&raw_json);

        let invalid_cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty bytes", Vec::new()),
            ("not gzip", b"not gzip at all".to_vec()),
            ("uncompressed json object", raw_json),
            ("uncompressed ndjson", format!("{valid_header}\n").into_bytes()),
            ("truncated gzip stream", truncated_gz),
            ("corrupt gzip crc", bad_crc_gz),
            ("gzipped empty payload", gzip_bytes(b"")),
            ("gzipped json object", raw_json_gz),
            ("gzipped invalid utf-8", gzip_bytes(&[0xff, 0xfe, b'\n'])),
            (
                "blank line 1 before header",
                gzip_bytes(format!("\n{valid_header}\n").as_bytes()),
            ),
            (
                "object row on line 1 instead of header",
                gzip_bytes(format!(r#"["o","{valid_oid}",1,"p1",12,1,2,null]"#).as_bytes()),
            ),
            (
                "header wrong tag",
                gzip_bytes(br#"["x","sha1","main",{},[]]"#),
            ),
            (
                "header missing packs field",
                gzip_bytes(br#"["h","sha1","main",{}]"#),
            ),
            (
                "header extra trailing field",
                gzip_bytes(br#"["h","sha1","main",{},[],"extra"]"#),
            ),
            (
                "header invalid object format",
                gzip_bytes(br#"["h","md5","main",{},[]]"#),
            ),
            (
                "duplicate header on line 2",
                gzip_bytes(format!("{valid_header}\n{valid_header}\n").as_bytes()),
            ),
            (
                "unknown body row tag",
                gzip_bytes(
                    format!("{valid_header}\n[\"x\",\"{valid_oid}\",1,\"p1\",12,1,2,null]\n")
                        .as_bytes(),
                ),
            ),
            (
                "7-element staged-index object row missing pack_id",
                gzip_bytes(
                    format!("{valid_header}\n[\"o\",\"{valid_oid}\",1,12,1,2,null]\n").as_bytes(),
                ),
            ),
            (
                "7-element object row missing delta_base",
                gzip_bytes(
                    format!("{valid_header}\n[\"o\",\"{valid_oid}\",1,\"p1\",12,1,2]\n").as_bytes(),
                ),
            ),
            (
                "9-element object row with extra element",
                gzip_bytes(
                    format!(
                        "{valid_header}\n[\"o\",\"{valid_oid}\",1,\"p1\",12,1,2,null,\"extra\"]\n"
                    )
                    .as_bytes(),
                ),
            ),
            (
                "invalid object kind in snapshot row",
                gzip_bytes(
                    format!("{valid_header}\n[\"o\",\"{valid_oid}\",9,\"p1\",12,1,2,null]\n")
                        .as_bytes(),
                ),
            ),
            (
                "malformed commit row missing summary",
                gzip_bytes(
                    format!(
                        "{valid_header}\n[\"c\",\"{valid_oid}\",\"{valid_oid}\",[],1,2,\"author\"]\n"
                    )
                    .as_bytes(),
                ),
            ),
            (
                "malformed commit row extra element",
                gzip_bytes(
                    format!(
                        "{valid_header}\n[\"c\",\"{valid_oid}\",\"{valid_oid}\",[],1,2,\"author\",\"msg\",\"extra\"]\n"
                    )
                    .as_bytes(),
                ),
            ),
            (
                "trailing garbage after json array",
                gzip_bytes(
                    format!(
                        "{valid_header}\n[\"o\",\"{valid_oid}\",1,\"p1\",12,1,2,null] trailing\n"
                    )
                    .as_bytes(),
                ),
            ),
        ];

        for (label, payload) in invalid_cases {
            let err = decode_git_snapshot_ndjson_gz(&payload).unwrap_err();
            assert!(
                matches!(err, PortError::Corrupt(_)),
                "case {label:?} expected PortError::Corrupt, got {err:?}"
            );
        }

        // Bounded decompressed size check: exact limit succeeds, limit - 1
        // fails on both header and body lines.
        let one_obj_raw =
            format!("{valid_header}\n[\"o\",\"{valid_oid}\",3,\"p1\",12,10,20,null]\n");
        let one_obj_gz = gzip_bytes(one_obj_raw.as_bytes());
        let exact_len = one_obj_raw.len() as u64;
        assert!(decode_git_snapshot_ndjson_gz_bounded(&one_obj_gz, exact_len).is_ok());

        let body_over =
            decode_git_snapshot_ndjson_gz_bounded(&one_obj_gz, exact_len - 1).unwrap_err();
        assert!(matches!(body_over, PortError::Corrupt(_)));

        let header_over =
            decode_git_snapshot_ndjson_gz_bounded(&one_obj_gz, (valid_header.len() as u64) - 1)
                .unwrap_err();
        assert!(matches!(header_over, PortError::Corrupt(_)));
    }
}
