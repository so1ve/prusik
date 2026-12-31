use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};

use bytes::Bytes;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use prusik_types::{BranchName, ObjectFormat, ObjectKind, Oid, RefName, RepoDid, Tid, Visibility};
use serde::{Deserialize, Serialize};

use crate::{
    CommitRow, CompactionPlan, MaybeSend, PackIndex, PackLocation, PackMeta, PortError, RefUpdate,
    portable_async_trait,
};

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
        serde_json::to_writer(
            &mut out,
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
        .map_err(|err| {
            PortError::Internal(format!("failed to encode staged pack commit row: {err}"))
        })?;
        out.push(b'\n');
    }

    Ok(Bytes::from(out))
}

#[derive(Deserialize)]
enum StagedIndexRowTag {
    #[serde(rename = "o")]
    Object,
    #[serde(rename = "c")]
    Commit,
}

enum StagedIndexRow {
    Object {
        oid: Oid,
        kind: ObjectKind,
        pack_offset: u64,
        compressed_len: u64,
        uncompressed_len: u64,
        delta_base: Option<Oid>,
    },
    Commit(CommitRow),
}

fn deserialize_commit_row_fields<'de, A: serde::de::SeqAccess<'de>>(
    seq: &mut A,
    expected: &impl serde::de::Expected,
    trailing_err: &'static str,
) -> Result<CommitRow, A::Error> {
    let oid: Oid = seq
        .next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(1, expected))?;
    let tree_oid: Oid = seq
        .next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(2, expected))?;
    let parents: Vec<Oid> = seq
        .next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(3, expected))?;
    let author_time: i64 = seq
        .next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(4, expected))?;
    let committer_time: i64 = seq
        .next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(5, expected))?;
    let author_line: String = seq
        .next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(6, expected))?;
    let summary: String = seq
        .next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(7, expected))?;
    if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
        return Err(serde::de::Error::custom(trailing_err));
    }
    Ok(CommitRow {
        oid,
        tree_oid,
        parents,
        author_time,
        committer_time,
        author_line,
        summary,
    })
}

impl<'de> Deserialize<'de> for StagedIndexRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RowVisitor;

        impl<'de> serde::de::Visitor<'de> for RowVisitor {
            type Value = StagedIndexRow;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a staged pack index NDJSON array row starting with \"o\" or \"c\"")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let tag: StagedIndexRowTag = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                match tag {
                    StagedIndexRowTag::Object => {
                        let oid: Oid = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                        let kind_u8: u8 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
                        let kind = ObjectKind::from_u8(kind_u8).ok_or_else(|| {
                            serde::de::Error::custom(format!("invalid git object kind: {kind_u8}"))
                        })?;
                        let pack_offset: u64 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
                        let compressed_len: u64 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
                        let uncompressed_len: u64 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(5, &self))?;
                        let delta_base: Option<Oid> = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(6, &self))?;
                        if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                            return Err(serde::de::Error::custom(
                                "unexpected trailing element in staged object row",
                            ));
                        }
                        Ok(StagedIndexRow::Object {
                            oid,
                            kind,
                            pack_offset,
                            compressed_len,
                            uncompressed_len,
                            delta_base,
                        })
                    }
                    StagedIndexRowTag::Commit => {
                        Ok(StagedIndexRow::Commit(deserialize_commit_row_fields(
                            &mut seq,
                            &self,
                            "unexpected trailing element in staged commit row",
                        )?))
                    }
                }
            }
        }

        deserializer.deserialize_seq(RowVisitor)
    }
}

/// Decodes NDJSON-encoded pack object locations and commit-graph rows staged
/// for `pack_id`.
pub fn decode_staged_pack_index_ndjson(
    pack_id: &str,
    bytes: &[u8],
) -> Result<(Vec<PackLocation>, Vec<CommitRow>), PortError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        PortError::Corrupt(format!("staged pack index is not valid UTF-8: {err}"))
    })?;
    let mut objects = Vec::new();
    let mut commits = Vec::new();

    for (idx, raw_line) in text.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let row: StagedIndexRow = serde_json::from_str(line).map_err(|err| {
            PortError::Corrupt(format!(
                "malformed staged pack index line {}: {err}",
                idx + 1
            ))
        })?;
        match row {
            StagedIndexRow::Object {
                oid,
                kind,
                pack_offset,
                compressed_len,
                uncompressed_len,
                delta_base,
            } => objects.push(PackLocation {
                oid,
                kind,
                pack_id: pack_id.to_owned(),
                pack_offset,
                compressed_len,
                uncompressed_len,
                delta_base,
            }),
            StagedIndexRow::Commit(commit) => commits.push(commit),
        }
    }

    Ok((objects, commits))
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
enum SnapshotHeaderTag {
    #[serde(rename = "h")]
    Header,
}

struct SnapshotHeaderRow {
    object_format: ObjectFormat,
    default_branch: Option<BranchName>,
    refs: BTreeMap<RefName, Oid>,
    packs: Vec<PackMeta>,
}

impl<'de> Deserialize<'de> for SnapshotHeaderRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HeaderVisitor;

        impl<'de> serde::de::Visitor<'de> for HeaderVisitor {
            type Value = SnapshotHeaderRow;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a git snapshot header NDJSON array starting with \"h\"")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let _tag: SnapshotHeaderTag = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                let object_format: ObjectFormat = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                let default_branch: Option<BranchName> = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
                let refs: BTreeMap<RefName, Oid> = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
                let packs: Vec<PackMeta> = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom(
                        "unexpected trailing element in git snapshot header row",
                    ));
                }
                Ok(SnapshotHeaderRow {
                    object_format,
                    default_branch,
                    refs,
                    packs,
                })
            }
        }

        deserializer.deserialize_seq(HeaderVisitor)
    }
}

enum SnapshotBodyRow {
    Object(PackLocation),
    Commit(CommitRow),
}

impl<'de> Deserialize<'de> for SnapshotBodyRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BodyVisitor;

        impl<'de> serde::de::Visitor<'de> for BodyVisitor {
            type Value = SnapshotBodyRow;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a git snapshot NDJSON array row starting with \"o\" or \"c\"")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let tag: StagedIndexRowTag = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                match tag {
                    StagedIndexRowTag::Object => {
                        let oid: Oid = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                        let kind_u8: u8 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
                        let kind = ObjectKind::from_u8(kind_u8).ok_or_else(|| {
                            serde::de::Error::custom(format!("invalid git object kind: {kind_u8}"))
                        })?;
                        let pack_id: String = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
                        let pack_offset: u64 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
                        let compressed_len: u64 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(5, &self))?;
                        let uncompressed_len: u64 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(6, &self))?;
                        let delta_base: Option<Oid> = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(7, &self))?;
                        if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                            return Err(serde::de::Error::custom(
                                "unexpected trailing element in git snapshot object row",
                            ));
                        }
                        Ok(SnapshotBodyRow::Object(PackLocation {
                            oid,
                            kind,
                            pack_id,
                            pack_offset,
                            compressed_len,
                            uncompressed_len,
                            delta_base,
                        }))
                    }
                    StagedIndexRowTag::Commit => {
                        Ok(SnapshotBodyRow::Commit(deserialize_commit_row_fields(
                            &mut seq,
                            &self,
                            "unexpected trailing element in git snapshot commit row",
                        )?))
                    }
                }
            }
        }

        deserializer.deserialize_seq(BodyVisitor)
    }
}

/// Encodes a [`RepoGitSnapshot`] as gzip-compressed compact NDJSON suitable
/// for out-of-band staging in shared object storage.
///
/// Uncompressed NDJSON line format (every line terminated by `\n`):
/// - Line 1 (header):
///   `["h","<object_format>","<default_branch>"|null,{<refs_map>},
///   [<packs_array>]]\n`
/// - Object rows (8 elements):
///   `["o","<oid_hex>",<kind_u8>,"<pack_id>",<pack_offset>,<compressed_len>,
///   <uncompressed_len>,"<delta_base_hex>"|null]\n`
/// - Commit rows (8 elements):
///   `["c","<oid_hex>","<tree_oid_hex>",["<parent_hex>",...],<author_time>,
///   <committer_time>,"<author_line>","<summary>"]\n`
pub fn encode_git_snapshot_ndjson_gz(snapshot: &RepoGitSnapshot) -> Result<Bytes, PortError> {
    let mut writer = BufWriter::new(GzEncoder::new(Vec::new(), Compression::fast()));

    serde_json::to_writer(
        &mut writer,
        &(
            "h",
            snapshot.object_format,
            &snapshot.default_branch,
            &snapshot.refs,
            &snapshot.packs,
        ),
    )
    .map_err(|err| PortError::Internal(format!("failed to encode git snapshot header: {err}")))?;
    writer.write_all(b"\n").map_err(|err| {
        PortError::Internal(format!(
            "failed to write git snapshot header newline: {err}"
        ))
    })?;

    for loc in &snapshot.objects {
        serde_json::to_writer(
            &mut writer,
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
        .map_err(|err| {
            PortError::Internal(format!("failed to encode git snapshot object row: {err}"))
        })?;
        writer.write_all(b"\n").map_err(|err| {
            PortError::Internal(format!(
                "failed to write git snapshot object newline: {err}"
            ))
        })?;
    }

    for row in &snapshot.commits {
        serde_json::to_writer(
            &mut writer,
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
        .map_err(|err| {
            PortError::Internal(format!("failed to encode git snapshot commit row: {err}"))
        })?;
        writer.write_all(b"\n").map_err(|err| {
            PortError::Internal(format!(
                "failed to write git snapshot commit newline: {err}"
            ))
        })?;
    }

    let encoder = writer.into_inner().map_err(|err| {
        PortError::Internal(format!("failed to flush git snapshot gzip buffer: {err}"))
    })?;
    let compressed = encoder.finish().map_err(|err| {
        PortError::Internal(format!("failed to finish git snapshot gzip stream: {err}"))
    })?;
    Ok(Bytes::from(compressed))
}

/// Decodes a gzip-compressed compact NDJSON [`RepoGitSnapshot`] produced by
/// [`encode_git_snapshot_ndjson_gz`].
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

    let header_bytes = reader.read_line(&mut line).map_err(|err| {
        PortError::Corrupt(format!("failed to decompress git snapshot header: {err}"))
    })?;
    total_bytes = total_bytes.saturating_add(header_bytes as u64);
    if total_bytes > max_decompressed_bytes {
        return Err(PortError::Corrupt(format!(
            "decompressed git snapshot exceeds limit of {max_decompressed_bytes} bytes"
        )));
    }
    if header_bytes == 0 {
        return Err(PortError::Corrupt(
            "git snapshot is empty (missing header line)".into(),
        ));
    }

    let header_line = line.strip_suffix('\n').unwrap_or(&line);
    let header_line = header_line.strip_suffix('\r').unwrap_or(header_line);
    let header: SnapshotHeaderRow = serde_json::from_str(header_line).map_err(|err| {
        PortError::Corrupt(format!("malformed git snapshot header line 1: {err}"))
    })?;

    let mut objects = Vec::new();
    let mut commits = Vec::new();
    let mut line_number: usize = 1;

    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|err| {
            PortError::Corrupt(format!(
                "failed to decompress git snapshot at line {}: {err}",
                line_number + 1
            ))
        })?;
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > max_decompressed_bytes {
            return Err(PortError::Corrupt(format!(
                "decompressed git snapshot exceeds limit of {max_decompressed_bytes} bytes"
            )));
        }
        if n == 0 {
            break;
        }
        line_number += 1;

        let trimmed = line.strip_suffix('\n').unwrap_or(&line);
        let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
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
        object_format: header.object_format,
        default_branch: header.default_branch,
        refs: header.refs,
        packs: header.packs,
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

    #[test]
    fn staged_index_key_uses_expected_prefix() {
        let repo = RepoDid::new("did:plc:repo11111111111111111111").unwrap();
        assert_eq!(
            staged_index_key(&repo, "pack-42"),
            "staging/indexes/did:plc:repo11111111111111111111/pack-42.ndjson"
        );
    }

    #[test]
    fn staged_snapshot_key_uses_expected_prefix() {
        let repo = RepoDid::new("did:plc:repo11111111111111111111").unwrap();
        let tid = Tid::from_parts(1_700_000_000_000_000, 7).unwrap();
        assert_eq!(
            staged_snapshot_key(&repo, &tid),
            format!("staging/snapshots/did:plc:repo11111111111111111111/{tid}.ndjson.gz")
        );
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn git_snapshot_ndjson_gz_round_trips_empty_and_rich_multi_pack_snapshots() {
        // Empty SHA-1 snapshot with null default branch.
        let empty = RepoGitSnapshot::default();
        let empty_gz = encode_git_snapshot_ndjson_gz(&empty).unwrap();
        assert!(empty_gz.starts_with(&[0x1f, 0x8b]));
        let mut empty_text = String::new();
        GzDecoder::new(empty_gz.as_ref())
            .read_to_string(&mut empty_text)
            .unwrap();
        assert_eq!(empty_text, "[\"h\",\"sha1\",null,{},[]]\n");
        assert_eq!(decode_git_snapshot_ndjson_gz(&empty_gz).unwrap(), empty);

        // Rich multi-pack snapshot covering inline_bytes, Retiring pack,
        // SHA-1 + SHA-256 OIDs, delta_base, multi-parent commits, and
        // unicode / control characters.
        let sha1_a = Oid::from_hex(&"a".repeat(40)).unwrap();
        let sha1_b = Oid::from_hex(&"b".repeat(40)).unwrap();
        let sha1_c = Oid::from_hex(&"c".repeat(40)).unwrap();
        let sha1_d = Oid::from_hex(&"d".repeat(40)).unwrap();
        let sha256_x = Oid::from_hex(&"1".repeat(64)).unwrap();
        let sha256_y = Oid::from_hex(&"2".repeat(64)).unwrap();

        let mut refs = BTreeMap::new();
        refs.insert(RefName::new("refs/heads/main").unwrap(), sha1_d);
        refs.insert(RefName::new("refs/tags/v1.0").unwrap(), sha256_x);

        let packs = vec![
            PackMeta {
                pack_id: "l0-inline".into(),
                level: 0,
                byte_size: 4,
                object_count: 2,
                inline_bytes: Some(Bytes::from_static(b"PACK")),
                state: crate::PackState::Active,
                created_at_secs: 1_700_000_000,
                clean: false,
            },
            PackMeta {
                pack_id: "l1-retiring".into(),
                level: 1,
                byte_size: 1024,
                object_count: 3,
                inline_bytes: None,
                state: crate::PackState::Retiring {
                    retiring_at_secs: 1_700_000_900,
                },
                created_at_secs: 1_700_000_100,
                clean: false,
            },
        ];

        let objects = vec![
            PackLocation {
                oid: sha1_a,
                kind: ObjectKind::Commit,
                pack_id: "l0-inline".into(),
                pack_offset: 12,
                compressed_len: 120,
                uncompressed_len: 210,
                delta_base: None,
            },
            PackLocation {
                oid: sha1_b,
                kind: ObjectKind::Tree,
                pack_id: "l0-inline".into(),
                pack_offset: 132,
                compressed_len: 44,
                uncompressed_len: 88,
                delta_base: Some(sha1_a),
            },
            PackLocation {
                oid: sha1_c,
                kind: ObjectKind::Blob,
                pack_id: "l1-retiring".into(),
                pack_offset: 176,
                compressed_len: 10,
                uncompressed_len: 15,
                delta_base: None,
            },
            PackLocation {
                oid: sha256_x,
                kind: ObjectKind::Tag,
                pack_id: "l1-retiring".into(),
                pack_offset: 186,
                compressed_len: 60,
                uncompressed_len: 95,
                delta_base: Some(sha256_y),
            },
        ];

        let commits = vec![
            CommitRow {
                oid: sha1_a,
                tree_oid: sha1_b,
                parents: Vec::new(),
                author_time: -3_600,
                committer_time: 0,
                author_line: "Alice \"A\" \\ <alice@example.com>".into(),
                summary: "init\tline1\nline2 \u{0007} 🦀".into(),
            },
            CommitRow {
                oid: sha1_d,
                tree_oid: sha1_b,
                parents: vec![sha1_a, sha1_c],
                author_time: 1_700_000_000,
                committer_time: 1_700_000_042,
                author_line: "Bob <bob@example.com>".into(),
                summary: "merge branch".into(),
            },
        ];

        let snapshot = RepoGitSnapshot {
            object_format: ObjectFormat::Sha256,
            default_branch: Some(BranchName::new("main").unwrap()),
            refs,
            packs,
            objects,
            commits,
        };

        let encoded = encode_git_snapshot_ndjson_gz(&snapshot).unwrap();
        assert!(encoded.starts_with(&[0x1f, 0x8b]));

        // Verify exact locked wire format line-by-line.
        let mut decompressed = String::new();
        GzDecoder::new(encoded.as_ref())
            .read_to_string(&mut decompressed)
            .unwrap();
        assert!(decompressed.ends_with('\n'));
        let lines: Vec<&str> = decompressed.lines().collect();
        assert_eq!(lines.len(), 7);
        assert!(lines[0].starts_with("[\"h\",\"sha256\",\"main\",{"));
        assert_eq!(
            lines[1],
            format!(
                r#"["o","{}",1,"l0-inline",12,120,210,null]"#,
                sha1_a.to_hex()
            )
        );
        assert_eq!(
            lines[2],
            format!(
                r#"["o","{}",2,"l0-inline",132,44,88,"{}"]"#,
                sha1_b.to_hex(),
                sha1_a.to_hex()
            )
        );
        assert_eq!(
            lines[3],
            format!(
                r#"["o","{}",3,"l1-retiring",176,10,15,null]"#,
                sha1_c.to_hex()
            )
        );
        assert_eq!(
            lines[4],
            format!(
                r#"["o","{}",4,"l1-retiring",186,60,95,"{}"]"#,
                sha256_x.to_hex(),
                sha256_y.to_hex()
            )
        );
        assert_eq!(
            lines[5],
            format!(
                r#"["c","{}","{}",[],-3600,0,"Alice \"A\" \\ <alice@example.com>","init\tline1\nline2 \u0007 🦀"]"#,
                sha1_a.to_hex(),
                sha1_b.to_hex()
            )
        );
        assert_eq!(
            lines[6],
            format!(
                r#"["c","{}","{}",["{}","{}"],1700000000,1700000042,"Bob <bob@example.com>","merge branch"]"#,
                sha1_d.to_hex(),
                sha1_b.to_hex(),
                sha1_a.to_hex(),
                sha1_c.to_hex()
            )
        );

        let decoded = decode_git_snapshot_ndjson_gz(&encoded).unwrap();
        assert_eq!(decoded, snapshot);

        // CRLF line endings and blank lines after header decode cleanly.
        let crlf_payload = gzip_bytes(
            format!("{}\r\n\r\n{}\r\n\r\n{}\r\n", lines[0], lines[1], lines[5]).as_bytes(),
        );
        let crlf_decoded = decode_git_snapshot_ndjson_gz(&crlf_payload).unwrap();
        assert_eq!(crlf_decoded.object_format, ObjectFormat::Sha256);
        assert_eq!(crlf_decoded.objects.len(), 1);
        assert_eq!(crlf_decoded.objects[0].pack_id, "l0-inline");
        assert_eq!(crlf_decoded.commits.len(), 1);
    }

    #[test]
    fn git_snapshot_ndjson_gz_rejects_malformed_gzip_headers_rows_and_oversized_payloads() {
        let valid_oid = "a".repeat(40);
        let valid_header = r#"["h","sha1","main",{},[]]"#;

        let valid_gz = encode_git_snapshot_ndjson_gz(&RepoGitSnapshot::default()).unwrap();
        let mut truncated_gz = valid_gz.to_vec();
        truncated_gz.truncate(truncated_gz.len().saturating_sub(4));

        let mut bad_crc_gz = valid_gz.to_vec();
        let crc_idx = bad_crc_gz.len() - 6;
        bad_crc_gz[crc_idx] ^= 0xff;

        let legacy_json = serde_json::to_vec(&RepoGitSnapshot::default()).unwrap();
        let legacy_json_gz = gzip_bytes(&legacy_json);

        let invalid_cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty bytes", Vec::new()),
            ("not gzip", b"not gzip at all".to_vec()),
            ("uncompressed legacy json", legacy_json),
            ("uncompressed ndjson", format!("{valid_header}\n").into_bytes()),
            ("truncated gzip stream", truncated_gz),
            ("corrupt gzip crc", bad_crc_gz),
            ("gzipped empty payload", gzip_bytes(b"")),
            ("gzipped legacy json object", legacy_json_gz),
            ("gzipped invalid utf-8", gzip_bytes(&[0xff, 0xfe, b'\n'])),
            (
                "blank line 1 before header",
                gzip_bytes(format!("\n{valid_header}\n").as_bytes()),
            ),
            (
                "object row on line 1 instead of header",
                gzip_bytes(
                    format!(r#"["o","{valid_oid}",1,"p1",12,1,2,null]"#).as_bytes(),
                ),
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
                    format!("{valid_header}\n[\"o\",\"{valid_oid}\",1,\"p1\",12,1,2]\n")
                        .as_bytes(),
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

    #[test]
    fn staged_pack_index_ndjson_round_trips_exact_wire_format() {
        let sha1_a = Oid::from_hex(&"a".repeat(40)).unwrap();
        let sha1_b = Oid::from_hex(&"b".repeat(40)).unwrap();
        let sha1_c = Oid::from_hex(&"c".repeat(40)).unwrap();
        let sha1_d = Oid::from_hex(&"d".repeat(40)).unwrap();
        let sha256_x = Oid::from_hex(&"1".repeat(64)).unwrap();
        let sha256_y = Oid::from_hex(&"2".repeat(64)).unwrap();

        let objects = vec![
            PackLocation {
                oid: sha1_a,
                kind: ObjectKind::Commit,
                pack_id: "ignored-on-encode".into(),
                pack_offset: 12,
                compressed_len: 120,
                uncompressed_len: 210,
                delta_base: None,
            },
            PackLocation {
                oid: sha1_b,
                kind: ObjectKind::Tree,
                pack_id: "ignored-on-encode".into(),
                pack_offset: 132,
                compressed_len: 44,
                uncompressed_len: 88,
                delta_base: Some(sha1_a),
            },
            PackLocation {
                oid: sha1_c,
                kind: ObjectKind::Blob,
                pack_id: "ignored-on-encode".into(),
                pack_offset: 176,
                compressed_len: 10,
                uncompressed_len: 15,
                delta_base: None,
            },
            PackLocation {
                oid: sha256_x,
                kind: ObjectKind::Tag,
                pack_id: "ignored-on-encode".into(),
                pack_offset: 186,
                compressed_len: 60,
                uncompressed_len: 95,
                delta_base: Some(sha256_y),
            },
        ];

        let commits = vec![
            CommitRow {
                oid: sha1_a,
                tree_oid: sha1_b,
                parents: vec![],
                author_time: -3_600,
                committer_time: 0,
                author_line: "Alice \"A\" \\ <alice@example.com>".into(),
                summary: "init\tline1\nline2 🦀".into(),
            },
            CommitRow {
                oid: sha1_d,
                tree_oid: sha1_b,
                parents: vec![sha1_a, sha1_c],
                author_time: 1_700_000_000,
                committer_time: 1_700_000_042,
                author_line: "Bob <bob@example.com>".into(),
                summary: "merge branch".into(),
            },
        ];

        let encoded = encode_staged_pack_index_ndjson(&objects, &commits).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.ends_with('\n'));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6);
        assert_eq!(
            lines[0],
            format!(r#"["o","{}",1,12,120,210,null]"#, sha1_a.to_hex())
        );
        assert_eq!(
            lines[1],
            format!(
                r#"["o","{}",2,132,44,88,"{}"]"#,
                sha1_b.to_hex(),
                sha1_a.to_hex()
            )
        );
        assert_eq!(
            lines[2],
            format!(r#"["o","{}",3,176,10,15,null]"#, sha1_c.to_hex())
        );
        assert_eq!(
            lines[3],
            format!(
                r#"["o","{}",4,186,60,95,"{}"]"#,
                sha256_x.to_hex(),
                sha256_y.to_hex()
            )
        );
        assert_eq!(
            lines[4],
            format!(
                r#"["c","{}","{}",[],-3600,0,"Alice \"A\" \\ <alice@example.com>","init\tline1\nline2 🦀"]"#,
                sha1_a.to_hex(),
                sha1_b.to_hex()
            )
        );
        assert_eq!(
            lines[5],
            format!(
                r#"["c","{}","{}",["{}","{}"],1700000000,1700000042,"Bob <bob@example.com>","merge branch"]"#,
                sha1_d.to_hex(),
                sha1_b.to_hex(),
                sha1_a.to_hex(),
                sha1_c.to_hex()
            )
        );

        let (decoded_objects, decoded_commits) =
            decode_staged_pack_index_ndjson("p-target", &encoded).unwrap();
        let expected_objects: Vec<PackLocation> = objects
            .into_iter()
            .map(|mut loc| {
                loc.pack_id = "p-target".into();
                loc
            })
            .collect();
        assert_eq!(decoded_objects, expected_objects);
        assert_eq!(decoded_commits, commits);

        // Empty payload and CRLF + trailing blank lines decode cleanly.
        let empty = encode_staged_pack_index_ndjson(&[], &[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            decode_staged_pack_index_ndjson("p-empty", &empty).unwrap(),
            (Vec::new(), Vec::new())
        );

        let crlf = format!("{}\r\n\r\n{}\r\n", lines[0], lines[4]);
        let (crlf_objs, crlf_commits) =
            decode_staged_pack_index_ndjson("p-crlf", crlf.as_bytes()).unwrap();
        assert_eq!(crlf_objs.len(), 1);
        assert_eq!(crlf_objs[0].pack_id, "p-crlf");
        assert_eq!(crlf_commits.len(), 1);
    }

    #[test]
    fn staged_pack_index_ndjson_rejects_malformed_lines() {
        let valid_oid = "a".repeat(40);
        let invalid_cases: Vec<(&str, Vec<u8>)> = vec![
            ("invalid utf-8", vec![0xff, 0xfe, b'\n']),
            ("broken json", b"[\"o\"\n".to_vec()),
            ("json object instead of array", b"{}\n".to_vec()),
            ("empty array", b"[]\n".to_vec()),
            (
                "unknown tag",
                format!(r#"["x","{valid_oid}",1,12,1,2,null]"#).into_bytes(),
            ),
            (
                "invalid object kind 0",
                format!(r#"["o","{valid_oid}",0,12,1,2,null]"#).into_bytes(),
            ),
            (
                "invalid object kind 5",
                format!(r#"["o","{valid_oid}",5,12,1,2,null]"#).into_bytes(),
            ),
            (
                "missing delta_base field",
                format!(r#"["o","{valid_oid}",3,12,1,2]"#).into_bytes(),
            ),
            (
                "extra trailing element in object row",
                format!(r#"["o","{valid_oid}",3,12,1,2,null,"extra"]"#).into_bytes(),
            ),
            (
                "invalid oid hex",
                b"[\"o\",\"not-a-valid-oid\",3,12,1,2,null]\n".to_vec(),
            ),
            (
                "invalid delta_base hex",
                format!(r#"["o","{valid_oid}",3,12,1,2,"bad-hex"]"#).into_bytes(),
            ),
            (
                "missing summary in commit row",
                format!(r#"["c","{valid_oid}","{valid_oid}",[],1,2,"author"]"#).into_bytes(),
            ),
            (
                "extra trailing element in commit row",
                format!(r#"["c","{valid_oid}","{valid_oid}",[],1,2,"author","msg","extra"]"#)
                    .into_bytes(),
            ),
            (
                "invalid parent oid in commit row",
                format!(r#"["c","{valid_oid}","{valid_oid}",["bad"],1,2,"author","msg"]"#)
                    .into_bytes(),
            ),
            (
                "trailing garbage after json array",
                format!(r#"["o","{valid_oid}",3,12,1,2,null] trailing"#).into_bytes(),
            ),
        ];

        for (label, payload) in invalid_cases {
            let err = decode_staged_pack_index_ndjson("p-bad", &payload).unwrap_err();
            assert!(
                matches!(err, PortError::Corrupt(_)),
                "case {label:?} expected PortError::Corrupt, got {err:?}"
            );
        }
    }

    #[test]
    fn prepared_pack_summary_pack_index_serde_round_trips() {
        let inline = PreparedPackSummary {
            pack_id: "p1".into(),
            byte_size: 42,
            object_count: 3,
            index: PackIndex::Inline {
                objects: Vec::new(),
                commits: Vec::new(),
            },
        };
        let inline_json = serde_json::to_value(&inline).unwrap();
        assert_eq!(inline_json["index"]["kind"], "inline");
        assert_eq!(
            serde_json::from_value::<PreparedPackSummary>(inline_json).unwrap(),
            inline
        );

        let spilled = PreparedPackSummary {
            pack_id: "p1".into(),
            byte_size: 42,
            object_count: 3,
            index: PackIndex::Staged {
                index_key: "staging/indexes/did:plc:r/p1.ndjson".into(),
            },
        };
        let spilled_json = serde_json::to_value(&spilled).unwrap();
        assert_eq!(spilled_json["index"]["kind"], "staged");
        assert_eq!(
            spilled_json["index"]["index_key"],
            "staging/indexes/did:plc:r/p1.ndjson"
        );
        assert_eq!(
            serde_json::from_value::<PreparedPackSummary>(spilled_json).unwrap(),
            spilled
        );
    }

    #[test]
    fn archive_compute_request_and_offloaded_compaction_result_round_trip() {
        let repo_did = RepoDid::new("did:plc:repo11111111111111111111").unwrap();
        let git_req = ArchiveComputeRequest {
            repo_did: repo_did.clone(),
            object_format: ObjectFormat::Sha1,
            snapshot_key: "snapshots/a.json".into(),
            refspec: "HEAD".into(),
            prefix: "repo/".into(),
            format: "tar.gz".into(),
            wire: ArchiveWireMode::GitUploadArchive,
        };
        let git_json = serde_json::to_value(&git_req).unwrap();
        assert_eq!(git_json["mode"], "git_upload_archive");
        assert_eq!(
            serde_json::from_value::<ArchiveComputeRequest>(git_json).unwrap(),
            git_req
        );

        let xrpc_req = ArchiveComputeRequest {
            repo_did,
            object_format: ObjectFormat::Sha256,
            snapshot_key: "snapshots/b.json".into(),
            refspec: "main".into(),
            prefix: "repo-main".into(),
            format: "zip".into(),
            wire: ArchiveWireMode::Xrpc {
                visibility: Visibility::Private,
                service_url: "https://knot.example.com".into(),
                if_none_match: Some("\"etag\"".into()),
                if_range: None,
                range: Some("bytes=0-10".into()),
            },
        };
        let xrpc_json = serde_json::to_value(&xrpc_req).unwrap();
        assert_eq!(xrpc_json["mode"], "xrpc");
        assert_eq!(xrpc_json["visibility"], "private");
        assert!(xrpc_json.get("if_range").is_none());
        assert_eq!(
            serde_json::from_value::<ArchiveComputeRequest>(xrpc_json).unwrap(),
            xrpc_req
        );

        let empty_res = OffloadedCompactionResult::default();
        let empty_json = serde_json::to_value(&empty_res).unwrap();
        assert!(empty_json.get("plan").is_none());
        assert_eq!(
            serde_json::from_value::<OffloadedCompactionResult>(empty_json).unwrap(),
            empty_res
        );

        let plan = CompactionPlan {
            new_pack: PackMeta {
                pack_id: "l1-1".into(),
                level: 1,
                byte_size: 100,
                object_count: 5,
                inline_bytes: None,
                state: crate::PackState::Active,
                created_at_secs: 10,
                clean: true,
            },
            objects: crate::CompactionIndex::Staged {
                index_key: "staging/indexes/did:plc:r/l1-1.ndjson".into(),
            },
            retire_pack_ids: vec!["l0-1".into()],
        };
        let swap = plan
            .clone()
            .into_swap_tx(prusik_types::UnixSeconds::new(910));
        assert_eq!(swap.new_pack, plan.new_pack);
        assert_eq!(swap.objects, plan.objects);
        assert_eq!(swap.retire_pack_ids, plan.retire_pack_ids);
        assert_eq!(swap.retiring_at, prusik_types::UnixSeconds::new(910));

        let with_plan = OffloadedCompactionResult {
            summary: CompactionSummary {
                new_pack_id: Some("l1-1".into()),
                packs_retired: 1,
                objects_kept: 5,
                objects_pruned: 2,
                bytes_written: 100,
                bytes_reclaimed: 50,
            },
            plan: Some(plan),
        };
        let plan_json = serde_json::to_value(&with_plan).unwrap();
        assert_eq!(plan_json["plan"]["objects"]["kind"], "staged");
        assert_eq!(
            serde_json::from_value::<OffloadedCompactionResult>(plan_json).unwrap(),
            with_plan
        );
    }
}
