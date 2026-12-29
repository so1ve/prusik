//! Internal HTTP compute-offload client ([`HttpComputeOffload`]) and Axum
//! server handlers
//! (`/_internal/compute/{ingest-pack,receive-pack,compact,read,remote-sync}`).
//!
//! Powers split-compute topologies including Cloudflare Containers, Google
//! Cloud Run, AWS Lambda, and self-hosted dedicated compute workers.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::fmt;
use std::io::Read as _;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use flate2::read::GzDecoder;
use futures::TryStreamExt;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use prusik_git::{
    CompactionPolicy, DeepenSpec, FetchFilter, GitError, PackBuildRequest, PackObjectReader,
    ReceiveCaps, RefClassification, RemoteAuth, build_pack, compact_packs, discover_remote_refs,
    fetch_remote_pack, ingest_pack, pack_object_key, parse_receive_pack_request,
};
use prusik_ports::{
    BlobListPage, BoxFuture, ByteStream, Clock, CommitGraphPage, CommitGraphQuery, CommitHead,
    CommitRow, CompactionRequest, CompactionSummary, ComputeOffload, Entropy, HeavyIngestRequest,
    HeavyReadKind, HeavyReadRequest, HostedRepo, HttpClient, ListRecordsQuery, ObjectStore,
    OffloadedReceivePackResult, OutboxEntry, PackLocation, PackMeta, PackState, PortError,
    PreparedPackSummary, PrivateOpsPage, PushCommitResult, PushCommitTx, PutOptions,
    ReceivePackCapsDto, RecordCommitResult, RecordCommitTx, RefSnapshot, RegistryStore,
    RejectedRefCommand, RemoteSyncAuth, RemoteSyncRequest, RemoteSyncSummary, RepoGitSnapshot,
    RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding, StoredBlobMeta,
    StoredRecord,
};
use prusik_reads::{
    ArchiveFormat, GetArchiveParams, GetBlameParams, GetDiffParams, GitObjectReader, GitReadEngine,
    ReadsError,
};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, ObjectFormat, ObjectKind, Oid, PackLimits,
    RecordCollection, RecordRkey, RefName, RepoDid, RepoName, RepoRkey, Tid, UnixSeconds,
    Visibility, WireError,
};
use serde::Serialize;
use url::Url;

type ComputeResult<T> = Result<T, Box<WireError>>;

fn map_wire<E: Into<WireError>>(err: E) -> Box<WireError> {
    Box::new(err.into())
}

const DEFAULT_INLINE_PACK_THRESHOLD_BYTES: u64 = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES: u64 = 64 * 1024;

/// Header carrying the target repository DID on
/// `POST /_internal/compute/receive-pack`.
pub const HEADER_REPO_DID: &str = "x-prusik-repo-did";
/// Header carrying the repository Git object format (`sha1` or `sha256`) on
/// `POST /_internal/compute/receive-pack`.
pub const HEADER_OBJECT_FORMAT: &str = "x-prusik-object-format";
/// Optional header carrying the shared object-store key of a JSON-encoded
/// [`RepoGitSnapshot`] on `POST /_internal/compute/receive-pack`.
pub const HEADER_SNAPSHOT_KEY: &str = "x-prusik-snapshot-key";
/// Optional header carrying JSON-encoded [`PackLimits`] on
/// `POST /_internal/compute/receive-pack`.
pub const HEADER_LIMITS: &str = "x-prusik-limits";

/// Read-only in-memory [`RepoMetaStore`] constructed from a
/// [`RepoGitSnapshot`], allowing compute workers to execute pack ingestion,
/// compaction, and heavy reads statelessly against shared object storage with
/// zero local SQLite state.
struct SnapshotRepoMetaStore {
    repo_did: RepoDid,
    snapshot: RepoGitSnapshot,
    default_branch: BranchName,
    objects: HashMap<Oid, PackLocation>,
    commits: HashMap<Oid, CommitRow>,
}

impl SnapshotRepoMetaStore {
    fn new(repo_did: RepoDid, snapshot: RepoGitSnapshot) -> Self {
        let default_branch = snapshot
            .default_branch
            .clone()
            .unwrap_or_else(|| BranchName::new("main").expect("valid default branch"));
        let mut objects = HashMap::with_capacity(snapshot.objects.len());
        for loc in &snapshot.objects {
            objects.insert(loc.oid, loc.clone());
        }
        let mut commits = HashMap::with_capacity(snapshot.commits.len());
        for row in &snapshot.commits {
            commits.insert(row.oid, row.clone());
        }
        Self {
            repo_did,
            snapshot,
            default_branch,
            objects,
            commits,
        }
    }

    fn readonly_unsupported() -> PortError {
        PortError::Unsupported("SnapshotRepoMetaStore is read-only".into())
    }
}

impl RepoMetaStore for SnapshotRepoMetaStore {
    fn create_repo<'a>(&'a self, _repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async { Ok(None) });
        }
        let synthetic = HostedRepo {
            did: self.repo_did.clone(),
            owner: AccountDid::new("did:plc:snapshot").expect("valid synthetic account did"),
            rkey: RepoRkey::new("snapshot").expect("valid synthetic repo rkey"),
            name: RepoName::new("snapshot").expect("valid synthetic repo name"),
            object_format: self.snapshot.object_format,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: self.default_branch.clone(),
            description: None,
            created_at_secs: 0,
        };
        Box::pin(async move { Ok(Some(synthetic)) })
    }

    fn update_repo<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn delete_repo<'a>(&'a self, _repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn commit_push<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn commit_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let snapshot = RefSnapshot {
            default_branch: self.default_branch.clone(),
            refs: self.snapshot.refs.clone(),
        };
        Box::pin(async move { Ok(snapshot) })
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let found = oids
            .iter()
            .map(|oid| self.objects.get(oid).cloned())
            .collect();
        Box::pin(async move { Ok(found) })
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let packs = self.snapshot.packs.clone();
        Box::pin(async move { Ok(packs) })
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async { Ok(None) });
        }
        let row = self.commits.get(&oid).cloned();
        Box::pin(async move { Ok(row) })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let limit = query.limit.max(1) as usize;
        let page = if let Some(tip) = query.tip {
            let mut heap: BinaryHeap<(i64, Reverse<u64>, Oid)> = BinaryHeap::new();
            let mut visited = HashSet::new();
            let mut arrival = 0u64;
            if let Some(first) = self.commits.get(&tip) {
                visited.insert(first.oid);
                arrival += 1;
                heap.push((first.committer_time, Reverse(arrival), first.oid));
            }
            let mut past_cursor = query.cursor.is_none();
            let mut collected = Vec::new();
            while let Some((_, _, oid)) = heap.pop() {
                let Some(row) = self.commits.get(&oid) else {
                    continue;
                };
                for &parent in &row.parents {
                    if visited.insert(parent)
                        && let Some(p_row) = self.commits.get(&parent)
                    {
                        arrival += 1;
                        heap.push((p_row.committer_time, Reverse(arrival), p_row.oid));
                    }
                }
                if !past_cursor {
                    if query.cursor == Some(oid) {
                        past_cursor = true;
                    }
                    continue;
                }
                collected.push(row.clone());
                if collected.len() > limit {
                    break;
                }
            }
            let has_more = collected.len() > limit;
            if has_more {
                collected.truncate(limit);
            }
            let next_cursor = if has_more {
                collected.last().map(|c| c.oid)
            } else {
                None
            };
            CommitGraphPage {
                commits: collected,
                next_cursor,
            }
        } else {
            let mut all: Vec<&CommitRow> = self.commits.values().collect();
            all.sort_by(|a, b| {
                b.committer_time
                    .cmp(&a.committer_time)
                    .then_with(|| a.oid.cmp(&b.oid))
            });
            let mut past_cursor = query.cursor.is_none();
            let mut collected = Vec::new();
            for row in all {
                if !past_cursor {
                    if query.cursor == Some(row.oid) {
                        past_cursor = true;
                    }
                    continue;
                }
                collected.push(row.clone());
                if collected.len() > limit {
                    break;
                }
            }
            let has_more = collected.len() > limit;
            if has_more {
                collected.truncate(limit);
            }
            let next_cursor = if has_more {
                collected.last().map(|c| c.oid)
            } else {
                None
            };
            CommitGraphPage {
                commits: collected,
                next_cursor,
            }
        };
        Box::pin(async move { Ok(page) })
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        if repo != &self.repo_did {
            return Box::pin(async move { Err(PortError::NotFound(repo.as_str().to_owned())) });
        }
        let snapshot = self.snapshot.clone();
        Box::pin(async move { Ok(snapshot) })
    }

    fn record<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _collection: &'a RecordCollection,
        _rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn list_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn all_records<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn collections<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn head<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn export_car<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn register_blob<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn get_blob_meta<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn list_blobs<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _since: Option<&'a Tid>,
        _cursor: Option<&'a str>,
        _limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn admit_jti<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _issuer: &'a AccountDid,
        _jti: &'a str,
        _expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn social_standing<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn get_social_entry<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _collection: &'a RecordCollection,
        _rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn list_social_entries<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn list_private_ops<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _since: Option<&'a Tid>,
        _limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn schedule_compaction<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn outbox_pending<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async { Err(Self::readonly_unsupported()) })
    }
}

enum ResolvedComputeMeta {
    Stateless(Arc<dyn RepoMetaStore>),
    Local(Arc<dyn RepoMetaStore>),
}

impl ResolvedComputeMeta {
    fn store(&self) -> Arc<dyn RepoMetaStore> {
        match self {
            Self::Stateless(store) | Self::Local(store) => Arc::clone(store),
        }
    }

    const fn is_stateless(&self) -> bool {
        matches!(self, Self::Stateless(_))
    }
}

async fn resolve_compute_meta(
    state: &ComputeServerState,
    repo_did: &RepoDid,
    inline_snapshot: Option<RepoGitSnapshot>,
    snapshot_key: Option<String>,
    expected_format: Option<ObjectFormat>,
) -> ComputeResult<ResolvedComputeMeta> {
    let maybe_snapshot = if let Some(snapshot) = inline_snapshot {
        Some(snapshot)
    } else if let Some(key) = snapshot_key {
        let bytes = state
            .objects
            .get(&key)
            .await
            .map_err(map_wire)?
            .ok_or_else(|| {
                Box::new(WireError::not_found(format!(
                    "git snapshot object {key:?} not found"
                )))
            })?;
        let snapshot: RepoGitSnapshot = serde_json::from_slice(&bytes).map_err(|e| {
            Box::new(WireError::invalid_request(format!(
                "invalid git snapshot JSON at {key:?}: {e}"
            )))
        })?;
        Some(snapshot)
    } else {
        None
    };

    match maybe_snapshot {
        Some(snapshot) => {
            if let Some(expected) = expected_format
                && snapshot.object_format != expected
            {
                return Err(Box::new(WireError::invalid_request(format!(
                    "git snapshot object_format {} does not match request format {expected}",
                    snapshot.object_format
                ))));
            }
            let store = Arc::new(SnapshotRepoMetaStore::new(repo_did.clone(), snapshot))
                as Arc<dyn RepoMetaStore>;
            Ok(ResolvedComputeMeta::Stateless(store))
        }
        None => Ok(ResolvedComputeMeta::Local(Arc::clone(&state.meta))),
    }
}

fn receive_caps_to_dto(caps: &ReceiveCaps) -> ReceivePackCapsDto {
    ReceivePackCapsDto {
        report_status: caps.report_status,
        report_status_v2: caps.report_status_v2,
        side_band: caps.side_band,
        side_band_64k: caps.side_band_64k,
        quiet: caps.quiet,
        atomic: caps.atomic,
        push_options: caps.push_options,
        delete_refs: caps.delete_refs,
        ofs_delta: caps.ofs_delta,
        object_format: caps.object_format,
        agent: caps.agent.clone(),
    }
}

fn gunzip_bounded(input: &[u8], limit: usize) -> ComputeResult<Vec<u8>> {
    let mut decoder = GzDecoder::new(input);
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = decoder.read(&mut buf).map_err(|err| {
            Box::new(WireError::invalid_request(format!(
                "invalid gzip body: {err}"
            )))
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err(Box::new(WireError::request_too_large(format!(
                "decompressed receive-pack body exceeds {limit} byte limit"
            ))));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// HTTP client implementation of [`ComputeOffload`] targeting an internal
/// compute service exposing `/_internal/compute/*`.
#[derive(Clone)]
pub struct HttpComputeOffload {
    base_url: Url,
    shared_secret: String,
    client: reqwest::Client,
}

impl fmt::Debug for HttpComputeOffload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpComputeOffload")
            .field("base_url", &self.base_url.as_str())
            .field("shared_secret", &"<redacted>")
            .finish()
    }
}

impl HttpComputeOffload {
    /// Creates a new [`HttpComputeOffload`] client targeting `base_url` with
    /// Bearer `shared_secret`.
    pub fn new(base_url: Url, shared_secret: impl Into<String>) -> Result<Self, PortError> {
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(PortError::InvalidInput(format!(
                "compute offload URL must use http or https scheme, got {:?}",
                base_url.scheme()
            )));
        }
        let shared_secret = shared_secret.into();
        if shared_secret.is_empty() {
            return Err(PortError::InvalidInput(
                "compute offload shared secret must not be empty".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                PortError::Internal(format!("failed to build compute reqwest client: {e}"))
            })?;
        Ok(Self {
            base_url,
            shared_secret,
            client,
        })
    }

    fn endpoint(&self, suffix: &str) -> Result<Url, PortError> {
        let mut url = self.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        let trimmed = url.path().trim_end_matches('/');
        url.set_path(&format!("{trimmed}/{suffix}"));
        Ok(url)
    }

    async fn post_json<Req, Resp>(&self, suffix: &str, payload: &Req) -> Result<Resp, PortError>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
    {
        let url = self.endpoint(suffix)?;
        let resp = self
            .client
            .post(url)
            .bearer_auth(&self.shared_secret)
            .json(payload)
            .send()
            .await
            .map_err(|e| map_compute_reqwest_err(&e))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| map_compute_reqwest_err(&e))?;
        if !status.is_success() {
            return Err(map_compute_http_status(status, &bytes));
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| PortError::Internal(format!("invalid compute response JSON: {e}")))
    }
}

impl ComputeOffload for HttpComputeOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        Box::pin(async move { self.post_json("_internal/compute/ingest-pack", &req).await })
    }

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        Box::pin(async move { self.post_json("_internal/compute/compact", &req).await })
    }

    fn run_heavy_read<'a>(
        &'a self,
        req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async move {
            let url = self.endpoint("_internal/compute/read")?;
            let max_bytes = req.max_response_bytes;
            let resp = self
                .client
                .post(url)
                .bearer_auth(&self.shared_secret)
                .json(&req)
                .send()
                .await
                .map_err(|e| map_compute_reqwest_err(&e))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.bytes().await.unwrap_or_default();
                return Err(map_compute_http_status(status, &body));
            }
            if let Some(limit) = max_bytes
                && resp.content_length().is_some_and(|len| len > limit)
            {
                return Err(PortError::TooLarge { limit });
            }

            let mut received = 0u64;
            let stream = resp
                .bytes_stream()
                .map_err(|e| map_compute_reqwest_err(&e))
                .and_then(move |chunk| {
                    let check = if let Some(limit) = max_bytes {
                        received = received.saturating_add(chunk.len() as u64);
                        if received > limit {
                            Err(PortError::TooLarge { limit })
                        } else {
                            Ok(chunk)
                        }
                    } else {
                        Ok(chunk)
                    };
                    futures::future::ready(check)
                });
            Ok(Box::pin(stream) as ByteStream)
        })
    }

    fn run_remote_sync<'a>(
        &'a self,
        req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
        Box::pin(async move { self.post_json("_internal/compute/remote-sync", &req).await })
    }
}

fn map_compute_reqwest_err(err: &reqwest::Error) -> PortError {
    if err.is_timeout() {
        PortError::Timeout(err.to_string())
    } else {
        PortError::Unavailable(err.to_string())
    }
}

fn map_compute_http_status(status: StatusCode, body: &[u8]) -> PortError {
    let preview: String = String::from_utf8_lossy(body)
        .trim()
        .chars()
        .take(256)
        .collect();
    let msg = if preview.is_empty() {
        format!("compute endpoint returned HTTP {status}")
    } else {
        format!("compute endpoint returned HTTP {status}: {preview}")
    };
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => PortError::Unauthorized(msg),
        StatusCode::NOT_FOUND => PortError::NotFound(msg),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => PortError::InvalidInput(msg),
        StatusCode::CONFLICT => PortError::CasConflict(msg),
        StatusCode::PAYLOAD_TOO_LARGE => PortError::QuotaExceeded(msg),
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            PortError::Unavailable(msg)
        }
        _ => PortError::Internal(msg),
    }
}

/// Shared state backing server-side `/_internal/compute/*` handlers.
#[derive(Clone)]
pub struct ComputeServerState {
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Arc<dyn RepoMetaStore>,
    pub registry: Arc<dyn RegistryStore>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub shared_secret: Option<String>,
    pub compaction_policy: CompactionPolicy,
    pub inline_pack_threshold_bytes: u64,
    pub max_body_bytes: usize,
}

impl ComputeServerState {
    /// Generates a fresh monotonic TID for naming newly ingested or compacted
    /// packs.
    fn next_pack_id(&self) -> String {
        let mut rand_bytes = [0u8; 2];
        let _ = self.entropy.fill_bytes(&mut rand_bytes);
        let clock_id = u16::from_be_bytes(rand_bytes) & 0x03ff;
        Tid::from_parts(self.clock.now_unix_micros(), clock_id)
            .map(|t| t.to_string())
            .unwrap_or_else(|_| format!("pack-{}", self.clock.now_unix_micros()))
    }
}

/// Constant-time byte slice equality (no early exit on mismatch).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let len = a.len().max(b.len());
    for i in 0..len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

fn verify_compute_auth(headers: &HeaderMap, expected: Option<&str>) -> Result<(), Response> {
    let Some(secret) = expected.filter(|s| !s.is_empty()) else {
        return Err(wire_error_response(&WireError::not_found(
            "internal compute offload endpoints are disabled",
        )));
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match provided {
        Some(token) if constant_time_eq(token.as_bytes(), secret.as_bytes()) => Ok(()),
        _ => Err(wire_error_response(&WireError::auth_required(
            "missing or invalid compute bearer token",
        ))),
    }
}

fn wire_error_response(err: &WireError) -> Response {
    let body = serde_json::to_vec(&serde_json::json!({
        "error": err.error.as_ref(),
        "message": err.message,
    }))
    .unwrap_or_default();
    Response::builder()
        .status(err.status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn json_ok_response<T: Serialize>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(err) => wire_error_response(&WireError::internal(format!(
            "failed to serialize compute response: {err}"
        ))),
    }
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    state: &ComputeServerState,
    req: Request,
) -> Result<T, Response> {
    let (parts, body) = req.into_parts();
    verify_compute_auth(&parts.headers, state.shared_secret.as_deref())?;
    let bytes = axum::body::to_bytes(body, state.max_body_bytes)
        .await
        .map_err(|_| {
            wire_error_response(&WireError::request_too_large(format!(
                "compute request body exceeds {} byte limit",
                state.max_body_bytes
            )))
        })?;
    serde_json::from_slice(&bytes)
        .map_err(|e| wire_error_response(&WireError::invalid_request(format!("invalid JSON: {e}"))))
}

/// Builds a standalone Axum [`Router`] exposing the `/_internal/compute/*`
/// endpoints.
pub fn compute_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
        .route("/_internal/compute/ingest-pack", post(handle_ingest_pack))
        .route("/_internal/compute/receive-pack", post(handle_receive_pack))
        .route("/_internal/compute/compact", post(handle_compact))
        .route("/_internal/compute/read", post(handle_heavy_read))
        .route("/_internal/compute/remote-sync", post(handle_remote_sync))
        .with_state(state)
}

/// Axum handler for `POST /_internal/compute/ingest-pack`.
pub async fn handle_ingest_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: HeavyIngestRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_ingest_pack(&state, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err),
    }
}

/// Axum handler for `POST /_internal/compute/receive-pack`.
///
/// Accepts a raw (or `Content-Encoding: gzip`) Git Smart HTTP
/// `git-receive-pack` stream alongside `X-Prusik-Repo-Did`,
/// `X-Prusik-Object-Format`, optional `X-Prusik-Snapshot-Key`, and optional
/// `X-Prusik-Limits` headers.
pub async fn handle_receive_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(resp) = verify_compute_auth(&parts.headers, state.shared_secret.as_deref()) {
        return resp;
    }

    let Some(raw_repo_did) = parts
        .headers
        .get(HEADER_REPO_DID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return wire_error_response(&WireError::invalid_request(format!(
            "missing {HEADER_REPO_DID} header"
        )));
    };
    let repo_did = match RepoDid::new(raw_repo_did) {
        Ok(did) => did,
        Err(err) => {
            return wire_error_response(&WireError::invalid_request(format!(
                "invalid {HEADER_REPO_DID} header: {err}"
            )));
        }
    };

    let Some(raw_format) = parts
        .headers
        .get(HEADER_OBJECT_FORMAT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return wire_error_response(&WireError::invalid_request(format!(
            "missing {HEADER_OBJECT_FORMAT} header"
        )));
    };
    let object_format = match ObjectFormat::from_str(raw_format) {
        Ok(fmt) => fmt,
        Err(err) => {
            return wire_error_response(&WireError::invalid_request(format!(
                "invalid {HEADER_OBJECT_FORMAT} header: {err}"
            )));
        }
    };

    let snapshot_key = parts
        .headers
        .get(HEADER_SNAPSHOT_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let limits = match parts
        .headers
        .get(HEADER_LIMITS)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match serde_json::from_str::<PackLimits>(raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                return wire_error_response(&WireError::invalid_request(format!(
                    "invalid {HEADER_LIMITS} JSON header: {err}"
                )));
            }
        },
        None => PackLimits::native_default(),
    };

    let is_gzip = parts
        .headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("gzip"));

    let Ok(raw_bytes) = axum::body::to_bytes(body, state.max_body_bytes).await else {
        return wire_error_response(&WireError::request_too_large(format!(
            "receive-pack body exceeds {} byte limit",
            state.max_body_bytes
        )));
    };

    let decoded_body = if is_gzip {
        let max_decompressed = state.max_body_bytes.min(
            usize::try_from(
                limits
                    .max_pack_bytes
                    .saturating_add(RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES),
            )
            .unwrap_or(usize::MAX),
        );
        match gunzip_bounded(&raw_bytes, max_decompressed) {
            Ok(vec) => Bytes::from(vec),
            Err(err) => return wire_error_response(&err),
        }
    } else {
        raw_bytes
    };

    match execute_receive_pack(
        &state,
        repo_did,
        object_format,
        snapshot_key,
        limits,
        &decoded_body,
    )
    .await
    {
        Ok(result) => json_ok_response(&result),
        Err(err) => wire_error_response(&err),
    }
}

/// Axum handler for `POST /_internal/compute/compact`.
pub async fn handle_compact(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: CompactionRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_compact(&state, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err),
    }
}

/// Axum handler for `POST /_internal/compute/read`.
pub async fn handle_heavy_read(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: HeavyReadRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_heavy_read(&state, payload).await {
        Ok((content_type, bytes)) => {
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            if let Ok(val) = HeaderValue::from_str(content_type) {
                resp.headers_mut().insert(header::CONTENT_TYPE, val);
            }
            resp
        }
        Err(err) => wire_error_response(&err),
    }
}

/// Axum handler for `POST /_internal/compute/remote-sync`.
pub async fn handle_remote_sync(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: RemoteSyncRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_remote_sync(&state, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err),
    }
}

async fn execute_ingest_pack(
    state: &ComputeServerState,
    req: HeavyIngestRequest,
) -> ComputeResult<PreparedPackSummary> {
    let raw_pack = if let Some(bytes) = req.pack_bytes {
        bytes
    } else if let Some(staging_key) = &req.staging_key {
        state
            .objects
            .get(staging_key)
            .await
            .map_err(map_wire)?
            .ok_or_else(|| {
                Box::new(WireError::not_found(format!(
                    "staged pack object {staging_key:?} not found"
                )))
            })?
    } else {
        return Err(Box::new(WireError::invalid_request(
            "HeavyIngestRequest must provide either pack_bytes or staging_key",
        )));
    };

    let resolved = resolve_compute_meta(
        state,
        &req.repo_did,
        req.git_snapshot,
        req.snapshot_key,
        Some(req.object_format),
    )
    .await?;

    let pack_id = state.next_pack_id();
    let reader = PackObjectReader::new(
        req.repo_did.clone(),
        req.object_format,
        resolved.store(),
        Arc::clone(&state.objects),
        req.limits,
    );
    let required_targets: Vec<Oid> = req
        .ref_commands
        .iter()
        .filter_map(|u| u.transition.new_oid())
        .collect();

    let ingested = ingest_pack(
        &raw_pack,
        &pack_id,
        req.object_format,
        req.limits,
        Some(&reader),
        &required_targets,
    )
    .await
    .map_err(map_wire)?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.repo_did, &pack_id);
    state
        .objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await
        .map_err(map_wire)?;

    Ok(PreparedPackSummary {
        pack_id,
        byte_size,
        object_count: ingested.object_count,
        pack_key: Some(pack_key),
        objects: ingested.objects,
        commits: ingested.commits,
    })
}

async fn execute_receive_pack(
    state: &ComputeServerState,
    repo_did: RepoDid,
    object_format: ObjectFormat,
    snapshot_key: Option<String>,
    limits: PackLimits,
    body: &[u8],
) -> ComputeResult<OffloadedReceivePackResult> {
    let resolved =
        resolve_compute_meta(state, &repo_did, None, snapshot_key, Some(object_format)).await?;

    let parsed = parse_receive_pack_request(body, object_format).map_err(map_wire)?;

    let mut ref_updates = Vec::with_capacity(parsed.commands.len());
    let mut rejected_commands = Vec::new();
    let mut required_targets = Vec::new();

    for cmd in &parsed.commands {
        match &cmd.classification {
            RefClassification::Reserved(_) => {
                rejected_commands.push(RejectedRefCommand {
                    raw_ref: cmd.raw_ref.clone(),
                    reason: "ref namespace is reserved by knot".to_owned(),
                });
            }
            RefClassification::Invalid(_) => {
                rejected_commands.push(RejectedRefCommand {
                    raw_ref: cmd.raw_ref.clone(),
                    reason: "invalid ref name".to_owned(),
                });
            }
            RefClassification::Public(_) => {
                if let Some(upd) = cmd.to_ref_update() {
                    if let Some(new_oid) = upd.transition.new_oid() {
                        required_targets.push(new_oid);
                    }
                    ref_updates.push(upd);
                } else {
                    rejected_commands.push(RejectedRefCommand {
                        raw_ref: cmd.raw_ref.clone(),
                        reason: "empty ref transition".to_owned(),
                    });
                }
            }
        }
    }

    let caps = receive_caps_to_dto(&parsed.caps);
    let push_options = parsed.push_options;

    if (parsed.caps.atomic && !rejected_commands.is_empty())
        || ref_updates.is_empty()
        || parsed.pack.is_empty()
    {
        return Ok(OffloadedReceivePackResult {
            ref_updates,
            rejected_commands,
            caps,
            push_options,
            pack: None,
            unpack_error: None,
        });
    }

    let pack_id = state.next_pack_id();
    let reader = PackObjectReader::new(
        repo_did.clone(),
        object_format,
        resolved.store(),
        Arc::clone(&state.objects),
        limits,
    );

    let ingested = match ingest_pack(
        parsed.pack,
        &pack_id,
        object_format,
        limits,
        Some(&reader),
        &required_targets,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            return Ok(OffloadedReceivePackResult {
                ref_updates,
                rejected_commands,
                caps,
                push_options,
                pack: None,
                unpack_error: Some(err.to_string()),
            });
        }
    };

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&repo_did, &pack_id);
    state
        .objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await
        .map_err(map_wire)?;

    Ok(OffloadedReceivePackResult {
        ref_updates,
        rejected_commands,
        caps,
        push_options,
        pack: Some(PreparedPackSummary {
            pack_id,
            byte_size,
            object_count: ingested.object_count,
            pack_key: Some(pack_key),
            objects: ingested.objects,
            commits: ingested.commits,
        }),
        unpack_error: None,
    })
}

/// Executes an LSM packfile compaction + reachability GC pass for a repository,
/// uploading the consolidated L1 pack (when above `inline_threshold_bytes`).
///
/// When `req.git_snapshot` or `req.snapshot_key` is supplied, operates
/// statelessly without touching `state.meta` and returns `swap_tx: Some(...)`
/// so the authoritative caller (`RepoDO` / primary knot) can commit the swap
/// atomically. When neither is supplied, applies compaction locally against
/// `state.meta` and returns `swap_tx: None`.
pub async fn execute_compact(
    state: &ComputeServerState,
    req: CompactionRequest,
) -> ComputeResult<CompactionSummary> {
    let resolved = resolve_compute_meta(
        state,
        &req.repo_did,
        req.git_snapshot,
        req.snapshot_key,
        None,
    )
    .await?;
    let meta = resolved.store();

    let Some(repo) = meta.get_repo(&req.repo_did).await.map_err(map_wire)? else {
        return Err(Box::new(WireError::repo_not_found("repository not found")));
    };

    let packs = meta.list_packs(&repo.did).await.map_err(map_wire)?;
    let mut active_packs = 0usize;
    let mut old_active_bytes = 0u64;
    for pack in &packs {
        if pack.state == PackState::Active {
            active_packs += 1;
            old_active_bytes = old_active_bytes.saturating_add(pack.byte_size);
        }
    }
    if active_packs == 0 {
        return Ok(CompactionSummary::default());
    }

    let new_pack_id = state.next_pack_id();
    let reader = PackObjectReader::new(
        repo.did.clone(),
        repo.object_format,
        Arc::clone(&meta),
        Arc::clone(&state.objects),
        PackLimits::native_default(),
    );

    let compacted = compact_packs(&reader, &new_pack_id, &req.extra_roots)
        .await
        .map_err(map_wire)?;

    let inline_threshold = req
        .inline_threshold_bytes
        .unwrap_or(state.inline_pack_threshold_bytes);
    if compacted.byte_size > inline_threshold {
        let pack_key = pack_object_key(&repo.did, &new_pack_id);
        state
            .objects
            .put(
                &pack_key,
                compacted.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await
            .map_err(map_wire)?;
    }

    let mut policy = state.compaction_policy;
    if let Some(grace) = req.retire_grace_secs {
        policy.retire_grace_secs = grace;
    }

    let objects_kept = compacted.object_count;
    let objects_pruned = compacted.pruned_objects;
    let bytes_written = compacted.byte_size;
    let packs_retired = compacted.retire_pack_ids.len();
    let bytes_reclaimed = old_active_bytes.saturating_sub(bytes_written);

    let now = UnixSeconds::new(state.clock.now_unix_seconds());
    let swap_tx = compacted.into_swap_tx(now, &policy, inline_threshold);

    let returned_swap_tx = if resolved.is_stateless() {
        Some(swap_tx)
    } else {
        state
            .meta
            .apply_compaction(&repo.did, swap_tx)
            .await
            .map_err(map_wire)?;

        if let Ok(usage) = state.meta.storage_usage(&repo.did).await {
            let _ = state
                .registry
                .update_repo_storage_bytes(&repo.did, usage.total_bytes())
                .await;
        }
        None
    };

    Ok(CompactionSummary {
        new_pack_id: Some(new_pack_id),
        packs_merged: active_packs,
        packs_retired,
        objects_kept,
        objects_pruned,
        bytes_written,
        bytes_reclaimed,
        swap_tx: returned_swap_tx,
    })
}

struct PackReadAdapter(PackObjectReader);

impl GitObjectReader for PackReadAdapter {
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
        Box::pin(async move { self.0.header(oid).await.map_err(map_git_err_to_port) })
    }

    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
        Box::pin(async move {
            self.0
                .read(oid, max_bytes)
                .await
                .map_err(map_git_err_to_port)
        })
    }
}

fn map_git_err_to_port(err: GitError) -> PortError {
    match err {
        GitError::Port(e) => e,
        GitError::LimitExceeded(e) => PortError::TooLarge {
            limit: match e {
                prusik_types::PackLimitExceeded::PackBytes { limit, .. }
                | prusik_types::PackLimitExceeded::ObjectBytes { limit, .. }
                | prusik_types::PackLimitExceeded::TotalInflatedBytes { limit, .. } => limit,
                prusik_types::PackLimitExceeded::Objects { limit, .. }
                | prusik_types::PackLimitExceeded::DeltaDepth { limit, .. } => limit as u64,
            },
        },
        other => PortError::Corrupt(other.to_string()),
    }
}

fn check_response_limit(bytes: &Bytes, max_bytes: Option<u64>) -> ComputeResult<()> {
    if let Some(limit) = max_bytes
        && bytes.len() as u64 > limit
    {
        return Err(Box::new(WireError::request_too_large(format!(
            "compute read response size {} exceeds limit of {limit} bytes",
            bytes.len()
        ))));
    }
    Ok(())
}

async fn execute_heavy_read(
    state: &ComputeServerState,
    req: HeavyReadRequest,
) -> ComputeResult<(&'static str, Bytes)> {
    let resolved = resolve_compute_meta(
        state,
        &req.repo_did,
        req.git_snapshot,
        req.snapshot_key,
        Some(req.object_format),
    )
    .await?;
    let meta = resolved.store();

    let reader = PackObjectReader::new(
        req.repo_did.clone(),
        req.object_format,
        Arc::clone(&meta),
        Arc::clone(&state.objects),
        PackLimits::native_default(),
    );

    match req.kind {
        HeavyReadKind::Archive {
            commit,
            format,
            prefix,
        } => {
            let archive_fmt = ArchiveFormat::parse_xrpc(&format).map_err(map_wire)?;
            let engine = GitReadEngine::new(req.repo_did, PackReadAdapter(reader), meta)
                .with_clock(Arc::clone(&state.clock));
            let archive = engine
                .get_archive(GetArchiveParams {
                    refspec: commit.to_hex(),
                    prefix: prefix.unwrap_or_default(),
                    format: archive_fmt,
                    max_archive_bytes: req.max_response_bytes,
                })
                .await
                .map_err(|err| match err {
                    ReadsError::ArchiveTooLarge { limit } => {
                        Box::new(WireError::request_too_large(format!(
                            "archive exceeds limit of {limit} bytes"
                        )))
                    }
                    other => map_wire(other),
                })?;
            check_response_limit(&archive.bytes, req.max_response_bytes)?;
            Ok((archive.content_type, archive.bytes))
        }
        HeavyReadKind::Blame { commit, path } => {
            let engine = GitReadEngine::new(req.repo_did, PackReadAdapter(reader), meta)
                .with_clock(Arc::clone(&state.clock));
            let blame = engine
                .get_blame(GetBlameParams {
                    refspec: commit.to_hex(),
                    path: path.into_string(),
                })
                .await
                .map_err(map_wire)?;
            let bytes = Bytes::from(serde_json::to_vec(&blame).map_err(|e| {
                Box::new(WireError::internal(format!("blame serialize error: {e}")))
            })?);
            check_response_limit(&bytes, req.max_response_bytes)?;
            Ok(("application/json", bytes))
        }
        HeavyReadKind::Diff { base, head, path } => {
            let engine = GitReadEngine::new(req.repo_did, PackReadAdapter(reader), meta)
                .with_clock(Arc::clone(&state.clock));
            let paths = path.map(|p| vec![p.into_string()]).unwrap_or_default();
            let diff = engine
                .get_diff(GetDiffParams {
                    base: base.map(Oid::to_hex).unwrap_or_default(),
                    head: head.to_hex(),
                    paths,
                })
                .await
                .map_err(map_wire)?;
            let bytes = Bytes::from(serde_json::to_vec(&diff).map_err(|e| {
                Box::new(WireError::internal(format!("diff serialize error: {e}")))
            })?);
            check_response_limit(&bytes, req.max_response_bytes)?;
            Ok(("application/json", bytes))
        }
        HeavyReadKind::UploadPack {
            wants,
            haves,
            filter,
            deepen,
        } => {
            let parsed_filter = match filter {
                Some(spec) if !spec.is_empty() => FetchFilter::parse(&spec).map_err(map_wire)?,
                _ => FetchFilter::None,
            };
            let built = build_pack(
                &reader,
                &PackBuildRequest {
                    wants,
                    haves,
                    filter: parsed_filter,
                    shallow: Vec::new(),
                    deepen: DeepenSpec {
                        depth: deepen,
                        ..DeepenSpec::default()
                    },
                },
            )
            .await
            .map_err(map_wire)?;
            check_response_limit(&built.pack_bytes, req.max_response_bytes)?;
            Ok(("application/x-git-packfile", built.pack_bytes))
        }
    }
}

async fn execute_remote_sync(
    state: &ComputeServerState,
    req: RemoteSyncRequest,
) -> ComputeResult<RemoteSyncSummary> {
    let url = Url::parse(&req.source_url).map_err(|e| {
        Box::new(WireError::invalid_request(format!(
            "invalid remote source URL: {e}"
        )))
    })?;
    let auth = match req.auth {
        RemoteSyncAuth::None => RemoteAuth::None,
        RemoteSyncAuth::Bearer { token } => RemoteAuth::Bearer(token),
        RemoteSyncAuth::Basic { username, password } => RemoteAuth::Basic {
            user: username,
            password,
        },
    };

    let discovery = discover_remote_refs(state.http.as_ref(), &url, &auth)
        .await
        .map_err(map_wire)?;
    if let Some(expected) = req.object_format
        && expected != discovery.object_format
    {
        return Err(Box::new(WireError::invalid_request(format!(
            "remote repository uses {}, expected {expected}",
            discovery.object_format
        ))));
    }

    let mut refs = BTreeMap::new();
    let mut seen_wants = HashSet::new();
    let mut wants = Vec::new();
    for remote_ref in &discovery.refs {
        let Some(oid) = remote_ref.oid else {
            continue;
        };
        if !req.ref_prefixes.is_empty()
            && !req
                .ref_prefixes
                .iter()
                .any(|prefix| remote_ref.name.starts_with(prefix))
        {
            continue;
        }
        if let Ok(ref_name) = RefName::new(&remote_ref.name) {
            refs.insert(ref_name, oid);
            if !oid.is_null() && seen_wants.insert(oid) {
                wants.push(oid);
            }
        }
    }

    let default_branch = discovery.default_branch();
    if wants.is_empty() {
        return Ok(RemoteSyncSummary {
            object_format: discovery.object_format,
            default_branch,
            pack: None,
            refs,
        });
    }

    let pack_bytes = fetch_remote_pack(
        state.http.as_ref(),
        &url,
        &auth,
        &discovery,
        &wants,
        &[],
        &req.limits,
    )
    .await
    .map_err(map_wire)?;

    let pack_id = state.next_pack_id();
    let ingested = ingest_pack(
        &pack_bytes,
        &pack_id,
        discovery.object_format,
        req.limits,
        None,
        &wants,
    )
    .await
    .map_err(map_wire)?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.repo_did, &pack_id);
    state
        .objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await
        .map_err(map_wire)?;

    Ok(RemoteSyncSummary {
        object_format: discovery.object_format,
        default_branch,
        pack: Some(PreparedPackSummary {
            pack_id,
            byte_size,
            object_count: ingested.object_count,
            pack_key: Some(pack_key),
            objects: ingested.objects,
            commits: ingested.commits,
        }),
        refs,
    })
}

/// Default inline pack size threshold (64 KiB) used when building
/// [`ComputeServerState`].
pub const DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES: u64 = DEFAULT_INLINE_PACK_THRESHOLD_BYTES;

#[cfg(test)]
mod tests {
    use prusik_git::{compute_object_oid, write_pack_from_objects};
    use prusik_ports::HostedRepo;
    use prusik_types::{
        AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoName, RepoRkey, Visibility,
    };
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    use super::*;
    use crate::{
        HttpLimits, ObjectStoreAdapter, OsEntropy, ReqwestHttpClient, SqliteRegistryStore,
        SqliteRepoMetaStore, SystemClock,
    };

    fn test_compute_state(secret: Option<&str>) -> Arc<ComputeServerState> {
        Arc::new(ComputeServerState {
            objects: Arc::new(ObjectStoreAdapter::in_memory()),
            meta: Arc::new(SqliteRepoMetaStore::in_memory()),
            registry: Arc::new(SqliteRegistryStore::in_memory().unwrap()),
            http: Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: secret.map(str::to_owned),
            compaction_policy: CompactionPolicy::default(),
            inline_pack_threshold_bytes: DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES,
            max_body_bytes: crate::DEFAULT_MAX_BODY_BYTES,
        })
    }

    #[test]
    fn constant_time_eq_compares_lengths_and_bytes() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn compute_endpoints_return_404_when_disabled_and_401_on_bad_auth() {
        let disabled = compute_router(test_compute_state(None));
        let resp = disabled
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer anything")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let enabled = compute_router(test_compute_state(Some("s3cr3t-compute")));
        let no_auth = enabled
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

        let wrong_auth = enabled
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_auth.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn http_compute_offload_client_roundtrips_ingest_and_read() {
        let state = test_compute_state(Some("top-secret-key"));
        let repo = HostedRepo {
            did: RepoDid::new("did:plc:computerepo").unwrap(),
            owner: AccountDid::new("did:plc:alice").unwrap(),
            rkey: RepoRkey::new("demo").unwrap(),
            name: RepoName::new("demo").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 1_700_000_000,
        };
        state.meta.create_repo(repo.clone()).await.unwrap();
        state.registry.register_repo(repo.clone()).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = compute_router(Arc::clone(&state));
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = Url::parse(&format!("http://{addr}")).unwrap();
        let client = HttpComputeOffload::new(base_url, "top-secret-key").unwrap();
        assert!(!format!("{client:?}").contains("top-secret-key"));

        // Build a valid single-blob pack and offload ingestion.
        let blob = b"hello offloaded compute!\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob);
        let (pack_bytes, _) =
            write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, blob.as_slice())])
                .unwrap();

        let summary = client
            .ingest_heavy_pack(HeavyIngestRequest {
                repo_did: repo.did.clone(),
                object_format: ObjectFormat::Sha1,
                staging_key: None,
                pack_bytes: Some(pack_bytes),
                ref_commands: Vec::new(),
                limits: PackLimits::native_default(),
                git_snapshot: None,
                snapshot_key: None,
            })
            .await
            .unwrap();
        assert_eq!(summary.object_count, 1);
        assert_eq!(summary.objects.len(), 1);
        assert_eq!(summary.objects[0].oid, blob_oid);
        let stored_key = summary.pack_key.as_deref().unwrap();
        assert!(state.objects.head(stored_key).await.unwrap().is_some());

        // Bad client secret is rejected with PortError::Unauthorized.
        let bad_client =
            HttpComputeOffload::new(Url::parse(&format!("http://{addr}")).unwrap(), "wrong")
                .unwrap();
        let err = bad_client
            .run_compaction(CompactionRequest {
                repo_did: repo.did.clone(),
                extra_roots: Vec::new(),
                inline_threshold_bytes: None,
                retire_grace_secs: None,
                git_snapshot: None,
                snapshot_key: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, PortError::Unauthorized(_)));

        // `/_internal/compute/receive-pack` rejects unauthenticated calls.
        let http_client = reqwest::Client::new();
        let unauth_rp = http_client
            .post(format!("http://{addr}/_internal/compute/receive-pack"))
            .header(HEADER_REPO_DID, repo.did.as_str())
            .header(HEADER_OBJECT_FORMAT, "sha1")
            .body(Vec::new())
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_rp.status(), StatusCode::UNAUTHORIZED);

        server_task.abort();
    }
}
