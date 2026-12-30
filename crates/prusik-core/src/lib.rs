#![forbid(unsafe_code)]
//! Cloud-agnostic Tangled 1.0 Knot service orchestrator.
//!
//! Wires `prusik-atrepo`, `prusik-atproto`, `prusik-git`, `prusik-reads`,
//! `prusik-social`, and built-in Git LFS support behind a single
//! framework-agnostic HTTP entrypoint (`KnotService::handle_http`), shared
//! compute executors ([`compute`]), and firehose replay helper
//! ([`subscribe_replay_frames`]).
//!
//! Contains zero runtime/server dependencies (`axum`, `tokio`, `worker`) and
//! compiles cleanly on both native multi-threaded targets (`Send + Sync`) and
//! `wasm32-unknown-unknown`.

mod atproto;
mod auth;
mod config;
mod git;
mod http_types;
mod repo;
mod router;

use std::sync::Arc;

pub use atproto::firehose::{
    FirehoseReplayOutcome, parse_firehose_cursor, stamp_frame_seq, subscribe_replay_frames,
};
pub use atproto::identity::KNOT_VERSION;
pub use auth::ssh_auth;
pub use config::{
    DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES, KnotConfig, KnotSettings, RuntimeProfile,
};
pub use git::compute;
pub use git::compute::{
    ComputeContext, execute_compact, execute_ingest_pack, execute_receive_pack,
    execute_remote_sync, paginate_commits, walk_commit_graph_from_tip,
};
pub use git::http::StreamingReceivePackPlan;
pub use git::lfs::LfsSweepOutcome;
pub use http_types::{
    CoreBody, CoreError, CoreRequest, CoreResponse, CoreResult, finalize_response,
};
use prusik_atproto::IdentityCache;
use prusik_git::PackObjectReader;
use prusik_ports::{
    Clock, Entropy, FirehoseHub, GitMetaReader, GitObjectReader, HostedRepo, HttpClient,
    ObjectStore, RegistryStore, RepoMetaStore, Signer,
};
use prusik_reads::GitReadEngine;
use prusik_types::{KnotId, Nsid, TidClock};
pub use repo::space::sign_space_notify_jwt;
pub use router::is_large_body_route;

/// Git LFS Batch API v1 wire DTOs and constants shared with `prusik-ssh`.
pub mod lfs {
    pub use crate::git::lfs::{
        BATCH_MEDIA_TYPE, BatchAction, BatchActions, BatchObject, BatchObjectError, BatchOperation,
        BatchRef, BatchRequest, BatchResponse, BatchResponseObject, DEFAULT_MAX_OBJECT_BYTES,
        DEFAULT_PRESIGN_EXPIRES_SECS, HASH_ALGO_SHA256, HashAlgo, LFS_GC_GRACE_SECS,
        LFS_UNVERIFIED_GRACE_SECS, LfsOid, LfsSweepOutcome, LfsVerifyRequest, MAX_BATCH_OBJECTS,
        TransferAdapter, VERIFY_TOKEN_EXPIRES_SECS,
    };
}

/// Shared port handles wired into a [`KnotService`].
#[derive(Clone)]
pub struct KnotPorts {
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Arc<dyn RepoMetaStore>,
    pub registry: Arc<dyn RegistryStore>,
    pub firehose: Arc<dyn FirehoseHub>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub signer: Arc<dyn Signer>,
}

/// Complete, cloud-agnostic Tangled 1.0 Knot service orchestrator.
pub struct KnotService {
    pub(crate) config: KnotConfig,
    pub(crate) knot_id: KnotId,
    pub(crate) objects: Arc<dyn ObjectStore>,
    pub(crate) meta: Arc<dyn RepoMetaStore>,
    pub(crate) registry: Arc<dyn RegistryStore>,
    pub(crate) firehose: Arc<dyn FirehoseHub>,
    pub(crate) http: Arc<dyn HttpClient>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entropy: Arc<dyn Entropy>,
    pub(crate) signer: Arc<dyn Signer>,
    pub(crate) identities: Arc<IdentityCache>,
    pub(crate) tid_clock: TidClock,
}

impl KnotService {
    /// Constructs a new [`KnotService`] from configuration and shared port
    /// handles.
    pub fn new(config: KnotConfig, ports: KnotPorts) -> CoreResult<Self> {
        let knot_id = KnotId::from_hostname(&config.hostname)?;
        let plc_url = config.plc_directory_url();
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let identities = Arc::new(IdentityCache::new(plc_url, Arc::clone(&ports.clock)));

        let mut clock_seed = [0u8; 2];
        ports.entropy.fill_bytes(&mut clock_seed)?;
        let tid_clock = TidClock::new(u16::from_le_bytes(clock_seed));

        Ok(Self {
            config,
            knot_id,
            objects: ports.objects,
            meta: ports.meta,
            registry: ports.registry,
            firehose: ports.firehose,
            http: ports.http,
            clock: ports.clock,
            entropy: ports.entropy,
            signer: ports.signer,
            identities,
            tid_clock,
        })
    }

    /// Replaces the service's [`IdentityCache`] (e.g., to reuse a warm
    /// isolate-level DID/handle cache across requests in Cloudflare Workers).
    pub fn with_identity_cache(mut self, identities: Arc<IdentityCache>) -> Self {
        self.identities = identities;
        self
    }

    pub fn config(&self) -> &KnotConfig {
        &self.config
    }

    pub fn knot_id(&self) -> &KnotId {
        &self.knot_id
    }

    pub fn identities_arc(&self) -> Arc<IdentityCache> {
        Arc::clone(&self.identities)
    }

    pub fn http(&self) -> &Arc<dyn HttpClient> {
        &self.http
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn firehose(&self) -> &Arc<dyn FirehoseHub> {
        &self.firehose
    }

    pub fn objects(&self) -> &Arc<dyn ObjectStore> {
        &self.objects
    }

    /// Mints a short-lived (60s) knot-signed ATProto Service JWT for outbound
    /// service-to-service XRPC calls (such as private-space notify webhooks).
    pub(crate) fn sign_service_jwt(&self, audience: &str, lxm: &Nsid) -> CoreResult<String> {
        sign_space_notify_jwt(
            self.signer.as_ref(),
            &self.knot_id,
            self.clock.as_ref(),
            self.entropy.as_ref(),
            audience,
            lxm,
        )
    }

    pub(crate) fn pack_reader(&self, repo: &HostedRepo) -> PackObjectReader {
        let dyn_meta: Arc<dyn GitMetaReader> = Arc::clone(&self.meta) as Arc<dyn GitMetaReader>;
        PackObjectReader::new(
            repo.did.clone(),
            repo.object_format,
            dyn_meta,
            Arc::clone(&self.objects),
            self.config.pack_limits,
        )
    }

    pub(crate) fn read_engine(&self, repo: &HostedRepo) -> GitReadEngine {
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let reader: Arc<dyn GitObjectReader> = Arc::new(self.pack_reader(repo));
        let meta: Arc<dyn GitMetaReader> = Arc::clone(&self.meta) as Arc<dyn GitMetaReader>;
        GitReadEngine::new(repo.did.clone(), reader, meta)
            .with_clock(Arc::clone(&self.clock))
            .with_budgets(self.config.read_budgets)
    }
}

#[cfg(test)]
mod tests;
