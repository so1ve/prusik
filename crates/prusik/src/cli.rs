//! CLI arguments and runners for `prusik serve` and `prusik compute`, plus
//! shared SSH host-key flags and dual-listener cancellation coordination.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, ValueEnum};
use prusik_atproto::K256Signer;
use prusik_core::{DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES, KnotConfig};
use prusik_ports::{ComputeOffload, Entropy};
use prusik_ssh::{
    HostKeySource, InProcessSshBackend, SshBackend, SshError, SshServerConfig, TrustedProxies,
    load_or_generate_host_key, serve as serve_ssh, write_secret_file,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, ObjectFormat, ServiceDid, StorageQuota, lowercase_hex,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{
    ComputeServerState, DEFAULT_COMPACTION_SWEEP_INTERVAL, DEFAULT_MAX_BODY_BYTES,
    HttpComputeOffload, HttpLimits, NativeKnot, ObjectStoreAdapter, OsEntropy, S3Config, serve,
    serve_compute,
};

/// Git object hash format flag for `prusik serve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ObjectFormatArg {
    Sha1,
    Sha256,
}

impl From<ObjectFormatArg> for ObjectFormat {
    fn from(value: ObjectFormatArg) -> Self {
        match value {
            ObjectFormatArg::Sha1 => Self::Sha1,
            ObjectFormatArg::Sha256 => Self::Sha256,
        }
    }
}

/// Shared object-storage and data-directory flags flattened into `prusik serve`
/// and `prusik compute`.
#[derive(Debug, Clone, Args)]
pub struct StorageArgs {
    /// Local directory storing SQLite databases, signing key (if generated),
    /// and local objects.
    #[arg(long, env = "PRUSIK_DATA_DIR", default_value = "./prusik-data")]
    pub data_dir: PathBuf,

    /// S3 or Cloudflare R2 bucket name (switches object storage from local FS
    /// to S3/R2).
    #[arg(long, env = "PRUSIK_S3_BUCKET")]
    pub s3_bucket: Option<String>,

    /// Custom S3/R2 endpoint URL (e.g. https://<account>.r2.cloudflarestorage.com).
    #[arg(long, env = "PRUSIK_S3_ENDPOINT")]
    pub s3_endpoint: Option<String>,

    /// S3/R2 region name.
    #[arg(long, env = "PRUSIK_S3_REGION", default_value = "auto")]
    pub s3_region: String,

    /// S3/R2 access key ID.
    #[arg(long, env = "PRUSIK_S3_ACCESS_KEY_ID")]
    pub s3_access_key_id: Option<String>,

    /// S3/R2 secret access key.
    #[arg(long, env = "PRUSIK_S3_SECRET_ACCESS_KEY", hide_env_values = true)]
    pub s3_secret_access_key: Option<String>,

    /// Allow plain HTTP connections to the S3 endpoint (for local MinIO/Garage
    /// testing).
    #[arg(long, env = "PRUSIK_S3_ALLOW_HTTP", default_value_t = false)]
    pub s3_allow_http: bool,
}

/// Shared SSH host-key and PROXY-protocol flags flattened into both
/// `prusik serve` and `prusik ssh-gateway`.
#[derive(Debug, Clone, Args)]
pub struct SshHostArgs {
    /// OpenSSH/PEM-encoded SSH host private key string.
    #[arg(long, env = "PRUSIK_SSH_HOST_KEY_PEM", hide_env_values = true)]
    pub ssh_host_key_pem: Option<String>,

    /// Path to an SSH host private key file (auto-generates a `0600` Ed25519
    /// key if missing).
    #[arg(long, env = "PRUSIK_SSH_HOST_KEY_FILE")]
    pub ssh_host_key_file: Option<PathBuf>,

    /// Comma-separated list of trusted proxy IPs/CIDRs permitted to send PROXY
    /// protocol v1 headers on SSH connections.
    #[arg(long, env = "PRUSIK_SSH_PROXY_PROTOCOL_FROM", value_delimiter = ',')]
    pub ssh_proxy_protocol_from: Vec<String>,
}

impl SshHostArgs {
    /// Resolves the SSH host key source (`PEM` > `File` > `default_file` >
    /// `Ephemeral`).
    pub(crate) fn resolve_host_key_source(&self, default_file: Option<PathBuf>) -> HostKeySource {
        if let Some(pem) = self
            .ssh_host_key_pem
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            return HostKeySource::Pem(pem.to_owned());
        }
        if let Some(path) = self.ssh_host_key_file.clone().or(default_file) {
            return HostKeySource::File(path);
        }
        HostKeySource::Ephemeral
    }
}

/// Arguments for `prusik serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Address and port to bind the HTTP/WebSocket listener on.
    #[arg(long, env = "PRUSIK_LISTEN", default_value = "127.0.0.1:5556")]
    pub listen: SocketAddr,

    /// Public hostname of this knot (used as did:web:<hostname>).
    #[arg(long, env = "PRUSIK_HOSTNAME", default_value = "localhost")]
    pub hostname: String,

    /// Public base URL advertised in DID documents and clone URLs.
    #[arg(long, env = "PRUSIK_SERVICE_URL")]
    pub service_url: Option<Url>,

    #[command(flatten)]
    pub storage: StorageArgs,

    /// Hex-encoded 32-byte secp256k1 signing secret key.
    #[arg(long, env = "PRUSIK_SIGNING_KEY_HEX", hide_env_values = true)]
    pub signing_key_hex: Option<String>,

    /// Path to a file containing the hex-encoded 32-byte secp256k1 signing
    /// secret key. Defaults to `<data-dir>/signing.key` and is auto-generated
    /// if missing.
    #[arg(long, env = "PRUSIK_SIGNING_KEY_FILE")]
    pub signing_key_file: Option<PathBuf>,

    /// Comma-separated list of knot administrator account DIDs.
    #[arg(long, env = "PRUSIK_ADMINS", value_delimiter = ',')]
    pub admins: Vec<String>,

    /// PLC directory base URL (use "local" for offline / air-gapped testing).
    #[arg(long, env = "PRUSIK_PLC_URL", default_value = "https://plc.directory")]
    pub plc_url: String,

    /// Default Git object hash format for newly created repositories.
    #[arg(
        long,
        env = "PRUSIK_OBJECT_FORMAT",
        value_enum,
        default_value_t = ObjectFormatArg::Sha1
    )]
    pub object_format: ObjectFormatArg,

    /// Allow any authenticated ATProto account to create repositories (default:
    /// admins only).
    #[arg(long, env = "PRUSIK_OPEN_ADMISSION", default_value_t = false)]
    pub open_admission: bool,

    /// Comma-separated relay / AppView crawler hostnames notified on repo
    /// creation.
    #[arg(long, env = "PRUSIK_CRAWLERS", value_delimiter = ',')]
    pub crawlers: Vec<String>,

    /// Contact email advertised by `org.tangled.knot.describeKnot`.
    #[arg(long, env = "PRUSIK_CONTACT_EMAIL")]
    pub contact_email: Option<String>,

    /// Privacy policy URL advertised by `org.tangled.knot.describeKnot`.
    #[arg(long, env = "PRUSIK_PRIVACY_POLICY_URL")]
    pub privacy_policy_url: Option<String>,

    /// Terms of service URL advertised by `org.tangled.knot.describeKnot`.
    #[arg(long, env = "PRUSIK_TERMS_OF_SERVICE_URL")]
    pub terms_of_service_url: Option<String>,

    /// Maximum HTTP request body size in bytes.
    #[arg(
        long,
        env = "PRUSIK_MAX_BODY_BYTES",
        default_value_t = DEFAULT_MAX_BODY_BYTES
    )]
    pub max_body_bytes: usize,

    /// Shared Bearer secret protecting `/_internal/compute/*` endpoints and
    /// authenticating outbound compute-offload requests.
    #[arg(long, env = "PRUSIK_COMPUTE_SECRET", hide_env_values = true)]
    pub compute_secret: Option<String>,

    /// Optional base URL of a dedicated external compute-offload service
    /// (Cloudflare Containers, Cloud Run, AWS Lambda, or split compute node).
    #[arg(long, env = "PRUSIK_COMPUTE_OFFLOAD_URL")]
    pub compute_offload_url: Option<Url>,

    /// Packfile byte threshold above which pushes delegate to
    /// `--compute-offload-url` when configured (default: 8 MiB).
    #[arg(
        long,
        env = "PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES",
        default_value_t = DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES
    )]
    pub compute_offload_threshold_bytes: u64,

    /// Optional HTTP Basic admin secret (`admin:<secret>`) for `prusik admin`,
    /// `createInviteCode`, `repairHandover`, and foster seed endpoints.
    #[arg(long, env = "PRUSIK_ADMIN_SECRET", hide_env_values = true)]
    pub admin_secret: Option<String>,

    /// Optional shared HMAC-SHA256 secret authenticating internal transfer and
    /// repo-access requests from `prusik ssh-gateway`.
    #[arg(long, env = "PRUSIK_SSH_GATEWAY_SECRET", hide_env_values = true)]
    pub ssh_gateway_secret: Option<String>,

    /// Optional address and port to bind the embedded Tangled 1.0 SSH listener
    /// on (disabled when unset).
    #[arg(long, env = "PRUSIK_SSH_LISTEN")]
    pub ssh_listen: Option<SocketAddr>,

    #[command(flatten)]
    pub ssh_host: SshHostArgs,

    /// Comma-separated list of trusted indexer service DIDs allowed to hold
    /// private space read leases and register notify webhooks.
    #[arg(long, env = "PRUSIK_TRUSTED_INDEXERS", value_delimiter = ',')]
    pub trusted_indexers: Vec<String>,

    /// Optional per-repository storage quota in bytes (default: unlimited).
    #[arg(long, env = "PRUSIK_QUOTA_REPO_BYTES")]
    pub quota_repo_bytes: Option<u64>,

    /// Optional per-owner aggregate storage quota in bytes (default:
    /// unlimited).
    #[arg(long, env = "PRUSIK_QUOTA_OWNER_BYTES")]
    pub quota_owner_bytes: Option<u64>,

    /// Periodic interval in seconds for background LSM pack compaction and
    /// retired-pack GC sweeps.
    #[arg(
        long,
        env = "PRUSIK_COMPACTION_INTERVAL_SECS",
        default_value_t = DEFAULT_COMPACTION_SWEEP_INTERVAL.as_secs()
    )]
    pub compaction_interval_secs: u64,

    /// Emit structured JSON log lines instead of human-readable console logs.
    #[arg(long, env = "PRUSIK_LOG_JSON", default_value_t = false)]
    pub log_json: bool,
}

/// Arguments for `prusik compute`.
#[derive(Debug, Args)]
pub struct ComputeArgs {
    /// Address and port to bind the HTTP/1.1 + h2c compute listener on.
    #[arg(long, env = "PRUSIK_LISTEN", default_value = "127.0.0.1:5556")]
    pub listen: SocketAddr,

    /// Shared Bearer secret protecting `/_internal/compute/*` endpoints.
    #[arg(long, env = "PRUSIK_COMPUTE_SECRET", hide_env_values = true)]
    pub compute_secret: String,

    #[command(flatten)]
    pub storage: StorageArgs,

    /// Maximum HTTP request body size in bytes.
    #[arg(
        long,
        env = "PRUSIK_MAX_BODY_BYTES",
        default_value_t = DEFAULT_MAX_BODY_BYTES
    )]
    pub max_body_bytes: usize,

    /// Emit structured JSON log lines instead of human-readable console logs.
    #[arg(long, env = "PRUSIK_LOG_JSON", default_value_t = false)]
    pub log_json: bool,
}

pub(crate) async fn run_until_shutdown<F, Fut, T>(
    shutdown: F,
    work: impl FnOnce(CancellationToken) -> Fut,
) -> T
where
    F: Future<Output = ()> + Send + 'static,
    Fut: Future<Output = T>,
{
    let token = CancellationToken::new();
    let signal_token = token.clone();
    let signal_task = tokio::spawn(async move {
        shutdown.await;
        signal_token.cancel();
    });
    let res = work(token).await;
    signal_task.abort();
    res
}

/// Runs two listeners concurrently under a shared [`CancellationToken`]:
/// external `shutdown` cancels both, and if either listener exits first it
/// cancels the sibling listener so shutdown always completes cleanly.
pub(crate) async fn run_dual_listeners<F, Fut1, Fut2>(
    shutdown: F,
    first: impl FnOnce(CancellationToken) -> Fut1,
    second: impl FnOnce(CancellationToken) -> Fut2,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
    Fut1: Future<Output = Result<(), String>>,
    Fut2: Future<Output = Result<(), String>>,
{
    run_until_shutdown(shutdown, move |token| async move {
        let t1 = token.clone();
        let t2 = token;
        let fut1 = async move {
            let res = first(t1.clone()).await;
            t1.cancel();
            res
        };
        let fut2 = async move {
            let res = second(t2.clone()).await;
            t2.cancel();
            res
        };
        let (r1, r2) = tokio::join!(fut1, fut2);
        r1.and(r2)
    })
    .await
}

fn read_signing_key_file(path: &Path) -> Result<K256Signer, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read signing key {}: {e}", path.display()))?;
    K256Signer::from_hex(&raw).map_err(|e| e.to_string())
}

fn load_or_generate_signer(
    hex_arg: Option<&str>,
    file_arg: Option<&Path>,
    data_dir: &Path,
) -> Result<(K256Signer, String), String> {
    if let Some(hex) = hex_arg.filter(|s| !s.trim().is_empty()) {
        let signer = K256Signer::from_hex(hex).map_err(|e| e.to_string())?;
        return Ok((signer, "env/flag".to_owned()));
    }

    let key_path = file_arg
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data_dir.join("signing.key"));

    if key_path.exists() {
        let signer = read_signing_key_file(&key_path)?;
        return Ok((signer, format!("file:{}", key_path.display())));
    }

    let entropy = OsEntropy;
    let mut bytes = [0u8; 32];
    for _ in 0..64 {
        entropy
            .fill_bytes(&mut bytes)
            .map_err(|e| format!("failed to gather OS entropy: {e}"))?;
        if let Ok(signer) = K256Signer::from_slice(&bytes) {
            let hex = format!("{}\n", lowercase_hex(&bytes));
            match write_secret_file(&key_path, hex.as_bytes()) {
                Ok(()) => {
                    tracing::warn!(
                        path = %key_path.display(),
                        public_key = %signer.multikey(),
                        "generated new secp256k1 knot signing key; back up this file offline so hosted repo DIDs remain recoverable"
                    );
                    return Ok((signer, format!("generated:{}", key_path.display())));
                }
                Err(SshError::Io(err)) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    let winner = read_signing_key_file(&key_path)?;
                    return Ok((winner, format!("file:{}", key_path.display())));
                }
                Err(err) => {
                    return Err(format!(
                        "failed to persist signing key {}: {err}",
                        key_path.display()
                    ));
                }
            }
        }
    }
    Err("failed to generate valid secp256k1 signing key".to_owned())
}

fn build_config(cli: &ServeArgs) -> Result<KnotConfig, String> {
    let service_url = match &cli.service_url {
        Some(url) => url.clone(),
        None => {
            let raw = if cli.hostname.contains(':') {
                format!("http://{}", cli.hostname)
            } else {
                format!("http://{}:{}", cli.hostname, cli.listen.port())
            };
            Url::parse(&raw).map_err(|e| format!("invalid default service URL: {e}"))?
        }
    };

    let mut admins = Vec::new();
    for raw in &cli.admins {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let did =
            AccountDid::new(trimmed).map_err(|e| format!("invalid admin DID {trimmed:?}: {e}"))?;
        admins.push(did);
    }

    let crawlers = cli
        .crawlers
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect();

    let mut trusted_indexers = Vec::new();
    for raw in &cli.trusted_indexers {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let did = ServiceDid::new(trimmed)
            .map_err(|e| format!("invalid trusted indexer DID {trimmed:?}: {e}"))?;
        trusted_indexers.push(did);
    }

    let mut config = KnotConfig::new(&cli.hostname, service_url);
    config.admins = admins;
    config.plc_url = cli.plc_url.clone();
    config.default_object_format = cli.object_format.into();
    config.admission = if cli.open_admission {
        AdmissionPolicy::Open
    } else {
        AdmissionPolicy::Closed
    };
    config.crawlers = crawlers;
    config.contact_email = cli.contact_email.clone();
    config.privacy_policy_url = cli.privacy_policy_url.clone();
    config.terms_of_service_url = cli.terms_of_service_url.clone();
    config.admin_secret = cli
        .admin_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    config.ssh_gateway_secret = cli
        .ssh_gateway_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    config.trusted_indexers = trusted_indexers;
    config.storage_quota = StorageQuota {
        max_repo_bytes: cli.quota_repo_bytes,
        max_owner_bytes: cli.quota_owner_bytes,
    };
    config.compute_offload_threshold_bytes = cli.compute_offload_threshold_bytes;

    if let Some(offload_url) = &cli.compute_offload_url {
        let secret = cli
            .compute_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "--compute-offload-url requires --compute-secret (PRUSIK_COMPUTE_SECRET)".to_owned()
            })?;
        let offload = HttpComputeOffload::new(offload_url.clone(), secret)
            .map_err(|e| format!("invalid compute offload configuration: {e}"))?;
        config.compute_offload = Some(Arc::new(offload) as Arc<dyn ComputeOffload>);
    }

    Ok(config)
}

fn build_object_store(storage: &StorageArgs) -> Result<(ObjectStoreAdapter, String), String> {
    if let Some(bucket) = storage
        .s3_bucket
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let adapter = ObjectStoreAdapter::s3(&S3Config {
            bucket: bucket.to_owned(),
            region: storage.s3_region.clone(),
            endpoint: storage.s3_endpoint.clone(),
            access_key_id: storage.s3_access_key_id.clone(),
            secret_access_key: storage.s3_secret_access_key.clone(),
            allow_http: storage.s3_allow_http,
        })
        .map_err(|e| format!("failed to initialize S3/R2 object store: {e}"))?;
        return Ok((adapter, format!("s3://{bucket}")));
    }

    let objects_dir = storage.data_dir.join("objects");
    let adapter = ObjectStoreAdapter::local_fs(&objects_dir)
        .map_err(|e| format!("failed to initialize local object store: {e}"))?;
    Ok((adapter, format!("local-fs:{}", objects_dir.display())))
}

fn build_compute_state(cli: &ComputeArgs) -> Result<(Arc<ComputeServerState>, String), String> {
    if cli.compute_secret.trim().is_empty() {
        return Err(
            "prusik compute requires a non-empty --compute-secret (PRUSIK_COMPUTE_SECRET)"
                .to_owned(),
        );
    }
    let (objects, storage_desc) = build_object_store(&cli.storage)?;
    let state = ComputeServerState::stateless(
        Arc::new(objects),
        HttpLimits::default(),
        cli.compute_secret.clone(),
        cli.max_body_bytes,
    )
    .map_err(|e| format!("failed to initialize compute server state: {e}"))?;
    Ok((Arc::new(state), storage_desc))
}

/// Runs `prusik compute` until `shutdown` resolves.
pub async fn run_compute<F>(cli: ComputeArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (state, storage_desc) = build_compute_state(&cli)?;
    let listener = TcpListener::bind(cli.listen)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cli.listen))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect local bind addr: {e}"))?;

    tracing::info!(
        mode = "compute",
        listen = %local_addr,
        storage = %storage_desc,
        max_body_bytes = cli.max_body_bytes,
        "prusik compute listening"
    );

    serve_compute(listener, state, shutdown)
        .await
        .map_err(|e| format!("compute server exited with error: {e}"))?;
    tracing::info!("prusik compute stopped cleanly");
    Ok(())
}

/// Runs `prusik serve` (and optional embedded SSH listener) until `shutdown`
/// resolves.
pub async fn run_serve<F>(cli: ServeArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    std::fs::create_dir_all(&cli.storage.data_dir).map_err(|e| {
        format!(
            "failed to create data directory {}: {e}",
            cli.storage.data_dir.display()
        )
    })?;

    let config = build_config(&cli)?;
    let (signer, key_source) = load_or_generate_signer(
        cli.signing_key_hex.as_deref(),
        cli.signing_key_file.as_deref(),
        &cli.storage.data_dir,
    )?;
    let (objects, storage_desc) = build_object_store(&cli.storage)?;

    let knot = Arc::new(
        NativeKnot::open(
            config,
            &cli.storage.data_dir,
            objects,
            HttpLimits::default(),
            signer,
        )
        .map_err(|e| format!("failed to initialize knot service: {e}"))?
        .with_max_body_bytes(cli.max_body_bytes)
        .with_compute_secret(cli.compute_secret.clone())
        .with_compaction_interval(Duration::from_secs(cli.compaction_interval_secs.max(1))),
    );

    let listener = TcpListener::bind(cli.listen)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cli.listen))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect local bind addr: {e}"))?;

    let ssh_setup = match cli.ssh_listen {
        Some(ssh_addr) => {
            let proxies = TrustedProxies::parse_entries(&cli.ssh_host.ssh_proxy_protocol_from)?;
            let host_key_src = cli
                .ssh_host
                .resolve_host_key_source(Some(cli.storage.data_dir.join("ssh_host_ed25519")));
            let (host_key, ssh_key_source) =
                load_or_generate_host_key(&host_key_src).map_err(|e| e.to_string())?;
            let ssh_listener = TcpListener::bind(ssh_addr)
                .await
                .map_err(|e| format!("failed to bind SSH listener {ssh_addr}: {e}"))?;
            let bound_ssh_addr = ssh_listener
                .local_addr()
                .map_err(|e| format!("failed to inspect SSH bind addr: {e}"))?;
            let ssh_backend: Arc<dyn SshBackend> = Arc::new(
                InProcessSshBackend::new(Arc::clone(&knot.service), cli.max_body_bytes)
                    .map_err(|e| e.to_string())?,
            );
            let ssh_cfg = SshServerConfig::new(host_key).with_proxy_protocol_from(proxies);
            Some((
                ssh_listener,
                bound_ssh_addr,
                ssh_key_source,
                ssh_backend,
                ssh_cfg,
            ))
        }
        None => None,
    };

    tracing::info!(
        knot_did = %knot.service.knot_id(),
        public_key = %knot.signer.multikey(),
        key_source = %key_source,
        listen = %local_addr,
        ssh_listen = ?ssh_setup.as_ref().map(|(_, addr, _, _, _)| *addr),
        ssh_key_source = ?ssh_setup.as_ref().map(|(_, _, src, _, _)| src.as_str()),
        service_url = %knot.service.config().service_url,
        data_dir = %cli.storage.data_dir.display(),
        storage = %storage_desc,
        plc_url = %knot.service.config().plc_url,
        object_format = %knot.service.config().default_object_format,
        admission = ?knot.service.config().admission,
        admins = knot.service.config().admins.len(),
        "prusik listening"
    );

    match ssh_setup {
        Some((ssh_listener, _, _, ssh_backend, ssh_cfg)) => {
            run_dual_listeners(
                shutdown,
                |token| async move {
                    serve(listener, knot, token.cancelled_owned())
                        .await
                        .map_err(|e| format!("HTTP server exited with error: {e}"))
                },
                |token| async move {
                    serve_ssh(ssh_listener, ssh_backend, ssh_cfg, token)
                        .await
                        .map_err(|e| format!("SSH server exited with error: {e}"))
                },
            )
            .await?;
        }
        None => {
            serve(listener, knot, shutdown)
                .await
                .map_err(|e| format!("server exited with error: {e}"))?;
        }
    }

    tracing::info!("prusik stopped cleanly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestServeCli {
        #[command(flatten)]
        args: ServeArgs,
    }

    #[derive(Parser)]
    struct TestComputeCli {
        #[command(flatten)]
        args: ComputeArgs,
    }

    #[test]
    fn build_config_validates_dids_offload_secret_and_default_service_url() {
        let defaults = TestServeCli::try_parse_from(["serve"]).unwrap().args;
        let cfg = build_config(&defaults).unwrap();
        assert_eq!(cfg.service_url.as_str(), "http://localhost:5556/");
        assert_eq!(cfg.admission, AdmissionPolicy::Closed);
        assert_eq!(cfg.runtime_profile, prusik_core::RuntimeProfile::Native);

        // --compute-offload-url without --compute-secret fails validation.
        let missing_secret = TestServeCli::try_parse_from([
            "serve",
            "--compute-offload-url",
            "http://127.0.0.1:9090",
        ])
        .unwrap()
        .args;
        assert!(build_config(&missing_secret).is_err());

        // Invalid admin DID fails validation.
        let bad_admin = TestServeCli::try_parse_from(["serve", "--admins", "not-a-did"])
            .unwrap()
            .args;
        assert!(build_config(&bad_admin).is_err());

        // Full custom config succeeds and wires offload client.
        let full = TestServeCli::try_parse_from([
            "serve",
            "--hostname",
            "knot.so1ve.dev",
            "--service-url",
            "https://knot.so1ve.dev",
            "--admins",
            "did:plc:alice,did:plc:bob",
            "--trusted-indexers",
            "did:web:idx1.example.com",
            "--compute-secret",
            "shared-secret",
            "--compute-offload-url",
            "http://127.0.0.1:9090",
            "--open-admission",
            "--object-format",
            "sha256",
        ])
        .unwrap()
        .args;
        let full_cfg = build_config(&full).unwrap();
        assert_eq!(full_cfg.admins.len(), 2);
        assert_eq!(full_cfg.trusted_indexers.len(), 1);
        assert!(full_cfg.compute_offload.is_some());
        assert_eq!(full_cfg.admission, AdmissionPolicy::Open);
        assert_eq!(full_cfg.default_object_format, ObjectFormat::Sha256);
    }

    #[test]
    fn build_compute_state_rejects_blank_secret_and_creates_no_signing_key() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();

        let blank = TestComputeCli::try_parse_from([
            "compute",
            "--compute-secret",
            "   ",
            "--data-dir",
            data_dir,
        ])
        .unwrap()
        .args;
        assert!(build_compute_state(&blank).is_err());

        let valid = TestComputeCli::try_parse_from([
            "compute",
            "--compute-secret",
            "compute-secret-token",
            "--data-dir",
            data_dir,
        ])
        .unwrap()
        .args;
        let (state, storage_desc) = build_compute_state(&valid).unwrap();
        assert_eq!(state.shared_secret.as_deref(), Some("compute-secret-token"));
        assert!(state.meta.is_none());
        assert!(state.registry.is_none());
        assert!(storage_desc.starts_with("local-fs:"));
        assert!(!dir.path().join("signing.key").exists());
    }

    #[test]
    fn ssh_host_key_source_precedence_and_signing_key_atomic_persistence() {
        let dir = tempfile::tempdir().unwrap();

        // PEM > explicit file > default file > ephemeral.
        let empty = SshHostArgs {
            ssh_host_key_pem: None,
            ssh_host_key_file: None,
            ssh_proxy_protocol_from: Vec::new(),
        };
        assert!(matches!(
            empty.resolve_host_key_source(None),
            HostKeySource::Ephemeral
        ));
        assert!(matches!(
            empty.resolve_host_key_source(Some(dir.path().join("ssh_host_ed25519"))),
            HostKeySource::File(p) if p.ends_with("ssh_host_ed25519")
        ));

        let with_pem = SshHostArgs {
            ssh_host_key_pem: Some("PEM-CONTENT".into()),
            ssh_host_key_file: Some(dir.path().join("ignored")),
            ssh_proxy_protocol_from: Vec::new(),
        };
        assert!(matches!(
            with_pem.resolve_host_key_source(None),
            HostKeySource::Pem(p) if p == "PEM-CONTENT"
        ));

        let (first, src1) = load_or_generate_signer(None, None, dir.path()).unwrap();
        assert!(src1.starts_with("generated:"));
        assert!(dir.path().join("signing.key").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::metadata(dir.path().join("signing.key"))
                .unwrap()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (reloaded, src2) = load_or_generate_signer(None, None, dir.path()).unwrap();
        assert!(src2.starts_with("file:"));
        assert_eq!(first.multikey(), reloaded.multikey());

        let explicit_hex = "11".repeat(32);
        let (from_hex, src3) =
            load_or_generate_signer(Some(&explicit_hex), None, dir.path()).unwrap();
        assert_eq!(src3, "env/flag");
        assert_eq!(
            from_hex.multikey(),
            K256Signer::from_slice(&[0x11; 32]).unwrap().multikey()
        );
    }
}
