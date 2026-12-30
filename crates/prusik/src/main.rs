#![forbid(unsafe_code)]
//! Unified Tangled 1.0 Knot binary (`prusik`):
//! - `prusik serve`: full Knot HTTP/WebSocket (and optional embedded SSH)
//!   server
//! - `prusik compute`: stateless compute-offload node
//! - `prusik ssh-gateway`: stateless SSH gateway (and optional Topology B
//!   HTTP/WebSocket reverse proxy)
//! - `prusik admin`: remote Knot administration CLI

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use prusik::admin::AdminArgs;
use prusik::ssh_gateway::SshGatewayArgs;
use prusik::{
    ComputeServerState, DEFAULT_COMPACTION_SWEEP_INTERVAL, DEFAULT_MAX_BODY_BYTES,
    HttpComputeOffload, HttpLimits, NativeKnot, ObjectStoreAdapter, OsEntropy, S3Config, serve,
    serve_compute,
};
use prusik_atproto::K256Signer;
use prusik_core::{DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES, KnotConfig};
use prusik_ports::{ComputeOffload, Entropy};
use prusik_ssh::{
    HostKeySource, InProcessSshBackend, SshBackend, SshServerConfig, TrustedProxies,
    load_or_generate_host_key, serve as serve_ssh,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, ObjectFormat, ServiceDid, StorageQuota, lowercase_hex,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ObjectFormatArg {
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

#[derive(Debug, Parser)]
#[command(
    name = "prusik",
    version,
    about = "Tangled 1.0 Knot server, compute worker, SSH gateway, and administration CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the Tangled 1.0 Knot HTTP/WebSocket (and optional SSH) server.
    Serve(Box<ServeArgs>),
    /// Run a stateless compute-offload node (`/xrpc/_health` and
    /// `/_internal/compute/*`).
    Compute(Box<ComputeArgs>),
    /// Run the stateless Tangled 1.0 SSH gateway (and optional HTTP/WebSocket
    /// reverse proxy).
    SshGateway(Box<SshGatewayArgs>),
    /// Administer a running Tangled 1.0 Knot remotely over XRPC.
    Admin(AdminArgs),
}

#[derive(Debug, Clone, Args)]
struct StorageArgs {
    /// Local directory storing SQLite databases, signing key (if generated),
    /// and local objects.
    #[arg(long, env = "PRUSIK_DATA_DIR", default_value = "./prusik-data")]
    data_dir: PathBuf,

    /// S3 or Cloudflare R2 bucket name (switches object storage from local FS
    /// to S3/R2).
    #[arg(long, env = "PRUSIK_S3_BUCKET")]
    s3_bucket: Option<String>,

    /// Custom S3/R2 endpoint URL (e.g. https://<account>.r2.cloudflarestorage.com).
    #[arg(long, env = "PRUSIK_S3_ENDPOINT")]
    s3_endpoint: Option<String>,

    /// S3/R2 region name.
    #[arg(long, env = "PRUSIK_S3_REGION", default_value = "auto")]
    s3_region: String,

    /// S3/R2 access key ID.
    #[arg(long, env = "PRUSIK_S3_ACCESS_KEY_ID")]
    s3_access_key_id: Option<String>,

    /// S3/R2 secret access key.
    #[arg(long, env = "PRUSIK_S3_SECRET_ACCESS_KEY", hide_env_values = true)]
    s3_secret_access_key: Option<String>,

    /// Allow plain HTTP connections to the S3 endpoint (for local MinIO/Garage
    /// testing).
    #[arg(long, env = "PRUSIK_S3_ALLOW_HTTP", default_value_t = false)]
    s3_allow_http: bool,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Address and port to bind the HTTP/WebSocket listener on.
    #[arg(long, env = "PRUSIK_LISTEN", default_value = "127.0.0.1:5556")]
    listen: SocketAddr,

    /// Public hostname of this knot (used as did:web:<hostname>).
    #[arg(long, env = "PRUSIK_HOSTNAME", default_value = "localhost")]
    hostname: String,

    /// Public base URL advertised in DID documents and clone URLs.
    #[arg(long, env = "PRUSIK_SERVICE_URL")]
    service_url: Option<Url>,

    #[command(flatten)]
    storage: StorageArgs,

    /// Hex-encoded 32-byte secp256k1 signing secret key.
    #[arg(long, env = "PRUSIK_SIGNING_KEY_HEX", hide_env_values = true)]
    signing_key_hex: Option<String>,

    /// Path to a file containing the hex-encoded 32-byte secp256k1 signing
    /// secret key. Defaults to `<data-dir>/signing.key` and is auto-generated
    /// if missing.
    #[arg(long, env = "PRUSIK_SIGNING_KEY_FILE")]
    signing_key_file: Option<PathBuf>,

    /// Comma-separated list of knot administrator account DIDs.
    #[arg(long, env = "PRUSIK_ADMINS", value_delimiter = ',')]
    admins: Vec<String>,

    /// PLC directory base URL (use "local" for offline / air-gapped testing).
    #[arg(long, env = "PRUSIK_PLC_URL", default_value = "https://plc.directory")]
    plc_url: String,

    /// Default Git object hash format for newly created repositories.
    #[arg(
        long,
        env = "PRUSIK_OBJECT_FORMAT",
        value_enum,
        default_value_t = ObjectFormatArg::Sha1
    )]
    object_format: ObjectFormatArg,

    /// Allow any authenticated ATProto account to create repositories (default:
    /// admins only).
    #[arg(long, env = "PRUSIK_OPEN_ADMISSION", default_value_t = false)]
    open_admission: bool,

    /// Comma-separated relay / AppView crawler hostnames notified on repo
    /// creation.
    #[arg(long, env = "PRUSIK_CRAWLERS", value_delimiter = ',')]
    crawlers: Vec<String>,

    /// Contact email advertised by `org.tangled.knot.describeKnot`.
    #[arg(long, env = "PRUSIK_CONTACT_EMAIL")]
    contact_email: Option<String>,

    /// Privacy policy URL advertised by `org.tangled.knot.describeKnot`.
    #[arg(long, env = "PRUSIK_PRIVACY_POLICY_URL")]
    privacy_policy_url: Option<String>,

    /// Terms of service URL advertised by `org.tangled.knot.describeKnot`.
    #[arg(long, env = "PRUSIK_TERMS_OF_SERVICE_URL")]
    terms_of_service_url: Option<String>,

    /// Maximum HTTP request body size in bytes.
    #[arg(
        long,
        env = "PRUSIK_MAX_BODY_BYTES",
        default_value_t = DEFAULT_MAX_BODY_BYTES
    )]
    max_body_bytes: usize,

    /// Shared Bearer secret protecting `/_internal/compute/*` endpoints and
    /// authenticating outbound compute-offload requests.
    #[arg(long, env = "PRUSIK_COMPUTE_SECRET", hide_env_values = true)]
    compute_secret: Option<String>,

    /// Optional base URL of a dedicated external compute-offload service
    /// (Cloudflare Containers, Cloud Run, AWS Lambda, or split compute node).
    #[arg(long, env = "PRUSIK_COMPUTE_OFFLOAD_URL")]
    compute_offload_url: Option<Url>,

    /// Packfile byte threshold above which pushes delegate to
    /// `--compute-offload-url` when configured (default: 8 MiB).
    #[arg(
        long,
        env = "PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES",
        default_value_t = DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES
    )]
    compute_offload_threshold_bytes: u64,

    /// Optional HTTP Basic admin secret (`admin:<secret>`) for `prusik admin`,
    /// `createInviteCode`, `repairHandover`, and foster seed endpoints.
    #[arg(long, env = "PRUSIK_ADMIN_SECRET", hide_env_values = true)]
    admin_secret: Option<String>,

    /// Optional shared HMAC-SHA256 secret authenticating internal transfer and
    /// repo-access requests from `prusik ssh-gateway`.
    #[arg(long, env = "PRUSIK_SSH_GATEWAY_SECRET", hide_env_values = true)]
    ssh_gateway_secret: Option<String>,

    /// Optional address and port to bind the embedded Tangled 1.0 SSH listener
    /// on (disabled when unset).
    #[arg(long, env = "PRUSIK_SSH_LISTEN")]
    ssh_listen: Option<SocketAddr>,

    /// OpenSSH/PEM-encoded SSH host private key string for the embedded SSH
    /// server.
    #[arg(long, env = "PRUSIK_SSH_HOST_KEY_PEM", hide_env_values = true)]
    ssh_host_key_pem: Option<String>,

    /// Path to the embedded SSH host private key file. Defaults to
    /// `<data-dir>/ssh_host_ed25519` (auto-generated with mode `0600` when
    /// missing) if `--ssh-listen` is set and `--ssh-host-key-pem` is unset.
    #[arg(long, env = "PRUSIK_SSH_HOST_KEY_FILE")]
    ssh_host_key_file: Option<PathBuf>,

    /// Comma-separated list of trusted proxy IPs/CIDRs permitted to send PROXY
    /// protocol v1 headers to the embedded SSH server.
    #[arg(long, env = "PRUSIK_SSH_PROXY_PROTOCOL_FROM", value_delimiter = ',')]
    ssh_proxy_protocol_from: Vec<String>,

    /// Comma-separated list of trusted indexer service DIDs allowed to hold
    /// private space read leases and register notify webhooks.
    #[arg(long, env = "PRUSIK_TRUSTED_INDEXERS", value_delimiter = ',')]
    trusted_indexers: Vec<String>,

    /// Optional per-repository storage quota in bytes (default: unlimited).
    #[arg(long, env = "PRUSIK_QUOTA_REPO_BYTES")]
    quota_repo_bytes: Option<u64>,

    /// Optional per-owner aggregate storage quota in bytes (default:
    /// unlimited).
    #[arg(long, env = "PRUSIK_QUOTA_OWNER_BYTES")]
    quota_owner_bytes: Option<u64>,

    /// Periodic interval in seconds for background LSM pack compaction and
    /// retired-pack GC sweeps.
    #[arg(
        long,
        env = "PRUSIK_COMPACTION_INTERVAL_SECS",
        default_value_t = DEFAULT_COMPACTION_SWEEP_INTERVAL.as_secs()
    )]
    compaction_interval_secs: u64,

    /// Emit structured JSON log lines instead of human-readable console logs.
    #[arg(long, env = "PRUSIK_LOG_JSON", default_value_t = false)]
    log_json: bool,
}

#[derive(Debug, Args)]
struct ComputeArgs {
    /// Address and port to bind the HTTP/1.1 + h2c compute listener on.
    #[arg(long, env = "PRUSIK_LISTEN", default_value = "127.0.0.1:5556")]
    listen: SocketAddr,

    /// Shared Bearer secret protecting `/_internal/compute/*` endpoints.
    #[arg(long, env = "PRUSIK_COMPUTE_SECRET", hide_env_values = true)]
    compute_secret: String,

    #[command(flatten)]
    storage: StorageArgs,

    /// Maximum HTTP request body size in bytes.
    #[arg(
        long,
        env = "PRUSIK_MAX_BODY_BYTES",
        default_value_t = DEFAULT_MAX_BODY_BYTES
    )]
    max_body_bytes: usize,

    /// Emit structured JSON log lines instead of human-readable console logs.
    #[arg(long, env = "PRUSIK_LOG_JSON", default_value_t = false)]
    log_json: bool,
}

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("prusik=info,prusik_ssh=info,tower_http=info"));
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

fn write_key_file(path: &Path, secret_bytes: &[u8; 32]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create key dir {}: {e}", parent.display()))?;
    }
    let hex = format!("{}\n", lowercase_hex(secret_bytes));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create signing key file {}: {e}", path.display()))?;
    file.write_all(hex.as_bytes())
        .map_err(|e| format!("failed to write signing key file {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync signing key file {}: {e}", path.display()))?;
    Ok(())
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
        let raw = std::fs::read_to_string(&key_path)
            .map_err(|e| format!("failed to read signing key {}: {e}", key_path.display()))?;
        let signer = K256Signer::from_hex(&raw).map_err(|e| e.to_string())?;
        return Ok((signer, format!("file:{}", key_path.display())));
    }

    let entropy = OsEntropy;
    let mut bytes = [0u8; 32];
    for _ in 0..64 {
        entropy
            .fill_bytes(&mut bytes)
            .map_err(|e| format!("failed to gather OS entropy: {e}"))?;
        if let Ok(signer) = K256Signer::from_slice(&bytes) {
            write_key_file(&key_path, &bytes)?;
            tracing::warn!(
                path = %key_path.display(),
                public_key = %signer.multikey(),
                "generated new secp256k1 knot signing key; back up this file offline so hosted repo DIDs remain recoverable"
            );
            return Ok((signer, format!("generated:{}", key_path.display())));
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

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("received SIGINT, initiating graceful shutdown");
        }
        _ = terminate => {
            tracing::info!("received SIGTERM, initiating graceful shutdown");
        }
    }
}

fn resolve_ssh_host_key_source(cli: &ServeArgs) -> HostKeySource {
    if let Some(pem) = cli
        .ssh_host_key_pem
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        return HostKeySource::Pem(pem.to_owned());
    }
    let path = cli
        .ssh_host_key_file
        .clone()
        .unwrap_or_else(|| cli.storage.data_dir.join("ssh_host_ed25519"));
    HostKeySource::File(path)
}

async fn wait_for_watch_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

async fn run_compute(cli: ComputeArgs) -> Result<(), String> {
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

    serve_compute(listener, state, shutdown_signal())
        .await
        .map_err(|e| format!("compute server exited with error: {e}"))?;
    tracing::info!("prusik compute stopped cleanly");
    Ok(())
}

async fn run_serve(cli: ServeArgs) -> Result<(), String> {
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
            let proxies = TrustedProxies::parse_entries(&cli.ssh_proxy_protocol_from)?;
            let host_key_src = resolve_ssh_host_key_source(&cli);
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
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let signal_tx = shutdown_tx.clone();
            let signal_task = tokio::spawn(async move {
                shutdown_signal().await;
                let _ = signal_tx.send(true);
            });

            let http_shutdown = shutdown_rx.clone();
            let http_tx = shutdown_tx.clone();
            let ssh_tx = shutdown_tx;

            let http_fut = async move {
                let res = serve(listener, knot, wait_for_watch_shutdown(http_shutdown))
                    .await
                    .map_err(|e| format!("HTTP server exited with error: {e}"));
                let _ = http_tx.send(true);
                res
            };
            let ssh_fut = async move {
                let res = serve_ssh(ssh_listener, ssh_backend, ssh_cfg, shutdown_rx)
                    .await
                    .map_err(|e| format!("SSH server exited with error: {e}"));
                let _ = ssh_tx.send(true);
                res
            };

            let (http_res, ssh_res) = tokio::join!(http_fut, ssh_fut);
            signal_task.abort();
            http_res.and(ssh_res)?;
        }
        None => {
            serve(listener, knot, shutdown_signal())
                .await
                .map_err(|e| format!("server exited with error: {e}"))?;
        }
    }

    tracing::info!("prusik stopped cleanly");
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => {
            init_tracing(args.log_json);
            if let Err(err) = run_serve(*args).await {
                tracing::error!(error = %err, "prusik serve startup failed");
                std::process::exit(1);
            }
        }
        Command::Compute(args) => {
            init_tracing(args.log_json);
            if let Err(err) = run_compute(*args).await {
                tracing::error!(error = %err, "prusik compute startup failed");
                std::process::exit(1);
            }
        }
        Command::SshGateway(args) => {
            init_tracing(args.log_json);
            if let Err(err) = prusik::ssh_gateway::run(*args, shutdown_signal()).await {
                tracing::error!(error = %err, "prusik ssh-gateway startup failed");
                std::process::exit(1);
            }
        }
        Command::Admin(args) => match prusik::admin::run(&args).await {
            Ok(output) => {
                if !output.is_empty() {
                    println!("{output}");
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;
    use prusik::admin::{AdminCommand, MemberCommand, UserCommand};
    use prusik::ssh_gateway::resolve_host_key_source as resolve_gateway_host_key_source;

    use super::*;

    fn parse_serve(args: &[&str]) -> ServeArgs {
        match Cli::try_parse_from(args).unwrap().command {
            Command::Serve(serve) => *serve,
            other => panic!("expected serve command, got {other:?}"),
        }
    }

    fn parse_compute(args: &[&str]) -> ComputeArgs {
        match Cli::try_parse_from(args).unwrap().command {
            Command::Compute(compute) => *compute,
            other => panic!("expected compute command, got {other:?}"),
        }
    }

    fn parse_ssh_gateway(args: &[&str]) -> SshGatewayArgs {
        match Cli::try_parse_from(args).unwrap().command {
            Command::SshGateway(gw) => *gw,
            other => panic!("expected ssh-gateway command, got {other:?}"),
        }
    }

    fn parse_admin(args: &[&str]) -> AdminArgs {
        match Cli::try_parse_from(args).unwrap().command {
            Command::Admin(admin) => admin,
            other => panic!("expected admin command, got {other:?}"),
        }
    }

    #[test]
    fn cli_definition_is_valid_and_requires_explicit_subcommand() {
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["prusik"]).is_err());
    }

    #[test]
    fn serve_subcommand_parses_all_flags_and_rejects_removed_flags() {
        let cli = parse_serve(&[
            "prusik",
            "serve",
            "--listen",
            "0.0.0.0:7000",
            "--hostname",
            "knot.so1ve.dev",
            "--service-url",
            "https://knot.so1ve.dev",
            "--admins",
            "did:plc:alice,did:plc:bob",
            "--plc-url",
            "local",
            "--object-format",
            "sha256",
            "--open-admission",
            "--crawlers",
            "bsky.network,relay.tangled.org",
            "--contact-email",
            "ops@so1ve.dev",
            "--compute-secret",
            "shared-compute-secret",
            "--compute-offload-url",
            "http://127.0.0.1:9090",
            "--compute-offload-threshold-bytes",
            "1048576",
            "--admin-secret",
            "admin-pw",
            "--ssh-gateway-secret",
            "ssh-gw-hmac-secret",
            "--ssh-listen",
            "0.0.0.0:2222",
            "--ssh-proxy-protocol-from",
            "127.0.0.1,10.0.0.0/8",
            "--trusted-indexers",
            "did:web:idx1.example.com,did:web:idx2.example.com",
            "--quota-repo-bytes",
            "536870912",
            "--quota-owner-bytes",
            "2147483648",
            "--compaction-interval-secs",
            "120",
        ]);
        let cfg = build_config(&cli).unwrap();
        assert_eq!(cli.listen.to_string(), "0.0.0.0:7000");
        assert_eq!(cfg.hostname, "knot.so1ve.dev");
        assert_eq!(cfg.service_url.as_str(), "https://knot.so1ve.dev/");
        assert_eq!(cfg.admins.len(), 2);
        assert_eq!(cfg.plc_url, "local");
        assert_eq!(cfg.default_object_format, ObjectFormat::Sha256);
        assert_eq!(cfg.admission, AdmissionPolicy::Open);
        assert_eq!(cfg.crawlers, vec!["bsky.network", "relay.tangled.org"]);
        assert_eq!(cfg.contact_email.as_deref(), Some("ops@so1ve.dev"));
        assert!(cfg.compute_offload.is_some());
        assert_eq!(cfg.compute_offload_threshold_bytes, 1_048_576);
        assert_eq!(cfg.admin_secret.as_deref(), Some("admin-pw"));
        assert_eq!(
            cfg.ssh_gateway_secret.as_deref(),
            Some("ssh-gw-hmac-secret")
        );
        assert_eq!(cli.ssh_listen.unwrap().to_string(), "0.0.0.0:2222");
        assert_eq!(cli.ssh_proxy_protocol_from, vec!["127.0.0.1", "10.0.0.0/8"]);
        assert!(matches!(
            resolve_ssh_host_key_source(&cli),
            HostKeySource::File(path) if path.ends_with("ssh_host_ed25519")
        ));
        assert_eq!(cfg.trusted_indexers.len(), 2);
        assert_eq!(cfg.storage_quota.max_repo_bytes, Some(536_870_912));
        assert_eq!(cfg.storage_quota.max_owner_bytes, Some(2_147_483_648));
        assert_eq!(cfg.runtime_profile, prusik_core::RuntimeProfile::Native);
        assert_eq!(cli.compaction_interval_secs, 120);

        let default_cli = parse_serve(&["prusik", "serve"]);
        let default_cfg = build_config(&default_cli).unwrap();
        assert_eq!(default_cfg.default_object_format, ObjectFormat::Sha1);
        assert_eq!(default_cfg.ssh_gateway_secret, None);
        assert_eq!(
            default_cfg.runtime_profile,
            prusik_core::RuntimeProfile::Native
        );

        // Removed flags are rejected cleanly.
        assert!(Cli::try_parse_from(["prusik", "serve", "--compute-only"]).is_err());
        assert!(
            Cli::try_parse_from(["prusik", "serve", "--legacy-admin-secret", "secret"]).is_err()
        );
    }

    #[test]
    fn compute_subcommand_requires_secret_and_never_creates_signing_key() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();

        assert!(Cli::try_parse_from(["prusik", "compute", "--data-dir", data_dir]).is_err());
        assert!(
            Cli::try_parse_from([
                "prusik",
                "compute",
                "--compute-secret",
                "s",
                "--hostname",
                "knot.example.com",
            ])
            .is_err()
        );
        assert!(!dir.path().join("signing.key").exists());

        let blank_secret = parse_compute(&[
            "prusik",
            "compute",
            "--compute-secret",
            "   ",
            "--data-dir",
            data_dir,
        ]);
        assert!(build_compute_state(&blank_secret).is_err());

        let valid = parse_compute(&[
            "prusik",
            "compute",
            "--listen",
            "0.0.0.0:8080",
            "--compute-secret",
            "compute-secret-token",
            "--data-dir",
            data_dir,
            "--max-body-bytes",
            "1048576",
            "--log-json",
        ]);
        assert_eq!(valid.listen.to_string(), "0.0.0.0:8080");
        assert_eq!(valid.max_body_bytes, 1_048_576);
        assert!(valid.log_json);
        let (state, storage_desc) = build_compute_state(&valid).unwrap();
        assert_eq!(state.shared_secret.as_deref(), Some("compute-secret-token"));
        assert!(storage_desc.starts_with("local-fs:"));
        assert!(!dir.path().join("signing.key").exists());
    }

    #[test]
    fn ssh_gateway_subcommand_parses_topology_a_and_topology_b_flags() {
        let topo_a = parse_ssh_gateway(&[
            "prusik",
            "ssh-gateway",
            "--upstream-url",
            "https://knot.so1ve.dev",
            "--ssh-gateway-secret",
            "secret-hmac",
        ]);
        assert_eq!(topo_a.ssh_listen.to_string(), "0.0.0.0:2222");
        assert_eq!(topo_a.upstream_url.as_str(), "https://knot.so1ve.dev/");
        assert_eq!(topo_a.plc_url.as_str(), "https://plc.directory/");
        assert!(topo_a.http_proxy_listen.is_none());
        assert!(topo_a.http_proxy_upstream.is_none());
        assert!(!topo_a.log_json);
        assert!(matches!(
            resolve_gateway_host_key_source(&topo_a),
            HostKeySource::Ephemeral
        ));

        let topo_b = parse_ssh_gateway(&[
            "prusik",
            "ssh-gateway",
            "--ssh-listen",
            "0.0.0.0:2200",
            "--ssh-host-key-file",
            "/data/host_ed25519",
            "--upstream-url",
            "https://prusik-knot.sub.workers.dev",
            "--ssh-gateway-secret",
            "secret-hmac",
            "--plc-url",
            "https://plc.example.com",
            "--ssh-proxy-protocol-from",
            "172.16.0.0/12,fdaa::/16",
            "--http-proxy-listen",
            "0.0.0.0:8080",
            "--http-proxy-upstream",
            "https://origin.knot.so1ve.dev",
            "--log-json",
        ]);
        assert_eq!(topo_b.ssh_listen.to_string(), "0.0.0.0:2200");
        assert_eq!(
            topo_b.http_proxy_listen.unwrap().to_string(),
            "0.0.0.0:8080"
        );
        assert_eq!(
            topo_b.http_proxy_upstream.as_ref().unwrap().as_str(),
            "https://origin.knot.so1ve.dev/"
        );
        assert_eq!(
            topo_b.ssh_proxy_protocol_from,
            vec!["172.16.0.0/12", "fdaa::/16"]
        );
        assert!(topo_b.log_json);
        assert!(matches!(
            resolve_gateway_host_key_source(&topo_b),
            HostKeySource::File(_)
        ));
    }

    #[test]
    fn admin_subcommands_parse_and_validate_flags() {
        let invite = parse_admin(&[
            "prusik",
            "admin",
            "--service-url",
            "https://knot.so1ve.dev",
            "--admin-secret",
            "s3cr3t",
            "--json",
            "create-invite-code",
            "--max-uses",
            "5",
        ]);
        assert_eq!(
            invite.service_url.as_ref().map(Url::as_str),
            Some("https://knot.so1ve.dev/")
        );
        assert_eq!(invite.admin_secret.as_deref(), Some("s3cr3t"));
        assert_eq!(invite.token, None);
        assert!(invite.json);
        assert!(matches!(
            invite.command,
            AdminCommand::CreateInviteCode { max_uses: Some(5) }
        ));

        // Shared flags also work after the subcommand.
        let member_add = parse_admin(&[
            "prusik",
            "admin",
            "member",
            "add",
            "did:plc:alice123",
            "--service-url",
            "https://knot.so1ve.dev",
            "--token",
            "jwt-token",
        ]);
        assert_eq!(
            member_add.service_url.as_ref().map(Url::as_str),
            Some("https://knot.so1ve.dev/")
        );
        assert_eq!(member_add.token.as_deref(), Some("jwt-token"));
        assert_eq!(member_add.admin_secret, None);
        assert!(matches!(
            member_add.command,
            AdminCommand::Member {
                command: MemberCommand::Add { account_did }
            } if account_did.as_str() == "did:plc:alice123"
        ));

        let member_remove = parse_admin(&[
            "prusik",
            "admin",
            "--service-url",
            "https://knot.so1ve.dev",
            "--admin-secret",
            "s3cr3t",
            "member",
            "remove",
            "did:plc:alice123",
        ]);
        assert!(matches!(
            member_remove.command,
            AdminCommand::Member {
                command: MemberCommand::Remove { account_did }
            } if account_did.as_str() == "did:plc:alice123"
        ));

        let ban = parse_admin(&[
            "prusik",
            "admin",
            "--service-url",
            "https://knot.so1ve.dev",
            "--admin-secret",
            "s3cr3t",
            "user",
            "ban",
            "did:plc:mallory",
            "--reason",
            "spam",
        ]);
        assert!(matches!(
            ban.command,
            AdminCommand::User {
                command: UserCommand::Ban {
                    account_did,
                    reason: Some(reason)
                }
            } if account_did.as_str() == "did:plc:mallory" && reason == "spam"
        ));

        let unban = parse_admin(&[
            "prusik",
            "admin",
            "--service-url",
            "https://knot.so1ve.dev",
            "--admin-secret",
            "s3cr3t",
            "user",
            "unban",
            "did:plc:mallory",
        ]);
        assert!(matches!(
            unban.command,
            AdminCommand::User {
                command: UserCommand::Unban { account_did }
            } if account_did.as_str() == "did:plc:mallory"
        ));

        let repair = parse_admin(&[
            "prusik",
            "admin",
            "--service-url",
            "https://knot.so1ve.dev",
            "--admin-secret",
            "s3cr3t",
            "repair-handover",
            "did:plc:repo123",
        ]);
        assert!(matches!(
            repair.command,
            AdminCommand::RepairHandover {
                repo_did: Some(repo_did)
            } if repo_did.as_str() == "did:plc:repo123"
        ));

        let sweep = parse_admin(&[
            "prusik",
            "admin",
            "--service-url",
            "https://knot.so1ve.dev",
            "--admin-secret",
            "s3cr3t",
            "repair-handover",
        ]);
        assert!(matches!(
            sweep.command,
            AdminCommand::RepairHandover { repo_did: None }
        ));

        // Conflicting --admin-secret and --token are rejected.
        assert!(
            Cli::try_parse_from([
                "prusik",
                "admin",
                "--service-url",
                "https://knot.so1ve.dev",
                "--admin-secret",
                "s3cr3t",
                "--token",
                "jwt-token",
                "create-invite-code",
            ])
            .is_err()
        );

        // Zero --max-uses is rejected.
        assert!(
            Cli::try_parse_from([
                "prusik",
                "admin",
                "--service-url",
                "https://knot.so1ve.dev",
                "--admin-secret",
                "s3cr3t",
                "create-invite-code",
                "--max-uses",
                "0",
            ])
            .is_err()
        );

        // Removed --url alias is rejected cleanly.
        assert!(
            Cli::try_parse_from([
                "prusik",
                "admin",
                "--url",
                "https://knot.so1ve.dev",
                "--admin-secret",
                "s3cr3t",
                "create-invite-code",
            ])
            .is_err()
        );
    }

    #[test]
    fn signing_key_auto_generates_persists_and_reloads_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        let (first, src1) = load_or_generate_signer(None, None, dir.path()).unwrap();
        assert!(src1.starts_with("generated:"));
        assert!(dir.path().join("signing.key").exists());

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
