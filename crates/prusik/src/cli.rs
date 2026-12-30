//! CLI arguments and command dispatch for `prusik serve` and `prusik compute`,
//! plus shared storage and SSH host-key argument groups.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use prusik_core::DEFAULT_COMPUTE_OFFLOAD_THRESHOLD_BYTES;
use prusik_git::{
    CompactionPolicy, DEFAULT_MAX_L0_BYTES, DEFAULT_MIN_L0_PACKS, DEFAULT_RETIRE_GRACE_SECS,
};
use prusik_ssh::HostKeySource;
use prusik_types::ObjectFormat;
use url::Url;

use crate::bootstrap::{serve_compute_node, serve_knot_node};
use crate::{
    DEFAULT_COMPACTION_SWEEP_INTERVAL, DEFAULT_COMPUTE_MAX_BODY_BYTES, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_CONCURRENT_REQUESTS, DEFAULT_REQUEST_TIMEOUT, HttpLimits,
};

fn parse_object_format(raw: &str) -> Result<ObjectFormat, String> {
    raw.parse::<ObjectFormat>()
        .map_err(|_| format!("invalid object format {raw:?}: expected \"sha1\" or \"sha256\""))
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

/// Shared LSM pack compaction policy flags flattened into both `prusik serve`
/// and `prusik compute`.
#[derive(Debug, Clone, Args)]
pub struct CompactionArgs {
    /// Minimum active L0 pack count triggering compaction.
    #[arg(
        long,
        env = "PRUSIK_COMPACTION_MIN_L0_PACKS",
        default_value_t = DEFAULT_MIN_L0_PACKS
    )]
    pub compaction_min_l0_packs: usize,

    /// Aggregate active L0 pack byte threshold triggering compaction.
    #[arg(
        long,
        env = "PRUSIK_COMPACTION_MAX_L0_BYTES",
        default_value_t = DEFAULT_MAX_L0_BYTES
    )]
    pub compaction_max_l0_bytes: u64,

    /// Tombstone grace window in seconds before retired packs are deleted from
    /// object storage.
    #[arg(
        long,
        env = "PRUSIK_COMPACTION_RETIRE_GRACE_SECS",
        default_value_t = DEFAULT_RETIRE_GRACE_SECS as u64
    )]
    pub compaction_retire_grace_secs: u64,
}

impl CompactionArgs {
    /// Builds a [`CompactionPolicy`] from these CLI / environment flags.
    pub fn compaction_policy(&self) -> CompactionPolicy {
        CompactionPolicy {
            min_l0_packs: self.compaction_min_l0_packs,
            max_l0_bytes: self.compaction_max_l0_bytes,
            retire_grace_secs: i64::try_from(self.compaction_retire_grace_secs).unwrap_or(i64::MAX),
        }
    }
}

/// Shared inbound server guard and outbound HTTP timeout flags flattened into
/// both `prusik serve` and `prusik compute`.
#[derive(Debug, Clone, Args)]
pub struct ServerRuntimeArgs {
    /// Maximum wall-clock duration in seconds for inbound non-WebSocket HTTP
    /// requests.
    #[arg(
        long,
        env = "PRUSIK_REQUEST_TIMEOUT_SECS",
        default_value_t = DEFAULT_REQUEST_TIMEOUT.as_secs()
    )]
    pub request_timeout_secs: u64,

    /// Maximum number of concurrent in-flight non-WebSocket HTTP requests.
    #[arg(
        long,
        env = "PRUSIK_MAX_CONCURRENT_REQUESTS",
        default_value_t = DEFAULT_MAX_CONCURRENT_REQUESTS
    )]
    pub max_concurrent_requests: usize,

    /// Optional override for outbound HTTP TCP/TLS connect timeout in seconds.
    #[arg(long, env = "PRUSIK_HTTP_CONNECT_TIMEOUT_SECS")]
    pub http_connect_timeout_secs: Option<u64>,

    /// Optional override for outbound HTTP socket read timeout in seconds.
    #[arg(long, env = "PRUSIK_HTTP_READ_TIMEOUT_SECS")]
    pub http_read_timeout_secs: Option<u64>,

    /// Optional override for outbound HTTP total request timeout in seconds.
    #[arg(long, env = "PRUSIK_HTTP_REQUEST_TIMEOUT_SECS")]
    pub http_request_timeout_secs: Option<u64>,
}

impl ServerRuntimeArgs {
    /// Resolves outbound [`HttpLimits`] by applying any explicit timeout
    /// overrides on top of `base`.
    pub fn http_limits(&self, base: HttpLimits) -> HttpLimits {
        HttpLimits {
            connect_timeout: self
                .http_connect_timeout_secs
                .map(|secs| Duration::from_secs(secs.max(1)))
                .unwrap_or(base.connect_timeout),
            read_timeout: self
                .http_read_timeout_secs
                .map(|secs| Duration::from_secs(secs.max(1)))
                .unwrap_or(base.read_timeout),
            request_timeout: self
                .http_request_timeout_secs
                .map(|secs| Duration::from_secs(secs.max(1)))
                .unwrap_or(base.request_timeout),
            ..base
        }
    }

    /// Resolves the inbound request wall-clock timeout (at least 1 second).
    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs.max(1))
    }

    /// Resolves the maximum concurrent inbound request capacity (at least 1).
    pub fn max_concurrent_requests(&self) -> usize {
        self.max_concurrent_requests.max(1)
    }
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

    /// Default Git object hash format for newly created repositories (`sha1`
    /// or `sha256`).
    #[arg(
        long,
        env = "PRUSIK_OBJECT_FORMAT",
        value_parser = parse_object_format,
        default_value_t = ObjectFormat::Sha1
    )]
    pub object_format: ObjectFormat,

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

    #[command(flatten)]
    pub compaction: CompactionArgs,

    #[command(flatten)]
    pub runtime: ServerRuntimeArgs,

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

    #[command(flatten)]
    pub compaction: CompactionArgs,

    #[command(flatten)]
    pub runtime: ServerRuntimeArgs,

    /// Maximum HTTP request body size in bytes (defaults to 1 GiB + 1 MiB
    /// framing headroom so streaming pushes reach
    /// `PackLimits::native_default`).
    #[arg(
        long,
        env = "PRUSIK_MAX_BODY_BYTES",
        default_value_t = DEFAULT_COMPUTE_MAX_BODY_BYTES
    )]
    pub max_body_bytes: usize,

    /// Emit structured JSON log lines instead of human-readable console logs.
    #[arg(long, env = "PRUSIK_LOG_JSON", default_value_t = false)]
    pub log_json: bool,
}

/// Runs `prusik compute` until `shutdown` resolves.
pub async fn run_compute<F>(cli: ComputeArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_compute_node(cli, shutdown).await
}

/// Runs `prusik serve` (and optional embedded SSH listener) until `shutdown`
/// resolves.
pub async fn run_serve<F>(cli: ServeArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_knot_node(cli, shutdown).await
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use prusik_atproto::K256Signer;
    use prusik_types::AdmissionPolicy;

    use super::*;
    use crate::bootstrap::{build_compute_state, build_config, load_or_generate_signer};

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
        let (cfg, default_offload) = build_config(&defaults).unwrap();
        assert_eq!(cfg.service_url.as_str(), "http://localhost:5556/");
        assert_eq!(cfg.admission, AdmissionPolicy::Closed);
        assert_eq!(cfg.runtime_profile, prusik_core::RuntimeProfile::Native);
        assert!(default_offload.is_none());

        // Invalid object format is rejected at CLI parse time.
        assert!(TestServeCli::try_parse_from(["serve", "--object-format", "md5"]).is_err());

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
        let (full_cfg, full_offload) = build_config(&full).unwrap();
        assert_eq!(full_cfg.admins.len(), 2);
        assert_eq!(full_cfg.trusted_indexers.len(), 1);
        assert!(full_cfg.compute_offload.is_some());
        assert!(full_offload.is_some());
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
        assert_eq!(state.max_body_bytes, DEFAULT_COMPUTE_MAX_BODY_BYTES);
        assert_eq!(state.request_timeout, DEFAULT_REQUEST_TIMEOUT);
        assert_eq!(
            state.max_concurrent_requests,
            DEFAULT_MAX_CONCURRENT_REQUESTS
        );
        assert_eq!(state.compaction_policy, CompactionPolicy::default());
        let default_http = valid.runtime.http_limits(HttpLimits::compute_default());
        assert_eq!(default_http.connect_timeout, Duration::from_secs(10));
        assert_eq!(default_http.read_timeout, Duration::from_secs(60));
        assert_eq!(default_http.request_timeout, Duration::from_secs(285));
        assert!(storage_desc.starts_with("local-fs:"));
        assert!(!dir.path().join("signing.key").exists());

        // Custom runtime, compaction, and HTTP timeout flags wire cleanly into
        // compute state.
        let custom = TestComputeCli::try_parse_from([
            "compute",
            "--compute-secret",
            "compute-secret-token",
            "--data-dir",
            data_dir,
            "--max-body-bytes",
            "67108864",
            "--request-timeout-secs",
            "180",
            "--max-concurrent-requests",
            "64",
            "--http-connect-timeout-secs",
            "15",
            "--http-read-timeout-secs",
            "45",
            "--http-request-timeout-secs",
            "240",
            "--compaction-min-l0-packs",
            "4",
            "--compaction-max-l0-bytes",
            "1048576",
            "--compaction-retire-grace-secs",
            "120",
        ])
        .unwrap()
        .args;
        let (custom_state, _) = build_compute_state(&custom).unwrap();
        assert_eq!(custom_state.max_body_bytes, 67_108_864);
        assert_eq!(custom_state.request_timeout, Duration::from_secs(180));
        assert_eq!(custom_state.max_concurrent_requests, 64);
        assert_eq!(
            custom_state.compaction_policy,
            CompactionPolicy {
                min_l0_packs: 4,
                max_l0_bytes: 1_048_576,
                retire_grace_secs: 120,
            }
        );
        let custom_http = custom.runtime.http_limits(HttpLimits::compute_default());
        assert_eq!(custom_http.connect_timeout, Duration::from_secs(15));
        assert_eq!(custom_http.read_timeout, Duration::from_secs(45));
        assert_eq!(custom_http.request_timeout, Duration::from_secs(240));

        // ServeArgs also wires CompactionArgs and ServerRuntimeArgs (with serve
        // default HttpLimits).
        let custom_serve = TestServeCli::try_parse_from([
            "serve",
            "--compaction-min-l0-packs",
            "8",
            "--compaction-max-l0-bytes",
            "2097152",
            "--compaction-retire-grace-secs",
            "300",
            "--request-timeout-secs",
            "120",
            "--max-concurrent-requests",
            "32",
            "--http-connect-timeout-secs",
            "7",
        ])
        .unwrap()
        .args;
        let (serve_cfg, _) = build_config(&custom_serve).unwrap();
        assert_eq!(
            serve_cfg.compaction_policy,
            CompactionPolicy {
                min_l0_packs: 8,
                max_l0_bytes: 2_097_152,
                retire_grace_secs: 300,
            }
        );
        assert_eq!(custom_serve.max_body_bytes, DEFAULT_MAX_BODY_BYTES);
        assert_eq!(
            custom_serve.runtime.request_timeout(),
            Duration::from_secs(120)
        );
        assert_eq!(custom_serve.runtime.max_concurrent_requests(), 32);
        let serve_http = custom_serve.runtime.http_limits(HttpLimits::default());
        assert_eq!(serve_http.connect_timeout, Duration::from_secs(7));
        assert_eq!(serve_http.read_timeout, Duration::from_secs(30));
        assert_eq!(serve_http.request_timeout, Duration::from_secs(60));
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
