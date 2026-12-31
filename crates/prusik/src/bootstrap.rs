//! Runtime bootstrap helpers for `prusik serve`, `prusik compute`, and
//! `prusik ssh-gateway`: signing key loading/generation, S3/local object store
//! construction, config building, TCP/SSH listener setup, and dual-listener
//! shutdown orchestration.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use prusik_atproto::{K256Signer, multikey_secp256k1};
use prusik_core::{KnotConfig, KnotSettings};
use prusik_ports::Entropy;
use prusik_ssh::{
    HostKeyOrigin, InProcessSshBackend, SshServerConfig, TrustedProxies, load_or_generate_host_key,
    serve as serve_ssh, write_secret_file,
};
use prusik_types::{AccountDid, AdmissionPolicy, ServiceDid, StorageQuota, lowercase_hex};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::cli::{ComputeArgs, ServeArgs, SshHostArgs, StorageArgs};
use crate::http_util::validate_http_base_url;
use crate::{
    ComputeServerState, HttpLimits, NativeKnot, ObjectStoreAdapter, OsEntropy, S3Config, serve,
    serve_compute,
};

pub async fn bind_tcp(addr: SocketAddr, label: &str) -> Result<(TcpListener, SocketAddr), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|err| format!("failed to bind {label} {addr}: {err}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|err| format!("failed to inspect {label} bind addr: {err}"))?;

    Ok((listener, local_addr))
}

pub async fn prepare_ssh_listener(
    listen: SocketAddr,
    host: &SshHostArgs,
    default_key_file: Option<PathBuf>,
) -> Result<(TcpListener, SocketAddr, HostKeyOrigin, SshServerConfig), String> {
    let proxies = TrustedProxies::parse_entries(&host.ssh_proxy_protocol_from)?;
    let host_key_src = host.resolve_host_key_source(default_key_file);
    let (host_key, key_origin) =
        load_or_generate_host_key(&host_key_src).map_err(|err| err.to_string())?;
    if key_origin.is_ephemeral() {
        tracing::warn!(
            "generated ephemeral SSH host key; configure PRUSIK_SSH_HOST_KEY_PEM or PRUSIK_SSH_HOST_KEY_FILE for stable host identity"
        );
    }
    let (listener, local_addr) = bind_tcp(listen, "SSH listener").await?;
    let cfg = SshServerConfig::new(host_key).with_proxy_protocol_from(proxies);

    Ok((listener, local_addr, key_origin, cfg))
}

pub async fn run_until_shutdown<F, Fut, T>(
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
pub async fn run_dual_listeners<F, Fut1, Fut2>(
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

pub fn load_or_generate_signer(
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
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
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

pub fn build_config(cli: &ServeArgs) -> Result<KnotConfig, String> {
    let service_url = match &cli.service_url {
        Some(url) => {
            validate_http_base_url(url, "--service-url")?;
            url.clone()
        }
        None => {
            let raw = if cli.hostname.contains(':') {
                format!("http://{}", cli.hostname)
            } else {
                format!("http://{}:{}", cli.hostname, cli.listen.port())
            };
            Url::parse(&raw).map_err(|e| format!("invalid default service URL: {e}"))?
        }
    };

    let admins = cli
        .admins
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| AccountDid::new(raw).map_err(|e| format!("invalid admin DID {raw:?}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;

    let crawlers = cli
        .crawlers
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect();

    let trusted_indexers = cli
        .trusted_indexers
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            ServiceDid::new(raw).map_err(|e| format!("invalid trusted indexer DID {raw:?}: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let settings = KnotSettings {
        hostname: cli.hostname.clone(),
        service_url,
        admins,
        plc_url: cli.plc_url.clone(),
        default_object_format: cli.object_format,
        admission: if cli.open_admission {
            AdmissionPolicy::Open
        } else {
            AdmissionPolicy::Closed
        },
        crawlers,
        contact_email: cli.contact_email.clone(),
        privacy_policy_url: cli.privacy_policy_url.clone(),
        terms_of_service_url: cli.terms_of_service_url.clone(),
        trusted_indexers,
        storage_quota: StorageQuota {
            max_repo_bytes: cli.quota_repo_bytes,
            max_owner_bytes: cli.quota_owner_bytes,
        },
        compaction_policy: cli.compaction.compaction_policy(),
        admin_secret: cli
            .admin_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        ssh_gateway_secret: cli
            .ssh_gateway_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        ..KnotSettings::default()
    };

    KnotConfig::from_settings(settings)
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

pub fn build_compute_state(cli: &ComputeArgs) -> Result<(Arc<ComputeServerState>, String), String> {
    let (objects, storage_desc) = build_object_store(&cli.storage)?;
    let http_limits = cli.runtime.http_limits(HttpLimits::compute_default());
    let state = ComputeServerState::stateless(
        Arc::new(objects),
        http_limits,
        cli.compute_secret.clone(),
        cli.max_body_bytes,
    )
    .map_err(|e| format!("failed to initialize compute server state: {e}"))?
    .with_request_timeout(cli.runtime.request_timeout())
    .with_max_concurrent_requests(cli.runtime.max_concurrent_requests());

    Ok((Arc::new(state), storage_desc))
}

/// Runs `prusik compute` until `shutdown` resolves.
pub async fn run_compute<F>(cli: ComputeArgs, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (state, storage_desc) = build_compute_state(&cli)?;
    let (listener, local_addr) = bind_tcp(cli.listen, "compute listener").await?;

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
    let http_limits = cli.runtime.http_limits(HttpLimits::default());

    let knot = Arc::new(
        NativeKnot::open(config, &cli.storage.data_dir, objects, http_limits, signer)
            .map_err(|e| format!("failed to initialize knot service: {e}"))?
            .with_max_body_bytes(cli.max_body_bytes)
            .with_request_timeout(cli.runtime.request_timeout())
            .with_max_concurrent_requests(cli.runtime.max_concurrent_requests())
            .with_compaction_interval(Duration::from_secs(cli.compaction_interval_secs.max(1))),
    );

    let (listener, local_addr) = bind_tcp(cli.listen, "HTTP listener").await?;

    let ssh_setup = match cli.ssh_listen {
        Some(ssh_addr) => {
            let (ssh_listener, bound_ssh_addr, ssh_key_source, ssh_cfg) = prepare_ssh_listener(
                ssh_addr,
                &cli.ssh_host,
                Some(cli.storage.data_dir.join("ssh_host_ed25519")),
            )
            .await?;
            let ssh_backend =
                InProcessSshBackend::new(Arc::clone(&knot.service), cli.max_body_bytes)
                    .map_err(|e| e.to_string())?;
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

    let public_key = multikey_secp256k1(&knot.service.signer.public_key_compressed());
    tracing::info!(
        knot_did = %knot.service.knot_id,
        public_key = %public_key,
        key_source = %key_source,
        listen = %local_addr,
        ssh_listen = ?ssh_setup.as_ref().map(|(_, addr, _, _, _)| *addr),
        ssh_key_source = ?ssh_setup.as_ref().map(|(_, _, src, _, _)| src.to_string()),
        service_url = %knot.service.config.service_url,
        data_dir = %cli.storage.data_dir.display(),
        storage = %storage_desc,
        plc_url = %knot.service.config.plc_url,
        object_format = %knot.service.config.default_object_format,
        admission = ?knot.service.config.admission,
        admins = knot.service.config.admins.len(),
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
