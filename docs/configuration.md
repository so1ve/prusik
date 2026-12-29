# Configuration Reference

## `prusik-server` CLI Flags and Environment Variables

Every CLI flag on `prusik-server` can also be set via its `PRUSIK_*` environment variable. Log filtering uses `RUST_LOG` (default: `prusik_server=info,tower_http=info`).

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--listen` | `PRUSIK_LISTEN` | `127.0.0.1:5556` | HTTP/WebSocket bind address (`Dockerfile` sets `0.0.0.0:8080`) |
| `--hostname` | `PRUSIK_HOSTNAME` | `localhost` | Public knot hostname (`did:web:<hostname>`) |
| `--service-url` | `PRUSIK_SERVICE_URL` | `http://<hostname>:<port>` | Public base URL advertised in DID docs and clone URLs |
| `--data-dir` | `PRUSIK_DATA_DIR` | `./prusik-data` | SQLite DBs, generated keys, and local object store |
| `--signing-key-hex` | `PRUSIK_SIGNING_KEY_HEX` | — | 64-char hex secp256k1 secret key |
| `--signing-key-file` | `PRUSIK_SIGNING_KEY_FILE` | `<data-dir>/signing.key` | File holding hex secp256k1 secret key (auto-generated with mode `0600` on Unix if missing) |
| `--admins` | `PRUSIK_ADMINS` | — | Comma-separated admin `AccountDid`s |
| `--plc-url` | `PRUSIK_PLC_URL` | `https://plc.directory` | PLC directory URL (or `local` for offline mode) |
| `--object-format` | `PRUSIK_OBJECT_FORMAT` | `sha256` | Default Git hash format for new repositories (`sha256` or `sha1`) |
| `--open-admission` | `PRUSIK_OPEN_ADMISSION` | `false` | Allow any authenticated ATProto account to create repos (default: admins only) |
| `--s3-bucket` | `PRUSIK_S3_BUCKET` | — | Enable S3/R2 object storage instead of local filesystem |
| `--s3-endpoint` | `PRUSIK_S3_ENDPOINT` | — | Custom S3/R2 endpoint URL (e.g. `https://<account>.r2.cloudflarestorage.com`) |
| `--s3-region` | `PRUSIK_S3_REGION` | `auto` | S3/R2 region |
| `--s3-access-key-id` | `PRUSIK_S3_ACCESS_KEY_ID` | — | S3/R2 access key ID |
| `--s3-secret-access-key` | `PRUSIK_S3_SECRET_ACCESS_KEY` | — | S3/R2 secret access key |
| `--s3-allow-http` | `PRUSIK_S3_ALLOW_HTTP` | `false` | Permit plain HTTP for local S3-compatible endpoints (e.g. MinIO/Garage) |
| `--crawlers` | `PRUSIK_CRAWLERS` | — | Comma-separated relay/crawler hostnames notified on repo creation (e.g. `https://index.tangled.network`) |
| `--contact-email` | `PRUSIK_CONTACT_EMAIL` | — | Contact email for `org.tangled.knot.describeKnot` |
| `--privacy-policy-url` | `PRUSIK_PRIVACY_POLICY_URL` | — | Privacy policy URL for `org.tangled.knot.describeKnot` |
| `--terms-of-service-url` | `PRUSIK_TERMS_OF_SERVICE_URL` | — | Terms of service URL for `org.tangled.knot.describeKnot` |
| `--max-body-bytes` | `PRUSIK_MAX_BODY_BYTES` | `268435456` | Maximum HTTP request body size (256 MiB) |
| `--compute-only` | `PRUSIK_COMPUTE_ONLY` | `false` | Run in stateless compute-only mode (see below) |
| `--compute-secret` | `PRUSIK_COMPUTE_SECRET` | — | Shared Bearer secret for `/_internal/compute/*` and outbound offload |
| `--compute-offload-url` | `PRUSIK_COMPUTE_OFFLOAD_URL` | — | External compute-offload base URL (requires `--compute-secret`) |
| `--compute-offload-threshold-bytes` | `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` | `8388608` | Pack size threshold for compute offload (8 MiB) |
| `--legacy-admin-secret` | `PRUSIK_LEGACY_ADMIN_SECRET` | — | Optional legacy HTTP Basic admin secret (`admin:<secret>`) for `createInviteCode`, `repairHandover`, and foster seed routes |
| `--ssh-gateway-secret` | `PRUSIK_SSH_GATEWAY_SECRET` | — | Shared HMAC-SHA256 secret authenticating internal transfer and `/_internal/ssh/repo-access` calls from `prusik-ssh-gateway` |
| `--ssh-listen` | `PRUSIK_SSH_LISTEN` | — | Embedded Tangled 1.0 SSH listener address (disabled when unset or when `--compute-only` is active) |
| `--ssh-host-key-pem` | `PRUSIK_SSH_HOST_KEY_PEM` | — | OpenSSH/PEM SSH host private key string for the embedded SSH server |
| `--ssh-host-key-file` | `PRUSIK_SSH_HOST_KEY_FILE` | `<data-dir>/ssh_host_ed25519` | Embedded SSH host key file (auto-generated with mode `0600` when `--ssh-listen` is set and `--ssh-host-key-pem` is unset) |
| `--ssh-proxy-protocol-from` | `PRUSIK_SSH_PROXY_PROTOCOL_FROM` | — | Comma-separated trusted proxy IPs or CIDRs permitted to send PROXY protocol v1 headers to the embedded SSH server |
| `--trusted-indexers` | `PRUSIK_TRUSTED_INDEXERS` | — | Comma-separated indexer service DIDs allowed to hold private space read leases and register notify webhooks (e.g. `did:web:mirror.tangled.network`) |
| `--quota-repo-bytes` | `PRUSIK_QUOTA_REPO_BYTES` | — | Per-repository storage quota in bytes (default: unlimited) |
| `--quota-owner-bytes` | `PRUSIK_QUOTA_OWNER_BYTES` | — | Per-owner aggregate storage quota in bytes (default: unlimited) |
| `--compaction-interval-secs` | `PRUSIK_COMPACTION_INTERVAL_SECS` | `60` | Periodic interval in seconds for background LSM pack compaction and retired-pack GC sweeps |
| `--log-json` | `PRUSIK_LOG_JSON` | `false` | Emit structured JSON logs (`Dockerfile` sets `true`) |

### `--compute-only` mode notes

Passing `--compute-only` (`PRUSIK_COMPUTE_ONLY=true`) starts `prusik-server` as a stateless compute offload worker for Cloudflare Workers (Cloudflare Containers, Google Cloud Run, or another external host):

- Mounts only `GET /xrpc/_health` and `POST /_internal/compute/*`.
- Requires a non-empty `--compute-secret` (`PRUSIK_COMPUTE_SECRET`); startup fails without it. Incoming compute calls authenticate with constant-time Bearer token checks.
- Skips signing key loading and generation. Do not provide `PRUSIK_SIGNING_KEY_HEX` to compute-only instances.
- Omits public knot routes, embedded SSH (`--ssh-listen` is ignored), Firehose WebSockets, SQLite knot/repo databases, and background outbox/compaction sweepers.
- Connects to the object store configured via `--s3-*` (or `<data-dir>/objects` if `--s3-bucket` is unset).

## `prusik-ssh-gateway` CLI Flags and Environment Variables

`prusik-ssh-gateway` is a stateless Tangled 1.0 SSH gateway binary that bridges SSH Git and LFS sessions to an upstream Knot over HMAC-authenticated HTTPS. Log filtering uses `RUST_LOG` (default: `prusik_ssh_gateway=info,prusik_ssh=info,tower_http=info`).

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--ssh-listen` | `PRUSIK_SSH_LISTEN` | `0.0.0.0:2222` | SSH listener bind address |
| `--ssh-host-key-pem` | `PRUSIK_SSH_HOST_KEY_PEM` | — | OpenSSH/PEM SSH host private key string (recommended for Fly.io secrets) |
| `--ssh-host-key-file` | `PRUSIK_SSH_HOST_KEY_FILE` | — | SSH host key file (auto-generates a `0600` Ed25519 key if missing; uses an ephemeral key if neither PEM nor file is set) |
| `--upstream-url` | `PRUSIK_UPSTREAM_URL` | Required | Upstream Knot base URL (e.g. `https://prusik-edge-containers.<subdomain>.workers.dev` or `https://knot.example.com`) |
| `--ssh-gateway-secret` | `PRUSIK_SSH_GATEWAY_SECRET` | Required | Shared HMAC-SHA256 secret signing `Authorization: PrusikSsh ...` internal requests to `--upstream-url` |
| `--plc-url` | `PRUSIK_PLC_URL` | `https://plc.directory` | PLC directory base URL for ATProto DID and handle resolution |
| `--ssh-proxy-protocol-from` | `PRUSIK_SSH_PROXY_PROTOCOL_FROM` | — | Comma-separated trusted proxy IPs or CIDRs permitted to send PROXY protocol v1 headers |
| `--http-proxy-listen` | `PRUSIK_HTTP_PROXY_LISTEN` | — | Optional Topology B HTTP and WebSocket reverse proxy bind address (e.g. `0.0.0.0:8080`) |
| `--http-proxy-upstream` | `PRUSIK_HTTP_PROXY_UPSTREAM` | `--upstream-url` | Optional upstream base URL for the Topology B HTTP and WebSocket reverse proxy |
| `--log-json` | `PRUSIK_LOG_JSON` | `false` | Emit structured JSON logs (`Dockerfile` `ssh-gateway` target sets `true`) |

For Fly.io setup instructions and Topology A vs Topology B routing, see [SSH Gateway on Fly.io](deploy/fly-ssh.md).

## Cloudflare Worker Configuration

Cloudflare Worker bindings and default variables are declared in [`worker/cloudflare.config.ts`](../worker/cloudflare.config.ts). Optional runtime secrets, queue bindings, and overrides are typed in [`worker/src/env.d.ts`](../worker/src/env.d.ts).

### Bindings (`worker/cloudflare.config.ts`)

| Binding | Type | Notes |
| --- | --- | --- |
| `OBJECTS` | R2 Bucket | Defaults to `prusik-objects` |
| `REPO_DO` | SQLite Durable Object | Per-repository metadata, Git refs/indexes, ATProto records, and outbox (`RepoDO`) |
| `REGISTRY_DO` | SQLite Durable Object | Global knot registry, handles, admission, and quotas (`RegistryDO`) |
| `FIREHOSE_DO` | SQLite Durable Object | Sequenced Firehose broadcast with WebSocket Hibernation (`FirehoseDO`) |
| `COMPUTE_CONTAINER` | SQLite Durable Object + Container | Enabled only under `--mode containers` (`ComputeContainer`) |
| `NOTIFY_QUEUE` | Queue (optional) | Not enabled by default; add to `worker/cloudflare.config.ts` for async private-repo notify retries (e.g. `prusik-notify-retries`) |

### Declared variables and build-time overrides (`worker/cloudflare.config.ts`)

Most fields in [`worker/cloudflare.config.ts`](../worker/cloudflare.config.ts) read matching `process.env` variables at `cf build` / `cf deploy` time so you can supply your own hostname, domain, admins, and indexers without editing tracked git files.

| Variable | Default | Build-time env override | Description |
| --- | --- | :---: | --- |
| `PRUSIK_HOSTNAME` | `knot.example.com` | Yes | Public knot hostname (`did:web:<hostname>`); set before deploying |
| `PRUSIK_SERVICE_URL` | `https://knot.example.com` | Yes | Public base URL; set before deploying |
| `PRUSIK_ADMINS` | `""` | Yes | Comma-separated admin account DIDs |
| `PRUSIK_PLC_URL` | `https://plc.directory` | No | PLC directory URL |
| `PRUSIK_OBJECT_FORMAT` | `sha256` | No | Default Git hash format (`sha256` or `sha1`) |
| `PRUSIK_OPEN_ADMISSION` | `false` | Yes | Set `"true"` to allow any authenticated ATProto account to create repos |
| `PRUSIK_CRAWLERS` | `""` | Yes | Comma-separated relay/crawler URLs notified on repo creation (use `https://index.tangled.network` for Tangled) |
| `PRUSIK_CONTACT_EMAIL` | `""` | Yes | Contact email for `org.tangled.knot.describeKnot` |
| `PRUSIK_TRUSTED_INDEXERS` | `""` | Yes | Comma-separated trusted indexer DIDs (use `did:web:mirror.tangled.network` for Tangled private repos) |
| `PRUSIK_QUOTA_REPO_BYTES` | `""` | Yes | Per-repository quota in bytes (non-negative integer) |
| `PRUSIK_QUOTA_OWNER_BYTES` | `""` | Yes | Per-owner aggregate quota in bytes (non-negative integer) |
| `PRUSIK_COMPUTE_OFFLOAD_URL` | `""` | Yes | External HTTP compute-offload base URL (e.g. Cloud Run service URL) |
| `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` | `""` (`8388608` in `containers` mode) | Yes | Pack size threshold in bytes for compute offload |

Two additional build-time environment variables configure `worker/cloudflare.config.ts` without becoming runtime Worker vars:

| Build-time env var | Description |
| --- | --- |
| `PRUSIK_DOMAINS` | Comma-separated Custom Domain hostnames attached via `worker.domains` during `cf deploy` |
| `PRUSIK_CONTAINER_IMAGE_REF` | Pre-pushed Cloudflare container image reference for `--mode containers` (skips the local Dockerfile build; useful with Podman) |

### Secrets

Prefer atomic secret upload via `pnpm --dir worker exec cf deploy --secrets-file <PATH>` so code and secrets land in one Worker version with no HTTP 500 window. To rotate a single secret later, run `pnpm --dir worker exec cf workers secrets update <NAME> --worker <WORKER> --type secret_text` (where `<WORKER>` is `prusik-edge` or `prusik-edge-containers`).

| Secret | Required | Description |
| --- | --- | --- |
| `PRUSIK_SIGNING_KEY_HEX` | Always | 32-byte hex secp256k1 private key for ATProto commits and Service JWTs |
| `PRUSIK_COMPUTE_SECRET` | When compute offload is enabled | Shared Bearer secret for `PRUSIK_COMPUTE_OFFLOAD_URL` or `--mode containers` |
| `PRUSIK_S3_ACCOUNT_ID` | `--mode containers`; optional otherwise | Cloudflare account ID for R2 S3-compatible endpoint |
| `PRUSIK_S3_ACCESS_KEY_ID` | `--mode containers`; optional otherwise | R2 S3 access key ID (also enables direct SigV4 presigned URLs for Git LFS in default mode) |
| `PRUSIK_S3_SECRET_ACCESS_KEY` | `--mode containers`; optional otherwise | R2 S3 secret access key |
| `PRUSIK_S3_BUCKET` | `--mode containers`; optional otherwise | R2 bucket name (e.g. `prusik-objects`) |
| `PRUSIK_SSH_GATEWAY_SECRET` | When `prusik-ssh-gateway` is attached | Shared HMAC-SHA256 secret authenticating internal transfer and `/_internal/ssh/repo-access` calls from `prusik-ssh-gateway` |
| `PRUSIK_LEGACY_ADMIN_SECRET` | Optional | Enables legacy Basic admin/foster routes |

### Optional runtime overrides (`worker/src/env.d.ts`)

These optional vars are read at runtime when added to Worker config or secrets:

| Variable | Description |
| --- | --- |
| `PRUSIK_PRIVACY_POLICY_URL` | Privacy policy URL advertised by `org.tangled.knot.describeKnot` |
| `PRUSIK_TERMS_OF_SERVICE_URL` | Terms of service URL advertised by `org.tangled.knot.describeKnot` |
| `PRUSIK_COMPUTE_POOL_SIZE` | Number of `ComputeContainer` instances to distribute offload traffic across (default: `4`, must be `>= 1`) |
| `PRUSIK_COMPACTION_MIN_L0_PACKS` | Override minimum L0 pack count before triggering LSM compaction |
| `PRUSIK_COMPACTION_MAX_L0_BYTES` | Override maximum aggregate L0 pack bytes before triggering LSM compaction |
| `PRUSIK_COMPACTION_RETIRE_GRACE_SECS` | Override grace period in seconds before deleting retired compacted packs |
| `PRUSIK_ALLOW_INSECURE_LOOPBACK_FETCH` | Dev/test override (`"true"`) permitting outbound HTTP fetches to loopback addresses |

For end-to-end Worker setup commands, see the [Deployment Guide](deploy/README.md).
