# prusik

Serverless-first, multi-cloud [Tangled](https://tangled.org) 1.0 Knot implementation in pure Rust (`#![forbid(unsafe_code)]`).

## Architecture

`prusik` separates Tangled 1.0 protocol, Git, ATProto, read-view, LFS, and social logic from cloud and OS infrastructure through a ports-and-adapters layout:

- **Immutable packfiles + per-repo SQLite metadata**: Git packfiles, LFS objects, and ATProto blobs live in object storage (R2, S3, or local filesystem). Refs, pack indexes, commit-graph rows, ATProto records and MST commits, `jti` replay state, private-space leases, and transactional outboxes live in isolated per-repository SQLite databases.
- **Portable async core**: Ten Rust crates compile for both native multi-threaded targets (`Send + Sync`) and `wasm32-unknown-unknown`, sharing one protocol implementation between Cloudflare Workers (`worker/`) and the standalone native server (`crates/prusik-server`).

### Repository Layout

- `crates/` — Portable Rust core (`prusik-types` through `prusik-wasm`), native adapter (`prusik-adapter-native`), and standalone CLI binary (`prusik-server`).
- `worker/` — Zero-dependency native Cloudflare Worker (`prusik-wasm` + SQLite Durable Objects + R2 + optional compute offload).
- `Dockerfile` — Multi-stage distroless image building `prusik-server` for standalone Docker, Cloudflare Containers, and Google Cloud Run.
- `deploy/` — Production manifests: [`deploy/r2-lifecycle.json`](deploy/r2-lifecycle.json) (24h R2 `staging/` orphan cleanup) and [`deploy/cloud-run.yaml`](deploy/cloud-run.yaml) (scale-to-zero Cloud Run compute offload).

### Workspace Crates

| Crate | WASM | Responsibility |
| --- | :---: | --- |
| `crates/prusik-types` | Yes | Typed DIDs, SHA-1/SHA-256 `Oid`, `RefName`, `Tid`, `RecordCid`/`BlobCid`, capabilities, `PackLimits`, and Tangled/ATProto `WireError`. |
| `crates/prusik-ports` | Yes | Async traits (`ObjectStore`, `RepoMetaStore`, `RegistryStore`, `FirehoseHub`, `ComputeOffload`, `HttpClient`, `Clock`, `Entropy`, `Signer`) via `MaybeSend`. |
| `crates/prusik-atrepo` | Yes | Canonical DAG-CBOR, JSON/IPLD codec, ATProto MST (`build`/`proof`), CAR v1, signed v3 commits, and Firehose frames (`#commit`, `#identity`, `#account`, `#sync`, `#info`, `pushEvent`). |
| `crates/prusik-atproto` | Yes | `K256Signer`, `ES256K`/`ES256` verification, Multikey codec, PLC genesis and submission, `did:plc`/`did:web` + handle resolution cache, Service JWT verification, and PDS SSH key lookup. |
| `crates/prusik-git` | Yes | PACK v2 streaming ingest/build for SHA-1 and SHA-256, thin-pack repair, LSM compaction, decompression bomb guards, pkt-line v0/v1/v2 Smart HTTP, `--filter=tree:0`/`blob:none`/`blob:limit`, shallow deepening, and coalesced range reads. |
| `crates/prusik-reads` | Yes | All 13 `org.tangled.git.*` read XRPC views (`getTree`, `listCommits`, `listBranches`/`getBranch`, `listTags`/`getTag`, `getBlob`, `getEntry`, `getDiff`, `getBlame`, `getArchive`, `listLanguages`, `listRefs`). |
| `crates/prusik-lfs` | Yes | Git LFS Batch API v1, `ObjectStore::presign` direct transfers with knot-hosted fallback, `Range`/`If-Range`/`ETag` downloads, and streaming SHA-256 uploads. |
| `crates/prusik-social` | Yes | Tangled 1.0 social record validators, canonical DAG-CBOR encoders, blob MIME sniffing, `Opening`/`Permission` ACLs, `swapRecord` CAS, and `submitPatch` `refs/tngl/keep/*` pinning. |
| `crates/prusik-core` | Yes | Transport-agnostic `KnotService` orchestrating XRPC, Git Smart HTTP, ATProto PDS sync/repo routes, Git LFS, private Spaces/Leases, Fork/Import, Handover/Foster, quotas, and Firehose cursor replay. |
| `crates/prusik-wasm` | Yes | `wasm-bindgen` bridge exposing `prusik-core` and `prusik-atrepo` to `worker/`. |
| `crates/prusik-adapter-native` | Native | Apache `object_store` (InMemory/LocalFS/S3/R2), per-repo WAL SQLite, registry and sequenced broadcast Firehose hub, SSRF-guarded `reqwest` client, `/_internal/compute/*` endpoints, and Axum HTTP/WebSocket server. |
| `crates/prusik-server` | Native | Standalone CLI server binary with `clap`, `PRUSIK_*` env config, `tracing` logging, and graceful shutdown. |

## Quickstart (`prusik-server`)

Run a local offline-PLC knot storing SQLite databases and packfiles under `./prusik-data`:

```bash
devenv shell -- cargo run -p prusik-server -- \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --service-url http://localhost:5556 \
  --data-dir ./prusik-data \
  --plc-url local \
  --admins did:plc:youradminid
```

On first launch without `--signing-key-hex` or an existing `--signing-key-file`, `prusik-server` generates a secp256k1 signing key at `<data-dir>/signing.key` (`0600` on Unix) and logs a backup warning.

### Configuration Flags & Environment Variables

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--listen` | `PRUSIK_LISTEN` | `127.0.0.1:5556` | HTTP/WebSocket bind address |
| `--hostname` | `PRUSIK_HOSTNAME` | `localhost` | Public knot hostname (`did:web:<hostname>`) |
| `--service-url` | `PRUSIK_SERVICE_URL` | `http://<hostname>:<port>` | Public base URL advertised in DID docs and clone URLs |
| `--data-dir` | `PRUSIK_DATA_DIR` | `./prusik-data` | SQLite DBs, generated signing key, and local object store |
| `--signing-key-hex` | `PRUSIK_SIGNING_KEY_HEX` | — | 64-char hex secp256k1 secret key |
| `--signing-key-file` | `PRUSIK_SIGNING_KEY_FILE` | `<data-dir>/signing.key` | File holding hex secp256k1 secret key |
| `--admins` | `PRUSIK_ADMINS` | — | Comma-separated admin `AccountDid`s |
| `--plc-url` | `PRUSIK_PLC_URL` | `https://plc.directory` | PLC directory URL (or `local` for offline mode) |
| `--object-format` | `PRUSIK_OBJECT_FORMAT` | `sha256` | Default Git hash format (`sha256` or `sha1`) |
| `--open-admission` | `PRUSIK_OPEN_ADMISSION` | `false` | Allow any authenticated ATProto account to create repos |
| `--s3-bucket` | `PRUSIK_S3_BUCKET` | — | Enable S3/R2 object storage instead of local filesystem |
| `--s3-endpoint` | `PRUSIK_S3_ENDPOINT` | — | Custom S3/R2 endpoint URL |
| `--s3-region` | `PRUSIK_S3_REGION` | `auto` | S3/R2 region |
| `--s3-access-key-id` | `PRUSIK_S3_ACCESS_KEY_ID` | — | S3/R2 access key ID |
| `--s3-secret-access-key` | `PRUSIK_S3_SECRET_ACCESS_KEY` | — | S3/R2 secret access key |
| `--s3-allow-http` | `PRUSIK_S3_ALLOW_HTTP` | `false` | Permit plain HTTP for local S3-compatible endpoints |
| `--crawlers` | `PRUSIK_CRAWLERS` | — | Comma-separated relay/crawler hostnames to notify |
| `--contact-email` | `PRUSIK_CONTACT_EMAIL` | — | Contact email for `org.tangled.knot.describeKnot` |
| `--max-body-bytes` | `PRUSIK_MAX_BODY_BYTES` | `268435456` | Maximum HTTP request body size (256 MiB) |
| `--compute-secret` | `PRUSIK_COMPUTE_SECRET` | — | Shared Bearer secret for `/_internal/compute/*` and outbound offload |
| `--compute-offload-url` | `PRUSIK_COMPUTE_OFFLOAD_URL` | — | External compute-offload base URL |
| `--compute-offload-threshold-bytes` | `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` | `8388608` | Pack size threshold for compute offload (8 MiB) |
| `--legacy-admin-secret` | `PRUSIK_LEGACY_ADMIN_SECRET` | — | Optional legacy Basic admin secret (`admin:<secret>`) |
| `--trusted-indexers` | `PRUSIK_TRUSTED_INDEXERS` | — | Comma-separated indexer DIDs for private space leases/webhooks |
| `--quota-repo-bytes` | `PRUSIK_QUOTA_REPO_BYTES` | — | Per-repository storage quota in bytes |
| `--quota-owner-bytes` | `PRUSIK_QUOTA_OWNER_BYTES` | — | Per-owner aggregate storage quota in bytes |
| `--log-json` | `PRUSIK_LOG_JSON` | `false` | Emit structured JSON logs |

## Deployment

`prusik` deploys from two orthogonal building blocks:

1. **Cloudflare Edge Worker (`worker/`)**: runs `prusik-wasm`, SQLite Durable Objects (`RepoDO`, `RegistryDO`, `FirehoseDO`), and R2 (`prusik-objects`), configured in [`worker/cloudflare.config.ts`](worker/cloudflare.config.ts).
2. **`prusik-server` (`Dockerfile` / Nix / binary)**: runs standalone or as a scale-to-zero compute-offload backend (`POST /_internal/compute/{ingest-pack,compact,read,remote-sync}`) sharing the same R2 bucket.

| Deployment | Edge | Heavy Compute | Command / Config |
| --- | --- | --- | --- |
| **Workers Paid** | `prusik-edge` (WASM + DO + R2) | Inline in WASM | `cf deploy` |
| **Workers Paid + CF Containers** | `prusik-edge-containers` | `ComputeContainer` (`Dockerfile`, scale-to-zero) | `cf deploy --mode containers` |
| **Workers Free/Paid + Cloud Run** | `prusik-edge` | Cloud Run (`deploy/cloud-run.yaml`, `minScale: 0`) | Set `COMPUTE_OFFLOAD_URL` + `cf deploy` |
| **Standalone `prusik-server`** | Axum + SQLite + FS/S3/R2 | Local | `docker build -t prusik .` or `nix run` |

### 1. Cloudflare Workers Paid (Default)

Build `prusik-wasm`, create the R2 bucket with 24-hour staging orphan cleanup, deploy `prusik-edge`, and set the signing key secret:

```bash
devenv shell -- just build-wasm
cd worker

pnpm exec cf r2 buckets create --name prusik-objects
pnpm exec cf r2 buckets lifecycle replace prusik-objects --body:file ../deploy/r2-lifecycle.json

pnpm exec cf build
pnpm exec cf deploy --prebuilt --dry-run
pnpm exec cf deploy

printf '%s' "${KNOT_SIGNING_KEY_HEX}" | pnpm exec cf workers secrets update KNOT_SIGNING_KEY_HEX --worker prusik-edge --type secret_text
```

Optional secrets on `prusik-edge`: `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, and `R2_BUCKET_NAME` enable direct R2 SigV4 presigned URLs for Git LFS; `KNOT_LEGACY_ADMIN_SECRET` enables legacy Basic admin/foster routes.

### 2. Cloudflare Workers Paid + Cloudflare Containers

`--mode containers` overlays the `ComputeContainer` SQLite Durable Object (built from [`Dockerfile`](Dockerfile)) and defaults `COMPUTE_OFFLOAD_THRESHOLD_BYTES` to `8388608` (8 MiB):

```bash
cd worker
pnpm exec cf deploy --mode containers

printf '%s' "${KNOT_SIGNING_KEY_HEX}" | pnpm exec cf workers secrets update KNOT_SIGNING_KEY_HEX --worker prusik-edge-containers --type secret_text
printf '%s' "${COMPUTE_SECRET}" | pnpm exec cf workers secrets update COMPUTE_OFFLOAD_SECRET --worker prusik-edge-containers --type secret_text
printf '%s' "${CF_ACCOUNT_ID}" | pnpm exec cf workers secrets update R2_ACCOUNT_ID --worker prusik-edge-containers --type secret_text
printf '%s' "${R2_ACCESS_KEY_ID}" | pnpm exec cf workers secrets update R2_ACCESS_KEY_ID --worker prusik-edge-containers --type secret_text
printf '%s' "${R2_SECRET_ACCESS_KEY}" | pnpm exec cf workers secrets update R2_SECRET_ACCESS_KEY --worker prusik-edge-containers --type secret_text
printf '%s' "prusik-objects" | pnpm exec cf workers secrets update R2_BUCKET_NAME --worker prusik-edge-containers --type secret_text
```

### 3. Cloudflare Workers (Free or Paid) + Google Cloud Run

Pair the default `prusik-edge` Worker with [`deploy/cloud-run.yaml`](deploy/cloud-run.yaml) for a $0/month idle split deployment sharing one Cloudflare R2 bucket. All internal compute calls authenticate with a constant-time Bearer secret (`COMPUTE_OFFLOAD_SECRET` matching `PRUSIK_COMPUTE_SECRET`).

1. **Build and push the image** from the repository root:

   ```bash
   export PROJECT_ID="your-gcp-project"
   export REGION="us-central1"
   export IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/prusik/prusik-compute:latest"

   docker build -t "${IMAGE}" .
   docker push "${IMAGE}"
   ```

2. **Create the Cloud Run service account and Secret Manager secrets**:

   ```bash
   gcloud iam service-accounts create prusik-compute --project="${PROJECT_ID}"

   for secret in prusik-compute-secret prusik-signing-key-hex prusik-r2-access-key-id prusik-r2-secret-access-key; do
     gcloud secrets create "${secret}" --project="${PROJECT_ID}" --replication-policy="automatic"
     gcloud secrets add-iam-policy-binding "${secret}" \
       --project="${PROJECT_ID}" \
       --member="serviceAccount:prusik-compute@${PROJECT_ID}.iam.gserviceaccount.com" \
       --role="roles/secretmanager.secretAccessor"
   done

   printf '%s' "${COMPUTE_SECRET}" | gcloud secrets versions add prusik-compute-secret --data-file=-
   printf '%s' "${KNOT_SIGNING_KEY_HEX}" | gcloud secrets versions add prusik-signing-key-hex --data-file=-
   printf '%s' "${R2_ACCESS_KEY_ID}" | gcloud secrets versions add prusik-r2-access-key-id --data-file=-
   printf '%s' "${R2_SECRET_ACCESS_KEY}" | gcloud secrets versions add prusik-r2-secret-access-key --data-file=-
   ```

3. **Deploy Cloud Run** after replacing `<PROJECT_ID>`, `<REGION>`, `<CF_ACCOUNT_ID>`, and `knot.example.com` in [`deploy/cloud-run.yaml`](deploy/cloud-run.yaml):

   ```bash
   gcloud run services replace deploy/cloud-run.yaml --project="${PROJECT_ID}" --region="${REGION}"
   gcloud run services add-iam-policy-binding prusik-compute \
     --project="${PROJECT_ID}" --region="${REGION}" \
     --member="allUsers" --role="roles/run.invoker"

   export CLOUD_RUN_URL=$(gcloud run services describe prusik-compute \
     --project="${PROJECT_ID}" --region="${REGION}" --format='value(status.url)')
   ```

4. **Point `worker/cloudflare.config.ts` at Cloud Run** by setting `COMPUTE_OFFLOAD_URL` to `${CLOUD_RUN_URL}` (and `COMPUTE_OFFLOAD_THRESHOLD_BYTES: "262144"` on Workers Free to stay inside the 10 ms CPU limit), then deploy `prusik-edge` with matching `KNOT_SIGNING_KEY_HEX` and `COMPUTE_OFFLOAD_SECRET` secrets.

Stateless offload calls (`ingest-pack` for self-contained packs and `remote-sync`) read and write directly against the shared R2 bucket and return indexes to `RepoDO`. Metadata-dependent operations (`compact`, `read`, or thin-pack delta resolution against historical packs) run inline in `RepoDO`/WASM unless the compute node also has repository metadata.

### 4. Standalone `prusik-server` (Docker / Nix)

```bash
# Docker
docker build -t prusik .
docker run --rm -p 8080:8080 -v prusik-data:/data \
  -e PRUSIK_DATA_DIR=/data \
  -e PRUSIK_HOSTNAME=knot.example.com \
  -e PRUSIK_SERVICE_URL=https://knot.example.com \
  prusik

# Nix flake
nix build
nix run . -- --listen 127.0.0.1:5556 --hostname localhost --plc-url local
```

## Development

All Rust, Nix, and Worker checks run inside the Nix `devenv` shell:

```bash
devenv shell -- just ci                        # fmt, clippy, nixfmt, tombi, actionlint, wasm32 check+clippy (10 crates), cargo tests
devenv shell -- just build-wasm                # compile prusik-wasm into worker/src/wasm-pkg/
devenv shell -- pnpm --dir worker run typecheck
devenv shell -- pnpm --dir worker test         # workerd integration tests
devenv shell -- just fmt                       # format Rust, Nix, and TOML files
```

## Roadmap

- **Milestone 1 (Complete)**: Pure-Rust hexagonal core (`prusik-types` through `prusik-core`), SHA-1 & SHA-256 packfile engine with partial/shallow clone filters, all 13 `org.tangled.git.*` read XRPC endpoints, ATProto PDS/CAR/Firehose, Tangled 1.0 social records & `submitPatch`, Git LFS, and standalone native Axum/SQLite server (`prusik-server`).
- **Milestone 2 (Complete)**: Cloudflare Serverless adapter (`prusik-wasm` + zero-dependency native TypeScript edge Worker, Per-Repo Durable Objects, Global Registry DO, Global Firehose DO with WebSocket Hibernation, R2 packfiles and presigned LFS).
- **Milestone 3 (Complete)**: Private repository Spaces/Leases (`org.tangled.space.*`), Fork/Import, Handover/Foster, member admission/quotas, LSM packfile compaction, and `ComputeOffload` container escape hatch (Cloudflare Containers / Google Cloud Run / self-hosted `prusik-server`).
- **Milestone 4 (Planned)**: Stateless Serverless SSH gateway (`prusik-ssh` / `prusik-ssh-gateway`) with PROXY protocol v1 and lazy PDS public-key authentication.

## License

MIT
