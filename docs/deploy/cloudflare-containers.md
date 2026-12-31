# Deploy on Cloudflare Workers + Cloudflare Containers

This guide deploys `prusik` with Cloudflare Containers (`--mode containers`). The edge Worker handles XRPC, ATProto sync, Firehose WebSockets, Git LFS, and small Git operations inline in WASM + `RepoDO`, while workloads exceeding `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` (8 MiB by default) offload to scale-to-zero `ComputeContainer` instances running stateless `prusik compute` (`receive-pack` with gzip streaming, `compact`, `remote-sync`, `local-fork`, `upload-pack`, and `archive`) using R2 multipart snapshot streaming (`staging/snapshots/`) and NDJSON staged pack indexes (`staging/indexes/`).

What `--mode containers` configures:

- Builds `ComputeContainer` from the single [`Dockerfile`](../../Dockerfile) as a SQLite Durable Object (`instanceType: "standard-1"`, `maxInstances` controlled by `PRUSIK_COMPUTE_POOL_SIZE`, default `4`, 5-minute idle timeout).
- Uses the default `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` of `8388608` (8 MiB) unless overridden at deploy time.
- Starts each container with `entrypoint: ["/usr/local/bin/prusik", "compute"]` (health response `{"version":"prusik ...","mode":"compute"}`) and omits `PRUSIK_SIGNING_KEY_HEX`.

> **Note:** Both default mode and `--mode containers` deploy to the same Worker name (`prusik-knot`). Adding `--mode containers` later attaches `ComputeContainer` alongside existing `RepoDO`, `RegistryDO`, and `FirehoseDO` namespaces; removing `--mode containers` from a deployment that already provisioned `ComputeContainer` requires declaring a Durable Object deletion tombstone.

Run all commands below from the repository root.

## 1. Prerequisites

- A Cloudflare account on the **Workers Paid** plan with Cloudflare Containers enabled.
- Docker or Podman running locally to build [`Dockerfile`](../../Dockerfile).
- The Nix `devenv` shell for `just build-wasm` and `pnpm`.
- Your Cloudflare account ID (`CF_ACCOUNT_ID`), public knot hostname, and at least one admin `did:plc:...` account.
- An R2 S3 API token with Object Read and Write access to `prusik-objects` (`PRUSIK_S3_ACCESS_KEY_ID` and `PRUSIK_S3_SECRET_ACCESS_KEY`). `ComputeContainer` accesses R2 over its S3-compatible endpoint, and the Worker uses the same credentials for direct Git LFS presigned URLs.
- Signing and compute secrets in your shell:

```bash
export PRUSIK_SIGNING_KEY_HEX="$(openssl rand -hex 32)"
export PRUSIK_COMPUTE_SECRET="$(openssl rand -hex 32)"
```

Back up `PRUSIK_SIGNING_KEY_HEX` offline so hosted repository DIDs remain recoverable.

## 2. Create the R2 bucket and lifecycle rule

Install Worker dependencies first. If you have not signed in to the Cloudflare CLI yet, run `pnpm --dir worker exec cf auth login`.

Then create the `prusik-objects` bucket and apply [`deploy/r2-lifecycle.json`](../../deploy/r2-lifecycle.json) to expire abandoned `staging/` uploads after 24 hours:

```bash
pnpm --dir worker install
pnpm --dir worker exec cf r2 buckets create --name prusik-objects
pnpm --dir worker exec cf r2 buckets lifecycle replace prusik-objects --body:file ../deploy/r2-lifecycle.json -f
```

## 3. Configure deployment variables and secrets

[`worker/cloudflare.config.ts`](../../worker/cloudflare.config.ts) reads `PRUSIK_*` environment variables at build and deploy time so personal config stays out of tracked git files.

Export your knot settings in your shell. Setting `PRUSIK_TRUSTED_INDEXERS` and `PRUSIK_CRAWLERS` enables public and private repository indexing on `tangled.org`, and `PRUSIK_DOMAINS` attaches your Custom Domain during deploy:

```bash
export PRUSIK_HOSTNAME="knot.example.com"
export PRUSIK_SERVICE_URL="https://knot.example.com"
export PRUSIK_DOMAINS="knot.example.com"
export PRUSIK_ADMINS="did:plc:youradminid"
export PRUSIK_TRUSTED_INDEXERS="did:web:mirror.tangled.network"
export PRUSIK_CRAWLERS="https://index.tangled.network"
```

Leave `PRUSIK_COMPUTE_OFFLOAD_URL` unset so compute offload routes to `COMPUTE_CONTAINER`. You can also set `PRUSIK_OPEN_ADMISSION="true"` or `PRUSIK_COMPUTE_POOL_SIZE` (default `4`).

Next, write all six required secrets into a `chmod 600` JSON file inside git-ignored `prusik-data/`:

- `PRUSIK_SIGNING_KEY_HEX`: signs ATProto commits and Service JWTs on the Worker only. `ComputeContainer` never receives this key.
- `PRUSIK_COMPUTE_SECRET`: shared Bearer secret authenticating Worker calls to `ComputeContainer`.
- `PRUSIK_S3_ACCOUNT_ID`, `PRUSIK_S3_ACCESS_KEY_ID`, `PRUSIK_S3_SECRET_ACCESS_KEY`, `PRUSIK_S3_BUCKET`: give `ComputeContainer` access to the shared R2 bucket and enable direct R2 presigned URLs for Git LFS.

```bash
mkdir -p prusik-data
cat > prusik-data/cf-secrets.json <<EOF
{
  "PRUSIK_SIGNING_KEY_HEX": "${PRUSIK_SIGNING_KEY_HEX}",
  "PRUSIK_COMPUTE_SECRET": "${PRUSIK_COMPUTE_SECRET}",
  "PRUSIK_S3_ACCOUNT_ID": "${CF_ACCOUNT_ID}",
  "PRUSIK_S3_ACCESS_KEY_ID": "${PRUSIK_S3_ACCESS_KEY_ID}",
  "PRUSIK_S3_SECRET_ACCESS_KEY": "${PRUSIK_S3_SECRET_ACCESS_KEY}",
  "PRUSIK_S3_BUCKET": "prusik-objects"
}
EOF
chmod 600 prusik-data/cf-secrets.json
```

Passing `--secrets-file` uploads all six secrets atomically with the Worker bundle, avoiding six extra Worker versions and the HTTP 500 window before secrets are set.

## 4. Build and deploy

### Podman note

`cf v1.4.0` passes `--provenance=false` during Dockerfile builds, which Podman rejects. If you use Podman instead of Docker, build and push the `linux/amd64` image first and set `PRUSIK_CONTAINER_IMAGE_REF` so `cf deploy` skips its internal Dockerfile build. Cloudflare Containers rejects `:latest` image tags (`Latest tags are not allowed on images`), so use an immutable tag such as the short git commit SHA:

```bash
IMAGE_TAG="$(git rev-parse --short HEAD)"
podman build --platform linux/amd64 -t "prusik:${IMAGE_TAG}" -f Dockerfile .
pnpm --dir worker exec cf containers push -t "prusik:${IMAGE_TAG}"
export PRUSIK_CONTAINER_IMAGE_REF="registry.cloudflare.com/${CF_ACCOUNT_ID}/prusik:${IMAGE_TAG}"
```

### Deploy `prusik-knot`

Compile `prusik-wasm` and deploy `prusik-knot` with your secrets file:

```bash
devenv shell -- just build-wasm
pnpm --dir worker exec cf deploy --mode containers \
  --secrets-file ../prusik-data/cf-secrets.json \
  --containers-rollout immediate
```

Because `pnpm --dir worker exec` runs inside `worker/`, pass `../prusik-data/cf-secrets.json` relative to `worker/`. To rotate a single secret later without redeploying, use `pnpm --dir worker exec cf workers secrets update <NAME> --worker prusik-knot --type secret_text`.

## 5. Verify and register with Tangled

Check the health and identity endpoints on your custom domain:

```bash
curl -fsS "${PRUSIK_SERVICE_URL}/xrpc/_health"
curl -fsS "${PRUSIK_SERVICE_URL}/xrpc/org.tangled.knot.describeKnot"
curl -fsS "${PRUSIK_SERVICE_URL}/.well-known/did.json"
```

All three endpoints should return HTTP 200 JSON. `ComputeContainer` starts on demand when a push, compaction, or remote sync triggers compute offload and scales back to zero after 5 minutes of inactivity.

Then ask the Tangled relay to crawl your knot so `index.tangled.network` subscribes to your `subscribeRepos` Firehose:

```bash
curl -fsS -X POST "https://index.tangled.network/xrpc/com.atproto.sync.requestCrawl" \
  -H "Content-Type: application/json" \
  -d "{\"hostname\":\"${PRUSIK_HOSTNAME}\"}"

curl -fsS "https://index.tangled.network/xrpc/com.atproto.sync.getHostStatus?hostname=${PRUSIK_HOSTNAME}"
```

`getHostStatus` should report `"status":"active"`.

## Related

- [Deployment Guide](README.md)
- [SSH Gateway on Fly.io](fly-ssh.md)
- [Configuration Reference](../configuration.md)
