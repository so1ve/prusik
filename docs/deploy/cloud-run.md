# Deploy on Cloudflare Workers + Google Cloud Run

This guide pairs the default `prusik-edge` Worker (on Cloudflare Workers Free or Paid) with [`deploy/cloud-run.yaml`](../../deploy/cloud-run.yaml) for a $0/month idle split deployment sharing one Cloudflare R2 bucket.

How the Cloud Run backend is configured:

- Runs `prusik-server` with `PRUSIK_COMPUTE_ONLY=true`, mounting only `GET /xrpc/_health` and `POST /_internal/compute/*`. No public knot or Firehose WebSocket routes are exposed.
- Listens over HTTP/2 cleartext (`h2c`), which Cloud Run requires to accept streaming `POST /_internal/compute/receive-pack` payloads larger than 32 MiB.
- Scales to zero when idle (`minScale: 0`, `maxScale: 4`) with `containerConcurrency: 2`.
- Authenticates internal compute requests with a constant-time Bearer token check against `PRUSIK_COMPUTE_SECRET`. `PRUSIK_SIGNING_KEY_HEX` stays on the Cloudflare Worker and is never uploaded to Cloud Run.

Run all commands below from the repository root.

## 1. Prerequisites

- A GCP project with Cloud Run, Artifact Registry, and Secret Manager enabled, plus `gcloud` and Docker configured locally.
- An Artifact Registry Docker repository named `prusik` in your chosen region, such as `us-central1`.
- The Nix `devenv` shell for `just build-wasm` and `pnpm`.
- Your Cloudflare account ID (`CF_ACCOUNT_ID`) and an R2 S3 API token with Object Read and Write access to `prusik-objects` (`PRUSIK_S3_ACCESS_KEY_ID` and `PRUSIK_S3_SECRET_ACCESS_KEY`).

Install Worker dependencies, sign in with `pnpm --dir worker exec cf auth login` if needed, and create the shared R2 bucket with its 24-hour `staging/` cleanup rule:

```bash
pnpm --dir worker install
pnpm --dir worker exec cf r2 buckets create --name prusik-objects
pnpm --dir worker exec cf r2 buckets lifecycle replace prusik-objects --body:file ../deploy/r2-lifecycle.json -f
```

Generate the signing key and shared compute secret in your shell:

```bash
export PRUSIK_SIGNING_KEY_HEX="$(openssl rand -hex 32)"
export PRUSIK_COMPUTE_SECRET="$(openssl rand -hex 32)"
```

Back up `PRUSIK_SIGNING_KEY_HEX` offline so hosted repository DIDs stay recoverable.

## 2. Build and push the container image

Build `prusik-server` from [`Dockerfile`](../../Dockerfile) and push it to Artifact Registry. If Docker is not authenticated to Artifact Registry yet, run `gcloud auth configure-docker "${REGION}-docker.pkg.dev"` first.

```bash
export PROJECT_ID="your-gcp-project"
export REGION="us-central1"
export IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/prusik/prusik-compute:latest"

docker build -t "${IMAGE}" .
docker push "${IMAGE}"
```

## 3. Create the service account and Secret Manager secrets

Create a dedicated `prusik-compute` service account and store the compute Bearer secret and R2 S3 credentials in Secret Manager. Do not add `PRUSIK_SIGNING_KEY_HEX` to GCP.

```bash
gcloud iam service-accounts create prusik-compute --project="${PROJECT_ID}"

for secret in prusik-compute-secret prusik-r2-access-key-id prusik-r2-secret-access-key; do
  gcloud secrets create "${secret}" --project="${PROJECT_ID}" --replication-policy="automatic"
  gcloud secrets add-iam-policy-binding "${secret}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:prusik-compute@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="roles/secretmanager.secretAccessor"
done

printf '%s' "${PRUSIK_COMPUTE_SECRET}" | gcloud secrets versions add prusik-compute-secret --project="${PROJECT_ID}" --data-file=-
printf '%s' "${PRUSIK_S3_ACCESS_KEY_ID}" | gcloud secrets versions add prusik-r2-access-key-id --project="${PROJECT_ID}" --data-file=-
printf '%s' "${PRUSIK_S3_SECRET_ACCESS_KEY}" | gcloud secrets versions add prusik-r2-secret-access-key --project="${PROJECT_ID}" --data-file=-
```

## 4. Edit `deploy/cloud-run.yaml` and deploy Cloud Run

Open [`deploy/cloud-run.yaml`](../../deploy/cloud-run.yaml) and replace four placeholders:

- `<PROJECT_ID>` — your GCP project ID.
- `<REGION>` — your Cloud Run and Artifact Registry region.
- `<CF_ACCOUNT_ID>` — your Cloudflare account ID.
- `knot.example.com` — your knot hostname, in both `PRUSIK_HOSTNAME` and `PRUSIK_SERVICE_URL`.

Deploy the service and print its HTTPS URL. The IAM binding below allows the Cloudflare Worker to invoke Cloud Run over HTTPS; every `/_internal/compute/*` route still checks `PRUSIK_COMPUTE_SECRET`.

```bash
gcloud run services replace deploy/cloud-run.yaml \
  --project="${PROJECT_ID}" \
  --region="${REGION}"

gcloud run services add-iam-policy-binding prusik-compute \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --member="allUsers" \
  --role="roles/run.invoker"

export CLOUD_RUN_URL="$(gcloud run services describe prusik-compute \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --format='value(status.url)')"
echo "${CLOUD_RUN_URL}"
```

## 5. Configure and deploy the Worker

[`worker/cloudflare.config.ts`](../../worker/cloudflare.config.ts) reads `PRUSIK_*` environment variables at deploy time so you do not have to hardcode personal config into tracked git files.

Export your knot settings and the Cloud Run URL from step 4. Including `PRUSIK_TRUSTED_INDEXERS` and `PRUSIK_CRAWLERS` enables public and private repo indexing on `tangled.org`, and `PRUSIK_DOMAINS` attaches your Custom Domain automatically:

```bash
export PRUSIK_HOSTNAME="knot.example.com"
export PRUSIK_SERVICE_URL="https://knot.example.com"
export PRUSIK_DOMAINS="knot.example.com"
export PRUSIK_ADMINS="did:plc:youradminid"
export PRUSIK_TRUSTED_INDEXERS="did:web:mirror.tangled.network"
export PRUSIK_CRAWLERS="https://index.tangled.network"
export PRUSIK_COMPUTE_OFFLOAD_URL="${CLOUD_RUN_URL}"
```

### Threshold tuning: Workers Free vs Paid

- **Workers Paid**: leave `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` unset to use the 8 MiB default. Small pushes stay inline on the edge, and larger packs offload to Cloud Run.
- **Workers Free**: set `export PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES="262144"` (256 KiB) to keep edge CPU time within Free plan limits. The Worker still handles request routing and snapshot preparation on the edge, so Workers Paid is recommended for larger repositories or sustained traffic.

Write the Worker secrets into a `chmod 600` JSON file inside git-ignored `prusik-data/` so code, domain, and secrets deploy atomically in one Worker version with no HTTP 500 window:

```bash
mkdir -p prusik-data
cat > prusik-data/cf-secrets.json <<EOF
{
  "PRUSIK_SIGNING_KEY_HEX": "${PRUSIK_SIGNING_KEY_HEX}",
  "PRUSIK_COMPUTE_SECRET": "${PRUSIK_COMPUTE_SECRET}"
}
EOF
chmod 600 prusik-data/cf-secrets.json
```

To enable direct R2 presigned URLs for Git LFS as well, add the four `PRUSIK_S3_*` keys shown in [Cloudflare Workers](cloudflare-workers.md#optional-direct-r2-presigned-urls-for-git-lfs) to `prusik-data/cf-secrets.json`.

Compile `prusik-wasm` and deploy `prusik-edge`:

```bash
devenv shell -- just build-wasm
pnpm --dir worker exec cf deploy --secrets-file ../prusik-data/cf-secrets.json
```

Because `pnpm --dir worker exec` runs inside `worker/`, pass `../prusik-data/cf-secrets.json` relative to `worker/`.

## 6. Verify and register with Tangled

Check the health endpoint on Cloud Run and the health and identity endpoints on the Worker:

```bash
# Cloud Run compute backend: expects {"version":"knot ...","mode":"compute-only"}
curl -fsS "${CLOUD_RUN_URL}/xrpc/_health"

# Edge Worker: expects knot health, metadata, and DID document
curl -fsS "${PRUSIK_SERVICE_URL}/xrpc/_health"
curl -fsS "${PRUSIK_SERVICE_URL}/xrpc/org.tangled.knot.describeKnot"
curl -fsS "${PRUSIK_SERVICE_URL}/.well-known/did.json"
```

Then ask the Tangled relay to crawl your knot so `index.tangled.network` subscribes to your `subscribeRepos` Firehose:

```bash
curl -fsS -X POST "https://index.tangled.network/xrpc/com.atproto.sync.requestCrawl" \
  -H "Content-Type: application/json" \
  -d "{\"hostname\":\"${PRUSIK_HOSTNAME}\"}"

curl -fsS "https://index.tangled.network/xrpc/com.atproto.sync.getHostStatus?hostname=${PRUSIK_HOSTNAME}"
```

`getHostStatus` should report `"status":"active"`.

## Related

- [Deployment Guide](../deployment.md)
- [SSH Gateway on Fly.io](fly-ssh.md)
- [Configuration Reference](../configuration.md)
