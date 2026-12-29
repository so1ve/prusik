# Prusik $0/month Split Deployment: Cloudflare Free + Google Cloud Run

This deployment pairs the **Cloudflare Workers Free tier** (`workers/cf-edge/cloudflare.config.ts`, `--mode free`) with a **scale-to-zero Google Cloud Run** compute offload service (`deploy/cloud-run/service.yaml`) sharing a single **Cloudflare R2** bucket.

## Architecture

| Plane | Runtime | Role | Idle Cost |
| --- | --- | --- | --- |
| Edge / Control Plane | Cloudflare Workers (Free) + SQLite Durable Objects (`RepoDO`, `FirehoseDO`) + R2 | XRPC, ATProto PDS, Firehose WebSockets, Git LFS, small Git reads & pushes (`<= COMPUTE_OFFLOAD_THRESHOLD_BYTES`) | $0/mo (within Free quotas) |
| Heavy Compute Offload | Google Cloud Run (`minScale: 0`, `prusik-server`) | `POST /_internal/compute/{ingest-pack,compact,read,remote-sync}` for large packfiles, remote Git syncs, and heavy CPU workloads | $0/mo (scales to zero when idle) |
| Shared Object Storage | Cloudflare R2 (10 GB/mo Free, zero egress) | Packfiles (`packs/<repo>/<pack_id>.pack`), Git LFS objects (`lfs/`), ATProto blobs (`blobs/`) | $0/mo (within 10 GB Free) |

All internal compute calls from the Cloudflare Worker to Cloud Run authenticate with a shared Bearer secret (`COMPUTE_OFFLOAD_SECRET` on Cloudflare matching `PRUSIK_COMPUTE_SECRET` on Cloud Run), verified in constant time. Requests without the exact Bearer token receive `401 AuthenticationRequired`.

> Note: Stateless offload calls (`ingest-pack` for self-contained packs and `remote-sync`) read/write directly against the shared R2 bucket and return object/commit/ref indices to `RepoDO`. Calls that read repository metadata on the compute node (`compact`, `read`, or thin-pack delta resolution against historical packs) require the compute node to have access to repository metadata or run inline in `RepoDO` / WASM for repositories within Worker budgets.

## Prerequisites

- A Cloudflare account with an R2 bucket (`prusik-objects`) and an R2 S3 API token (`Object Read & Write`).
- A Google Cloud project with **Cloud Run**, **Artifact Registry**, and **Secret Manager** APIs enabled.
- A 32-byte hex secp256k1 knot signing key (`openssl rand -hex 32`) shared between the Edge Worker and Cloud Run.
- A random compute offload secret (`openssl rand -hex 32`).

## 1. Build and Push the Compute Container Image

From the repository root:

```bash
export PROJECT_ID="your-gcp-project"
export REGION="us-central1"
export IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/prusik/prusik-compute:latest"

gcloud artifacts repositories create prusik \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --repository-format=docker

gcloud builds submit \
  --project="${PROJECT_ID}" \
  --config=- . <<EOF
steps:
  - name: gcr.io/cloud-builders/docker
    args: ["build", "-f", "deploy/cloudflare/Dockerfile.compute", "-t", "${IMAGE}", "."]
images: ["${IMAGE}"]
EOF
```

Or build locally and push:

```bash
docker build -f deploy/cloudflare/Dockerfile.compute -t "${IMAGE}" .
docker push "${IMAGE}"
```

## 2. Create Secret Manager Secrets & Service Account

```bash
gcloud iam service-accounts create prusik-compute \
  --project="${PROJECT_ID}" \
  --display-name="Prusik Compute Offload"

for secret in \
  prusik-compute-secret \
  prusik-signing-key-hex \
  prusik-r2-access-key-id \
  prusik-r2-secret-access-key; do
  gcloud secrets create "${secret}" --project="${PROJECT_ID}" --replication-policy="automatic"
done

# Populate each secret (avoid trailing newlines with `printf %s`):
printf '%s' "${COMPUTE_SECRET}" | gcloud secrets versions add prusik-compute-secret --data-file=-
printf '%s' "${KNOT_SIGNING_KEY_HEX}" | gcloud secrets versions add prusik-signing-key-hex --data-file=-
printf '%s' "${R2_ACCESS_KEY_ID}" | gcloud secrets versions add prusik-r2-access-key-id --data-file=-
printf '%s' "${R2_SECRET_ACCESS_KEY}" | gcloud secrets versions add prusik-r2-secret-access-key --data-file=-

# Grant the Cloud Run service account Secret Manager access:
for secret in \
  prusik-compute-secret \
  prusik-signing-key-hex \
  prusik-r2-access-key-id \
  prusik-r2-secret-access-key; do
  gcloud secrets add-iam-policy-binding "${secret}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:prusik-compute@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="roles/secretmanager.secretAccessor"
done
```

## 3. Deploy the Cloud Run Service

Edit `deploy/cloud-run/service.yaml` to substitute `<PROJECT_ID>`, `<REGION>`, `<CF_ACCOUNT_ID>`, and your knot domain (`knot.example.com`), then deploy:

```bash
gcloud run services replace deploy/cloud-run/service.yaml \
  --project="${PROJECT_ID}" \
  --region="${REGION}"

# Allow HTTPS invocation from Cloudflare Workers (protected by PRUSIK_COMPUTE_SECRET):
gcloud run services add-iam-policy-binding prusik-compute \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --member="allUsers" \
  --role="roles/run.invoker"

export CLOUD_RUN_URL=$(gcloud run services describe prusik-compute \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --format='value(status.url)')
```

Verify health and Bearer protection:

```bash
# Public health endpoint returns 200 OK
curl -fsS "${CLOUD_RUN_URL}/xrpc/_health"

# Internal compute endpoint rejects unauthenticated requests with 401
curl -i -X POST "${CLOUD_RUN_URL}/_internal/compute/compact" \
  -H 'Content-Type: application/json' \
  -d '{"repo_did":"did:plc:example"}'
```

## 4. Configure and Deploy the Cloudflare Free Edge Worker

In `workers/cf-edge/cloudflare.config.ts` (under the `free` mode configuration), set:

- `KNOT_HOSTNAME` / `KNOT_SERVICE_URL` / `KNOT_ADMINS`
- `COMPUTE_OFFLOAD_URL` to `${CLOUD_RUN_URL}`
- `COMPUTE_OFFLOAD_THRESHOLD_BYTES` (default `"262144"` = 256 KiB on CF Free so the Worker stays well inside the 10 ms CPU limit)

Set the matching secrets and deploy with `cf` (or pass `--secrets-file <PATH>` to `cf deploy --mode free` to upload all secrets in one version):

```bash
cd workers/cf-edge

pnpm exec cf deploy --mode free

printf '%s' "${KNOT_SIGNING_KEY_HEX}" | pnpm exec cf workers secrets update KNOT_SIGNING_KEY_HEX --worker prusik-edge-free --type secret_text
printf '%s' "${COMPUTE_SECRET}" | pnpm exec cf workers secrets update COMPUTE_OFFLOAD_SECRET --worker prusik-edge-free --type secret_text

# Optional: enable direct R2 SigV4 presigned URLs for Git LFS
printf '%s' "${CF_ACCOUNT_ID}" | pnpm exec cf workers secrets update R2_ACCOUNT_ID --worker prusik-edge-free --type secret_text
printf '%s' "${R2_ACCESS_KEY_ID}" | pnpm exec cf workers secrets update R2_ACCESS_KEY_ID --worker prusik-edge-free --type secret_text
printf '%s' "${R2_SECRET_ACCESS_KEY}" | pnpm exec cf workers secrets update R2_SECRET_ACCESS_KEY --worker prusik-edge-free --type secret_text
printf '%s' "prusik-objects" | pnpm exec cf workers secrets update R2_BUCKET_NAME --worker prusik-edge-free --type secret_text
```

## 5. R2 Staging Orphan Cleanup

Apply `deploy/cloudflare/r2-lifecycle.json` to your `prusik-objects` bucket so abandoned `staging/` uploads expire automatically after 24 hours:

```bash
cd workers/cf-edge
pnpm exec cf r2 buckets lifecycle replace prusik-objects --body:file ../../deploy/cloudflare/r2-lifecycle.json
```
