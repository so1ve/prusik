# Deploy on Cloudflare Workers + Cloudflare Containers

This guide deploys `prusik` with Cloudflare Containers (`--mode containers`). The edge Worker handles XRPC, ATProto sync, Firehose WebSockets, Git LFS, and small Git operations, while heavy pack ingestion, streaming pushes over 64 MiB, compaction, and remote sync offload to scale-to-zero `ComputeContainer` instances.

What `--mode containers` configures:

- Builds `ComputeContainer` from [`Dockerfile`](../../Dockerfile) as a SQLite Durable Object (`instanceType: "standard-1"`, `maxInstances: 4`, 5-minute idle timeout).
- Sets `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` to `8388608` (8 MiB).
- Runs `prusik-server --compute-only` inside each container and intentionally omits `PRUSIK_SIGNING_KEY_HEX`.

> **Warning:** `--mode containers` deploys under a separate Worker name (`prusik-edge-containers`), which creates separate `RepoDO`, `RegistryDO`, and `FirehoseDO` Durable Object namespaces against the same R2 bucket. Do not switch an existing `prusik-edge` production deployment to `--mode containers` without migrating Durable Object state.

Run all commands below from the repository root.

## 1. Prerequisites

- A Cloudflare account on the **Workers Paid** plan with Cloudflare Containers enabled.
- Docker running locally to build [`Dockerfile`](../../Dockerfile).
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
pnpm --dir worker exec cf r2 buckets lifecycle replace prusik-objects --body:file ../deploy/r2-lifecycle.json
```

## 3. Configure `worker/cloudflare.config.ts`

Edit [`worker/cloudflare.config.ts`](../../worker/cloudflare.config.ts) to set `PRUSIK_HOSTNAME`, `PRUSIK_SERVICE_URL`, and `PRUSIK_ADMINS` (or `PRUSIK_OPEN_ADMISSION: "true"`).

Leave `PRUSIK_COMPUTE_OFFLOAD_URL` empty so compute offload routes to `COMPUTE_CONTAINER`. You can optionally set `PRUSIK_COMPUTE_POOL_SIZE` (default `4`) to control how many container slots offload requests shard across.

## 4. Build and deploy

Compile `prusik-wasm` and deploy `prusik-edge-containers`:

```bash
devenv shell -- just build-wasm
pnpm --dir worker exec cf deploy --mode containers
```

## 5. Upload required secrets

Upload all six required secrets to `prusik-edge-containers`:

- `PRUSIK_SIGNING_KEY_HEX`: signs ATProto commits and Service JWTs on the Worker only. `ComputeContainer` never receives this key.
- `PRUSIK_COMPUTE_SECRET`: shared Bearer secret authenticating Worker calls to `ComputeContainer`.
- `PRUSIK_S3_ACCOUNT_ID`, `PRUSIK_S3_ACCESS_KEY_ID`, `PRUSIK_S3_SECRET_ACCESS_KEY`, `PRUSIK_S3_BUCKET`: give `ComputeContainer` access to the shared R2 bucket and enable direct R2 presigned URLs for Git LFS.

```bash
printf '%s' "${PRUSIK_SIGNING_KEY_HEX}" | pnpm --dir worker exec cf workers secrets update PRUSIK_SIGNING_KEY_HEX --worker prusik-edge-containers --type secret_text
printf '%s' "${PRUSIK_COMPUTE_SECRET}" | pnpm --dir worker exec cf workers secrets update PRUSIK_COMPUTE_SECRET --worker prusik-edge-containers --type secret_text
printf '%s' "${CF_ACCOUNT_ID}" | pnpm --dir worker exec cf workers secrets update PRUSIK_S3_ACCOUNT_ID --worker prusik-edge-containers --type secret_text
printf '%s' "${PRUSIK_S3_ACCESS_KEY_ID}" | pnpm --dir worker exec cf workers secrets update PRUSIK_S3_ACCESS_KEY_ID --worker prusik-edge-containers --type secret_text
printf '%s' "${PRUSIK_S3_SECRET_ACCESS_KEY}" | pnpm --dir worker exec cf workers secrets update PRUSIK_S3_SECRET_ACCESS_KEY --worker prusik-edge-containers --type secret_text
printf '%s' "prusik-objects" | pnpm --dir worker exec cf workers secrets update PRUSIK_S3_BUCKET --worker prusik-edge-containers --type secret_text
```

## 6. Verify

Attach your custom domain to `prusik-edge-containers` (or use its `workers.dev` URL) and check the health and identity endpoints:

```bash
export KNOT_URL="https://knot.example.com"

curl -fsS "${KNOT_URL}/xrpc/_health"
curl -fsS "${KNOT_URL}/xrpc/org.tangled.knot.describeKnot"
curl -fsS "${KNOT_URL}/.well-known/did.json"
```

All three endpoints should return HTTP 200 JSON. `ComputeContainer` starts on demand when a push, compaction, or remote sync triggers compute offload and scales back to zero after 5 minutes of inactivity.

## Related

- [Deployment Guide](../deployment.md)
- [Configuration Reference](../configuration.md)
