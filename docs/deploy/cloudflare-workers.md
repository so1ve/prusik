# Deploy on Cloudflare Workers

This guide deploys the default `prusik-edge` Worker on Cloudflare Workers Paid. Git, ATProto, and LFS requests run inside the Worker with SQLite Durable Objects and a Cloudflare R2 bucket.

Run all commands below from the repository root.

## 1. Prerequisites

- A Cloudflare account on the **Workers Paid** plan.
- The Nix `devenv` shell, or Rust, `wasm-bindgen`, `wasm-opt`, `just`, Node.js 22.18+, and `pnpm` on your `PATH`.
- Your public knot hostname, such as `knot.example.com`, and at least one admin `did:plc:...` account.
- A 32-byte hex signing key in your shell:

```bash
export PRUSIK_SIGNING_KEY_HEX="$(openssl rand -hex 32)"
```

Store an offline backup of `PRUSIK_SIGNING_KEY_HEX`. Losing it breaks signing for existing hosted repository DIDs.

## 2. Create the R2 bucket and lifecycle rule

Install Worker dependencies first. If you have not signed in to the Cloudflare CLI yet, run `pnpm --dir worker exec cf auth login`.

Then create the `prusik-objects` bucket and apply [`deploy/r2-lifecycle.json`](../../deploy/r2-lifecycle.json). The `expire-staging-orphans-24h` rule deletes abandoned objects and aborts incomplete multipart uploads under `staging/` after 24 hours.

```bash
pnpm --dir worker install
pnpm --dir worker exec cf r2 buckets create --name prusik-objects
pnpm --dir worker exec cf r2 buckets lifecycle replace prusik-objects --body:file ../deploy/r2-lifecycle.json
```

## 3. Configure `worker/cloudflare.config.ts`

Edit [`worker/cloudflare.config.ts`](../../worker/cloudflare.config.ts) before your first deploy. The defaults point to `knot.example.com` with closed admission and zero admins, which blocks repository creation.

Set these fields in `worker.env`:

- `PRUSIK_HOSTNAME`: your public knot hostname without scheme, such as `"knot.example.com"`.
- `PRUSIK_SERVICE_URL`: your public base URL, such as `"https://knot.example.com"`.
- `PRUSIK_ADMINS`: comma-separated admin account DIDs, or set `PRUSIK_OPEN_ADMISSION` to `"true"` to allow any authenticated ATProto account to create repositories.

Optional settings such as storage quotas, crawlers, `NOTIFY_QUEUE`, and compaction thresholds are typed in [`worker/src/env.d.ts`](../../worker/src/env.d.ts) and listed in the [Configuration Reference](../configuration.md).

## 4. Build and deploy

Compile `prusik-wasm`, run a dry-run bundle check, and deploy `prusik-edge`:

```bash
devenv shell -- just build-wasm
pnpm --dir worker exec cf build
pnpm --dir worker exec cf deploy --prebuilt --dry-run
pnpm --dir worker exec cf deploy
```

## 5. Upload secrets

Upload `PRUSIK_SIGNING_KEY_HEX` to `prusik-edge`. Every Worker request requires this secret.

```bash
printf '%s' "${PRUSIK_SIGNING_KEY_HEX}" | \
  pnpm --dir worker exec cf workers secrets update PRUSIK_SIGNING_KEY_HEX \
    --worker prusik-edge --type secret_text
```

To enable legacy HTTP Basic admin and foster routes, upload `PRUSIK_LEGACY_ADMIN_SECRET` the same way.

## 6. Verify

Attach your custom domain to `prusik-edge` (or use your `workers.dev` URL) and check the health and identity endpoints:

```bash
export KNOT_URL="https://knot.example.com"

curl -fsS "${KNOT_URL}/xrpc/_health"
curl -fsS "${KNOT_URL}/xrpc/org.tangled.knot.describeKnot"
curl -fsS "${KNOT_URL}/.well-known/did.json"
```

What each check confirms:

- `/xrpc/_health` returns `{"version":"knot ..."}`, verifying that `PRUSIK_SIGNING_KEY_HEX` is set and `RegistryDO` is reachable.
- `/xrpc/org.tangled.knot.describeKnot` returns your `did:web:<hostname>` and advertised capabilities.
- `/.well-known/did.json` returns the W3C DID document derived from your signing key.

## Optional: Direct R2 presigned URLs for Git LFS

Without S3 credentials, Git LFS transfers proxy through the Worker. To issue direct R2 SigV4 presigned URLs instead, create an R2 API token with Object Read and Write access to `prusik-objects` and upload four secrets:

```bash
printf '%s' "${CF_ACCOUNT_ID}" | pnpm --dir worker exec cf workers secrets update PRUSIK_S3_ACCOUNT_ID --worker prusik-edge --type secret_text
printf '%s' "${PRUSIK_S3_ACCESS_KEY_ID}" | pnpm --dir worker exec cf workers secrets update PRUSIK_S3_ACCESS_KEY_ID --worker prusik-edge --type secret_text
printf '%s' "${PRUSIK_S3_SECRET_ACCESS_KEY}" | pnpm --dir worker exec cf workers secrets update PRUSIK_S3_SECRET_ACCESS_KEY --worker prusik-edge --type secret_text
printf '%s' "prusik-objects" | pnpm --dir worker exec cf workers secrets update PRUSIK_S3_BUCKET --worker prusik-edge --type secret_text
```

## Related

- [Deployment Guide](../deployment.md)
- [Configuration Reference](../configuration.md)
