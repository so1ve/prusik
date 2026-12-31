# Deploy on Cloudflare Workers

This guide deploys the default `prusik-knot` Worker on Cloudflare Workers Paid. Git, ATProto, and LFS requests run inside the Worker with SQLite Durable Objects and a Cloudflare R2 bucket.

Run all commands below from the repository root.

## 1. Prerequisites

- A Cloudflare account on the **Workers Paid** plan.
- The Nix `devenv` shell, or Rust, `wasm-bindgen`, `wasm-opt`, `just`, Node.js 22.19+, and `pnpm` on your `PATH`.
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
pnpm --dir worker exec cf r2 buckets lifecycle replace prusik-objects --body:file ../deploy/r2-lifecycle.json -f
```

## 3. Configure deployment variables and secrets

[`worker/cloudflare.config.ts`](../../worker/cloudflare.config.ts) reads `PRUSIK_*` environment variables at build and deploy time so you do not have to hardcode personal settings into tracked git files.

Export your knot settings in your shell before building and deploying. Setting `PRUSIK_TRUSTED_INDEXERS` and `PRUSIK_CRAWLERS` lets `tangled.org` index both public and private repositories out of the box, and `PRUSIK_DOMAINS` attaches your Custom Domain automatically:

```bash
export PRUSIK_HOSTNAME="knot.example.com"
export PRUSIK_SERVICE_URL="https://knot.example.com"
export PRUSIK_DOMAINS="knot.example.com"
export PRUSIK_ADMINS="did:plc:youradminid"
export PRUSIK_TRUSTED_INDEXERS="did:web:mirror.tangled.network"
export PRUSIK_CRAWLERS="https://index.tangled.network"
```

Set `PRUSIK_OPEN_ADMISSION="true"` if you want any authenticated ATProto account to create repositories. Other optional overrides such as storage quotas, `NOTIFY_QUEUE`, and compaction thresholds are listed in the [Configuration Reference](../configuration.md).

Next, create a `chmod 600` JSON secrets file inside git-ignored `prusik-data/`:

```bash
mkdir -p prusik-data
cat > prusik-data/cf-secrets.json <<EOF
{
  "PRUSIK_SIGNING_KEY_HEX": "${PRUSIK_SIGNING_KEY_HEX}"
}
EOF
chmod 600 prusik-data/cf-secrets.json
```

Uploading secrets with `--secrets-file` applies code, domain, and secrets atomically in a single Worker version, avoiding extra Worker versions and the HTTP 500 window before secrets exist. To enable HTTP Basic admin and foster routes, including `prusik admin --admin-secret`, add `"PRUSIK_ADMIN_SECRET"` to the same JSON file.

## 4. Build and deploy

Compile `prusik-wasm`, run a dry-run bundle check, and deploy `prusik-knot` with your secrets file:

```bash
devenv shell -- just build-wasm
pnpm --dir worker exec cf build
pnpm --dir worker exec cf deploy --prebuilt --dry-run
pnpm --dir worker exec cf deploy --secrets-file ../prusik-data/cf-secrets.json
```

Because `pnpm --dir worker exec` runs inside `worker/`, pass `../prusik-data/cf-secrets.json` relative to `worker/`.

## 5. Verify and register with Tangled

Check the health and identity endpoints on your custom domain:

```bash
curl -fsS "${PRUSIK_SERVICE_URL}/xrpc/_health"
curl -fsS "${PRUSIK_SERVICE_URL}/xrpc/org.tangled.knot.describeKnot"
curl -fsS "${PRUSIK_SERVICE_URL}/.well-known/did.json"
```

What each check confirms:

- `/xrpc/_health` returns `{"version":"prusik ..."}`, verifying that `PRUSIK_SIGNING_KEY_HEX` is set and `RegistryDO` is reachable.
- `/xrpc/org.tangled.knot.describeKnot` returns your `did:web:<hostname>` and advertised capabilities.
- `/.well-known/did.json` returns the W3C DID document derived from your signing key.

Then ask the Tangled relay to crawl your knot so `index.tangled.network` subscribes to your `subscribeRepos` Firehose:

```bash
curl -fsS -X POST "https://index.tangled.network/xrpc/com.atproto.sync.requestCrawl" \
  -H "Content-Type: application/json" \
  -d "{\"hostname\":\"${PRUSIK_HOSTNAME}\"}"

curl -fsS "https://index.tangled.network/xrpc/com.atproto.sync.getHostStatus?hostname=${PRUSIK_HOSTNAME}"
```

`getHostStatus` should report `"status":"active"`.

## Optional: Direct R2 presigned URLs for Git LFS

Without S3 credentials, Git LFS transfers proxy through the Worker. To issue direct R2 SigV4 presigned URLs instead, create an R2 API token with Object Read and Write access to `prusik-objects`, add four keys to `prusik-data/cf-secrets.json`, and re-run `cf deploy --secrets-file ../prusik-data/cf-secrets.json`:

```json
{
  "PRUSIK_SIGNING_KEY_HEX": "<your-signing-key-hex>",
  "PRUSIK_S3_ACCOUNT_ID": "<CF_ACCOUNT_ID>",
  "PRUSIK_S3_ACCESS_KEY_ID": "<your-r2-access-key-id>",
  "PRUSIK_S3_SECRET_ACCESS_KEY": "<your-r2-secret-access-key>",
  "PRUSIK_S3_BUCKET": "prusik-objects"
}
```

Allow a few seconds for a newly created R2 API token to propagate before testing presigned LFS transfers. To rotate one secret later without redeploying, use `pnpm --dir worker exec cf workers secrets update <NAME> --worker prusik-knot --type secret_text`.

## Related

- [Deployment Guide](README.md)
- [SSH Gateway on Fly.io](fly-ssh.md)
- [Configuration Reference](../configuration.md)
