<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/wordmark-light.svg">
    <img alt="prusik" src="assets/wordmark.svg" width="150" height="40">
  </picture>
</p>

**Serverless-first [Tangled](https://tangled.org) 1.0 Knot written in Rust.**

Run a Tangled Git knot on Cloudflare Workers and R2 with no always-on servers, offload heavy pushes and compaction to scale-to-zero containers (Cloudflare Containers or Google Cloud Run), or self-host a standalone binary backed by local disk or S3-compatible storage.

[Quick start](#quick-start) · [Deployment](docs/deploy/README.md) · [Configuration](docs/configuration.md) · [Architecture](docs/architecture.md)

## What it supports

- Git over HTTP and SSH (`git-upload-pack`, `git-receive-pack`, `git-upload-archive`, and SSH `git-lfs-transfer`) for SHA-1 and SHA-256 repositories, including shallow and partial clones
- Embedded SSH in `prusik serve`, plus stateless `prusik ssh-gateway` for Fly.io or any TCP port 22 host
- Git LFS with direct R2/S3 transfers and knot-hosted fallback
- Web read APIs for browsing trees, commits, branches, tags, blobs, diffs, blame, tar/zip archives, and language stats
- ATProto repository sync, Firehose streaming, and Tangled 1.0 social records and patch submission
- Private Spaces with indexer leases, forks, remote imports, knot handover, admission controls, and per-repo or per-owner storage quotas
- Single-codebase deployment across Cloudflare Workers, Cloudflare Containers, Google Cloud Run, Fly.io, Docker, and Nix

## Cloudflare Workers and SSH

Cloudflare Workers alone serves HTTPS only because Workers cannot expose public TCP port 22. Add `prusik ssh-gateway` on [Fly.io](docs/deploy/fly-ssh.md) or any VPS if you want SSH alongside a Cloudflare Workers knot.

## Quick start

Start a local knot with Nix in offline PLC mode, storing data in `./prusik-data`:

```bash
nix run . -- serve \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --plc-url local \
  --admins did:plc:youradminid
```

On first start, `prusik serve` generates a signing key automatically if you do not supply one. Pass `--ssh-listen 127.0.0.1:2222` to enable embedded SSH, or see [docs/deploy/standalone.md](docs/deploy/standalone.md) for Docker and `cargo run -p prusik -- serve` commands.

To deploy the `prusik-knot` Worker on Cloudflare Workers, export your `PRUSIK_*` variables at deploy time or edit [`worker/cloudflare.config.ts`](worker/cloudflare.config.ts), create the `prusik-objects` R2 bucket, build the WASM bundle, and run `cf deploy --secrets-file <path>`. Full guides for Workers, Cloudflare Containers, Google Cloud Run, and Fly.io SSH are in [docs/deploy/README.md](docs/deploy/README.md).

## Admin CLI

Manage any running knot, whether deployed on Cloudflare Workers or running via `prusik serve`, with `prusik admin`. Pass `--service-url` (`PRUSIK_SERVICE_URL`), authenticate with `--admin-secret` (`PRUSIK_ADMIN_SECRET`) or `--token` (`PRUSIK_ADMIN_TOKEN`), and pass `--json` for raw JSON output:

```bash
export PRUSIK_SERVICE_URL="https://knot.example.com"
export PRUSIK_ADMIN_SECRET="your-admin-secret"

prusik admin create-invite-code --max-uses 5
prusik admin member add did:plc:alice
prusik admin member remove did:plc:alice
prusik admin user ban did:plc:mallory --reason "spam"
prusik admin user unban did:plc:mallory
prusik admin repair-handover did:plc:repo123
```

`create-invite-code` returns an invite URL at `https://<knot>/invite/<code>`. Opening that URL returns a `302` redirect straight to `https://tangled.org/invite` with `knot=<knot>` and `code=<code>` query parameters.

## Documentation

- [Deployment](docs/deploy/README.md): Cloudflare Workers, Cloudflare Containers, Google Cloud Run, Fly.io SSH gateway, R2 lifecycle rules, and standalone Docker and Nix setup.
- [Configuration](docs/configuration.md): `prusik` subcommand flags (`serve`, `compute`, `ssh-gateway`, and `admin`), `PRUSIK_*` environment variables, Worker bindings, and secrets.
- [Architecture and Development](docs/architecture.md): Storage model, repository layout, workspace crates, and local CI commands.

## License

[MIT](LICENSE)
