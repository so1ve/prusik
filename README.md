# prusik

`prusik` is a serverless-first [Tangled](https://tangled.org) 1.0 Knot written in Rust.

Run a Tangled Git knot on Cloudflare Workers and R2 with no always-on servers, offload heavy pushes and compaction to scale-to-zero containers (Cloudflare Containers or Google Cloud Run), or self-host a standalone binary backed by local disk or S3-compatible storage.

## What it supports

- Git over HTTP and SSH (`git-upload-pack`, `git-receive-pack`, `git-upload-archive`, and SSH `git-lfs-transfer`) for SHA-1 and SHA-256 repositories, including shallow and partial clones
- Embedded SSH in `prusik-server`, plus the stateless `prusik-ssh-gateway` for Fly.io or any TCP port 22 host
- Git LFS with direct R2/S3 transfers and knot-hosted fallback
- Web read APIs for browsing trees, commits, branches, tags, blobs, diffs, blame, tar/zip archives, and language stats
- ATProto repository sync, Firehose streaming, and Tangled 1.0 social records and patch submission
- Private Spaces with indexer leases, forks, remote imports, knot handover, admission controls, and per-repo or per-owner storage quotas
- Single-codebase deployment across Cloudflare Workers, Cloudflare Containers, Google Cloud Run, Fly.io, Docker, and Nix

## Cloudflare Workers and SSH

Cloudflare Workers alone serves HTTPS only because Workers cannot expose public TCP port 22. Add `prusik-ssh-gateway` on [Fly.io](docs/deploy/fly-ssh.md) or any VPS if you want SSH alongside a Cloudflare Workers knot.

## Quick start

Start a local knot with Nix in offline PLC mode, storing data in `./prusik-data`:

```bash
nix run . -- \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --plc-url local \
  --admins did:plc:youradminid
```

On first start, `prusik-server` generates a signing key automatically if you do not supply one. Pass `--ssh-listen 127.0.0.1:2222` to enable embedded SSH, or see [docs/deploy/standalone.md](docs/deploy/standalone.md) for Docker and Cargo commands.

To deploy on Cloudflare Workers, export your `PRUSIK_*` variables at deploy time (or edit [`worker/cloudflare.config.ts`](worker/cloudflare.config.ts)), create the `prusik-objects` R2 bucket, build the WASM bundle, and run `cf deploy --secrets-file <path>`. Full guides for Workers, Cloudflare Containers, Google Cloud Run, and Fly.io SSH are in [docs/deploy/README.md](docs/deploy/README.md).

## Documentation

- [Deployment](docs/deploy/README.md): Cloudflare Workers, Cloudflare Containers, Google Cloud Run, Fly.io SSH gateway, R2 lifecycle rules, and standalone Docker/Nix setup.
- [Configuration](docs/configuration.md): `prusik-server` and `prusik-ssh-gateway` flags, `PRUSIK_*` environment variables, Worker bindings and secrets, and `--compute-only` mode.
- [Architecture and Development](docs/architecture.md): Storage model, repository layout, workspace crates, and local CI commands.

## License

[MIT](LICENSE)
