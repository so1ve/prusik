# prusik

`prusik` is a serverless-first [Tangled](https://tangled.org) 1.0 Knot written in Rust.

Run a Tangled Git knot on Cloudflare Workers and R2 with no always-on servers, offload heavy pushes and compaction to scale-to-zero containers (Cloudflare Containers or Google Cloud Run), or self-host a standalone binary backed by local disk or S3-compatible storage.

## What it supports

- Git over HTTP for SHA-1 and SHA-256 repositories, including shallow and partial clones
- Git LFS with direct R2/S3 transfers and knot-hosted fallback
- Web read APIs for browsing trees, commits, branches, tags, blobs, diffs, blame, tar/zip archives, and language stats
- ATProto repository sync, Firehose streaming, and Tangled 1.0 social records and patch submission
- Private Spaces with indexer leases, forks, remote imports, knot handover, admission controls, and per-repo or per-owner storage quotas
- Single-codebase deployment across Cloudflare Workers, Cloudflare Containers, Google Cloud Run, Docker, and Nix

## Limitations

Git access currently works over HTTP/HTTPS only. A serverless SSH gateway is planned and not implemented yet.

## Quick start

Start a local knot with Nix (using offline PLC mode and storing data in `./prusik-data`):

```bash
nix run . -- \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --plc-url local \
  --admins did:plc:youradminid
```

On first start, `prusik-server` generates a signing key automatically if you do not supply one. See [docs/deploy/standalone.md](docs/deploy/standalone.md) for Docker and Cargo commands.

To deploy on Cloudflare Workers, configure your hostname, service URL, and admin DIDs in [`worker/cloudflare.config.ts`](worker/cloudflare.config.ts), build the WASM bundle, create the `prusik-objects` R2 bucket, and run `cf deploy`. Full instructions for Workers, Cloudflare Containers, and Google Cloud Run are in [docs/deployment.md](docs/deployment.md).

## Documentation

- [Deployment](docs/deployment.md): Cloudflare Workers, Cloudflare Containers, Google Cloud Run, R2 lifecycle rules, and standalone Docker/Nix setup.
- [Configuration](docs/configuration.md): `prusik-server` flags, `PRUSIK_*` environment variables, Worker bindings and secrets, and `--compute-only` mode.
- [Architecture and Development](docs/architecture.md): Storage model, repository layout, workspace crates, and local CI commands.

## License

[MIT](LICENSE)
