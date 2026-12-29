# Deployment Guide

`prusik` deploys from three building blocks:

- **Cloudflare Edge Worker** (`worker/`): runs `prusik-wasm`, SQLite Durable Objects, and Cloudflare R2. It serves HTTP/XRPC, Git Smart HTTP, Git LFS, and ATProto Firehose WebSockets, configured in [`worker/cloudflare.config.ts`](../worker/cloudflare.config.ts).
- **`prusik-server`** ([`Dockerfile`](../Dockerfile), Nix, or native binary): runs either as a standalone knot server with optional embedded SSH or as a stateless `--compute-only` backend sharing the same R2 bucket.
- **`prusik-ssh-gateway`** ([`deploy/Dockerfile.ssh`](../deploy/Dockerfile.ssh), [`deploy/fly.toml`](../deploy/fly.toml), or Nix): optional stateless Tangled 1.0 SSH gateway for Cloudflare Workers deployments that need TCP port 22 access.

## Choose a deployment setup

| Setup | Best for | Idle cost / hosting model | Heavy pushes and compaction | Guide |
| --- | --- | --- | --- | --- |
| **Cloudflare Workers Paid** | Simplest serverless setup | Workers Paid plan + R2 (`prusik-edge`) | Inline in WASM | [Cloudflare Workers](deploy/cloudflare-workers.md) |
| **Workers Paid + CF Containers** | Large pushes inside Cloudflare | Workers Paid + scale-to-zero `ComputeContainer` (`prusik-edge-containers`) | Offloaded to `ComputeContainer` | [Cloudflare Containers](deploy/cloudflare-containers.md) |
| **Workers Free/Paid + Cloud Run** | $0/month idle split setup | Workers Free or Paid (`prusik-edge`) + Cloud Run (`minScale: 0`) | Offloaded to Cloud Run | [Cloudflare Workers + Cloud Run](deploy/cloud-run.md) |
| **Standalone `prusik-server`** | Self-hosting on a VM or local machine | Always-on Axum + SQLite + local disk or S3/R2 | Local in-process | [Standalone `prusik-server`](deploy/standalone.md) |

Cloudflare Workers alone serves HTTPS only. If you want SSH clone and push support alongside any Cloudflare Workers setup, add `prusik-ssh-gateway` using the [SSH Gateway on Fly.io](deploy/fly-ssh.md) guide.

## Before you start (Cloudflare setups)

Self-hosting? Skip straight to the [Standalone `prusik-server`](deploy/standalone.md) guide.

Every Cloudflare deployment shares these prerequisites:

- **Local toolchain**: the Nix `devenv` shell (provides Rust, `wasm-bindgen`, `wasm-opt`, `just`, and `pnpm`) and a Cloudflare CLI login (`pnpm --dir worker exec cf auth login` after `pnpm --dir worker install`).
- **Domain and admin DID**: your knot's public hostname, such as `knot.example.com`, and at least one admin `did:plc:...` account, unless you enable open admission.
- **R2 bucket and lifecycle rule**: the `prusik-objects` bucket with [`deploy/r2-lifecycle.json`](../deploy/r2-lifecycle.json) applied so abandoned `staging/` uploads expire after 24 hours.
- **Signing key (`PRUSIK_SIGNING_KEY_HEX`)**: a 32-byte hex secp256k1 private key for ATProto commits and Service JWTs. Keep an offline backup so hosted repository DIDs stay recoverable.
- **Compute secret (`PRUSIK_COMPUTE_SECRET`)**: a shared Bearer secret, needed only when you enable Cloudflare Containers or Google Cloud Run compute offload.
- **SSH gateway secret (`PRUSIK_SSH_GATEWAY_SECRET`)**: a shared HMAC-SHA256 secret, needed only if you attach `prusik-ssh-gateway`.

Generate the keys in your shell:

```bash
export PRUSIK_SIGNING_KEY_HEX="$(openssl rand -hex 32)"
export PRUSIK_COMPUTE_SECRET="$(openssl rand -hex 32)"
```

Skip `PRUSIK_COMPUTE_SECRET` if you are deploying the default Workers Paid setup without compute offload.

## What compute offload handles

When Cloudflare Containers or Google Cloud Run is attached, the edge Worker keeps serving XRPC, ATProto sync, Firehose WebSockets, Git LFS, and small Git operations. Heavy work runs on `prusik-server --compute-only` against the shared R2 bucket and returns indexes to `RepoDO`:

- **Heavy pack ingestion** (`POST /_internal/compute/ingest-pack`): unpacks packs larger than `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` (8 MiB by default), including thin-pack delta resolution.
- **Large streaming pushes** (`POST /_internal/compute/receive-pack`): streams pushes over 64 MiB using an R2-staged git snapshot.
- **LSM packfile compaction** (`POST /_internal/compute/compact`): merges L0 packs into compacted levels.
- **Remote fork and import sync** (`POST /_internal/compute/remote-sync`): fetches and indexes objects from upstream Git remotes.

Git read XRPC views and `git-upload-pack` run inline in `RepoDO` and WASM on the Worker. `prusik-server` also exposes `POST /_internal/compute/read` for compute-offloaded reads.

## Guides and reference

- [Cloudflare Workers Paid](deploy/cloudflare-workers.md) — default serverless deployment with R2.
- [Cloudflare Workers + Cloudflare Containers](deploy/cloudflare-containers.md) — scale-to-zero containers inside Cloudflare (`--mode containers`).
- [Cloudflare Workers + Google Cloud Run](deploy/cloud-run.md) — $0/month idle split deployment with Workers Free or Paid.
- [SSH Gateway on Fly.io](deploy/fly-ssh.md) — optional Tangled 1.0 SSH access on port 22 for Cloudflare Workers deployments.
- [Standalone `prusik-server`](deploy/standalone.md) — self-host with Docker, Nix, or local Cargo, with optional embedded SSH.
- [Configuration Reference](configuration.md) — all `prusik-server` and `prusik-ssh-gateway` flags, `PRUSIK_*` variables, Worker bindings, and secrets.
