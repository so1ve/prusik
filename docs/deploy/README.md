# Deployment Guide

`prusik` deploys from two building blocks:

- **Cloudflare Edge Worker** (`worker/`, Worker name `prusik-knot`): runs `prusik-wasm`, SQLite Durable Objects, and Cloudflare R2. It serves HTTP/XRPC, Git Smart HTTP, Git LFS, and ATProto Firehose WebSockets, configured in [`worker/cloudflare.config.ts`](../../worker/cloudflare.config.ts).
- **Unified `prusik` binary** (`crates/prusik`, single [`Dockerfile`](../../Dockerfile), or single Nix package in [`flake.nix`](../../flake.nix)): runs as a standalone knot server (`prusik serve`) with optional embedded SSH, as a stateless compute backend (`prusik compute`) sharing the same R2 bucket, as a stateless SSH gateway (`prusik ssh-gateway`, e.g. with [`deploy/fly.toml`](../../deploy/fly.toml)) for Cloudflare Workers deployments needing TCP port 22, or as a remote admin client (`prusik admin`).

## Choose a deployment setup

| Setup | Best for | Idle cost / hosting model | Heavy pushes and compaction | Guide |
| --- | --- | --- | --- | --- |
| **Cloudflare Workers Paid** | Simplest serverless setup | Workers Paid plan + R2 (`prusik-knot`) | Inline in WASM | [Cloudflare Workers](cloudflare-workers.md) |
| **Workers Paid + CF Containers** | Large pushes inside Cloudflare | Workers Paid + scale-to-zero `ComputeContainer` (`prusik-knot`, `--mode containers`) | Offloaded to `ComputeContainer` | [Cloudflare Containers](cloudflare-containers.md) |
| **Workers Free/Paid + Cloud Run** | $0/month idle split setup | Workers Free or Paid (`prusik-knot`) + Cloud Run (`minScale: 0`) | Offloaded to Cloud Run | [Cloudflare Workers + Cloud Run](cloud-run.md) |
| **Standalone `prusik`** | Self-hosting on a VM or local machine | Always-on Axum + SQLite + local disk or S3/R2 | Local in-process | [Standalone `prusik`](standalone.md) |

Cloudflare Workers alone serves HTTPS only. If you want SSH clone and push support alongside any Cloudflare Workers setup, add `prusik ssh-gateway` using the [SSH Gateway on Fly.io](fly-ssh.md) guide.

## Before you start (Cloudflare setups)

Self-hosting? Skip straight to the [Standalone `prusik`](standalone.md) guide.

Every Cloudflare deployment shares these prerequisites:

- **Local toolchain**: the Nix `devenv` shell (provides Rust, `wasm-bindgen`, `wasm-opt`, `just`, and `pnpm`) and a Cloudflare CLI login (`pnpm --dir worker exec cf auth login` after `pnpm --dir worker install`).
- **Domain and admin DID**: your knot's public hostname, such as `knot.example.com`, and at least one admin `did:plc:...` account, unless you enable open admission.
- **R2 bucket and lifecycle rule**: the `prusik-objects` bucket with [`deploy/r2-lifecycle.json`](../../deploy/r2-lifecycle.json) applied so abandoned `staging/` uploads expire after 24 hours.
- **Signing key (`PRUSIK_SIGNING_KEY_HEX`)**: a 32-byte hex secp256k1 private key for ATProto commits and Service JWTs. Keep an offline backup so hosted repository DIDs stay recoverable.
- **Compute secret (`PRUSIK_COMPUTE_SECRET`)**: a shared Bearer secret, needed only when you enable Cloudflare Containers or Google Cloud Run compute offload.
- **SSH gateway secret (`PRUSIK_SSH_GATEWAY_SECRET`)**: a shared HMAC-SHA256 secret, needed only if you attach `prusik ssh-gateway`.

Generate the keys in your shell:

```bash
export PRUSIK_SIGNING_KEY_HEX="$(openssl rand -hex 32)"
export PRUSIK_COMPUTE_SECRET="$(openssl rand -hex 32)"
```

Skip `PRUSIK_COMPUTE_SECRET` if you are deploying the default Workers Paid setup without compute offload.

## What compute offload handles

Compute offload is a Cloudflare Workers feature (standalone `prusik serve` handles all Git workloads natively in-process). When Cloudflare Containers or Google Cloud Run is attached, the edge Worker keeps serving XRPC, ATProto sync, Firehose WebSockets, Git LFS, and small Git operations inline inside WASM + `RepoDO`.

Once an incoming push or active repository pack set exceeds `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES` (8 MiB by default), the Worker offloads heavy work to stateless `prusik compute` backed by the same R2 bucket. `RepoDO` streams point-in-time Git metadata snapshots directly to R2 under `staging/snapshots/` (switching to R2 multipart uploads for large snapshots), and `prusik compute` spills pack indexes above 2,000 rows out-of-band as compact NDJSON under `staging/indexes/` so `RepoDO` can commit them in bounded SQLite chunks:

- **Streaming push unpack and indexing** (`POST /_internal/compute/receive-pack`): streams pushes above the offload threshold (gzip-compressed on the wire) against an R2-staged git snapshot, resolves thin-pack deltas, writes the self-contained packfile to R2, and returns an inline or R2-staged NDJSON index.
- **LSM packfile compaction and reachability GC** (`POST /_internal/compute/compact`): compacts active packs against an R2-staged git snapshot, writes the consolidated L1 pack (and optional staged NDJSON index) to R2, and returns a stateless `CompactionPlan` for `RepoDO` to commit.
- **Remote fork and import sync** (`POST /_internal/compute/remote-sync`): fetches and indexes objects from upstream Git remotes over Smart HTTP.
- **Local repository forks** (`POST /_internal/compute/local-fork`): builds a self-contained packfile for a new fork from the source repository's R2-staged git snapshot.
- **Heavy clones and fetches** (`POST /_internal/compute/upload-pack`): streams `git-upload-pack` responses for large repositories directly from `prusik compute` against an R2-staged snapshot without buffering packfiles inside WASM isolates.
- **Large Git archives** (`POST /_internal/compute/archive`): builds and streams `git-upload-archive` and XRPC `org.tangled.git.getArchive` responses from an R2-staged snapshot using native read budgets.

Small Git pushes, small-repo `git-upload-pack` and archives, and interactive Git read XRPC views run inline in `RepoDO` and WASM on the Worker.

## Guides and reference

- [Cloudflare Workers Paid](cloudflare-workers.md) — default serverless deployment with R2.
- [Cloudflare Workers + Cloudflare Containers](cloudflare-containers.md) — scale-to-zero containers inside Cloudflare (`--mode containers`).
- [Cloudflare Workers + Google Cloud Run](cloud-run.md) — $0/month idle split deployment with Workers Free or Paid.
- [SSH Gateway on Fly.io](fly-ssh.md) — optional Tangled 1.0 SSH access on port 22 for Cloudflare Workers deployments.
- [Standalone `prusik`](standalone.md) — self-host with Docker, Nix, or local Cargo, with optional embedded SSH.
- [Configuration Reference](../configuration.md) — all `prusik` subcommand flags (`serve`, `compute`, `ssh-gateway`, and `admin`), `PRUSIK_*` variables, Worker bindings, and secrets.
