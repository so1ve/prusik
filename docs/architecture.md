# Architecture and Development

`prusik` is a pure-Rust (`#![forbid(unsafe_code)]`) Tangled 1.0 Knot using a ports-and-adapters layout that separates protocol, Git, ATProto, read-view, LFS, and social logic from cloud and OS infrastructure.

## Core Design

- **Immutable packfiles + per-repo SQLite metadata**: Git packfiles, LFS objects, and ATProto blobs live in object storage (Cloudflare R2, S3, or local filesystem). Refs, pack indexes, commit-graph rows, ATProto records and MST commits, `jti` replay state, private-space leases, and transactional outboxes live in isolated per-repository SQLite databases (SQLite Durable Objects on Cloudflare Workers, WAL SQLite files on `prusik-server`).
- **Portable async core**: Ten Rust crates compile for both native multi-threaded targets (`Send + Sync`) and `wasm32-unknown-unknown`, sharing one protocol implementation between the Cloudflare Worker (`worker/`) and the standalone native server (`crates/prusik-server`). Native SSH transport lives in separate native-only crates (`prusik-ssh` and `prusik-ssh-gateway`) outside the WASM build.

## Repository Layout

- `crates/` — Portable Rust core (`prusik-types` through `prusik-core`, with `crates/prusik-core/src/` organized into `auth/`, `git/`, `atproto/`, and `repo/`), edge WASM bridge (`prusik-wasm`), native SSH transport and gateway (`prusik-ssh`, `prusik-ssh-gateway`), shared test support (`prusik-testutil`), and the native server (`prusik-server`, organized into `http/`, `compute/`, and `storage/` under `crates/prusik-server/src/`).
- `sql/` — Shared SQLite schemas for per-repo (`sql/repo/`), registry (`sql/registry/`), and firehose (`sql/firehose/`) stores.
- `worker/` — Zero-dependency Cloudflare Worker organized under `worker/src/` into `do/` (Durable Objects), `runtime/` (WASM, R2, compute offload, and queue bridges), `lib/` (encoding, errors, SSRF, and stream helpers), and generated `wasm-pkg/`.
- [`Dockerfile`](../Dockerfile) — Multi-stage distroless build producing `prusik-server` (default target `server` for standalone Docker, Cloudflare Containers, and Google Cloud Run) and `prusik-ssh-gateway` (`--target ssh-gateway` for Fly.io or container hosting).
- `deploy/` — Production manifests: [`deploy/r2-lifecycle.json`](../deploy/r2-lifecycle.json) (24h R2 `staging/` orphan cleanup), [`deploy/cloud-run.yaml`](../deploy/cloud-run.yaml) (scale-to-zero Cloud Run compute offload), and [`deploy/fly.toml`](../deploy/fly.toml) (Fly.io SSH gateway manifest).
- `docs/` — Architecture, configuration, and deployment guides (see [`docs/deploy/README.md`](deploy/README.md)).
- [`flake.nix`](../flake.nix) and [`devenv.nix`](../devenv.nix) — Nix package flake (building `prusik` and `prusik-ssh-gateway`) and local development shell.
- [`justfile`](../justfile) — Format, check, test, WASM build, and CI recipes.

## Workspace Crates

| Crate | WASM | Responsibility |
| --- | :---: | --- |
| `crates/prusik-types` | Yes | Typed DIDs, SHA-1/SHA-256 `Oid`, `RefName`, `Tid`, `RecordCid`/`BlobCid`, capabilities, `PackLimits`, and Tangled/ATProto `WireError`. |
| `crates/prusik-ports` | Yes | Async traits (`ObjectStore`, `RepoMetaStore`, `RegistryStore`, `FirehoseHub`, `ComputeOffload`, `HttpClient`, `Clock`, `Entropy`, `Signer`) via `MaybeSend`. |
| `crates/prusik-atrepo` | Yes | Canonical DAG-CBOR, JSON/IPLD codec, ATProto MST (`build`/`proof`), CAR v1, signed v3 commits, and Firehose frames (`#commit`, `#identity`, `#account`, `#sync`, `#info`, `pushEvent`). |
| `crates/prusik-atproto` | Yes | `K256Signer`, `ES256K`/`ES256` verification, Multikey codec, PLC genesis and submission, `did:plc`/`did:web` plus DNS `_atproto` TXT and `.well-known` handle resolution, Service JWT verification, and strict PDS SSH key parsing. |
| `crates/prusik-git` | Yes | PACK v2 streaming ingest/build for SHA-1 and SHA-256, thin-pack repair, LSM compaction, decompression bomb guards, pkt-line v0/v1/v2 Smart HTTP, `--filter=tree:0`/`blob:none`/`blob:limit`, shallow deepening, and coalesced range reads. |
| `crates/prusik-reads` | Yes | All 13 `org.tangled.git.*` read XRPC views (`getTree`, `listCommits`, `listBranches`/`getBranch`, `listTags`/`getTag`, `getBlob`, `getEntry`, `getDiff`, `getBlame`, `getArchive`, `listLanguages`, `listRefs`). |
| `crates/prusik-lfs` | Yes | Git LFS Batch API v1, `ObjectStore::presign` direct transfers with knot-hosted fallback, `Range`/`If-Range`/`ETag` downloads, and streaming SHA-256 uploads. |
| `crates/prusik-social` | Yes | Tangled 1.0 social record validators, canonical DAG-CBOR encoders, blob MIME sniffing, `Opening`/`Permission` ACLs, `swapRecord` CAS, and `submitPatch` `refs/tngl/keep/*` pinning. |
| `crates/prusik-core` | Yes | Transport-agnostic `KnotService` orchestrating XRPC, Git Smart HTTP, ATProto PDS sync/repo routes, Git LFS, `PrusikSsh` gateway HMAC auth and `/_internal/ssh/repo-access`, private Spaces/Leases, Fork/Import, Handover/Foster, quotas, and Firehose cursor replay. |
| `crates/prusik-wasm` | Yes | `wasm-bindgen` bridge exposing `prusik-core` and `prusik-atrepo` to `worker/`. |
| `crates/prusik-ssh` | Native | Tangled 1.0 SSH transport (`russh`), PROXY protocol v1, lazy ATProto PDS public-key auth, Git Smart HTTP wire bridge (`git-upload-pack`, `git-receive-pack`, `git-upload-archive`), and pure SSH `git-lfs-transfer` v1 server. |
| `crates/prusik-ssh-gateway` | Native | Stateless SSH gateway binary bridging SSH sessions to a remote Knot over HMAC-authenticated HTTPS, plus an optional Topology B HTTP and WebSocket reverse proxy. |
| `crates/prusik-server` | Native | Unified native server library and CLI binary: Apache `object_store` (InMemory/LocalFS/S3/R2), per-repo WAL SQLite, registry and sequenced broadcast Firehose hub, SSRF-guarded `reqwest` client, `/_internal/compute/*` endpoints, optional embedded SSH via `prusik-ssh`, Axum HTTP/WebSocket server, `clap` / `PRUSIK_*` config, `tracing` logging, and graceful shutdown. |
| `crates/prusik-testutil` | Native (dev) | Shared workspace test helpers (`MemObjectStore`, `MockHttpClient`, and Git pack/object fixtures). |

## Local Development and CI

All Rust, Nix, and Worker checks run inside the Nix `devenv` shell:

```bash
devenv shell -- pnpm --dir worker install      # install Worker dev dependencies (first run or after lockfile changes)
devenv shell -- just ci                        # full CI: Rust/Nix/TOML/actionlint/wasm32 checks + build-wasm + worker-ci
devenv shell -- just ci-rust                   # Rust fmt, clippy, nixfmt, tombi, actionlint, wasm32 check+clippy (10 crates), cargo tests
devenv shell -- just build-wasm                # compile and optimize prusik-wasm into worker/src/wasm-pkg/
devenv shell -- just worker-ci                 # Worker typecheck, vitest, cf build, cf deploy --prebuilt --dry-run
devenv shell -- pnpm --dir worker run typecheck
devenv shell -- pnpm --dir worker test         # workerd integration tests
devenv shell -- just fmt                       # format Rust, Nix, and TOML files
```

Run `just build-wasm` after changing portable Rust crates so `worker/src/wasm-pkg/` stays current before running Worker tests or builds.

## Related Documentation

- [Deployment Guide](deploy/README.md)
- [Configuration Reference](configuration.md)
