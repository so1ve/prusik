# Architecture and Development

`prusik` is a pure-Rust (`#![forbid(unsafe_code)]`) Tangled 1.0 Knot using a ports-and-adapters layout that separates protocol, Git, ATProto, read-view, LFS, and social logic from cloud and OS infrastructure.

## Core Design

- **Immutable packfiles + per-repo SQLite metadata**: Git packfiles, LFS objects, and ATProto blobs live in object storage (Cloudflare R2, S3, or local filesystem). Refs, pack indexes, commit-graph rows, ATProto records and MST commits, `jti` replay state, private-space leases, transactional outboxes, and per-repo background maintenance retry/LFS timers (`sql/repo/0004_maintenance_state.sql`) live in isolated per-repository SQLite databases (SQLite Durable Objects on Cloudflare Workers, WAL SQLite files on `prusik serve`).
- **Portable async core**: Nine portable Rust crates compile for both native multi-threaded targets (`Send + Sync`) and `wasm32-unknown-unknown`, sharing one protocol, unified background maintenance engine (`prusik_core::run_repo_maintenance_tick`), and SQLite storage implementation between the Cloudflare Worker (`worker/`) and the unified native binary (`crates/prusik`). Native SSH transport lives in `crates/prusik-ssh`, outside the WASM build.
- **Unified portable SQLite layer**: `crates/prusik-sqlite` owns all canonical SQL migrations (`sql/{repo,registry,firehose}/`, including `sql/repo/0004_maintenance_state.sql`), all repository, registry, and firehose SQL logic, `FromSqlValue` typed row decoders, executable `RepoOp`/`RegistryOp` contracts (`RpcMethod`), single shared `RepoStoreClient<T>` / `RegistryStoreClient<T>` port adapters (`RepoOpTransport`/`RegistryOpTransport`), and Git snapshot/staged-index chunkers over the synchronous `SqlSession` trait. Native SQLite transports in `crates/prusik` (`SqliteRepoTransport`/`SqliteRegistryTransport` via `RusqliteSession`), Cloudflare Workers RPC transports in `crates/prusik-wasm` (`BridgePorts`), and real in-memory SQLite test transports in `crates/prusik-testutil` (`MemRepoTransport`/`MemRegistryTransport`) all consume those shared clients, while Cloudflare Workers Durable Objects execute the same Rust SQL and RPC dispatch code through `prusik-wasm`'s `HostSqlSession`/`JsSqlHost` over the `worker/src/do/sql-host.ts` binary row bridge. `worker/src/do/` keeps only Cloudflare-runtime-specific concerns: streaming R2 snapshot and staged-index I/O (`repo/snapshot.ts`, `repo/staged-index.ts`, alongside `worker/src/lib/r2-chunked-writer.ts`), Durable Object Alarms (`repo/alarm.ts` driving `run_repo_maintenance_tick`), WebSocket Hibernation (`firehose.ts`), thin RPC/migration shells (`repo/index.ts`, `registry.ts`), and `ComputeContainer` (`compute-container.ts`).
- **Worker-only stateless compute offload**: Standalone `prusik serve` executes every Git operation natively in-process. On Cloudflare Workers, heavy Git workloads (`receive-pack`, `compact`, `remote-sync`, `local-fork`, `upload-pack`, `archive`) optionally offload to stateless `prusik compute` workers (Cloudflare Containers or Google Cloud Run) backed by the same R2 bucket. `RepoDO` streams point-in-time Git metadata snapshots directly to R2 (`staging/snapshots/`, using multipart uploads for large repositories), and `prusik compute` spills pack indexes exceeding 2,000 rows out-of-band as compact NDJSON (`staging/indexes/`) in R2 so `RepoDO` ingests them in bounded chunks without hitting WASM isolate memory limits.

## Repository Layout

- `crates/` — Twelve production crates plus shared test support: nine portable WASM-compatible crates (`prusik-types`, `prusik-ports`, `prusik-atproto`, `prusik-protocol`, `prusik-git`, `prusik-reads`, `prusik-sqlite`, `prusik-core`, and the `prusik-wasm` edge bridge, with `crates/prusik-core/src/` organized into `access/`, `domain/`, `social/`, `store/`, and `transport/`), the `prusik-macros` proc-macro crate, native SSH transport (`prusik-ssh`), the unified native crate (`crates/prusik`, organized into `http/`, `compute/`, `storage/`, `ssh_gateway.rs`, `http_proxy.rs`, and `admin.rs`), and shared dev test support (`prusik-testutil`).
- `sql/` — Shared SQLite schemas for per-repo (`sql/repo/`, `0001_init.sql` through `0004_maintenance_state.sql`), registry (`sql/registry/`), and firehose (`sql/firehose/`) stores, embedded as canonical migrations by `crates/prusik-sqlite`.
- `worker/` — Zero-dependency Cloudflare Worker (`prusik-knot`) organized under `worker/src/` into `do/` (Durable Objects: `sql-host.ts` binary row bridge, `repo/{index,alarm,snapshot,staged-index}.ts`, `registry.ts`, `firehose.ts`, and `compute-container.ts`), `runtime/` (WASM, R2, compute offload, streaming HTTP, and queue bridges), `lib/` (encoding, errors, `r2-chunked-writer.ts`, SSRF, and stream helpers), and generated `wasm-pkg/`, plus Workers Static Assets serving `web/build/` for browser HTML navigation while preserving plain-text `curl /`, XRPC, ATProto, Git Smart HTTP, and Git LFS routes.
- `web/` — Optional read-only SvelteKit 5 SPA (`prusik-web`) talking strictly to public Tangled 1.0 XRPC endpoints (`describeKnot`, `sync.listRepos`, `repo.getRecord`, `repo.listRecords`, `org.tangled.git.*`), built as static assets (`web/build/`) with zero Rust core dependencies.
- [`Dockerfile`](../Dockerfile) — Single multi-stage distroless build producing `/usr/local/bin/prusik` (`ENTRYPOINT ["/usr/local/bin/prusik"]`, default `CMD ["serve"]`) for standalone Docker, Cloudflare Containers (`prusik compute`), Google Cloud Run (`prusik compute`), and Fly.io (`prusik ssh-gateway`).
- `deploy/` — Production manifests: [`deploy/r2-lifecycle.json`](../deploy/r2-lifecycle.json) for 24-hour R2 `staging/` orphan cleanup, [`deploy/cloud-run.yaml`](../deploy/cloud-run.yaml) for scale-to-zero Cloud Run `prusik compute` offload, and [`deploy/fly.toml`](../deploy/fly.toml) for Fly.io `prusik ssh-gateway` deployment.
- `docs/` — Architecture, configuration, and deployment guides (see [`docs/deploy/README.md`](deploy/README.md)).
- [`flake.nix`](../flake.nix) and [`devenv.nix`](../devenv.nix) — Nix package flake exporting the single `prusik` package and app (`default = prusik`) plus the local development shell.
- [`Justfile`](../Justfile) — Format, check, test, WASM build, and CI recipes.

## Workspace Crates

| Crate | WASM | Responsibility |
| --- | :---: | --- |
| `crates/prusik-types` | Yes | Typed DIDs, SHA-1/SHA-256 `Oid`, `RefName`, `Tid`, `RecordCid`/`BlobCid`, `UnixSeconds`, capabilities, `PackLimits`, and Tangled/ATProto `WireError`. |
| `crates/prusik-ports` | Yes | Async traits (`ObjectStore`, `RepoMetaStore`, `RegistryStore`, `FirehoseHub`, `ComputeOffload`, `HttpClient`, `Clock`, `Entropy`, `Signer`) via `MaybeSend`, plus `RepoMaintenanceState` and storage DTOs. |
| `crates/prusik-atproto` | Yes | `K256Signer`, `ES256K`/`ES256` verification, Multikey codec, PLC genesis and submission, `did:plc`/`did:web` plus DNS `_atproto` TXT and `.well-known` handle resolution, Service JWT verification, strict PDS SSH key parsing, and `repo/` primitives (canonical DAG-CBOR, JSON/IPLD codec, ATProto MST `build`/`proof`, CAR v1, signed v3 commits, and Firehose frames `#commit`, `#identity`, `#account`, `#sync`, `#info`, `pushEvent`). |
| `crates/prusik-protocol` | Yes | Typed Tangled/ATProto XRPC endpoint contracts and query/body codecs, Git LFS Batch API v1 models, `PrusikSsh` gateway HMAC token signing/verification, and HTTP conditional/Range precondition helpers. |
| `crates/prusik-git` | Yes | PACK v2 streaming ingest/build for SHA-1 and SHA-256, thin-pack repair, LSM compaction, decompression bomb guards, pkt-line v0/v1/v2 Smart HTTP, `--filter=tree:0`/`blob:none`/`blob:limit`, shallow deepening, and coalesced range reads. |
| `crates/prusik-reads` | Yes | All 13 `org.tangled.git.*` read XRPC views (`getTree`, `listCommits`, `listBranches`/`getBranch`, `listTags`/`getTag`, `getBlob`, `getEntry`, `getDiff`, `getBlame`, `getArchive`, `listLanguages`, `listRefs`). |
| `crates/prusik-sqlite` | Yes | Portable SQLite storage engine embedding canonical `sql/{repo,registry,firehose}/` migrations (including `0004_maintenance_state.sql`) and implementing all repository, registry, and firehose SQL queries, transactions, retention/eviction, `FromSqlValue` typed row decoding, executable `RepoOp`/`RegistryOp` (`RpcMethod`) contracts and dispatch, shared `RepoStoreClient<T>` / `RegistryStoreClient<T>` port adapters, and Git snapshot/staged-index NDJSON chunkers over the synchronous `SqlSession` trait. |
| `crates/prusik-core` | Yes | Transport-agnostic `KnotService` (`access/`, `domain/`, `social/`, `store/`, `transport/`) orchestrating XRPC, Git Smart HTTP, ATProto PDS sync/repo routes, Tangled 1.0 `social` record validation (`Opening`/`Permission` ACLs, `swapRecord` CAS, blob MIME sniffing, `submitPatch` `refs/tngl/keep/*` pinning), Git LFS Batch API v1 & presigned/fallback object transfers, `PrusikSsh` gateway HMAC auth and `/_internal/ssh/repo-access`, private Spaces/Leases, Fork/Import, Handover/Foster, quotas, stateless compute executors, unified per-repo background maintenance (`domain::maintenance`), and Firehose cursor replay. |
| `crates/prusik-wasm` | Yes | `wasm-bindgen` bridge exposing `prusik-core` and `prusik-sqlite` (`HostSqlSession`/`JsSqlHost` over `worker/src/do/sql-host.ts`, plus Cloudflare Workers RPC transports `BridgePorts` driving `RepoStoreClient<T>` / `RegistryStoreClient<T>`) to `worker/`. |
| `crates/prusik-macros` | Proc-macro | Compile-time proc macros (`#[portable_async_trait]` and `#[derive(XrpcQuery)]`). |
| `crates/prusik-ssh` | Native | Tangled 1.0 SSH transport (`russh`), PROXY protocol v1, lazy ATProto PDS public-key auth, Git Smart HTTP wire bridge (`git-upload-pack`, `git-receive-pack`, `git-upload-archive`), and pure SSH `git-lfs-transfer` v1 server. |
| `crates/prusik` | Native | Unified native library and `prusik` CLI binary (`serve`, `compute`, `ssh-gateway`, `admin`): Apache `object_store` (InMemory/LocalFS/S3/R2), per-repo WAL SQLite (`RepoStoreClient<SqliteRepoTransport>`) and registry (`RegistryStoreClient<SqliteRegistryTransport>`) transports plus sequenced broadcast Firehose hub backed by `prusik-sqlite` (`RusqliteSession`), SSRF-guarded `reqwest` client, stateless `/_internal/compute/*` server, embedded SSH and stateless remote SSH gateway with optional Topology B HTTP/WebSocket reverse proxy, Axum HTTP/WebSocket server, remote admin XRPC client, `clap` and `PRUSIK_*` config, `tracing` logging, and graceful shutdown. |
| `crates/prusik-testutil` | Native (dev) | Shared workspace test helpers: real in-memory SQLite test transports over `prusik-sqlite` (`MemRepoMetaStore`/`MemRegistry` via `RepoStoreClient`/`RegistryStoreClient`), `MemObjectStore`, `MockHttpClient`, and Git pack/object fixtures. |

## Local Development and CI

All Rust, Nix, and Worker checks run inside the Nix `devenv` shell:

```bash
devenv shell -- pnpm --dir web install         # install Web UI dependencies (first run or after lockfile changes)
devenv shell -- pnpm --dir worker install      # install Worker dev dependencies (first run or after lockfile changes)
devenv shell -- just ci                        # full CI: Rust/Nix/TOML/actionlint/wasm32 checks + build-wasm + web-ci + worker-ci
devenv shell -- just ci-rust                   # Rust fmt, clippy, nixfmt, tombi, actionlint, wasm32 check+clippy (9 crates), cargo tests
devenv shell -- just build-wasm                # compile and optimize prusik-wasm into worker/src/wasm-pkg/
devenv shell -- just web-ci                    # Web UI svelte-check and static SPA build into web/build/
devenv shell -- just worker-ci                 # Worker typecheck, vitest, cf build, cf deploy --prebuilt --dry-run
devenv shell -- pnpm --dir worker run typecheck
devenv shell -- pnpm --dir worker test         # workerd integration tests
devenv shell -- just fmt                       # format Rust, Nix, and TOML files
```

Run `just build-wasm` after changing portable Rust crates so `worker/src/wasm-pkg/` stays current before running Worker tests or builds.

## Related Documentation

- [Deployment Guide](deploy/README.md)
- [Configuration Reference](configuration.md)
