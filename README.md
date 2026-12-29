# prusik

Serverless-first, multi-cloud [Tangled](https://tangled.org) 1.0 Knot implementation in pure Rust (`#![forbid(unsafe_code)]`).

## Architecture

`prusik` separates all Tangled 1.0 protocol, Git, ATProto, read-view, LFS, and social logic from cloud/OS infrastructure using a hexagonal (ports & adapters) layout:

- **Immutable packfiles + per-repo SQLite metadata**: Git packfiles, LFS objects, and ATProto blobs live in object storage (R2/S3/local FS); refs, pack indexes, commit-graph rows, ATProto records/MST commits, `jti` replay state, and transactional outboxes live in isolated per-repository SQLite databases.
- **Portable async core**: All 9 core crates compile cleanly on both native multi-threaded targets (`Send + Sync`) and `wasm32-unknown-unknown`, enabling shared business logic between Cloudflare Workers (WASM + Durable Objects + R2) and standalone native servers (Axum + SQLite + Apache `object_store`).

### Workspace Crates

| Crate | WASM | Responsibility |
| --- | :---: | --- |
| `crates/prusik-types` | Yes | Strongly typed DIDs, SHA-1/SHA-256 `Oid`, `RefName`, `Tid`, `RecordCid`/`BlobCid`, capabilities, `PackLimits`, and Tangled/ATProto `WireError`. |
| `crates/prusik-ports` | Yes | Async-first traits (`ObjectStore`, `RepoMetaStore`, `RegistryStore`, `FirehoseHub`, `ComputeOffload`, `HttpClient`, `Clock`, `Entropy`, `Signer`) via `MaybeSend`. |
| `crates/prusik-atrepo` | Yes | Canonical DAG-CBOR, JSON/IPLD codec, ATProto MST (`build`/`proof`), CAR v1, signed v3 commits, and Firehose frames (`#commit`, `#identity`, `#account`, `#sync`, `#info`, `pushEvent`). |
| `crates/prusik-atproto` | Yes | `K256Signer`, `ES256K`/`ES256` verification, Multikey codec, PLC genesis & submission, `did:plc`/`did:web` + handle resolution cache, Service JWT verification, and PDS SSH key lookup. |
| `crates/prusik-git` | Yes | PACK v2 streaming ingest/build for SHA-1 & SHA-256, thin-pack repair, decompression bomb guards, pkt-line v0/v1/v2 Smart HTTP, `--filter=tree:0`/`blob:none`/`blob:limit`, shallow deepening, and coalesced range reads. |
| `crates/prusik-reads` | Yes | All 13 `org.tangled.git.*` read XRPC views (`getTree`, `listCommits`, `listBranches`/`getBranch`, `listTags`/`getTag`, `getBlob`, `getEntry`, `getDiff`, `getBlame`, `getArchive`, `listLanguages`, `listRefs`). |
| `crates/prusik-lfs` | Yes | Git LFS Batch API v1, `ObjectStore::presign` direct transfers with knot-hosted fallback, `Range`/`If-Range`/`ETag` downloads, and streaming SHA-256 uploads. |
| `crates/prusik-social` | Yes | Tangled 1.0 social record validators, canonical DAG-CBOR encoders, blob MIME sniffing, `Opening`/`Permission` ACLs, `swapRecord` CAS, and `submitPatch` `refs/tngl/keep/*` pinning. |
| `crates/prusik-core` | Yes | Transport-agnostic `KnotService` orchestrating XRPC, Git Smart HTTP, ATProto PDS sync/repo routes, Git LFS, private-repo isolation, and Firehose cursor replay. |
| `crates/prusik-adapter-native` | Native | Apache `object_store` (InMemory/LocalFS/S3/R2), per-repo WAL SQLite, registry & sequenced broadcast Firehose hub, SSRF-guarded `reqwest` client, and Axum HTTP + `subscribeRepos` WebSocket server. |
| `bins/prusik-server` | Native | Standalone CLI server binary with `clap`, `PRUSIK_*` env config, `tracing` logging, and graceful shutdown. |

## Quickstart (`prusik-server`)

Run a local offline-PLC knot server storing SQLite DBs and packfiles under `./prusik-data`:

```bash
devenv shell -- cargo run -p prusik-server -- \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --service-url http://localhost:5556 \
  --data-dir ./prusik-data \
  --plc-url local \
  --admins did:plc:youradminid
```

On first launch without `--signing-key-hex` or an existing `--signing-key-file`, `prusik-server` generates a secp256k1 signing key at `<data-dir>/signing.key` (`0600` on Unix) and logs a backup warning.

### Configuration Flags & Environment Variables

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--listen` | `PRUSIK_LISTEN` | `127.0.0.1:5556` | HTTP/WebSocket bind address |
| `--hostname` | `PRUSIK_HOSTNAME` | `localhost` | Public knot hostname (`did:web:<hostname>`) |
| `--service-url` | `PRUSIK_SERVICE_URL` | `http://<hostname>:<port>` | Public base URL advertised in DID docs and clone URLs |
| `--data-dir` | `PRUSIK_DATA_DIR` | `./prusik-data` | SQLite DBs, generated signing key, and local object store |
| `--signing-key-hex` | `PRUSIK_SIGNING_KEY_HEX` | — | 64-char hex secp256k1 secret key |
| `--signing-key-file` | `PRUSIK_SIGNING_KEY_FILE` | `<data-dir>/signing.key` | File holding hex secp256k1 secret key |
| `--admins` | `PRUSIK_ADMINS` | — | Comma-separated admin `AccountDid`s |
| `--plc-url` | `PRUSIK_PLC_URL` | `https://plc.directory` | PLC directory URL (or `local` for offline mode) |
| `--object-format` | `PRUSIK_OBJECT_FORMAT` | `sha256` | Default Git hash format (`sha256` or `sha1`) |
| `--open-admission` | `PRUSIK_OPEN_ADMISSION` | `false` | Allow any authenticated ATProto account to create repos |
| `--s3-bucket` | `PRUSIK_S3_BUCKET` | — | Enable S3/R2 object storage instead of local filesystem |
| `--s3-endpoint` | `PRUSIK_S3_ENDPOINT` | — | Custom S3/R2 endpoint URL |
| `--s3-region` | `PRUSIK_S3_REGION` | `auto` | S3/R2 region |
| `--s3-access-key-id` | `PRUSIK_S3_ACCESS_KEY_ID` | — | S3/R2 access key ID |
| `--s3-secret-access-key` | `PRUSIK_S3_SECRET_ACCESS_KEY` | — | S3/R2 secret access key |
| `--s3-allow-http` | `PRUSIK_S3_ALLOW_HTTP` | `false` | Permit plain HTTP for local S3-compatible endpoints |
| `--crawlers` | `PRUSIK_CRAWLERS` | — | Comma-separated relay/crawler hostnames to notify |
| `--contact-email` | `PRUSIK_CONTACT_EMAIL` | — | Contact email for `org.tangled.knot.describeKnot` |
| `--max-body-bytes` | `PRUSIK_MAX_BODY_BYTES` | `268435456` | Maximum HTTP request body size (256 MiB) |
| `--log-json` | `PRUSIK_LOG_JSON` | `false` | Emit structured JSON logs |

## Cloudflare Workers (`workers/cf-edge`)

The Cloudflare edge Worker (`workers/cf-edge/`) runs `prusik-wasm` with SQLite Durable Objects (`RepoDO`, `FirehoseDO`), Cloudflare R2 (`prusik-objects`), and typed Cloudflare CLI (`cf`) configuration in [`workers/cf-edge/cloudflare.config.ts`](workers/cf-edge/cloudflare.config.ts).

Build the WASM artifact, typecheck, and run the `workerd` integration suite:

```bash
devenv shell -- just build-wasm
devenv shell -- pnpm --dir workers/cf-edge run typecheck
devenv shell -- pnpm --dir workers/cf-edge test
```

### Deployment Modes (`cf` CLI)

`workers/cf-edge/cloudflare.config.ts` selects between three deployment profiles via `--mode`:

- **Default (`prusik-edge`)**: Workers Paid with SQLite Durable Objects + R2.
- **`--mode free` (`prusik-edge-free`)**: Workers Free paired with an external compute-offload backend via `COMPUTE_OFFLOAD_URL` (see [`deploy/cloud-run/README.md`](deploy/cloud-run/README.md)).
- **`--mode containers` (`prusik-edge-containers`)**: Workers Paid + Cloudflare Containers (`ComputeContainer` built from [`deploy/cloudflare/Dockerfile.compute`](deploy/cloudflare/Dockerfile.compute)).

```bash
cd workers/cf-edge

# Local development and type generation
pnpm exec cf dev
pnpm exec cf workers types

# Create R2 bucket and apply 24h staging cleanup lifecycle rules
pnpm exec cf r2 buckets create --name prusik-objects
pnpm exec cf r2 buckets lifecycle replace prusik-objects --body:file ../../deploy/cloudflare/r2-lifecycle.json

# Build and dry-run / deploy (default Paid mode; add `--mode free` or `--mode containers` for other profiles)
pnpm exec cf build
pnpm exec cf deploy --prebuilt --dry-run
pnpm exec cf deploy

# Set Worker secrets (or pass `--secrets-file <PATH>` to `cf deploy`)
printf '%s' "${KNOT_SIGNING_KEY_HEX}" | pnpm exec cf workers secrets update KNOT_SIGNING_KEY_HEX --worker prusik-edge --type secret_text
```

## Development

All recipes run inside the Nix `devenv` shell (Rust `nightly` + `wasm32-unknown-unknown`):

```bash
devenv shell -- just ci          # fmt --check, workspace clippy, wasm32 check+clippy (9 crates), workspace tests
devenv shell -- just check-wasm  # wasm32-unknown-unknown check & clippy across all 9 portable crates
devenv shell -- just test        # cargo test --workspace
devenv shell -- just fmt         # cargo fmt --all
```

## Roadmap

- **Milestone 1 (Complete)**: Pure-Rust hexagonal core (`prusik-types` through `prusik-core`), SHA-1 & SHA-256 packfile engine with partial/shallow clone filters, all 13 `org.tangled.git.*` read XRPC endpoints, ATProto PDS/CAR/Firehose, Tangled 1.0 social records & `submitPatch`, Git LFS, and standalone native Axum/SQLite server (`prusik-server`).
- **Milestone 2 (Planned)**: Cloudflare Serverless adapter (`prusik-wasm` + thin Hono TypeScript edge worker, Per-Repo Durable Objects, Global Firehose DO with WebSocket Hibernation, R2 packfiles/presigned LFS).
- **Milestone 3 (Planned)**: Private repository Spaces/Leases (`org.tangled.space.*`), Fork/Import, Handover/Foster, member admission/quotas, and `ComputeOffload` container escape hatch (Cloudflare Containers / Cloud Run / Lambda).
- **Milestone 4 (Planned)**: Stateless Serverless SSH gateway (`prusik-ssh` / `prusik-ssh-gateway`) with PROXY protocol v1 and lazy PDS public-key authentication.

## License

MIT
