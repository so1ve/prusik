# Deploy Standalone `prusik-server`

`prusik-server` runs a complete Tangled 1.0 Knot as a single native binary backed by Axum, per-repository SQLite databases, and either local disk or S3/R2 object storage.

## Data directory and signing keys

By default, `prusik-server` stores SQLite databases, local objects (`<data-dir>/objects`), and its signing key under `--data-dir` (`./prusik-data`).

On first launch without `--signing-key-hex` (`PRUSIK_SIGNING_KEY_HEX`) or an existing `--signing-key-file`, `prusik-server` generates a secp256k1 key at `<data-dir>/signing.key` (mode `0600` on Unix) and logs a warning to back it up.

Keep an offline backup of `<data-dir>/signing.key`, or pass `PRUSIK_SIGNING_KEY_HEX` from a secret manager, so hosted repository DIDs remain recoverable if the host is replaced.

## Docker

[`Dockerfile`](../../Dockerfile) builds a distroless `nonroot` image with a pre-owned `/data` mount point and these defaults:

- `PRUSIK_LISTEN=0.0.0.0:8080`
- `PRUSIK_DATA_DIR=/tmp/prusik-data`
- `PRUSIK_LOG_JSON=true`
- `PRUSIK_S3_REGION=auto`

Build the image from the repository root and mount a persistent volume at `/data`. Set `PRUSIK_DATA_DIR=/data` so SQLite databases, local objects, and `signing.key` survive container restarts:

```bash
docker build -t prusik .

docker run --rm -p 8080:8080 -v prusik-data:/data \
  -e PRUSIK_DATA_DIR=/data \
  -e PRUSIK_HOSTNAME=knot.example.com \
  -e PRUSIK_SERVICE_URL=https://knot.example.com \
  -e PRUSIK_ADMINS=did:plc:youradminid \
  prusik
```

## Nix

Build or run `prusik-server` directly from [`flake.nix`](../../flake.nix) on `x86_64-linux` or `aarch64-linux`:

```bash
nix build

nix run . -- \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --plc-url local \
  --admins did:plc:youradminid
```

Remove `--plc-url local` and set `--hostname` and `--service-url` for a public knot using `https://plc.directory`.

## Local Cargo

Run from source inside the Nix `devenv` shell:

```bash
devenv shell -- cargo run -p prusik-server -- \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --service-url http://localhost:5556 \
  --data-dir ./prusik-data \
  --plc-url local \
  --admins did:plc:youradminid
```

## Using S3 or R2 object storage

Set `--s3-bucket` (`PRUSIK_S3_BUCKET`) and the related `PRUSIK_S3_*` options to store Git packfiles, LFS objects, and ATProto blobs in S3 or Cloudflare R2 instead of `<data-dir>/objects`. SQLite databases and `signing.key` stay under `PRUSIK_DATA_DIR`.

Pass these environment variables to `docker run` with `-e`, export them before `nix run` or `cargo run`, or pass the matching `--s3-*` flags:

```bash
export PRUSIK_S3_BUCKET="prusik-objects"
export PRUSIK_S3_ENDPOINT="https://<CF_ACCOUNT_ID>.r2.cloudflarestorage.com"
export PRUSIK_S3_REGION="auto"
export PRUSIK_S3_ACCESS_KEY_ID="your-access-key-id"
export PRUSIK_S3_SECRET_ACCESS_KEY="your-secret-access-key"
```

When connecting to a local HTTP-only S3 endpoint such as MinIO or Garage, also set `--s3-allow-http` (`PRUSIK_S3_ALLOW_HTTP=true`).

## Verify

Check the health, knot metadata, and DID document endpoints (use port `8080` for Docker or `5556` for the Nix and Cargo commands above):

```bash
curl -fsS http://127.0.0.1:5556/xrpc/_health
curl -fsS http://127.0.0.1:5556/xrpc/org.tangled.knot.describeKnot
curl -fsS http://127.0.0.1:5556/.well-known/did.json
```

## Related

- [Deployment Guide](../deployment.md)
- [Configuration Reference](../configuration.md)
