# Deploy Standalone `prusik`

`prusik serve` runs a complete Tangled 1.0 Knot as a single native binary backed by Axum, per-repository SQLite databases, optional embedded SSH, and either local disk or S3/R2 object storage.

## Data directory and signing keys

By default, `prusik serve` stores SQLite databases, local objects (`<data-dir>/objects`), and its signing key under `--data-dir` (`./prusik-data`).

On first launch without `--signing-key-hex` (`PRUSIK_SIGNING_KEY_HEX`) or an existing `--signing-key-file`, `prusik serve` generates a secp256k1 key at `<data-dir>/signing.key` (mode `0600` on Unix) and logs a warning to back it up.

Keep an offline backup of `<data-dir>/signing.key`, or pass `PRUSIK_SIGNING_KEY_HEX` from a secret manager, so hosted repository DIDs remain recoverable if the host is replaced.

## Docker

[`Dockerfile`](../../Dockerfile) builds a single distroless `nonroot` image for the unified `prusik` binary (`ENTRYPOINT ["/usr/local/bin/prusik"]`, default `CMD ["serve"]`) with a pre-owned `/data` mount point and these defaults:

- `PRUSIK_LISTEN=0.0.0.0:8080`
- `PRUSIK_DATA_DIR=/tmp/prusik-data`
- `PRUSIK_LOG_JSON=true`
- `PRUSIK_S3_REGION=auto`

Build the image from the repository root and mount a persistent volume at `/data`. Set `PRUSIK_DATA_DIR=/data` so SQLite databases, local objects, and `signing.key` survive container restarts:

```bash
docker build -t prusik:latest .

docker run --rm -p 8080:8080 -v prusik-data:/data \
  -e PRUSIK_DATA_DIR=/data \
  -e PRUSIK_HOSTNAME=knot.example.com \
  -e PRUSIK_SERVICE_URL=https://knot.example.com \
  -e PRUSIK_ADMINS=did:plc:youradminid \
  prusik:latest
```

Pass `compute`, `ssh-gateway`, or `admin` after `prusik:latest` to run the other subcommands from the same image.

## Nix

[`flake.nix`](../../flake.nix) exports a single `prusik` package and app (`default = prusik`) on `x86_64-linux` and `aarch64-linux`:

```bash
nix build

nix run . -- serve \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --plc-url local \
  --admins did:plc:youradminid
```

Remove `--plc-url local` and set `--hostname` and `--service-url` for a public knot using `https://plc.directory`.

## Local Cargo

Run from source inside the Nix `devenv` shell:

```bash
devenv shell -- cargo run -p prusik -- serve \
  --listen 127.0.0.1:5556 \
  --hostname localhost \
  --service-url http://localhost:5556 \
  --data-dir ./prusik-data \
  --plc-url local \
  --admins did:plc:youradminid
```

## Enabling SSH

Pass `--ssh-listen` (`PRUSIK_SSH_LISTEN`) to enable the embedded Tangled 1.0 SSH server alongside HTTP and WebSockets:

```bash
nix run . -- serve \
  --listen 0.0.0.0:5556 \
  --ssh-listen 0.0.0.0:2222 \
  --hostname knot.example.com \
  --service-url https://knot.example.com \
  --admins did:plc:youradminid
```

- **Host key**: if neither `--ssh-host-key-pem` nor `--ssh-host-key-file` is set, `prusik serve` generates an Ed25519 host key at `<data-dir>/ssh_host_ed25519` (mode `0600` on Unix). Back it up alongside `signing.key` so clients do not see host-key mismatch warnings after redeploys.
- **PROXY protocol v1**: if a TCP load balancer or proxy sits in front of SSH, pass its trusted IPs or CIDRs via `--ssh-proxy-protocol-from` (`PRUSIK_SSH_PROXY_PROTOCOL_FROM`).
- **In-process execution**: embedded SSH calls `KnotService` directly without `--ssh-gateway-secret`. To run a separate stateless SSH gateway in front of a remote knot instead, use `prusik ssh-gateway` (see [Configuration Reference](../configuration.md) and [SSH Gateway on Fly.io](fly-ssh.md)).

In Docker, publish the SSH port alongside HTTP (for example `-p 22:2222 -e PRUSIK_SSH_LISTEN=0.0.0.0:2222`).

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

If you enabled `--ssh-listen`, confirm the SSH greeting:

```bash
ssh -p 2222 -T git@127.0.0.1
```

## Related

- [Deployment Guide](README.md)
- [Configuration Reference](../configuration.md)
