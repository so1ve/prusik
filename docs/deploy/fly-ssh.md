# Deploy SSH Gateway on Fly.io

This guide deploys the stateless `prusik-ssh-gateway` on Fly.io using [`deploy/Dockerfile.ssh`](../../deploy/Dockerfile.ssh) and [`deploy/fly.toml`](../../deploy/fly.toml). It adds Tangled 1.0 SSH access (`git-upload-pack`, `git-receive-pack`, `git-upload-archive`, and SSH `git-lfs-transfer`) in front of a Cloudflare Workers knot.

## When you need this

Tangled SSH clone URLs connect to TCP port 22 on your knot hostname, such as `git@knot.example.com:alice.bsky.social/repo`. Cloudflare Workers serves HTTPS only and cannot expose raw TCP port 22.

SSH is optional. If HTTPS and OAuth Git access meet your needs, skip this guide and keep running Cloudflare Workers directly.

## Choose a topology

`deploy/fly.toml` supports two routing setups:

| Aspect | Topology B (default in `deploy/fly.toml`) | Topology A (split hostname) |
| --- | --- | --- |
| DNS routing | `knot.example.com` points to Fly.io on ports 22, 80, and 443 | `knot.example.com` stays on Cloudflare; `ssh.knot.example.com` points to Fly.io on port 22 |
| HTTP and WebSockets | `prusik-ssh-gateway` proxies HTTPS and `subscribeRepos` WebSockets to your Worker origin | Served directly by Cloudflare Workers |
| Machine idle behavior | `min_machines_running = 1` (`auto_stop_machines = "off"`) to keep Firehose WebSockets open | `min_machines_running = 0` with `auto_stop_machines = "suspend"` for scale-to-zero idle compute |
| `tangled.org` SSH URLs | Works copy-paste with zero client setup | Requires a `~/.ssh/config` `Host` entry or cloning from `ssh.knot.example.com` |

Both topologies require a Dedicated IPv4 address (`fly ips allocate-v4`) or IPv6-only (`fly ips allocate-v6`), because Fly's free shared IPv4 only accepts HTTP and HTTPS traffic on ports 80 and 443.

Run all commands below from the repository root.

## 1. Prerequisites

- A deployed `prusik` Cloudflare Worker (`prusik-edge` or `prusik-edge-containers`).
- `flyctl` (`fly`) installed and authenticated (`fly auth login`).
- An SSH public key published on your ATProto account in `tangled.org` settings.

Generate a shared HMAC secret and a persistent Ed25519 SSH host key inside git-ignored `prusik-data/`:

```bash
export PRUSIK_SSH_GATEWAY_SECRET="$(openssl rand -hex 32)"

mkdir -p prusik-data
ssh-keygen -t ed25519 -N "" -C "prusik-ssh-gateway" -f prusik-data/ssh_host_ed25519
chmod 600 prusik-data/ssh_host_ed25519
```

Keep an offline backup of `prusik-data/ssh_host_ed25519`. Rotating or losing the host key causes SSH host-key mismatch warnings for every user.

## 2. Set `PRUSIK_SSH_GATEWAY_SECRET` on the Cloudflare Worker

The gateway authenticates internal transfer and `/_internal/ssh/repo-access` requests to your Worker with `PRUSIK_SSH_GATEWAY_SECRET`. Upload the same secret to your Worker.

Either add `"PRUSIK_SSH_GATEWAY_SECRET"` to `prusik-data/cf-secrets.json` and redeploy with `--secrets-file`, or update it directly:

```bash
printf '%s' "${PRUSIK_SSH_GATEWAY_SECRET}" | \
  pnpm --dir worker exec cf workers secrets update PRUSIK_SSH_GATEWAY_SECRET \
    --worker prusik-edge-containers --type secret_text
```

Replace `prusik-edge-containers` with `prusik-edge` if you deployed the default Worker mode.

## 3. Configure `deploy/fly.toml` and create the app

Open [`deploy/fly.toml`](../../deploy/fly.toml) and set a unique `app` name and your preferred `primary_region`.

`deploy/fly.toml` defaults to **Topology B**. To use **Topology A** instead, make three edits in `deploy/fly.toml`:

1. Under `[[services]]`, set `auto_stop_machines = "suspend"` and `min_machines_running = 0`.
2. Remove `PRUSIK_HTTP_PROXY_LISTEN` from `[env]`.
3. Delete the `[http_service]` block.

Then create the Fly app:

```bash
fly apps create your-prusik-ssh-app
```

## 4. Allocate an IP address and configure DNS

Allocate a Dedicated IPv4 address (and optionally IPv6) so Fly Proxy accepts raw TCP on port 22:

```bash
fly ips allocate-v4 --app your-prusik-ssh-app
fly ips allocate-v6 --app your-prusik-ssh-app
```

`deploy/fly.toml` enables `handlers = ["proxy_proto"]` on port 22 and sets `PRUSIK_SSH_PROXY_PROTOCOL_FROM = "172.16.0.0/12,fdaa::/16"` so client IPs pass through Fly Proxy safely.

Next, point DNS to the allocated Fly IPs:

- **Topology B**: point `knot.example.com` (`A` and `AAAA`) directly to Fly with DNS-only mode (not orange-cloud proxied on Cloudflare, which blocks port 22), and add a Fly TLS certificate:

```bash
fly certs add knot.example.com --app your-prusik-ssh-app
```

- **Topology A**: keep `knot.example.com` on Cloudflare Workers, and point `ssh.knot.example.com` (`A` and `AAAA`) to the Fly IPs in DNS-only mode.

## 5. Set Fly secrets and deploy

Choose `PRUSIK_UPSTREAM_URL` based on your topology:

- **Topology B**: use the Worker's direct origin URL, such as `https://prusik-edge-containers.<subdomain>.workers.dev` or a separate Cloudflare origin domain like `https://origin.knot.example.com` (set `PRUSIK_DOMAINS="origin.knot.example.com"` on the Worker while keeping `PRUSIK_HOSTNAME="knot.example.com"` and `PRUSIK_SERVICE_URL="https://knot.example.com"`). Do not point `PRUSIK_UPSTREAM_URL` at `https://knot.example.com`, or proxied HTTPS requests will loop back to Fly.
- **Topology A**: use `https://knot.example.com`.

Upload the three required Fly secrets and deploy from the repository root:

```bash
fly secrets set --app your-prusik-ssh-app \
  PRUSIK_UPSTREAM_URL="https://prusik-edge-containers.<subdomain>.workers.dev" \
  PRUSIK_SSH_GATEWAY_SECRET="${PRUSIK_SSH_GATEWAY_SECRET}" \
  PRUSIK_SSH_HOST_KEY_PEM="$(cat prusik-data/ssh_host_ed25519)"

fly deploy --config deploy/fly.toml
```

If you use **Topology A**, add a `Host` block to `~/.ssh/config` so `tangled.org` SSH clone URLs route to your Fly hostname automatically:

```sshconfig
Host knot.example.com
  HostName ssh.knot.example.com
```

## 6. Verify

Check port 22 connectivity and ATProto PDS public-key authentication with `ssh -T`:

```bash
# Checks port 22, host key, and gateway reachability
ssh -T git@knot.example.com

# Verifies ATProto handle/DID resolution and your PDS SSH public key
ssh -T yourhandle.bsky.social@knot.example.com
```

Both commands print a greeting stating that shell access is not supported and exit with status `0`. For **Topology B**, also confirm HTTPS and health proxying through Fly:

```bash
curl -fsS https://knot.example.com/xrpc/_health
```

You can now clone and push repositories over SSH, for example `git clone git@knot.example.com:yourhandle.bsky.social/repo`.

## Related

- [Deployment Guide](../deployment.md)
- [Cloudflare Workers](cloudflare-workers.md)
- [Cloudflare Containers](cloudflare-containers.md)
- [Configuration Reference](../configuration.md)
