import { DurableObject } from "cloudflare:workers";

const CONTAINER_PORT = 8080;
const DEFAULT_SLEEP_AFTER_MS = 5 * 60 * 1000; // 5 minutes scale-to-zero
const STARTUP_POLL_ATTEMPTS = 40;
const STARTUP_POLL_DELAY_MS = 250;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function buildContainerEnv(env: Env): Record<string, string> {
  const vars: Record<string, string> = {
    PRUSIK_LISTEN: `0.0.0.0:${CONTAINER_PORT}`,
    PRUSIK_HOSTNAME: env.KNOT_HOSTNAME,
    PRUSIK_SERVICE_URL: env.KNOT_SERVICE_URL,
    PRUSIK_DATA_DIR: "/tmp/prusik-data",
    PRUSIK_LOG_JSON: "true",
    PRUSIK_OBJECT_FORMAT: env.KNOT_OBJECT_FORMAT ?? "sha256",
  };

  if (env.KNOT_PLC_URL) {
    vars.PRUSIK_PLC_URL = env.KNOT_PLC_URL;
  }
  if (env.KNOT_ADMINS) {
    vars.PRUSIK_ADMINS = env.KNOT_ADMINS;
  }
  if (env.KNOT_SIGNING_KEY_HEX) {
    vars.PRUSIK_SIGNING_KEY_HEX = env.KNOT_SIGNING_KEY_HEX;
  }

  const computeSecret = env.COMPUTE_OFFLOAD_SECRET?.trim() || env.COMPUTE_OFFLOAD_TOKEN?.trim();
  if (computeSecret) {
    vars.PRUSIK_COMPUTE_SECRET = computeSecret;
  }

  const r2Account = env.R2_ACCOUNT_ID?.trim();
  const r2Bucket = env.R2_BUCKET_NAME?.trim();
  const r2Access = env.R2_ACCESS_KEY_ID?.trim();
  const r2Secret = env.R2_SECRET_ACCESS_KEY?.trim();
  if (r2Account && r2Bucket && r2Access && r2Secret) {
    vars.PRUSIK_S3_BUCKET = r2Bucket;
    vars.PRUSIK_S3_ENDPOINT = `https://${r2Account}.r2.cloudflarestorage.com`;
    vars.PRUSIK_S3_REGION = "auto";
    vars.PRUSIK_S3_ACCESS_KEY_ID = r2Access;
    vars.PRUSIK_S3_SECRET_ACCESS_KEY = r2Secret;
  }

  return vars;
}

/**
 * Scale-to-zero Cloudflare Container Durable Object hosting `prusik-server`
 * on TCP port 8080 for heavy Git pack ingestion, LSM compaction, remote sync,
 * and large archive/blame/diff reads.
 *
 * Uses the native Workers `ctx.container` runtime API (zero external npm
 * runtime dependency) so default mode, `--mode free`, and Miniflare tests stay
 * 100% functional without Docker. Enable via `cf deploy --mode containers`
 * (configured in `cloudflare.config.ts`) on Workers Paid plans with Containers
 * enabled.
 */
export class ComputeContainer extends DurableObject<Env> {
  private readonly sleepAfterMs = DEFAULT_SLEEP_AFTER_MS;

  private async ensureReady(container: Container): Promise<Fetcher> {
    const port = container.getTcpPort(CONTAINER_PORT);
    if (!container.running) {
      container.start({
        env: buildContainerEnv(this.env),
        enableInternet: true,
      });

      // Wait briefly for `prusik-server` to bind `:8080` before streaming the
      // caller's request body so cold-start POST payloads are not lost.
      for (let attempt = 0; attempt < STARTUP_POLL_ATTEMPTS; attempt++) {
        try {
          const probe = await port.fetch("http://container/xrpc/_health");
          if (probe.ok || probe.status < 500) {
            await probe.body?.cancel();
            break;
          }
          await probe.body?.cancel();
        } catch {
          // Container listener is still starting up.
        }
        await sleep(STARTUP_POLL_DELAY_MS);
      }
    }

    await container.setInactivityTimeout(this.sleepAfterMs);
    return port;
  }

  override async fetch(request: Request): Promise<Response> {
    const container = this.ctx.container;
    if (!container) {
      return Response.json(
        {
          error: "Unavailable",
          message: "Cloudflare Container runtime is not attached to this Durable Object",
        },
        { status: 503 },
      );
    }

    const port = await this.ensureReady(container);
    return port.fetch(request);
  }
}
