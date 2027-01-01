import { DurableObject } from "cloudflare:workers";
import {
  extractR2S3Credentials,
  resolveComputeSecret,
  resolveHttpRequestTimeoutSecs,
  resolveMaxBodyBytes,
} from "../config.js";
import { PortBridgeError } from "../lib/errors.js";

const CONTAINER_PORT = 8080;
const DEFAULT_SLEEP_AFTER_MS = 5 * 60 * 1000;
const STARTUP_POLL_ATTEMPTS = 40;
const STARTUP_POLL_DELAY_MS = 250;

async function waitForContainerReady(port: Fetcher): Promise<boolean> {
  for (let attempt = 0; attempt < STARTUP_POLL_ATTEMPTS; attempt++) {
    try {
      const probe = await port.fetch("http://container/xrpc/_health");
      await probe.body?.cancel();
      if (probe.ok || probe.status < 500) return true;
    } catch {
      // Container listener is still starting up.
    }
    await scheduler.wait(STARTUP_POLL_DELAY_MS);
  }

  return false;
}

export function buildContainerEnv(env: Env): Record<string, string> {
  const computeSecret = resolveComputeSecret(env);
  if (!computeSecret) {
    throw PortBridgeError.unavailable(
      "PRUSIK_COMPUTE_SECRET must be configured when using ComputeContainer",
    );
  }

  const r2Creds = extractR2S3Credentials(env);
  if (!r2Creds) {
    throw PortBridgeError.unavailable(
      "PRUSIK_S3_ACCOUNT_ID, PRUSIK_S3_BUCKET, PRUSIK_S3_ACCESS_KEY_ID, and PRUSIK_S3_SECRET_ACCESS_KEY must be configured when using ComputeContainer",
    );
  }

  // Only pass variables read by `prusik compute`; intentionally omit PRUSIK_SIGNING_KEY_HEX.
  const containerEnv: Record<string, string> = {
    PRUSIK_LISTEN: `0.0.0.0:${CONTAINER_PORT}`,
    PRUSIK_LOG_JSON: "true",
    PRUSIK_COMPUTE_SECRET: computeSecret,
    PRUSIK_S3_BUCKET: r2Creds.bucketName,
    PRUSIK_S3_ENDPOINT: r2Creds.endpoint,
    PRUSIK_S3_REGION: r2Creds.region,
    PRUSIK_S3_ACCESS_KEY_ID: r2Creds.accessKeyId,
    PRUSIK_S3_SECRET_ACCESS_KEY: r2Creds.secretAccessKey,
  };

  const maxBodyBytes = resolveMaxBodyBytes(env);
  if (maxBodyBytes !== null) containerEnv.PRUSIK_MAX_BODY_BYTES = String(maxBodyBytes);
  const timeoutSecs = resolveHttpRequestTimeoutSecs(env);
  if (timeoutSecs !== null) containerEnv.PRUSIK_HTTP_REQUEST_TIMEOUT_SECS = String(timeoutSecs);

  return containerEnv;
}

/**
 * Scale-to-zero Cloudflare Container Durable Object hosting `prusik compute`
 * on TCP port 8080 for heavy Git pack ingestion, streaming receive-pack, LSM
 * compaction, and remote sync.
 */
export class ComputeContainer extends DurableObject<Env> {
  private readyPromise: Promise<void> | null = null;
  private isReady = false;

  private async ensureReady(container: Container): Promise<Fetcher> {
    const port = container.getTcpPort(CONTAINER_PORT);
    if (!container.running) this.isReady = false;

    if (!this.isReady) {
      this.readyPromise ??= (async () => {
        if (!container.running) {
          container.start({
            entrypoint: ["/usr/local/bin/prusik", "compute"],
            env: buildContainerEnv(this.env),
            enableInternet: true,
          });
        }

        if (!(await waitForContainerReady(port))) {
          this.isReady = false;

          throw PortBridgeError.unavailable(
            `compute container failed to become ready on /xrpc/_health after ${STARTUP_POLL_ATTEMPTS} attempts`,
          );
        }

        this.isReady = true;
      })().finally(() => {
        this.readyPromise = null;
      });
    }

    if (this.readyPromise !== null) await this.readyPromise;
    await container.setInactivityTimeout(DEFAULT_SLEEP_AFTER_MS);

    return port;
  }

  override async fetch(request: Request): Promise<Response> {
    const container = this.ctx.container;
    if (!container) {
      return Response.json(
        {
          error: "UpstreamUnavailable",
          message: "Cloudflare Container runtime is not attached to this Durable Object",
        },
        { status: 503 },
      );
    }

    try {
      const port = await this.ensureReady(container);
      return port.fetch(request);
    } catch (err) {
      if (err instanceof PortBridgeError && err.code === "unavailable") {
        return Response.json({ error: "UpstreamUnavailable", message: err.message }, { status: 503 });
      }

      throw err;
    }
  }
}
