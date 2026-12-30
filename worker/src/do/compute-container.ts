import { DurableObject } from "cloudflare:workers";
import {
  extractR2S3Credentials,
  resolveCompactionPolicyPatch,
  resolveComputeSecret,
  resolveHttpRequestTimeoutSecs,
  resolveMaxBodyBytes,
} from "../config.js";

const CONTAINER_PORT = 8080;
const DEFAULT_SLEEP_AFTER_MS = 5 * 60 * 1000; // 5 minutes scale-to-zero
const STARTUP_POLL_ATTEMPTS = 40;
const STARTUP_POLL_DELAY_MS = 250;

class ContainerConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContainerConfigError";
  }
}

class ContainerUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContainerUnavailableError";
  }
}

async function waitForContainerReady(
  port: Fetcher,
  attempts = STARTUP_POLL_ATTEMPTS,
  delayMs = STARTUP_POLL_DELAY_MS,
): Promise<boolean> {
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      const probe = await port.fetch("http://container/xrpc/_health");
      await probe.body?.cancel();
      if (probe.ok || probe.status < 500) {
        return true;
      }
    } catch {
      // Container listener is still starting up.
    }
    if (delayMs > 0) {
      await scheduler.wait(delayMs);
    }
  }
  return false;
}

export function buildContainerEnv(env: Env): Record<string, string> {
  const computeSecret = resolveComputeSecret(env);
  if (!computeSecret) {
    throw new ContainerConfigError(
      "PRUSIK_COMPUTE_SECRET must be configured when using ComputeContainer",
    );
  }

  const r2Creds = extractR2S3Credentials(env);
  if (!r2Creds) {
    throw new ContainerConfigError(
      "PRUSIK_S3_ACCOUNT_ID, PRUSIK_S3_BUCKET, PRUSIK_S3_ACCESS_KEY_ID, and PRUSIK_S3_SECRET_ACCESS_KEY must be configured when using ComputeContainer",
    );
  }

  // Only pass variables read by `prusik compute` (`ComputeArgs` + `StorageArgs`).
  // Intentionally omit PRUSIK_SIGNING_KEY_HEX: `prusik compute` never signs ATProto
  // commits or Service JWTs.
  const containerEnv: Record<string, string> = {
    PRUSIK_LISTEN: `0.0.0.0:${CONTAINER_PORT}`,
    PRUSIK_DATA_DIR: "/tmp/prusik-data",
    PRUSIK_LOG_JSON: "true",
    PRUSIK_COMPUTE_SECRET: computeSecret,
    PRUSIK_S3_BUCKET: r2Creds.bucketName,
    PRUSIK_S3_ENDPOINT: `https://${r2Creds.accountId}.r2.cloudflarestorage.com`,
    PRUSIK_S3_REGION: "auto",
    PRUSIK_S3_ACCESS_KEY_ID: r2Creds.accessKeyId,
    PRUSIK_S3_SECRET_ACCESS_KEY: r2Creds.secretAccessKey,
  };

  const maxBodyBytes = resolveMaxBodyBytes(env);
  if (maxBodyBytes !== null) {
    containerEnv.PRUSIK_MAX_BODY_BYTES = String(maxBodyBytes);
  }
  const httpRequestTimeoutSecs = resolveHttpRequestTimeoutSecs(env);
  if (httpRequestTimeoutSecs !== null) {
    containerEnv.PRUSIK_HTTP_REQUEST_TIMEOUT_SECS = String(httpRequestTimeoutSecs);
  }
  const compaction = resolveCompactionPolicyPatch(env);
  if (compaction?.min_l0_packs !== undefined) {
    containerEnv.PRUSIK_COMPACTION_MIN_L0_PACKS = String(compaction.min_l0_packs);
  }
  if (compaction?.max_l0_bytes !== undefined) {
    containerEnv.PRUSIK_COMPACTION_MAX_L0_BYTES = String(compaction.max_l0_bytes);
  }
  if (compaction?.retire_grace_secs !== undefined) {
    containerEnv.PRUSIK_COMPACTION_RETIRE_GRACE_SECS = String(compaction.retire_grace_secs);
  }

  return containerEnv;
}

/**
 * Scale-to-zero Cloudflare Container Durable Object hosting `prusik compute`
 * on TCP port 8080 for heavy Git pack ingestion, streaming receive-pack, LSM
 * compaction, and remote sync.
 *
 * Uses the native Workers `ctx.container` runtime API (zero external npm
 * runtime dependency) so default mode and Miniflare tests stay 100% functional
 * without Docker. Enable via `cf deploy --mode containers` (configured in
 * `cloudflare.config.ts`) on Workers Paid plans with Containers enabled.
 */
export class ComputeContainer extends DurableObject<Env> {
  private readyPromise: Promise<void> | null = null;

  private async ensureReady(container: Container): Promise<Fetcher> {
    const port = container.getTcpPort(CONTAINER_PORT);
    if (!container.running) {
      this.readyPromise ??= (async () => {
        container.start({
          entrypoint: ["/usr/local/bin/prusik", "compute"],
          env: buildContainerEnv(this.env),
          enableInternet: true,
        });

        // Wait briefly for `prusik compute` to bind `:8080` before streaming the
        // caller's request body so cold-start POST payloads are not lost.
        const ready = await waitForContainerReady(port);
        if (!ready) {
          throw new ContainerUnavailableError(
            `compute container failed to become ready on /xrpc/_health after ${STARTUP_POLL_ATTEMPTS} attempts`,
          );
        }
      })().finally(() => {
        this.readyPromise = null;
      });
    }

    if (this.readyPromise !== null) {
      await this.readyPromise;
    }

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
      if (err instanceof ContainerConfigError || err instanceof ContainerUnavailableError) {
        return Response.json(
          { error: "UpstreamUnavailable", message: err.message },
          { status: 503 },
        );
      }
      throw err;
    }
  }
}
