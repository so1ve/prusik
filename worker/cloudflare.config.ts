import { bindings, defineConfig, defineContainer, defineWorker, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const COMPATIBILITY_DATE = "2026-12-28";
const DEFAULT_COMPUTE_POOL_SIZE = 4;

function envText(name: string, fallback: string): string {
  const raw = process.env[name]?.trim();
  return raw && raw.length > 0 ? raw : fallback;
}

function envPositiveInt(name: string, fallback: number): number {
  const raw = process.env[name]?.trim();
  if (!raw) {
    return fallback;
  }
  if (!/^\d+$/.test(raw)) {
    throw new Error(
      `invalid ${name}: expected positive integer >= 1, got ${JSON.stringify(process.env[name])}`,
    );
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(
      `invalid ${name}: expected positive integer >= 1, got ${JSON.stringify(process.env[name])}`,
    );
  }
  return parsed;
}

function envCsv(name: string): string[] {
  const raw = process.env[name];
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

const baseExports = {
  RepoDO: exports.durableObject({ storage: "sqlite" }),
  RegistryDO: exports.durableObject({ storage: "sqlite" }),
  FirehoseDO: exports.durableObject({ storage: "sqlite" }),
};

/**
 * Cloudflare CLI (`cf`) configuration for `prusik`.
 *
 * Modes (`--mode` / `-m`, both deploying Worker `prusik-knot`):
 * - default: Workers Paid, or Workers Free/Paid + external HTTP
 *   compute offload (set `PRUSIK_COMPUTE_OFFLOAD_URL` and, on Workers Free,
 *   `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "262144"`).
 * - `containers`: Workers Paid + scale-to-zero Cloudflare Containers
 *   (`ComputeContainer` running `prusik compute` from `../Dockerfile`).
 *
 * Optional build-time environment overrides (`process.env`):
 * - `PRUSIK_HOSTNAME`, `PRUSIK_SERVICE_URL`, `PRUSIK_ADMINS`, `PRUSIK_PLC_URL`,
 *   `PRUSIK_OBJECT_FORMAT`, `PRUSIK_OPEN_ADMISSION`, `PRUSIK_TRUSTED_INDEXERS`,
 *   `PRUSIK_CRAWLERS`, `PRUSIK_CONTACT_EMAIL`, `PRUSIK_QUOTA_REPO_BYTES`,
 *   `PRUSIK_QUOTA_OWNER_BYTES`, `PRUSIK_COMPUTE_OFFLOAD_URL`,
 *   `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES`, `PRUSIK_COMPUTE_POOL_SIZE`,
 *   `PRUSIK_COMPACTION_MIN_L0_PACKS`, `PRUSIK_COMPACTION_MAX_L0_BYTES`,
 *   `PRUSIK_COMPACTION_RETIRE_GRACE_SECS`, `PRUSIK_MAX_BODY_BYTES`,
 *   `PRUSIK_HTTP_REQUEST_TIMEOUT_SECS`
 * - `PRUSIK_DOMAINS`: comma-separated Custom Domain hostnames (sets `worker.domains`)
 * - `PRUSIK_CONTAINER_IMAGE_REF`: pre-pushed registry image reference for `containers` mode
 *
 * Secrets (`cf workers secrets update <NAME> --worker <WORKER>` or
 * `cf deploy --secrets-file <PATH>`):
 * - `PRUSIK_SIGNING_KEY_HEX` (required): 32-byte hex secp256k1 private key
 * - `PRUSIK_ADMIN_SECRET` (optional): enables HTTP Basic admin/foster routes (`prusik admin`)
 * - `PRUSIK_SSH_GATEWAY_SECRET` (optional; required with `prusik ssh-gateway`): shared HMAC-SHA256
 *   secret authenticating internal transfer and `/_internal/ssh/repo-access` calls
 * - `PRUSIK_COMPUTE_SECRET` (required with `PRUSIK_COMPUTE_OFFLOAD_URL` or `--mode containers`)
 * - `PRUSIK_S3_ACCOUNT_ID`, `PRUSIK_S3_ACCESS_KEY_ID`, `PRUSIK_S3_SECRET_ACCESS_KEY`, `PRUSIK_S3_BUCKET`:
 *   optional in default mode (direct R2 SigV4 LFS URLs); required in `containers` mode
 *
 * Optional async private-repo notify retry queue: add
 * `NOTIFY_QUEUE: bindings.queue({ name: "prusik-notify-retries" })` to `env` and
 * `triggers: [triggers.queue({ name: "prusik-notify-retries", maxBatchSize: 10, maxRetries: 5 })]`.
 */
export default defineConfig((ctx) => {
  const containers = ctx.mode === "containers";
  const name = "prusik-knot";
  const domains = envCsv("PRUSIK_DOMAINS");
  const containerImageRef = process.env.PRUSIK_CONTAINER_IMAGE_REF?.trim();
  const computePoolSize = envPositiveInt("PRUSIK_COMPUTE_POOL_SIZE", DEFAULT_COMPUTE_POOL_SIZE);

  const computeContainer = defineContainer({
    name: "prusik-compute",
    image:
      containerImageRef && containerImageRef.length > 0
        ? { reference: containerImageRef }
        : {
            dockerfile: "../Dockerfile",
            buildContext: "..",
          },
    instanceType: "standard-1",
    maxInstances: computePoolSize,
  });

  const containerSelf = defineWorker({
    name,
    compatibilityDate: COMPATIBILITY_DATE,
    entrypoint,
    exports: {
      ...baseExports,
      ComputeContainer: exports.durableObject({ storage: "sqlite", container: computeContainer }),
    },
  });

  const self = containers
    ? containerSelf
    : defineWorker({ name, compatibilityDate: COMPATIBILITY_DATE, entrypoint, exports: baseExports });

  return {
    worker: {
      name,
      compatibilityDate: COMPATIBILITY_DATE,
      compatibilityFlags: ["nodejs_compat"],
      entrypoint,
      assets: {
        runWorkerFirst: ["/*", "!/_app/*", "!/_icons/*"],
        htmlHandling: "none",
        notFoundHandling: "none",
      },
      placement: { mode: "smart" },
      ...(domains.length > 0 ? { domains } : {}),
      observability: {
        enabled: true,
        logs: { enabled: true, headSamplingRate: 1 },
        traces: { enabled: true, headSamplingRate: 0.1 },
      },
      exports: self.exports,
      env: {
        ASSETS: bindings.assets(),
        OBJECTS: bindings.r2({ name: "prusik-objects" }),
        REPO_DO: bindings.durableObject({ worker: self, exportName: "RepoDO" }),
        REGISTRY_DO: bindings.durableObject({ worker: self, exportName: "RegistryDO" }),
        FIREHOSE_DO: bindings.durableObject({ worker: self, exportName: "FirehoseDO" }),
        COMPUTE_CONTAINER: containers
          ? bindings.durableObject({ worker: containerSelf, exportName: "ComputeContainer" })
          : false,
        PRUSIK_HOSTNAME: bindings.text<string>(envText("PRUSIK_HOSTNAME", "knot.example.com")),
        PRUSIK_SERVICE_URL: bindings.text<string>(
          envText("PRUSIK_SERVICE_URL", "https://knot.example.com"),
        ),
        PRUSIK_ADMINS: bindings.text<string>(envText("PRUSIK_ADMINS", "")),
        PRUSIK_PLC_URL: bindings.text<string>(envText("PRUSIK_PLC_URL", "https://plc.directory")),
        PRUSIK_OBJECT_FORMAT: bindings.text<string>(envText("PRUSIK_OBJECT_FORMAT", "sha1")),
        PRUSIK_OPEN_ADMISSION: bindings.text<string>(envText("PRUSIK_OPEN_ADMISSION", "false")),
        PRUSIK_CRAWLERS: bindings.text<string>(envText("PRUSIK_CRAWLERS", "")),
        PRUSIK_CONTACT_EMAIL: bindings.text<string>(envText("PRUSIK_CONTACT_EMAIL", "")),
        PRUSIK_TRUSTED_INDEXERS: bindings.text<string>(envText("PRUSIK_TRUSTED_INDEXERS", "")),
        PRUSIK_QUOTA_REPO_BYTES: bindings.text<string>(envText("PRUSIK_QUOTA_REPO_BYTES", "")),
        PRUSIK_QUOTA_OWNER_BYTES: bindings.text<string>(envText("PRUSIK_QUOTA_OWNER_BYTES", "")),
        PRUSIK_COMPUTE_OFFLOAD_URL: bindings.text<string>(
          envText("PRUSIK_COMPUTE_OFFLOAD_URL", ""),
        ),
        PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: bindings.text<string>(
          envText("PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES", ""),
        ),
        PRUSIK_COMPUTE_POOL_SIZE: bindings.text<string>(String(computePoolSize)),
        PRUSIK_COMPACTION_MIN_L0_PACKS: bindings.text<string>(
          envText("PRUSIK_COMPACTION_MIN_L0_PACKS", ""),
        ),
        PRUSIK_COMPACTION_MAX_L0_BYTES: bindings.text<string>(
          envText("PRUSIK_COMPACTION_MAX_L0_BYTES", ""),
        ),
        PRUSIK_COMPACTION_RETIRE_GRACE_SECS: bindings.text<string>(
          envText("PRUSIK_COMPACTION_RETIRE_GRACE_SECS", ""),
        ),
        PRUSIK_MAX_BODY_BYTES: bindings.text<string>(envText("PRUSIK_MAX_BODY_BYTES", "")),
        PRUSIK_HTTP_REQUEST_TIMEOUT_SECS: bindings.text<string>(
          envText("PRUSIK_HTTP_REQUEST_TIMEOUT_SECS", ""),
        ),
      },
    },
    ...(containers ? { containers: [computeContainer] } : {}),
  };
});
