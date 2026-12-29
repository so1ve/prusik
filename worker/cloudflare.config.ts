import { bindings, defineConfig, defineContainer, defineWorker, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const COMPATIBILITY_DATE = "2026-12-28";

const computeContainer = defineContainer({
  name: "prusik-compute",
  image: {
    dockerfile: "../Dockerfile",
    buildContext: "..",
  },
  instanceType: "standard-1",
  maxInstances: 4,
});

const baseExports = {
  RepoDO: exports.durableObject({ storage: "sqlite" }),
  RegistryDO: exports.durableObject({ storage: "sqlite" }),
  FirehoseDO: exports.durableObject({ storage: "sqlite" }),
};

/**
 * Cloudflare CLI (`cf`) configuration for `prusik`.
 *
 * Modes (`--mode` / `-m`):
 * - default (`prusik-edge`): Workers Paid, or Workers Free/Paid + external HTTP
 *   compute offload (set `PRUSIK_COMPUTE_OFFLOAD_URL` and, on Workers Free,
 *   `PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: "262144"`).
 * - `containers` (`prusik-edge-containers`): Workers Paid + scale-to-zero
 *   Cloudflare Containers (`ComputeContainer` from `../Dockerfile`).
 *
 * Secrets (`cf workers secrets update <NAME> --worker <WORKER>` or
 * `cf deploy --secrets-file <PATH>`):
 * - `PRUSIK_SIGNING_KEY_HEX` (required): 32-byte hex secp256k1 private key
 * - `PRUSIK_LEGACY_ADMIN_SECRET` (optional): enables legacy Basic admin/foster routes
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
  const name = containers ? "prusik-edge-containers" : "prusik-edge";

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
      observability: {
        enabled: true,
        logs: { enabled: true, headSamplingRate: 1 },
        traces: { enabled: true, headSamplingRate: 0.1 },
      },
      exports: self.exports,
      env: {
        OBJECTS: bindings.r2({ name: "prusik-objects" }),
        REPO_DO: bindings.durableObject({ worker: self, exportName: "RepoDO" }),
        REGISTRY_DO: bindings.durableObject({ worker: self, exportName: "RegistryDO" }),
        FIREHOSE_DO: bindings.durableObject({ worker: self, exportName: "FirehoseDO" }),
        COMPUTE_CONTAINER: containers
          ? bindings.durableObject({ worker: containerSelf, exportName: "ComputeContainer" })
          : false,
        PRUSIK_HOSTNAME: bindings.text<string>("knot.example.com"),
        PRUSIK_SERVICE_URL: bindings.text<string>("https://knot.example.com"),
        PRUSIK_ADMINS: bindings.text<string>(""),
        PRUSIK_PLC_URL: bindings.text<string>("https://plc.directory"),
        PRUSIK_OBJECT_FORMAT: bindings.text<string>("sha256"),
        PRUSIK_OPEN_ADMISSION: bindings.text<string>("false"),
        PRUSIK_CRAWLERS: bindings.text<string>(""),
        PRUSIK_CONTACT_EMAIL: bindings.text<string>(""),
        PRUSIK_TRUSTED_INDEXERS: bindings.text<string>(""),
        PRUSIK_QUOTA_REPO_BYTES: bindings.text<string>(""),
        PRUSIK_QUOTA_OWNER_BYTES: bindings.text<string>(""),
        PRUSIK_COMPUTE_OFFLOAD_URL: bindings.text<string>(""),
        PRUSIK_COMPUTE_OFFLOAD_THRESHOLD_BYTES: bindings.text<string>(containers ? "8388608" : ""),
      },
    },
    ...(containers ? { containers: [computeContainer] } : {}),
  };
});
