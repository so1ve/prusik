import { bindings, defineConfig, defineContainer, defineWorker, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

/**
 * Cloudflare Containers compute-offload application (`--mode containers`).
 *
 * Small requests, XRPC, ATProto PDS, Firehose WebSockets, and Git LFS run
 * directly on the edge in WASM + SQLite Durable Objects + R2. Heavy Git
 * packfile ingestion (> COMPUTE_OFFLOAD_THRESHOLD_BYTES), LSM compaction,
 * remote sync, and heavy reads scale out to `ComputeContainer` (built from
 * `deploy/cloudflare/Dockerfile.compute`) which scales to zero when idle.
 */
const computeContainer = defineContainer({
  name: "prusik-compute",
  image: {
    dockerfile: "../../deploy/cloudflare/Dockerfile.compute",
    buildContext: "../..",
  },
  instanceType: "standard-1",
  maxInstances: 4,
});

const observability = {
  enabled: true,
  logs: {
    enabled: true,
    headSamplingRate: 1,
  },
  traces: {
    enabled: true,
    headSamplingRate: 0.1,
  },
};

const baseVars = {
  // Non-secret runtime configuration.
  KNOT_HOSTNAME: bindings.text<string>("knot.example.com"),
  KNOT_SERVICE_URL: bindings.text<string>("https://knot.example.com"),
  KNOT_ADMINS: bindings.text<string>(""),
  KNOT_PLC_URL: bindings.text<string>("https://plc.directory"),
  KNOT_OBJECT_FORMAT: bindings.text<string>("sha256"),
  KNOT_OPEN_ADMISSION: bindings.text<string>("false"),
  KNOT_CRAWLERS: bindings.text<string>(""),
  KNOT_CONTACT_EMAIL: bindings.text<string>(""),
  KNOT_TRUSTED_INDEXERS: bindings.text<string>(""),
  KNOT_QUOTA_REPO_BYTES: bindings.text<string>(""),
  KNOT_QUOTA_OWNER_BYTES: bindings.text<string>(""),
};

// Per-mode Worker descriptors used to type self-referencing Durable Object
// bindings (`REPO_DO`, `FIREHOSE_DO`, `COMPUTE_CONTAINER`) against this
// Worker's own exported classes.
const paidWorkerRef = defineWorker({
  name: "prusik-edge",
  compatibilityDate: "2026-12-28",
  entrypoint,
  exports: {
    RepoDO: exports.durableObject({ storage: "sqlite" }),
    FirehoseDO: exports.durableObject({ storage: "sqlite" }),
  },
});

const freeWorkerRef = defineWorker({
  name: "prusik-edge-free",
  compatibilityDate: "2026-12-28",
  entrypoint,
  exports: {
    RepoDO: exports.durableObject({ storage: "sqlite" }),
    FirehoseDO: exports.durableObject({ storage: "sqlite" }),
  },
});

const containersWorkerRef = defineWorker({
  name: "prusik-edge-containers",
  compatibilityDate: "2026-12-28",
  entrypoint,
  exports: {
    RepoDO: exports.durableObject({ storage: "sqlite" }),
    FirehoseDO: exports.durableObject({ storage: "sqlite" }),
    ComputeContainer: exports.durableObject({
      storage: "sqlite",
      container: computeContainer,
    }),
  },
});

// Default mode (`production` / `development` / `test` / omitted): Workers Paid.
const paidConfig = defineConfig({
  worker: {
    name: "prusik-edge",
    compatibilityDate: "2026-12-28",
    compatibilityFlags: ["nodejs_compat"],
    entrypoint,
    observability,
    exports: {
      RepoDO: exports.durableObject({ storage: "sqlite" }),
      FirehoseDO: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      OBJECTS: bindings.r2({ name: "prusik-objects" }),
      REPO_DO: bindings.durableObject({
        worker: paidWorkerRef,
        exportName: "RepoDO",
      }),
      FIREHOSE_DO: bindings.durableObject({
        worker: paidWorkerRef,
        exportName: "FirehoseDO",
      }),
      ...baseVars,
    },
  },
});

// Split Free-tier deployment profile (`--mode free`).
// Routes small reads/writes directly in the Worker/WASM fast path while
// delegating CPU-heavy pack ingestion, compaction, and large archive builds
// to an external compute-offload worker when configured via COMPUTE_OFFLOAD_URL.
//
// Note: Cloudflare Free-tier Workers have a 10ms CPU limit per invocation
// and SQLite Durable Objects have Free-tier storage/request limits.
const freeConfig = defineConfig({
  worker: {
    name: "prusik-edge-free",
    compatibilityDate: "2026-12-28",
    compatibilityFlags: ["nodejs_compat"],
    entrypoint,
    observability,
    exports: {
      RepoDO: exports.durableObject({ storage: "sqlite" }),
      FirehoseDO: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      OBJECTS: bindings.r2({ name: "prusik-objects" }),
      REPO_DO: bindings.durableObject({
        worker: freeWorkerRef,
        exportName: "RepoDO",
      }),
      FIREHOSE_DO: bindings.durableObject({
        worker: freeWorkerRef,
        exportName: "FirehoseDO",
      }),
      ...baseVars,
      COMPUTE_OFFLOAD_URL: bindings.text<string>(""),
      COMPUTE_OFFLOAD_THRESHOLD_BYTES: bindings.text<string>("262144"),
    },
  },
});

// Workers Paid + Cloudflare Containers deployment profile (`--mode containers`).
//
// Optional Cloudflare Queue for async private-repo `notifyWrite` retries:
// Add to `worker.env`:
//   NOTIFY_QUEUE: bindings.queue({ name: "prusik-notify-retries" }),
// Add to `worker.triggers` (import `triggers` from "cf/config"):
//   triggers: [
//     triggers.queue({
//       name: "prusik-notify-retries",
//       maxBatchSize: 10,
//       maxRetries: 5,
//     }),
//   ],
const containersConfig = defineConfig({
  worker: {
    name: "prusik-edge-containers",
    compatibilityDate: "2026-12-28",
    compatibilityFlags: ["nodejs_compat"],
    entrypoint,
    observability,
    exports: {
      RepoDO: exports.durableObject({ storage: "sqlite" }),
      FirehoseDO: exports.durableObject({ storage: "sqlite" }),
      ComputeContainer: exports.durableObject({
        storage: "sqlite",
        container: computeContainer,
      }),
    },
    env: {
      OBJECTS: bindings.r2({ name: "prusik-objects" }),
      REPO_DO: bindings.durableObject({
        worker: containersWorkerRef,
        exportName: "RepoDO",
      }),
      FIREHOSE_DO: bindings.durableObject({
        worker: containersWorkerRef,
        exportName: "FirehoseDO",
      }),
      COMPUTE_CONTAINER: bindings.durableObject({
        worker: containersWorkerRef,
        exportName: "ComputeContainer",
      }),
      ...baseVars,
      COMPUTE_OFFLOAD_THRESHOLD_BYTES: bindings.text<string>("8388608"),
    },
  },
  containers: [computeContainer],
});

/**
 * Unified Cloudflare CLI (`cf`) configuration for `prusik` edge deployments.
 *
 * Modes (`--mode` / `-m`):
 * - default (`production` / `development` / `test` / omitted): `prusik-edge`
 * - `free`: `prusik-edge-free` (Workers Free + external compute offload)
 * - `containers`: `prusik-edge-containers` (Workers Paid + Cloudflare Containers)
 *
 * Set secrets via `cf workers secrets update <NAME> --worker <WORKER>` (or
 * upload them with a version via `cf deploy --secrets-file <PATH>`):
 * - `KNOT_SIGNING_KEY_HEX`: required (32-byte hex secp256k1 private key)
 * - `KNOT_LEGACY_ADMIN_SECRET`: optional (enables legacy Basic admin / foster endpoints)
 * - `COMPUTE_OFFLOAD_SECRET`: optional in default mode; required when `COMPUTE_OFFLOAD_URL`
 *   is set in `free` mode or for `ComputeContainer` `/_internal/compute/*` Bearer auth in
 *   `containers` mode
 * - `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET_NAME`:
 *   optional in default/`free` modes (enables direct R2 SigV4 presigned URLs for Git LFS);
 *   required in `containers` mode so the container shares R2 via its S3 API
 */
export default defineConfig((ctx) => {
  switch (ctx.mode) {
    case "free":
      return freeConfig;
    case "containers":
      return containersConfig;
    default:
      return paidConfig;
  }
});
