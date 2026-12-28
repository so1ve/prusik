import type { ComputeContainer } from "./compute-container.js";
import type { NotifyWriteQueueMessage } from "./queue.js";

/**
 * Optional runtime secrets, multi-cloud offload bindings, and dev/test
 * overrides not declared as plaintext `vars` in the default `wrangler.jsonc`.
 * Wrangler-generated bindings, `vars`, and Workers runtime types live in
 * `worker-configuration.d.ts` (via `pnpm run types`).
 */
interface OptionalRuntimeSecrets {
  KNOT_SIGNING_KEY_HEX?: string;
  KNOT_LEGACY_ADMIN_SECRET?: string;
  KNOT_TRUSTED_INDEXERS?: string;
  KNOT_QUOTA_REPO_BYTES?: string;
  KNOT_QUOTA_OWNER_BYTES?: string;
  KNOT_PRIVACY_POLICY_URL?: string;
  KNOT_TERMS_OF_SERVICE_URL?: string;
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  R2_BUCKET_NAME?: string;
  COMPUTE_OFFLOAD_URL?: string;
  COMPUTE_OFFLOAD_SECRET?: string;
  COMPUTE_OFFLOAD_TOKEN?: string;
  COMPUTE_OFFLOAD_THRESHOLD_BYTES?: string;
  KNOT_COMPACTION_MIN_L0_PACKS?: string;
  KNOT_COMPACTION_MAX_L0_BYTES?: string;
  KNOT_COMPACTION_RETIRE_GRACE_SECS?: string;
  COMPUTE_CONTAINER?: DurableObjectNamespace<ComputeContainer>;
  NOTIFY_QUEUE?: Queue<NotifyWriteQueueMessage>;
  ALLOW_INSECURE_LOOPBACK_FETCH?: string;
}

declare global {
  namespace Cloudflare {
    interface Env extends OptionalRuntimeSecrets {}
  }

  interface Env extends OptionalRuntimeSecrets {}
}
