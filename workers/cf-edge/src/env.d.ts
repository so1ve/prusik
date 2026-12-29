import type { NotifyWriteQueueMessage } from "./queue.js";

/**
 * Optional runtime secrets, optional queue bindings, and dev/test overrides
 * not declared in `cloudflare.config.ts`.
 *
 * Declared bindings, `vars`, Durable Object namespaces, and Workers runtime
 * types are generated into `.cloudflare/types/index.d.ts` via
 * `pnpm exec cf workers types` (and automatically by `cf dev` / `cf build`).
 */
interface OptionalRuntimeSecrets {
  KNOT_SIGNING_KEY_HEX?: string;
  KNOT_LEGACY_ADMIN_SECRET?: string;
  KNOT_PRIVACY_POLICY_URL?: string;
  KNOT_TERMS_OF_SERVICE_URL?: string;
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  R2_BUCKET_NAME?: string;
  COMPUTE_OFFLOAD_SECRET?: string;
  COMPUTE_OFFLOAD_TOKEN?: string;
  KNOT_COMPACTION_MIN_L0_PACKS?: string;
  KNOT_COMPACTION_MAX_L0_BYTES?: string;
  KNOT_COMPACTION_RETIRE_GRACE_SECS?: string;
  NOTIFY_QUEUE?: Queue<NotifyWriteQueueMessage>;
  ALLOW_INSECURE_LOOPBACK_FETCH?: string;
}

declare global {
  namespace Cloudflare {
    interface Env extends OptionalRuntimeSecrets {}
  }

  interface Env extends OptionalRuntimeSecrets {}
}

declare module "*.wasm" {
  const value: WebAssembly.Module;
  export default value;
}

declare module "*.wasm?module" {
  const value: WebAssembly.Module;
  export default value;
}
