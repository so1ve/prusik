/**
 * Optional runtime secrets, optional queue bindings, and dev/test overrides
 * not declared in `cloudflare.config.ts`.
 *
 * Declared bindings, `vars`, Durable Object namespaces, and Workers runtime
 * types are generated into `.cloudflare/types/index.d.ts` via
 * `pnpm exec cf workers types` (and automatically by `cf dev` / `cf build`).
 */
interface OptionalRuntimeSecrets {
  PRUSIK_SIGNING_KEY_HEX?: string;
  PRUSIK_LEGACY_ADMIN_SECRET?: string;
  PRUSIK_SSH_GATEWAY_SECRET?: string;
  PRUSIK_PRIVACY_POLICY_URL?: string;
  PRUSIK_TERMS_OF_SERVICE_URL?: string;
  PRUSIK_S3_ACCOUNT_ID?: string;
  PRUSIK_S3_ACCESS_KEY_ID?: string;
  PRUSIK_S3_SECRET_ACCESS_KEY?: string;
  PRUSIK_S3_BUCKET?: string;
  PRUSIK_COMPUTE_SECRET?: string;
  PRUSIK_COMPUTE_POOL_SIZE?: string;
  PRUSIK_COMPACTION_MIN_L0_PACKS?: string;
  PRUSIK_COMPACTION_MAX_L0_BYTES?: string;
  PRUSIK_COMPACTION_RETIRE_GRACE_SECS?: string;
  NOTIFY_QUEUE?: Queue<import("./runtime/queue.js").SpaceNotifyQueueMessage>;
  PRUSIK_ALLOW_INSECURE_LOOPBACK_FETCH?: string;
}

declare namespace Cloudflare {
  interface Env extends OptionalRuntimeSecrets {}
}

declare module "*.wasm" {
  const value: WebAssembly.Module;
  export default value;
}

declare module "*.sql?raw" {
  const sql: string;
  export default sql;
}
