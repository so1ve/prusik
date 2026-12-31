import { DurableObject } from "cloudflare:workers";
import { doMigrateRegistry, doRegistryRpc } from "../runtime/wasm.js";
import {
  createSqlHost,
  logUnexpectedRpcEnvelopeError,
  nowUnixMicros,
  nowUnixSecs,
  type SqlHost,
} from "./sql-host.js";

/**
 * Global Registry SQLite Durable Object (`env.REGISTRY_DO.getByName("global")`).
 *
 * Delegates schema migrations and all SQLite operations (repository metadata,
 * deleted DID tombstones, knot JTI replay protection, governance, key
 * reservations, notify targets, owner storage accounting, and lease versions)
 * to `prusik-sqlite` inside `prusik-wasm`.
 */
export class RegistryDO extends DurableObject<Env> {
  private readonly sqlHost: SqlHost;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sqlHost = createSqlHost(this.ctx.storage);
    void ctx.blockConcurrencyWhile(async () => {
      doMigrateRegistry(this.sqlHost, nowUnixSecs());
    });
  }

  async registryRpc(method: string, payloadJson: string): Promise<string> {
    const envelopeJson = doRegistryRpc(
      this.sqlHost,
      method,
      payloadJson,
      nowUnixSecs(),
      nowUnixMicros(),
    );
    logUnexpectedRpcEnvelopeError("RegistryDO registryRpc", method, envelopeJson);
    return envelopeJson;
  }
}
