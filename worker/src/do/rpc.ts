import { PortBridgeError, errJson, okJson } from "../lib/errors.js";

const EXPECTED_RPC_ERROR_CODES = new Set([
  "not_found",
  "cas_conflict",
  "invalid_swap",
  "invalid_input",
  "already_exists",
  "unauthorized",
]);

export type RpcPayloads = Record<string, unknown>;

export type RpcHandlers<S extends RpcPayloads> = {
  [K in keyof S]: (payload: S[K]) => unknown | Promise<unknown>;
};

/**
 * Prototype-pollution-safe JSON RPC dispatcher for Durable Objects.
 * Returns a JSON-encoded `RpcEnvelope<T>` (`{ ok: T } | { err: PortErrorDto }`).
 */
export async function dispatchRpc<S extends RpcPayloads>(
  handlers: RpcHandlers<S>,
  method: string,
  payloadJson: string,
  errorLabel: string,
): Promise<string> {
  try {
    if (!Object.hasOwn(handlers, method)) {
      return errJson(PortBridgeError.unsupported(`unknown ${errorLabel} method: ${method}`));
    }
    const handler: unknown = Reflect.get(handlers, method);
    if (typeof handler !== "function") {
      return errJson(PortBridgeError.unsupported(`unknown ${errorLabel} method: ${method}`));
    }
    const payload: unknown = payloadJson.length > 0 ? JSON.parse(payloadJson) : {};
    const result: unknown = await Reflect.apply(handler, handlers, [payload]);
    return okJson(result === undefined ? null : result);
  } catch (err) {
    const isExpected = err instanceof PortBridgeError && EXPECTED_RPC_ERROR_CODES.has(err.code);
    if (!isExpected) {
      console.error(
        JSON.stringify({
          event: "do_rpc_error",
          label: errorLabel,
          method,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    }
    return errJson(err);
  }
}
