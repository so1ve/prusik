import { PortBridgeError, errJson, okJson } from "../lib/errors.js";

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
    return errJson(err);
  }
}
