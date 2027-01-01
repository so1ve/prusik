type PortErrorCode =
  | "not_found"
  | "already_exists"
  | "cas_conflict"
  | "invalid_swap"
  | "invalid_input"
  | "quota_exceeded"
  | "unauthorized"
  | "unavailable"
  | "timeout"
  | "blocked_host"
  | "too_large"
  | "unsupported"
  | "corrupt"
  | "internal";

type PortErrorDto =
  | { code: Exclude<PortErrorCode, "invalid_swap" | "too_large">; message: string }
  | { code: "invalid_swap"; uri: string; current_cid: string; message: string }
  | { code: "too_large"; limit: number };

export type RpcEnvelope<T> = { ok: T } | { err: PortErrorDto };

/**
 * Typed error whose JSON representation (`toJSON()`) matches
 * `prusik_ports::PortError`'s canonical serde codec.
 */
export class PortBridgeError extends Error {
  readonly code: Exclude<PortErrorCode, "invalid_swap">;
  readonly limit?: number;

  constructor(
    code: Exclude<PortErrorCode, "invalid_swap">,
    message: string,
    extra?: { limit?: number },
  ) {
    super(message);
    this.name = "PortBridgeError";
    this.code = code;
    this.limit = extra?.limit;
  }

  toJSON(): PortErrorDto {
    return this.code === "too_large"
      ? { code: "too_large", limit: this.limit ?? 0 }
      : { code: this.code, message: this.message };
  }

  static notFound = (msg: string) => new PortBridgeError("not_found", msg);
  static alreadyExists = (msg: string) => new PortBridgeError("already_exists", msg);
  static casConflict = (msg: string) => new PortBridgeError("cas_conflict", msg);
  static invalidInput = (msg: string) => new PortBridgeError("invalid_input", msg);
  static tooLarge = (limit: number) =>
    new PortBridgeError("too_large", `payload exceeds ${limit} byte limit`, { limit });
  static timeout = (msg: string) => new PortBridgeError("timeout", msg);
  static unavailable = (msg: string) => new PortBridgeError("unavailable", msg);
  static unsupported = (msg: string) => new PortBridgeError("unsupported", msg);
  static corrupt = (msg: string) => new PortBridgeError("corrupt", msg);
}

/**
 * Normalizes a thrown `fetch()` / body-stream error into a `PortBridgeError`,
 * preserving existing `PortBridgeError` instances and mapping `TimeoutError` /
 * `AbortError` to `timeout` and other network failures to `unavailable`.
 */
export function mapFetchTransportError(err: unknown, context: string): PortBridgeError {
  if (err instanceof PortBridgeError) return err;
  if (err instanceof DOMException && (err.name === "TimeoutError" || err.name === "AbortError")) {
    return PortBridgeError.timeout(`${context} timed out: ${err.message}`);
  }

  return PortBridgeError.unavailable(
    `${context} failed: ${err instanceof Error ? err.message : String(err)}`,
  );
}

export function okJson<T>(value: T): string {
  return JSON.stringify({ ok: value } satisfies RpcEnvelope<T>);
}

export function errJson(err: unknown): string {
  if (err instanceof PortBridgeError) {
    return JSON.stringify({ err: err.toJSON() });
  }

  if (err instanceof Error && "portErrorJson" in err && typeof err.portErrorJson === "string") {
    return `{"err":${err.portErrorJson}}`;
  }

  return JSON.stringify({ err: { code: "internal", message: err instanceof Error ? err.message : String(err) } });
}
