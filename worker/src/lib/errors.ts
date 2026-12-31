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
 * Typed error whose JSON representation (`toJSON()` / `toDto()`) matches
 * `prusik_ports::PortError`'s canonical serde codec.
 */
export class PortBridgeError extends Error {
  readonly code: PortErrorCode;
  readonly uri?: string;
  readonly current_cid?: string;
  readonly limit?: number;

  constructor(
    code: PortErrorCode,
    message: string,
    extra?: { uri?: string; current_cid?: string; limit?: number },
  ) {
    super(message);
    this.name = "PortBridgeError";
    this.code = code;
    this.uri = extra?.uri;
    this.current_cid = extra?.current_cid;
    this.limit = extra?.limit;
  }

  toDto(): PortErrorDto {
    if (this.code === "invalid_swap") {
      return {
        code: "invalid_swap",
        uri: this.uri ?? "",
        current_cid: this.current_cid ?? "",
        message: this.message,
      };
    }
    if (this.code === "too_large") {
      return {
        code: "too_large",
        limit: this.limit ?? 0,
      };
    }
    return {
      code: this.code,
      message: this.message,
    };
  }

  toJSON(): PortErrorDto {
    return this.toDto();
  }

  static notFound(message: string): PortBridgeError {
    return new PortBridgeError("not_found", message);
  }

  static alreadyExists(message: string): PortBridgeError {
    return new PortBridgeError("already_exists", message);
  }

  static casConflict(message: string): PortBridgeError {
    return new PortBridgeError("cas_conflict", message);
  }

  static invalidSwap(uri: string, currentCid: string, message: string): PortBridgeError {
    return new PortBridgeError("invalid_swap", message, {
      uri,
      current_cid: currentCid,
    });
  }

  static invalidInput(message: string): PortBridgeError {
    return new PortBridgeError("invalid_input", message);
  }

  static unauthorized(message: string): PortBridgeError {
    return new PortBridgeError("unauthorized", message);
  }

  static blockedHost(host: string): PortBridgeError {
    return new PortBridgeError("blocked_host", `blocked non-public host: ${host}`);
  }

  static tooLarge(limit: number): PortBridgeError {
    return new PortBridgeError("too_large", `payload exceeds ${limit} byte limit`, { limit });
  }

  static timeout(message: string): PortBridgeError {
    return new PortBridgeError("timeout", message);
  }

  static unavailable(message: string): PortBridgeError {
    return new PortBridgeError("unavailable", message);
  }

  static unsupported(message: string): PortBridgeError {
    return new PortBridgeError("unsupported", message);
  }

  static corrupt(message: string): PortBridgeError {
    return new PortBridgeError("corrupt", message);
  }
}

/**
 * Normalizes a thrown `fetch()` / body-stream error into a `PortBridgeError`,
 * preserving existing `PortBridgeError` instances and mapping `TimeoutError` /
 * `AbortError` to `timeout` and other network failures to `unavailable`.
 */
export function mapFetchTransportError(err: unknown, context: string): PortBridgeError {
  if (err instanceof PortBridgeError) {
    return err;
  }
  if (err instanceof DOMException && (err.name === "TimeoutError" || err.name === "AbortError")) {
    return PortBridgeError.timeout(`${context} timed out: ${err.message}`);
  }
  return PortBridgeError.unavailable(
    `${context} failed: ${err instanceof Error ? err.message : String(err)}`,
  );
}

function errorToPortDto(err: unknown): PortErrorDto {
  if (err instanceof PortBridgeError) {
    return err.toDto();
  }
  if (err instanceof Error && "portErrorJson" in err && typeof err.portErrorJson === "string") {
    try {
      return JSON.parse(err.portErrorJson) as PortErrorDto;
    } catch {
      // Fall through to generic error mapping.
    }
  }
  const message = err instanceof Error ? err.message : String(err);
  if (
    message.includes("UNIQUE constraint failed") ||
    message.includes("PRIMARY KEY constraint failed")
  ) {
    return { code: "already_exists", message };
  }
  return { code: "internal", message };
}

export function okJson<T>(value: T): string {
  const envelope: RpcEnvelope<T> = { ok: value };
  return JSON.stringify(envelope);
}

export function errJson(err: unknown): string {
  const envelope: RpcEnvelope<never> = { err: errorToPortDto(err) };
  return JSON.stringify(envelope);
}
