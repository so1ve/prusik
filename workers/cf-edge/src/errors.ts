export type PortErrorCode =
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

export type PortErrorDto =
  | { code: "not_found"; message: string }
  | { code: "already_exists"; message: string }
  | { code: "cas_conflict"; message: string }
  | { code: "invalid_swap"; uri: string; current_cid: string; message: string }
  | { code: "invalid_input"; message: string }
  | { code: "quota_exceeded"; message: string }
  | { code: "unauthorized"; message: string }
  | { code: "unavailable"; message: string }
  | { code: "timeout"; message: string }
  | { code: "blocked_host"; message: string }
  | { code: "too_large"; limit: number }
  | { code: "unsupported"; message: string }
  | { code: "corrupt"; message: string }
  | { code: "internal"; message: string };

/**
 * Typed error whose own properties (`code`, `message`, `limit`, `uri`,
 * `current_cid`) match `crates/prusik-wasm/src/bridge.rs::js_to_port_error`
 * and `crates/prusik-wasm/src/dto.rs::PortErrorDto`.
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

  static internal(message: string): PortBridgeError {
    return new PortBridgeError("internal", message);
  }
}

export function errorToPortDto(err: unknown): PortErrorDto {
  if (err instanceof PortBridgeError) {
    return err.toDto();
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
