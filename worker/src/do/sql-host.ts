import { toSqlBlob } from "../lib/encoding.js";
import { PortBridgeError, type RpcEnvelope } from "../lib/errors.js";

export const TX_ROLLBACK_SENTINEL = "__PRUSIK_TX_ROLLBACK__";

const TEXT_ENCODER = new TextEncoder();
const INITIAL_RAW_BUFFER_BYTES = 256;
const RAW_HEADER_BYTES = 6;

const EXPECTED_RPC_ERROR_CODES = new Set([
  "not_found",
  "cas_conflict",
  "invalid_swap",
  "invalid_input",
  "already_exists",
  "unauthorized",
]);

export interface SqlHost {
  exec(sql: string, params: unknown[]): number;
  queryRaw(sql: string, params: unknown[]): Uint8Array;
  execBatch(sql: string): void;
  transactionSync(cb: () => void): void;
}

export function nowUnixSecs(): number {
  return Math.floor(Date.now() / 1000);
}

export function nowUnixMicros(): number {
  return Date.now() * 1000;
}

function normalizeParams(params: unknown[]): unknown[] {
  return params.map((v) => (v instanceof Uint8Array ? toSqlBlob(v) : v));
}

function encodeCursorRows(cursor: SqlStorageCursor<Record<string, SqlStorageValue>>): Uint8Array {
  let buf = new Uint8Array(INITIAL_RAW_BUFFER_BYTES);
  let view = new DataView(buf.buffer);
  let off = RAW_HEADER_BYTES;
  let rowCount = 0;
  let colCount = 0;

  const ensure = (extra: number): void => {
    const needed = off + extra;
    if (needed <= buf.byteLength) {
      return;
    }
    let nextLen = buf.byteLength * 2;
    while (nextLen < needed) {
      nextLen *= 2;
    }
    const next = new Uint8Array(nextLen);
    next.set(buf.subarray(0, off));
    buf = next;
    view = new DataView(buf.buffer);
  };

  for (const row of cursor.raw()) {
    if (rowCount === 0) {
      colCount = row.length;
    }
    rowCount++;
    for (let i = 0; i < row.length; i++) {
      const v: unknown = row[i];
      if (v === null || v === undefined) {
        ensure(1);
        buf[off++] = 0;
      } else if (typeof v === "number") {
        ensure(9);
        buf[off++] = 1;
        view.setBigInt64(off, BigInt(Math.trunc(v)), true);
        off += 8;
      } else if (typeof v === "bigint") {
        ensure(9);
        buf[off++] = 1;
        view.setBigInt64(off, v, true);
        off += 8;
      } else if (typeof v === "string") {
        const encoded = TEXT_ENCODER.encode(v);
        ensure(5 + encoded.byteLength);
        buf[off++] = 2;
        view.setUint32(off, encoded.byteLength, true);
        off += 4;
        buf.set(encoded, off);
        off += encoded.byteLength;
      } else if (v instanceof ArrayBuffer) {
        const bytes = new Uint8Array(v);
        ensure(5 + bytes.byteLength);
        buf[off++] = 3;
        view.setUint32(off, bytes.byteLength, true);
        off += 4;
        buf.set(bytes, off);
        off += bytes.byteLength;
      } else if (ArrayBuffer.isView(v)) {
        const bytes = new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
        ensure(5 + bytes.byteLength);
        buf[off++] = 3;
        view.setUint32(off, bytes.byteLength, true);
        off += 4;
        buf.set(bytes, off);
        off += bytes.byteLength;
      } else {
        throw new Error(`unsupported SQLite value type: ${typeof v}`);
      }
    }
  }

  view.setUint32(0, rowCount, true);
  view.setUint16(4, colCount, true);
  return buf.subarray(0, off);
}

/**
 * Wraps a Cloudflare Durable Object `DurableObjectStorage` in the synchronous
 * `SqlHost` contract consumed by `prusik-wasm`'s `do_*` SQLite bridge.
 */
export function createSqlHost(
  storage: Pick<DurableObjectStorage, "sql" | "transactionSync">,
): SqlHost {
  return {
    exec(sql, params) {
      return storage.sql.exec(sql, ...normalizeParams(params)).rowsWritten;
    },
    queryRaw(sql, params) {
      return encodeCursorRows(storage.sql.exec(sql, ...normalizeParams(params)));
    },
    execBatch(sql) {
      storage.sql.exec(sql);
    },
    transactionSync(cb) {
      try {
        storage.transactionSync(cb);
      } catch (err) {
        if (
          err === TX_ROLLBACK_SENTINEL ||
          (err instanceof Error && err.message === TX_ROLLBACK_SENTINEL)
        ) {
          return;
        }
        throw err;
      }
    },
  };
}

export function logUnexpectedRpcEnvelopeError(
  label: string,
  method: string,
  envelopeJson: string,
): void {
  if (!envelopeJson.startsWith('{"err":')) {
    return;
  }
  let parsed: { err?: { code?: string; message?: string; limit?: number } };
  try {
    parsed = JSON.parse(envelopeJson) as typeof parsed;
  } catch {
    return;
  }
  const err = parsed.err;
  if (!err || (typeof err.code === "string" && EXPECTED_RPC_ERROR_CODES.has(err.code))) {
    return;
  }
  console.error(
    JSON.stringify({
      event: "do_rpc_error",
      label,
      method,
      error:
        typeof err.message === "string"
          ? err.message
          : err.code === "too_large"
            ? `payload exceeds ${err.limit ?? 0} byte limit`
            : (err.code ?? "unknown error"),
    }),
  );
}

export function unwrapRpcEnvelope<T>(envelopeJson: string): T {
  const parsed = JSON.parse(envelopeJson) as RpcEnvelope<T>;
  if ("ok" in parsed) {
    return parsed.ok;
  }
  const err = parsed.err;
  if (err.code === "invalid_swap") {
    throw PortBridgeError.invalidSwap(err.uri, err.current_cid, err.message);
  }
  if (err.code === "too_large") {
    throw PortBridgeError.tooLarge(err.limit);
  }
  throw new PortBridgeError(err.code, err.message);
}
