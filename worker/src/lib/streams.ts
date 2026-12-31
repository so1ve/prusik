import { concatChunks } from "./encoding.js";
import { PortBridgeError } from "./errors.js";

const MAX_PKT_SIDEBAND_CHUNK_BYTES = 65_515;

export interface GitPackSidebandFraming {
  prefix_b64: string;
  max_chunk_bytes: number;
  trailer_b64: string;
}

export interface GitPackStreamSpec extends GitPackSidebandFraming {
  key: string;
}

type BoundedOrSpillBody =
  | { kind: "buffered"; bytes: Uint8Array }
  | { kind: "spilled"; stream: ReadableStream<Uint8Array> };

function encodeSidebandDataHeader(payloadLen: number): Uint8Array {
  const hex = (payloadLen + 5).toString(16).padStart(4, "0");
  return new Uint8Array([
    hex.charCodeAt(0),
    hex.charCodeAt(1),
    hex.charCodeAt(2),
    hex.charCodeAt(3),
    0x01,
  ]);
}

/**
 * Wraps a raw R2 packfile stream in Git Smart HTTP sideband channel-1 (`0x01`)
 * pkt-line framing with zero payload copy, using protocol-agnostic framing
 * parameters (`prefix_b64`, `max_chunk_bytes`, `trailer_b64`) computed by
 * `prusik-core`.
 */
export function createGitPackSidebandTransform(
  spec: GitPackSidebandFraming,
): TransformStream<Uint8Array, Uint8Array> {
  const prefix = Uint8Array.fromBase64(spec.prefix_b64);
  const trailer = Uint8Array.fromBase64(spec.trailer_b64);
  const maxChunkBytes = spec.max_chunk_bytes;
  if (
    !Number.isSafeInteger(maxChunkBytes) ||
    maxChunkBytes <= 0 ||
    maxChunkBytes > MAX_PKT_SIDEBAND_CHUNK_BYTES
  ) {
    throw PortBridgeError.invalidInput(`invalid git sideband max_chunk_bytes: ${maxChunkBytes}`);
  }

  return new TransformStream<Uint8Array, Uint8Array>({
    start(controller) {
      if (prefix.byteLength > 0) {
        controller.enqueue(prefix.slice());
      }
    },
    transform(chunk, controller) {
      for (let offset = 0; offset < chunk.byteLength; offset += maxChunkBytes) {
        const end = Math.min(offset + maxChunkBytes, chunk.byteLength);
        const slice = chunk.subarray(offset, end);
        controller.enqueue(encodeSidebandDataHeader(slice.byteLength));
        controller.enqueue(slice);
      }
    },
    flush(controller) {
      if (trailer.byteLength > 0) {
        controller.enqueue(trailer.slice());
      }
    },
  });
}

/**
 * Strictly parses a non-negative integer `Content-Length` header.
 * Rejects empty strings, whitespace-only values, signs, decimals, and scientific notation.
 */
export function parseContentLength(headers: Headers): number | null {
  const raw = headers.get("Content-Length");
  if (raw === null) {
    return null;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

/**
 * Reads an HTTP body stream into a `Uint8Array`, enforcing `maxBytes` via both
 * a preflight `Content-Length` check and incremental chunk accounting.
 */
export async function readBoundedBody(
  headers: Headers,
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number | null,
): Promise<Uint8Array> {
  if (maxBytes !== null) {
    const declared = parseContentLength(headers);
    if (declared !== null && declared > maxBytes) {
      await body?.cancel();
      throw PortBridgeError.tooLarge(maxBytes);
    }
  }
  if (!body) {
    return new Uint8Array(0);
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const value of body) {
    total += value.byteLength;
    if (maxBytes !== null && total > maxBytes) {
      throw PortBridgeError.tooLarge(maxBytes);
    }
    chunks.push(value);
  }
  return concatChunks(chunks, total);
}

/**
 * Reads up to `maxBytes` from `body`. If the stream ends within `maxBytes`,
 * returns the concatenated `Uint8Array`. As soon as incoming bytes exceed
 * `maxBytes`, stops buffering and returns a `ReadableStream` that replays the
 * buffered prefix followed by the unread remainder of `body` without buffering
 * any further bytes in Worker memory.
 */
export async function readBoundedOrSpillStream(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<BoundedOrSpillBody> {
  if (!body) {
    return { kind: "buffered", bytes: new Uint8Array(0) };
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let spilled = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
        if (total > maxBytes) {
          spilled = true;
          break;
        }
      }
    }
  } catch (err) {
    reader.releaseLock();
    throw err;
  }

  if (!spilled) {
    reader.releaseLock();
    return { kind: "buffered", bytes: concatChunks(chunks, total) };
  }

  let prefixIdx = 0;
  let readerReleased = false;
  const releaseReader = (): void => {
    if (!readerReleased) {
      readerReleased = true;
      reader.releaseLock();
    }
  };

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (prefixIdx < chunks.length) {
        const chunk = chunks[prefixIdx]!;
        chunks[prefixIdx] = new Uint8Array(0);
        prefixIdx++;
        controller.enqueue(chunk);
        return;
      }
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            releaseReader();
            controller.close();
            return;
          }
          if (value && value.byteLength > 0) {
            controller.enqueue(value);
            return;
          }
        }
      } catch (err) {
        releaseReader();
        controller.error(err);
      }
    },
    async cancel(reason) {
      chunks.length = 0;
      if (!readerReleased) {
        try {
          await reader.cancel(reason);
        } finally {
          releaseReader();
        }
      }
    },
  });

  return { kind: "spilled", stream };
}
