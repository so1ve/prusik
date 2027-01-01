import type { GitPackStreamSpec } from "../runtime/wasm.js";
import { PortBridgeError } from "./errors.js";

const MAX_PKT_SIDEBAND_CHUNK_BYTES = 65_515;

type BoundedOrSpillBody =
  | { kind: "buffered"; bytes: Uint8Array }
  | { kind: "spilled"; stream: ReadableStream<Uint8Array> };

export function concatChunks(chunks: readonly Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return out;
}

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
 * parameters (`prefix`, `maxChunkBytes`, `trailer`) computed by `prusik-core`.
 */
export function createGitPackSidebandTransform(
  spec: Pick<GitPackStreamSpec, "prefix" | "maxChunkBytes" | "trailer">,
): TransformStream<Uint8Array, Uint8Array> {
  const { prefix, trailer, maxChunkBytes } = spec;
  if (
    !Number.isSafeInteger(maxChunkBytes) ||
    maxChunkBytes <= 0 ||
    maxChunkBytes > MAX_PKT_SIDEBAND_CHUNK_BYTES
  ) {
    throw PortBridgeError.invalidInput(`invalid git sideband maxChunkBytes: ${maxChunkBytes}`);
  }

  return new TransformStream<Uint8Array, Uint8Array>({
    start(controller) {
      if (prefix.byteLength > 0) controller.enqueue(prefix.slice());
    },

    transform(chunk, controller) {
      for (let offset = 0; offset < chunk.byteLength; offset += maxChunkBytes) {
        const slice = chunk.subarray(offset, Math.min(offset + maxChunkBytes, chunk.byteLength));
        controller.enqueue(encodeSidebandDataHeader(slice.byteLength));
        controller.enqueue(slice);
      }
    },

    flush(controller) {
      if (trailer.byteLength > 0) controller.enqueue(trailer.slice());
    },
  });
}

/** Strictly parses a non-negative safe integer header value (e.g. Content-Length). */
export function parseUintHeader(headers: Headers | undefined, name: string): number | null {
  const raw = headers?.get(name)?.trim();
  if (!raw || !/^\d+$/.test(raw)) return null;
  const parsed = Number(raw);

  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function parseContentLength(headers: Headers): number | null {
  return parseUintHeader(headers, "Content-Length");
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

  if (!body) return new Uint8Array(0);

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
 * Reads up to `maxBytes` from `body`. Returns buffered bytes if the stream ends
 * within `maxBytes`, or spills to a `ReadableStream` replaying the buffered
 * prefix followed by the unread remainder without further buffering.
 */
export async function readBoundedOrSpillStream(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<BoundedOrSpillBody> {
  if (!body) return { kind: "buffered", bytes: new Uint8Array(0) };

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let spilled = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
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
  let released = false;
  const release = (): void => {
    if (!released) {
      released = true;
      reader.releaseLock();
    }
  };

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (prefixIdx < chunks.length) {
        const chunk = chunks[prefixIdx]!;
        chunks[prefixIdx++] = new Uint8Array(0);
        controller.enqueue(chunk);

        return;
      }

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            release();
            controller.close();
            return;
          }

          if (value && value.byteLength > 0) {
            controller.enqueue(value);
            return;
          }
        }
      } catch (err) {
        release();
        controller.error(err);
      }
    },

    async cancel(reason) {
      chunks.length = 0;
      if (!released) {
        try {
          await reader.cancel(reason);
        } finally {
          release();
        }
      }
    },
  });

  return { kind: "spilled", stream };
}
