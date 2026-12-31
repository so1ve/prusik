import { concatChunks } from "./encoding.js";
import { PortBridgeError } from "./errors.js";

export const DEFAULT_R2_MULTIPART_PART_BYTES = 5 * 1024 * 1024;
const DEFAULT_R2_MULTIPART_CONCURRENCY = 4;
const TEXT_ENCODER = new TextEncoder();

export interface R2ChunkedWriterBucket {
  put(
    key: string,
    value: ArrayBuffer | ArrayBufferView | string | null,
    options?: R2PutOptions,
  ): Promise<unknown>;
  createMultipartUpload(
    key: string,
    options?: R2MultipartOptions,
  ): Promise<Pick<R2MultipartUpload, "uploadPart" | "complete" | "abort">>;
}

/**
 * Streaming binary/UTF-8 writer targeting R2: writes a single `bucket.put()`
 * when the total payload stays below `partSizeBytes`, or lazily switches to a
 * bounded-concurrency R2 multipart upload (`maxConcurrency = 4` by default)
 * once buffered bytes reach `partSizeBytes`, sorting `{ partNumber, etag }`
 * before `complete()` and cleanly awaiting/aborting on any failure.
 */
export class R2ChunkedWriter {
  private readonly bucket: R2ChunkedWriterBucket;
  private readonly key: string;
  private readonly partSizeBytes: number;
  private readonly contentType: string;
  private readonly maxConcurrency: number;
  private chunks: Uint8Array[] = [];
  private bufferedBytes = 0;
  private upload: Pick<R2MultipartUpload, "uploadPart" | "complete" | "abort"> | null = null;
  private uploadedParts: R2UploadedPart[] = [];
  private readonly inFlight = new Set<Promise<void>>();
  private hasError = false;
  private firstError: unknown = null;
  private nextPartNumber = 1;
  private closed = false;

  constructor(
    bucket: R2ChunkedWriterBucket,
    key: string,
    partSizeBytes = DEFAULT_R2_MULTIPART_PART_BYTES,
    contentType = "application/gzip",
    maxConcurrency = DEFAULT_R2_MULTIPART_CONCURRENCY,
  ) {
    if (!Number.isSafeInteger(partSizeBytes) || partSizeBytes <= 0) {
      throw PortBridgeError.invalidInput(`invalid R2ChunkedWriter partSizeBytes: ${partSizeBytes}`);
    }
    if (!Number.isSafeInteger(maxConcurrency) || maxConcurrency <= 0) {
      throw PortBridgeError.invalidInput(
        `invalid R2ChunkedWriter maxConcurrency: ${maxConcurrency}`,
      );
    }
    this.bucket = bucket;
    this.key = key;
    this.partSizeBytes = partSizeBytes;
    this.contentType = contentType;
    this.maxConcurrency = maxConcurrency;
  }

  private takeExactPart(): Uint8Array {
    const part = new Uint8Array(this.partSizeBytes);
    let filled = 0;
    let idx = 0;
    while (filled < this.partSizeBytes) {
      const chunk = this.chunks[idx]!;
      const needed = this.partSizeBytes - filled;
      if (chunk.byteLength <= needed) {
        part.set(chunk, filled);
        filled += chunk.byteLength;
        idx++;
      } else {
        part.set(chunk.subarray(0, needed), filled);
        this.chunks[idx] = chunk.subarray(needed);
        filled += needed;
      }
    }
    if (idx > 0) {
      this.chunks = this.chunks.slice(idx);
    }
    this.bufferedBytes -= this.partSizeBytes;
    return part;
  }

  private recordError(err: unknown): void {
    if (!this.hasError) {
      this.hasError = true;
      this.firstError = err;
    }
  }

  private schedulePartUpload(partNumber: number, partBytes: Uint8Array): void {
    const upload = this.upload!;
    let rawPromise: Promise<R2UploadedPart>;
    try {
      rawPromise = upload.uploadPart(partNumber, partBytes);
    } catch (err) {
      this.recordError(err);
      return;
    }
    let task!: Promise<void>;
    task = rawPromise.then(
      (uploaded) => {
        this.uploadedParts.push(uploaded);
        this.inFlight.delete(task);
      },
      (err: unknown) => {
        this.recordError(err);
        this.inFlight.delete(task);
      },
    );
    this.inFlight.add(task);
  }

  async writeBytes(bytes: Uint8Array): Promise<void> {
    if (this.closed) {
      throw PortBridgeError.invalidInput("R2ChunkedWriter is already closed");
    }
    if (this.hasError) {
      await this.abort();
      throw this.firstError;
    }
    if (bytes.byteLength === 0) {
      return;
    }
    this.chunks.push(bytes);
    this.bufferedBytes += bytes.byteLength;

    try {
      while (this.bufferedBytes >= this.partSizeBytes) {
        if (this.hasError) {
          throw this.firstError;
        }
        while (this.inFlight.size >= this.maxConcurrency) {
          await Promise.race(this.inFlight);
          if (this.hasError) {
            throw this.firstError;
          }
        }
        if (this.upload === null) {
          this.upload = await this.bucket.createMultipartUpload(this.key, {
            httpMetadata: { contentType: this.contentType },
          });
        }
        const partBytes = this.takeExactPart();
        this.schedulePartUpload(this.nextPartNumber++, partBytes);
        if (this.hasError) {
          throw this.firstError;
        }
      }
    } catch (err) {
      await this.abort();
      throw err;
    }
  }

  async write(text: string): Promise<void> {
    if (this.closed) {
      throw PortBridgeError.invalidInput("R2ChunkedWriter is already closed");
    }
    if (text.length === 0) {
      if (this.hasError) {
        await this.abort();
        throw this.firstError;
      }
      return;
    }
    await this.writeBytes(TEXT_ENCODER.encode(text));
  }

  async finish(): Promise<void> {
    if (this.closed) {
      throw PortBridgeError.invalidInput("R2ChunkedWriter is already closed");
    }
    this.closed = true;

    try {
      if (this.hasError) {
        throw this.firstError;
      }

      if (this.upload === null) {
        const body = concatChunks(this.chunks, this.bufferedBytes);
        this.chunks = [];
        this.bufferedBytes = 0;
        await this.bucket.put(this.key, body, {
          httpMetadata: { contentType: this.contentType },
        });
        return;
      }

      if (this.bufferedBytes > 0) {
        while (this.inFlight.size >= this.maxConcurrency) {
          await Promise.race(this.inFlight);
          if (this.hasError) {
            throw this.firstError;
          }
        }
        const finalPart = concatChunks(this.chunks, this.bufferedBytes);
        this.chunks = [];
        this.bufferedBytes = 0;
        this.schedulePartUpload(this.nextPartNumber++, finalPart);
      }

      if (this.inFlight.size > 0) {
        await Promise.all(this.inFlight);
      }
      if (this.hasError) {
        throw this.firstError;
      }

      this.uploadedParts.sort((a, b) => a.partNumber - b.partNumber);
      await this.upload.complete(this.uploadedParts);
      this.upload = null;
      this.uploadedParts = [];
    } catch (err) {
      await this.abort();
      throw err;
    }
  }

  async abort(): Promise<void> {
    this.closed = true;
    this.chunks = [];
    this.bufferedBytes = 0;
    const upload = this.upload;
    this.upload = null;
    if (this.inFlight.size > 0) {
      await Promise.all(this.inFlight);
    }
    this.uploadedParts = [];
    if (upload !== null) {
      try {
        await upload.abort();
      } catch {
        // Best-effort abort so the original error is preserved.
      }
    }
  }
}
