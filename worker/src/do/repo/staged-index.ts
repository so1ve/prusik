import { PortBridgeError } from "../../lib/errors.js";
import { doRepoIngestStagedChunk, type SqlHost } from "../../runtime/wasm.js";

const STAGED_INDEX_CHUNK_LINES = 2_000;

/**
 * Streams an R2-spilled compact NDJSON pack index into `_staged_git_objects`
 * and `_staged_git_commits` under `stageId` in bounded line chunks delegated to
 * `prusik_sqlite::repo::snapshot::ingest_staged_index_chunk` via WASM.
 */
export async function streamStagedIndexIntoStaging(
  sqlHost: SqlHost,
  bucket: Pick<R2Bucket, "get">,
  indexKey: string,
  stageId: string,
): Promise<void> {
  const obj = await bucket.get(indexKey);
  if (!obj) {
    throw PortBridgeError.notFound(`staged pack index not found: ${indexKey}`);
  }

  const decoder = new TextDecoder("utf-8", { fatal: true });
  let pending = "";
  let chunkLines: string[] = [];

  const flushChunk = (): void => {
    if (chunkLines.length === 0) return;

    const ndjsonChunk = chunkLines.join("\n");
    chunkLines = [];
    doRepoIngestStagedChunk(sqlHost, stageId, ndjsonChunk);
  };

  const decodeChunk = (value?: Uint8Array): string => {
    try {
      return value ? decoder.decode(value, { stream: true }) : decoder.decode();
    } catch (err) {
      throw PortBridgeError.corrupt(
        `staged pack index is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  };

  for await (const value of obj.body) {
    if (value.byteLength === 0) continue;

    pending += decodeChunk(value);
    let lineStart = 0;
    for (let nl = pending.indexOf("\n"); nl !== -1; nl = pending.indexOf("\n", lineStart)) {
      chunkLines.push(pending.slice(lineStart, nl));
      lineStart = nl + 1;
      if (chunkLines.length >= STAGED_INDEX_CHUNK_LINES) flushChunk();
    }

    if (lineStart > 0) pending = pending.slice(lineStart);
  }

  pending += decodeChunk();
  if (pending.length > 0) chunkLines.push(pending);
  flushChunk();
}
