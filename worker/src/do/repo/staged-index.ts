import { PortBridgeError } from "../../lib/errors.js";
import { doRepoCleanupStagedIndex, doRepoIngestStagedChunk } from "../../runtime/wasm.js";
import type { SqlHost } from "../sql-host.js";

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
  const reader = obj.body.getReader();
  let streamDone = false;
  let pending = "";
  let chunkLines: string[] = [];

  const flushChunk = (): void => {
    if (chunkLines.length === 0) {
      return;
    }
    const ndjsonChunk = chunkLines.join("\n");
    chunkLines = [];
    doRepoIngestStagedChunk(sqlHost, stageId, ndjsonChunk);
  };

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        streamDone = true;
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      try {
        pending += decoder.decode(value, { stream: true });
      } catch (err) {
        throw PortBridgeError.corrupt(
          `staged pack index is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
        );
      }

      let lineStart = 0;
      while (true) {
        const nl = pending.indexOf("\n", lineStart);
        if (nl === -1) {
          break;
        }
        chunkLines.push(pending.slice(lineStart, nl));
        lineStart = nl + 1;
        if (chunkLines.length >= STAGED_INDEX_CHUNK_LINES) {
          flushChunk();
        }
      }
      pending = lineStart > 0 ? pending.slice(lineStart) : pending;
    }

    try {
      pending += decoder.decode();
    } catch (err) {
      throw PortBridgeError.corrupt(
        `staged pack index is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (pending.length > 0) {
      chunkLines.push(pending);
    }
    flushChunk();
  } catch (err) {
    try {
      doRepoCleanupStagedIndex(sqlHost, stageId);
    } catch {
      // Preserve the original staging error.
    }
    throw err;
  } finally {
    if (!streamDone) {
      try {
        await reader.cancel();
      } catch {
        // Ignore stream cancel errors during error propagation.
      }
    }
    reader.releaseLock();
  }
}
