import { PortBridgeError } from "../../lib/errors.js";
import {
  DEFAULT_R2_MULTIPART_PART_BYTES,
  R2ChunkedWriter,
  type R2ChunkedWriterBucket,
} from "../../lib/r2-chunked-writer.js";
import {
  doRepoSnapshotCommitsPage,
  doRepoSnapshotHeader,
  doRepoSnapshotObjectsPage,
  type SnapshotPage,
} from "../../runtime/wasm.js";
import type { SqlHost } from "../sql-host.js";

const SNAPSHOT_PAGE_SIZE = 2_000;
const MAX_SNAPSHOT_ATTEMPTS = 2;
const TEXT_ENCODER = new TextEncoder();

class SnapshotStaleError extends Error {
  constructor() {
    super("repository changed while staging git snapshot");
    this.name = "SnapshotStaleError";
  }
}

async function streamSnapshotPages(
  writeText: (text: string) => Promise<void>,
  assertUnchanged: () => void,
  fetchPage: (afterRowid: number, limit: number) => SnapshotPage,
): Promise<void> {
  let afterRowid = 0;
  while (true) {
    assertUnchanged();
    const page = fetchPage(afterRowid, SNAPSHOT_PAGE_SIZE);
    assertUnchanged();
    if (page.count === 0) {
      break;
    }
    await writeText(page.ndjson);
    assertUnchanged();
    afterRowid = page.lastRowid;
    if (page.count < SNAPSHOT_PAGE_SIZE) {
      break;
    }
  }
}

async function stageGitSnapshotOnce(
  sqlHost: SqlHost,
  bucket: R2ChunkedWriterBucket,
  snapshotKey: string,
  includeCommits: boolean,
  readGitWriteGen?: () => number,
): Promise<void> {
  const startGen = readGitWriteGen?.() ?? 0;
  const assertUnchanged = (): void => {
    if (readGitWriteGen !== undefined && readGitWriteGen() !== startGen) {
      throw new SnapshotStaleError();
    }
  };

  const headerLine = doRepoSnapshotHeader(sqlHost, includeCommits);
  assertUnchanged();

  const writer = new R2ChunkedWriter(
    bucket,
    snapshotKey,
    DEFAULT_R2_MULTIPART_PART_BYTES,
    "application/gzip",
  );
  const compressor = new CompressionStream("gzip");
  const gzWriter = compressor.writable.getWriter();
  const gzReader = compressor.readable.getReader();

  let hasPumpError = false;
  let pumpError: unknown = null;
  const pumpCompressed = (async () => {
    try {
      while (true) {
        const { done, value } = await gzReader.read();
        if (done) {
          break;
        }
        if (value && value.byteLength > 0) {
          await writer.writeBytes(value);
        }
      }
    } catch (err) {
      hasPumpError = true;
      pumpError = err;
      await gzReader.cancel(err).catch(() => {});
      throw err;
    } finally {
      gzReader.releaseLock();
    }
  })();
  // Prevent unhandled rejection if the producer fails before awaiting pumpCompressed.
  pumpCompressed.catch(() => {});

  const writeText = async (text: string): Promise<void> => {
    if (text.length === 0) {
      return;
    }
    if (hasPumpError) {
      throw pumpError;
    }
    await gzWriter.write(TEXT_ENCODER.encode(text));
  };

  let gzClosed = false;
  try {
    await writeText(headerLine);
    await streamSnapshotPages(writeText, assertUnchanged, (after, limit) =>
      doRepoSnapshotObjectsPage(sqlHost, after, limit),
    );
    if (includeCommits) {
      await streamSnapshotPages(writeText, assertUnchanged, (after, limit) =>
        doRepoSnapshotCommitsPage(sqlHost, after, limit),
      );
    }

    assertUnchanged();
    await gzWriter.close();
    gzClosed = true;
    await pumpCompressed;
    assertUnchanged();
    await writer.finish();
  } catch (err) {
    const rootErr = hasPumpError ? pumpError : err;
    if (!gzClosed) {
      await gzWriter.abort(rootErr).catch(() => {});
    }
    await pumpCompressed.catch(() => {});
    await writer.abort();
    throw rootErr;
  } finally {
    gzWriter.releaseLock();
  }
}

/**
 * Streams a repository's Git metadata (`repo_meta`, refs, packs, paginated
 * `git_objects`, and optionally paginated `git_commits`) directly into R2 as a
 * gzip-compressed compact NDJSON snapshot while keeping peak DO memory bounded.
 *
 * Delegates all SQL queries and NDJSON encoding to `prusik-sqlite` via WASM and
 * detects concurrent `RepoDO` Git writes across async R2/stream awaits via
 * `readGitWriteGen`, aborting and retrying once cleanly before failing with
 * `PortBridgeError.casConflict` so torn snapshots are never published.
 */
export async function stageGitSnapshot(
  sqlHost: SqlHost,
  bucket: R2ChunkedWriterBucket,
  snapshotKey: string,
  includeCommits = true,
  readGitWriteGen?: () => number,
): Promise<void> {
  if (typeof snapshotKey !== "string" || snapshotKey.length === 0) {
    throw PortBridgeError.invalidInput("snapshot_key must be a non-empty string");
  }

  for (let attempt = 0; attempt < MAX_SNAPSHOT_ATTEMPTS; attempt++) {
    try {
      await stageGitSnapshotOnce(sqlHost, bucket, snapshotKey, includeCommits, readGitWriteGen);
      return;
    } catch (err) {
      if (err instanceof SnapshotStaleError) {
        if (attempt + 1 < MAX_SNAPSHOT_ATTEMPTS) {
          continue;
        }
        throw PortBridgeError.casConflict("repository changed while staging git snapshot");
      }
      throw err;
    }
  }
}
