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
  type SqlHost,
} from "../../runtime/wasm.js";

const SNAPSHOT_PAGE_SIZE = 2_000;
const MAX_SNAPSHOT_ATTEMPTS = 2;
const TEXT_ENCODER = new TextEncoder();

class SnapshotStaleError extends Error {
  constructor() {
    super("repository changed while staging git snapshot");
    this.name = "SnapshotStaleError";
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
  let stale = false;

  const isStale = (): boolean => {
    if (!stale && readGitWriteGen !== undefined && readGitWriteGen() !== startGen) {
      stale = true;
    }

    return stale;
  };

  const assertUnchanged = (): void => {
    if (isStale()) throw new SnapshotStaleError();
  };

  const headerLine = doRepoSnapshotHeader(sqlHost);
  assertUnchanged();

  const stages: ((afterRowid: number, limit: number) => SnapshotPage)[] = [
    (after, limit) => doRepoSnapshotObjectsPage(sqlHost, after, limit),
  ];
  if (includeCommits) {
    stages.push((after, limit) => doRepoSnapshotCommitsPage(sqlHost, after, limit));
  }

  let sentHeader = false;
  let stageIdx = 0;
  let afterRowid = 0;

  const ndjsonStream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (isStale()) {
        controller.close();
        return;
      }

      if (!sentHeader) {
        sentHeader = true;
        if (headerLine.length > 0) {
          controller.enqueue(TEXT_ENCODER.encode(headerLine));
          return;
        }
      }

      while (stageIdx < stages.length) {
        const page = stages[stageIdx]!(afterRowid, SNAPSHOT_PAGE_SIZE);
        if (isStale()) {
          controller.close();
          return;
        }

        if (page.count === 0) {
          stageIdx++;
          afterRowid = 0;
          continue;
        }

        afterRowid = page.lastRowid;
        if (page.count < SNAPSHOT_PAGE_SIZE) {
          stageIdx++;
          afterRowid = 0;
        }

        if (page.ndjson.length > 0) {
          controller.enqueue(TEXT_ENCODER.encode(page.ndjson));
          return;
        }
      }

      controller.close();
    },
  });

  const writer = new R2ChunkedWriter(
    bucket,
    snapshotKey,
    DEFAULT_R2_MULTIPART_PART_BYTES,
    "application/gzip",
  );

  try {
    const compressed = ndjsonStream.pipeThrough(new CompressionStream("gzip"));

    for await (const chunk of compressed) {
      assertUnchanged();
      if (chunk.byteLength > 0) {
        await writer.writeBytes(chunk);
        assertUnchanged();
      }
    }

    assertUnchanged();
    await writer.finish();
  } catch (err) {
    await writer.abort();
    throw err;
  }
}

/**
 * Streams a repository's Git metadata (`repo_meta`, refs, packs, paginated
 * `git_objects`, and optionally paginated `git_commits`) directly into R2 as a
 * gzip-compressed compact NDJSON snapshot while keeping peak DO memory bounded.
 *
 * Retries once cleanly on concurrent `RepoDO` Git writes (`readGitWriteGen`)
 * before failing with `PortBridgeError.casConflict`.
 */
export async function stageGitSnapshot(
  sqlHost: SqlHost,
  bucket: R2ChunkedWriterBucket,
  snapshotKey: string,
  includeCommits = true,
  readGitWriteGen?: () => number,
): Promise<void> {
  for (let attempt = 0; attempt < MAX_SNAPSHOT_ATTEMPTS; attempt++) {
    try {
      await stageGitSnapshotOnce(sqlHost, bucket, snapshotKey, includeCommits, readGitWriteGen);
      return;
    } catch (err) {
      if (err instanceof SnapshotStaleError) {
        if (attempt + 1 < MAX_SNAPSHOT_ATTEMPTS) continue;
        throw PortBridgeError.casConflict("repository changed while staging git snapshot");
      }

      throw err;
    }
  }
}
