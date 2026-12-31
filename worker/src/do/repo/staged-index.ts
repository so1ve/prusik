import { toSqlBlob } from "../../lib/encoding.js";
import { PortBridgeError } from "../../lib/errors.js";

// Cloudflare DO SQLite caps bound parameters at 100 per `sql.exec`:
// - 7-column `_staged_git_objects`: floor(100 / 7) = 14 rows (98 params).
// - 8-column `_staged_git_commits`: floor(100 / 8) = 12 rows (96 params).
const SQL_MAX_PARAMS = 100;
const STAGED_OBJECT_FLUSH_BATCH = 2_000;
const STAGED_COMMIT_FLUSH_BATCH = 1_000;

interface StagedObjectRow {
  oid: string;
  kind: number;
  pack_offset: number;
  compressed_len: number;
  uncompressed_len: number;
  delta_base: string | null;
}

interface StagedCommitRow {
  oid: string;
  tree_oid: string;
  parents: string[];
  author_time: number;
  committer_time: number;
  author_line: string;
  summary: string;
}

function decodeOidHex(hex: string): Uint8Array {
  try {
    return Uint8Array.fromHex(hex);
  } catch (err) {
    throw PortBridgeError.corrupt(
      `invalid OID hex: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function encodeParentsBlob(parents: readonly string[]): Uint8Array {
  const parentBytes = parents.map(decodeOidHex);
  const totalBytes = parentBytes.reduce((sum, b) => sum + b.byteLength, 0);
  const out = new Uint8Array(totalBytes);
  let off = 0;
  for (const pb of parentBytes) {
    out.set(pb, off);
    off += pb.byteLength;
  }
  return out;
}

function insertBatch<T>(
  sql: SqlStorage,
  prefix: string,
  suffix: string,
  colsPerRow: number,
  rows: readonly T[],
  pushParams: (row: T, params: unknown[]) => void,
): void {
  if (rows.length === 0) {
    return;
  }
  const maxRows = Math.floor(SQL_MAX_PARAMS / colsPerRow);
  const rowPlaceholder = `(${Array.from({ length: colsPerRow }, () => "?").join(", ")})`;

  for (let i = 0; i < rows.length; i += maxRows) {
    const end = Math.min(i + maxRows, rows.length);
    const count = end - i;
    const params: unknown[] = [];
    for (let j = i; j < end; j++) {
      pushParams(rows[j]!, params);
    }
    const placeholders = Array.from({ length: count }, () => rowPlaceholder).join(", ");
    sql.exec(`${prefix}${placeholders}${suffix}`, ...params);
  }
}

function insertStagedObjects(
  sql: SqlStorage,
  stageId: string,
  objects: readonly StagedObjectRow[],
  replace: boolean,
): void {
  const prefix = `${replace ? "INSERT OR REPLACE" : "INSERT"} INTO _staged_git_objects (stage_id, oid, kind, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES `;
  const suffix = replace
    ? ""
    : ` ON CONFLICT(stage_id, oid) DO UPDATE SET
         kind = excluded.kind,
         pack_offset = excluded.pack_offset,
         compressed_len = excluded.compressed_len,
         uncompressed_len = excluded.uncompressed_len,
         delta_base = NULL
       WHERE _staged_git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL`;

  insertBatch(sql, prefix, suffix, 7, objects, (loc, params) => {
    params.push(
      stageId,
      toSqlBlob(decodeOidHex(loc.oid)),
      loc.kind,
      loc.pack_offset,
      loc.compressed_len,
      loc.uncompressed_len,
      loc.delta_base !== null ? toSqlBlob(decodeOidHex(loc.delta_base)) : null,
    );
  });
}

function insertStagedCommits(
  sql: SqlStorage,
  stageId: string,
  commits: readonly StagedCommitRow[],
): void {
  insertBatch(
    sql,
    "INSERT OR IGNORE INTO _staged_git_commits (stage_id, oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES ",
    "",
    8,
    commits,
    (c, params) => {
      params.push(
        stageId,
        toSqlBlob(decodeOidHex(c.oid)),
        toSqlBlob(decodeOidHex(c.tree_oid)),
        toSqlBlob(encodeParentsBlob(c.parents)),
        c.author_time,
        c.committer_time,
        c.author_line,
        c.summary,
      );
    },
  );
}

function parseStagedIndexLine(
  line: string,
  lineNumber: number,
): { kind: "object"; row: StagedObjectRow } | { kind: "commit"; row: StagedCommitRow } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch (err) {
    throw PortBridgeError.corrupt(
      `malformed staged pack index JSON on line ${lineNumber}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw PortBridgeError.corrupt(
      `malformed staged pack index line ${lineNumber}: expected non-empty JSON array`,
    );
  }

  const tag = parsed[0];
  if (tag === "o") {
    if (parsed.length !== 7) {
      throw PortBridgeError.corrupt(
        `malformed staged object row on line ${lineNumber}: expected 7 elements, got ${parsed.length}`,
      );
    }
    const kindNum = parsed[2];
    if (typeof kindNum !== "number" || !Number.isInteger(kindNum) || kindNum < 1 || kindNum > 4) {
      throw PortBridgeError.corrupt(
        `invalid object kind on staged index line ${lineNumber}: ${String(kindNum)}`,
      );
    }
    return {
      kind: "object",
      row: {
        oid: parsed[1] as string,
        kind: kindNum,
        pack_offset: parsed[3] as number,
        compressed_len: parsed[4] as number,
        uncompressed_len: parsed[5] as number,
        delta_base: parsed[6] as string | null,
      },
    };
  }

  if (tag === "c") {
    if (parsed.length !== 8) {
      throw PortBridgeError.corrupt(
        `malformed staged commit row on line ${lineNumber}: expected 8 elements, got ${parsed.length}`,
      );
    }
    if (!Array.isArray(parsed[3])) {
      throw PortBridgeError.corrupt(`invalid parents list on staged index line ${lineNumber}`);
    }
    return {
      kind: "commit",
      row: {
        oid: parsed[1] as string,
        tree_oid: parsed[2] as string,
        parents: parsed[3] as string[],
        author_time: parsed[4] as number,
        committer_time: parsed[5] as number,
        author_line: parsed[6] as string,
        summary: parsed[7] as string,
      },
    };
  }

  throw PortBridgeError.corrupt(
    `unknown staged index row tag on line ${lineNumber}: ${String(tag)}`,
  );
}

/**
 * Streams an R2-spilled compact NDJSON pack index into `_staged_git_objects`
 * and `_staged_git_commits` under `stageId` in bounded `transactionSync`
 * batches so large pushes/compactions stay well within Durable Object memory.
 */
export async function streamStagedIndexIntoStaging(
  storage: DurableObjectStorage,
  bucket: Pick<R2Bucket, "get">,
  indexKey: string,
  stageId: string,
  replace: boolean,
): Promise<void> {
  const obj = await bucket.get(indexKey);
  if (!obj) {
    throw PortBridgeError.notFound(`staged pack index not found: ${indexKey}`);
  }

  const decoder = new TextDecoder("utf-8", { fatal: true });
  const reader = obj.body.getReader();
  let streamDone = false;
  let pending = "";
  let lineNumber = 0;
  let objectBatch: StagedObjectRow[] = [];
  let commitBatch: StagedCommitRow[] = [];

  const flushObjects = (): void => {
    if (objectBatch.length === 0) {
      return;
    }
    const batch = objectBatch;
    objectBatch = [];
    storage.transactionSync(() => {
      insertStagedObjects(storage.sql, stageId, batch, replace);
    });
  };

  const flushCommits = (): void => {
    if (commitBatch.length === 0) {
      return;
    }
    const batch = commitBatch;
    commitBatch = [];
    storage.transactionSync(() => {
      insertStagedCommits(storage.sql, stageId, batch);
    });
  };

  const processLine = (rawLine: string): void => {
    lineNumber++;
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line.length === 0) {
      return;
    }
    const decoded = parseStagedIndexLine(line, lineNumber);
    if (decoded.kind === "object") {
      objectBatch.push(decoded.row);
      if (objectBatch.length >= STAGED_OBJECT_FLUSH_BATCH) {
        flushObjects();
      }
    } else if (!replace) {
      commitBatch.push(decoded.row);
      if (commitBatch.length >= STAGED_COMMIT_FLUSH_BATCH) {
        flushCommits();
      }
    }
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
      let chunkText: string;
      try {
        chunkText = decoder.decode(value, { stream: true });
      } catch (err) {
        throw PortBridgeError.corrupt(
          `staged pack index is not valid UTF-8: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      pending += chunkText;
      let lineStart = 0;
      while (true) {
        const nl = pending.indexOf("\n", lineStart);
        if (nl === -1) {
          break;
        }
        processLine(pending.slice(lineStart, nl));
        lineStart = nl + 1;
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
      processLine(pending);
    }

    if (objectBatch.length > 0 || commitBatch.length > 0) {
      const objectsToFlush = objectBatch;
      const commitsToFlush = commitBatch;
      objectBatch = [];
      commitBatch = [];
      storage.transactionSync(() => {
        insertStagedObjects(storage.sql, stageId, objectsToFlush, replace);
        insertStagedCommits(storage.sql, stageId, commitsToFlush);
      });
    }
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
