import { PortBridgeError } from "../../lib/errors.js";
import {
  DEFAULT_R2_MULTIPART_PART_BYTES,
  R2ChunkedWriter,
  type R2ChunkedWriterBucket,
} from "../../lib/r2-chunked-writer.js";
import { doRepoRpc } from "../../runtime/wasm.js";
import type { HostedRepoDto } from "../../types.js";
import { nowUnixMicros, nowUnixSecs, unwrapRpcEnvelope, type SqlHost } from "../sql-host.js";

const SNAPSHOT_PAGE_SIZE = 2_000;
const SNAPSHOT_TEXT_FLUSH_CHARS = 64 * 1024;
const MAX_SNAPSHOT_ATTEMPTS = 2;
const TEXT_ENCODER = new TextEncoder();

class SnapshotStaleError extends Error {
  constructor() {
    super("repository changed while staging git snapshot");
    this.name = "SnapshotStaleError";
  }
}

type SnapshotObjectRow = {
  rowid: number;
  oid: ArrayBuffer;
  kind: number;
  pack_id: string;
  pack_offset: number;
  compressed_len: number;
  uncompressed_len: number;
  delta_base: ArrayBuffer | null;
};

type SnapshotCommitRow = {
  rowid: number;
  oid: ArrayBuffer;
  tree_oid: ArrayBuffer;
  parents: ArrayBuffer;
  author_time: number;
  committer_time: number;
  author_line: string;
  summary: string;
};

function decodeParentsHex(hashLen: number, parentsBuf: ArrayBuffer): string[] {
  const parentsBlob = new Uint8Array(parentsBuf);
  if (hashLen === 0 || parentsBlob.byteLength % hashLen !== 0) {
    throw PortBridgeError.corrupt("malformed parents blob in git_commits");
  }
  const parents: string[] = [];
  for (let offset = 0; offset < parentsBlob.byteLength; offset += hashLen) {
    parents.push(parentsBlob.subarray(offset, offset + hashLen).toHex());
  }
  return parents;
}

async function stageGitSnapshotOnce(
  storage: DurableObjectStorage,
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

  const nowSecs = nowUnixSecs();
  const nowMicros = nowUnixMicros();

  const meta = unwrapRpcEnvelope<HostedRepoDto | null>(
    doRepoRpc(sqlHost, "getRepo", "{}", nowSecs, nowMicros, null).envelopeJson,
  );
  if (!meta) {
    throw PortBridgeError.notFound("repository not found");
  }

  const refSnapshot = unwrapRpcEnvelope<{ refs: Record<string, string> }>(
    doRepoRpc(sqlHost, "listRefs", "{}", nowSecs, nowMicros, null).envelopeJson,
  );
  const packs = unwrapRpcEnvelope<unknown[]>(
    doRepoRpc(sqlHost, "listPacks", "{}", nowSecs, nowMicros, null).envelopeJson,
  );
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
    // Line 1 (header, 5 elements):
    // ["h","<object_format>","<default_branch>"|null,{<refs_map>},[<packs_array>]]\n
    await writeText(
      `["h",${JSON.stringify(meta.object_format)},${JSON.stringify(meta.default_branch)},${JSON.stringify(refSnapshot.refs)},[`,
    );
    for (let i = 0; i < packs.length; i++) {
      await writeText((i > 0 ? "," : "") + JSON.stringify(packs[i]));
    }
    await writeText("]]\n");
    assertUnchanged();

    // Object rows (8 elements):
    // ["o","<oid_hex>",<kind_u8>,"<pack_id>",<pack_offset>,<compressed_len>,<uncompressed_len>,"<delta_base_hex>"|null]\n
    let lastObjectRowid = 0;
    while (true) {
      assertUnchanged();
      const rows = storage.sql
        .exec<SnapshotObjectRow>(
          "SELECT rowid, oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
          lastObjectRowid,
          SNAPSHOT_PAGE_SIZE,
        )
        .toArray();
      assertUnchanged();
      if (rows.length === 0) {
        break;
      }
      let buf = "";
      for (const row of rows) {
        const oidHex = new Uint8Array(row.oid).toHex();
        const deltaBaseHex =
          row.delta_base !== null ? new Uint8Array(row.delta_base).toHex() : null;
        buf += `${JSON.stringify([
          "o",
          oidHex,
          row.kind,
          row.pack_id,
          row.pack_offset,
          row.compressed_len,
          row.uncompressed_len,
          deltaBaseHex,
        ])}\n`;
        if (buf.length >= SNAPSHOT_TEXT_FLUSH_CHARS) {
          await writeText(buf);
          buf = "";
        }
      }
      if (buf.length > 0) {
        await writeText(buf);
      }
      assertUnchanged();
      lastObjectRowid = rows[rows.length - 1]!.rowid;
      if (rows.length < SNAPSHOT_PAGE_SIZE) {
        break;
      }
    }

    // Commit rows (8 elements):
    // ["c","<oid_hex>","<tree_oid_hex>",["<parent_hex>",...],<author_time>,<committer_time>,"<author_line>","<summary>"]\n
    if (includeCommits) {
      let lastCommitRowid = 0;
      while (true) {
        assertUnchanged();
        const rows = storage.sql
          .exec<SnapshotCommitRow>(
            "SELECT rowid, oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
            lastCommitRowid,
            SNAPSHOT_PAGE_SIZE,
          )
          .toArray();
        assertUnchanged();
        if (rows.length === 0) {
          break;
        }
        let buf = "";
        for (const row of rows) {
          const oid = new Uint8Array(row.oid);
          const treeOid = new Uint8Array(row.tree_oid);
          const parents = decodeParentsHex(oid.byteLength, row.parents);
          buf += `${JSON.stringify([
            "c",
            oid.toHex(),
            treeOid.toHex(),
            parents,
            row.author_time,
            row.committer_time,
            row.author_line,
            row.summary,
          ])}\n`;
          if (buf.length >= SNAPSHOT_TEXT_FLUSH_CHARS) {
            await writeText(buf);
            buf = "";
          }
        }
        if (buf.length > 0) {
          await writeText(buf);
        }
        assertUnchanged();
        lastCommitRowid = rows[rows.length - 1]!.rowid;
        if (rows.length < SNAPSHOT_PAGE_SIZE) {
          break;
        }
      }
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
 * Detects concurrent `RepoDO` Git writes across async R2/stream awaits via
 * `readGitWriteGen`, aborting and retrying once cleanly before failing with
 * `PortBridgeError.casConflict` so torn snapshots are never published.
 */
export async function stageGitSnapshot(
  storage: DurableObjectStorage,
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
      await stageGitSnapshotOnce(
        storage,
        sqlHost,
        bucket,
        snapshotKey,
        includeCommits,
        readGitWriteGen,
      );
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
