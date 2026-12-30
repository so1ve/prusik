use std::collections::HashMap;
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use chrono::{DateTime, Datelike, Timelike};
use flate2::Compression;
use flate2::write::GzEncoder;
use prusik_ports::PortError;
use prusik_types::{ObjectFormat, ObjectKind, Oid};
use zip::write::SimpleFileOptions;

use crate::error::ReadsError;
use crate::objects::{EntryKind, MAX_TREE_DEPTH, Tree, TreeEntry};
use crate::wire::{
    ArchiveData, ArchiveFormat, ArchivePrefix, GetArchiveParams, archive_etag, content_disposition,
};
use crate::{GitReadEngine, dedup_oids};

const TAR_BLOCK: u64 = 512;
const ARCHIVE_TREE_BATCH: usize = 64;
const ARCHIVE_BLOB_BATCH_COUNT: usize = 64;
const ARCHIVE_BLOB_BATCH_BYTES: u64 = 4 * 1024 * 1024;

/// In-memory `Write + Seek` sink that aborts immediately if output exceeds
/// `limit` bytes.
struct BoundedCursor {
    inner: Cursor<Vec<u8>>,
    limit: u64,
    overflowed: Arc<AtomicBool>,
}

impl BoundedCursor {
    fn new(limit: u64) -> (Self, Arc<AtomicBool>) {
        let overflowed = Arc::new(AtomicBool::new(false));
        let cursor = Self {
            inner: Cursor::new(Vec::new()),
            limit,
            overflowed: Arc::clone(&overflowed),
        };

        (cursor, overflowed)
    }

    fn finish(self) -> Result<Vec<u8>, ReadsError> {
        if self.overflowed.load(Ordering::SeqCst) {
            Err(ReadsError::ArchiveTooLarge { limit: self.limit })
        } else {
            Ok(self.inner.into_inner())
        }
    }
}

impl Write for BoundedCursor {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let end = self.inner.position().saturating_add(data.len() as u64);
        if end > self.limit {
            self.overflowed.store(true, Ordering::SeqCst);
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "archive exceeds maximum size",
            ));
        }
        self.inner.write(data)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for BoundedCursor {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

struct ArchiveEntry {
    path: String,
    kind: EntryKind,
    oid: Oid,
    size: u64,
}

enum ArchiveWorkItem {
    Entry(ArchiveEntry),
    Tree { dir: String, oid: Oid, depth: usize },
}

enum LoadedArchiveEntry<'a> {
    Dir(&'a str),
    File {
        path: &'a str,
        executable: bool,
        bytes: Bytes,
    },
    Link {
        path: &'a str,
        bytes: Bytes,
    },
}

struct ExpandedArchiveTree {
    items: Vec<ArchiveWorkItem>,
    child_trees: Vec<Oid>,
}

struct ArchiveWalkState {
    format: ObjectFormat,
    limit: u64,
    remaining: u64,
    max_cache: usize,
    tree_cache: HashMap<Oid, Tree>,
}

impl ArchiveWalkState {
    fn consume_bytes(&mut self, bytes: u64) -> Result<(), ReadsError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(ReadsError::ArchiveTooLarge { limit: self.limit })?;

        Ok(())
    }

    fn expand_entry(
        &mut self,
        dir: &str,
        depth: usize,
        entry: &TreeEntry,
        headers: &HashMap<Oid, (ObjectKind, u64)>,
        expanded: &mut ExpandedArchiveTree,
    ) -> Result<(), ReadsError> {
        let full_path = format!("{dir}/{}", entry.name);
        // Account for header overhead in source bound.
        self.consume_bytes(TAR_BLOCK)?;

        match entry.kind {
            EntryKind::Tree => {
                if depth < MAX_TREE_DEPTH
                    && entry.oid != self.format.empty_tree()
                    && !self.tree_cache.contains_key(&entry.oid)
                {
                    expanded.child_trees.push(entry.oid);
                }
                expanded.items.push(ArchiveWorkItem::Entry(ArchiveEntry {
                    path: full_path.clone(),
                    kind: EntryKind::Tree,
                    oid: entry.oid,
                    size: 0,
                }));
                expanded.items.push(ArchiveWorkItem::Tree {
                    dir: full_path,
                    oid: entry.oid,
                    depth: depth + 1,
                });
            }
            EntryKind::Commit => {
                expanded.items.push(ArchiveWorkItem::Entry(ArchiveEntry {
                    path: full_path,
                    kind: EntryKind::Commit,
                    oid: entry.oid,
                    size: 0,
                }));
            }
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                let size = validated_blob_size(headers, entry.oid)?;
                let padded = size
                    .checked_next_multiple_of(TAR_BLOCK)
                    .ok_or(ReadsError::ArchiveTooLarge { limit: self.limit })?;
                self.consume_bytes(padded)?;
                expanded.items.push(ArchiveWorkItem::Entry(ArchiveEntry {
                    path: full_path,
                    kind: entry.kind,
                    oid: entry.oid,
                    size,
                }));
            }
        }

        Ok(())
    }
}

fn validated_blob_size(
    headers: &HashMap<Oid, (ObjectKind, u64)>,
    oid: Oid,
) -> Result<u64, ReadsError> {
    match headers.get(&oid) {
        Some(&(ObjectKind::Blob, size)) => Ok(size),
        Some(&(actual, _)) => Err(ReadsError::ObjectType {
            oid,
            expected: ObjectKind::Blob,
            actual,
        }),
        None => Err(ReadsError::ObjectNotFound(oid)),
    }
}

fn next_archive_batch(entries: &[ArchiveEntry]) -> &[ArchiveEntry] {
    let mut blobs = 0usize;
    let mut bytes = 0u64;
    let mut end = 0usize;
    while end < entries.len() {
        let entry = &entries[end];
        if entry.kind.is_blob_or_link() {
            if blobs > 0
                && (blobs >= ARCHIVE_BLOB_BATCH_COUNT
                    || bytes.saturating_add(entry.size) > ARCHIVE_BLOB_BATCH_BYTES)
            {
                break;
            }
            blobs += 1;
            bytes = bytes.saturating_add(entry.size);
        }
        end += 1;
    }

    &entries[..end]
}

fn zip_datetime(unix_secs: i64) -> zip::DateTime {
    let clamped = DateTime::from_timestamp(unix_secs, 0).unwrap_or_default();
    let year = clamped.year();
    if !(1980..=2107).contains(&year) {
        return zip::DateTime::default();
    }
    zip::DateTime::from_date_and_time(
        year as u16,
        clamped.month() as u8,
        clamped.day() as u8,
        clamped.hour() as u8,
        clamped.minute() as u8,
        clamped.second() as u8,
    )
    .unwrap_or_default()
}

fn map_archive_io(err: &std::io::Error, overflowed: bool, limit: u64) -> ReadsError {
    if overflowed {
        ReadsError::ArchiveTooLarge { limit }
    } else {
        ReadsError::ArchiveError(err.to_string())
    }
}

impl GitReadEngine {
    /// Generates a deterministic `tar.gz`, `zip`, or `tar` archive for `ref`
    /// with root `prefix`, enforcing `max_archive_bytes` on both source size
    /// and output bytes (`org.tangled.git.getArchive`).
    pub async fn get_archive(&self, params: GetArchiveParams) -> Result<ArchiveData, ReadsError> {
        if params.refspec.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing ref parameter".to_string(),
            ));
        }
        let prefix = ArchivePrefix::parse_xrpc(&params.prefix)?;
        let limit = params
            .max_archive_bytes
            .unwrap_or(self.budgets.max_archive_bytes);

        self.objects.prefer_whole_pack_cache();

        let commit_oid = self.resolve_commit(Some(&params.refspec)).await?;
        let commit = self.load_commit(commit_oid).await?;
        let modified_secs = commit.committer.time.get();
        let tree_oid = commit.tree;

        let entries = self
            .collect_archive_entries(tree_oid, prefix.as_str(), limit)
            .await?;

        let raw_bytes = match params.format {
            ArchiveFormat::TarGz => {
                self.build_tar_gz(&entries, prefix.as_str(), modified_secs, limit)
                    .await?
            }
            ArchiveFormat::Tar => {
                self.build_tar(&entries, prefix.as_str(), modified_secs, limit)
                    .await?
            }
            ArchiveFormat::Zip => {
                self.build_zip(&entries, prefix.as_str(), modified_secs, limit)
                    .await?
            }
        };

        let filename = format!("{}.{}", prefix.as_str(), params.format.as_str());
        let etag = archive_etag(&self.repo, commit_oid, params.format, prefix.as_str());

        Ok(ArchiveData {
            commit: commit_oid,
            modified_secs,
            format: params.format,
            content_type: params.format.content_type(),
            content_disposition: content_disposition(&filename),
            etag,
            prefix,
            bytes: Bytes::from(raw_bytes),
        })
    }

    async fn collect_archive_entries(
        &self,
        root_tree: Oid,
        prefix: &str,
        limit: u64,
    ) -> Result<Vec<ArchiveEntry>, ReadsError> {
        let mut state = ArchiveWalkState {
            format: root_tree.format(),
            limit,
            remaining: limit,
            max_cache: self.budgets.max_object_cache_entries.max(64),
            tree_cache: HashMap::new(),
        };
        let mut entries = Vec::new();
        let mut stack = vec![ArchiveWorkItem::Tree {
            dir: prefix.to_string(),
            oid: root_tree,
            depth: 0,
        }];

        while let Some(item) = stack.pop() {
            let (dir, oid, depth) = match item {
                ArchiveWorkItem::Entry(entry) => {
                    entries.push(entry);
                    continue;
                }
                ArchiveWorkItem::Tree { dir, oid, depth } => (dir, oid, depth),
            };
            let expanded = self
                .expand_archive_tree(&dir, oid, depth, &mut state)
                .await?;
            stack.extend(expanded.into_iter().rev());
        }

        Ok(entries)
    }

    async fn expand_archive_tree(
        &self,
        dir: &str,
        oid: Oid,
        depth: usize,
        state: &mut ArchiveWalkState,
    ) -> Result<Vec<ArchiveWorkItem>, ReadsError> {
        if depth > MAX_TREE_DEPTH {
            return Err(ReadsError::DepthExceeded("tree nesting"));
        }
        if oid == state.format.empty_tree() {
            return Ok(Vec::new());
        }

        let tree = match state.tree_cache.get(&oid) {
            Some(cached) => cached.clone(),
            None => self.load_tree(oid).await?,
        };
        let blob_oids = dedup_oids(
            &tree
                .entries
                .iter()
                .filter(|e| e.kind.is_blob_or_link())
                .map(|e| e.oid)
                .collect::<Vec<_>>(),
        );
        let headers = if blob_oids.is_empty() {
            HashMap::new()
        } else {
            self.objects.headers(&blob_oids).await?
        };

        let mut expanded = ExpandedArchiveTree {
            items: Vec::with_capacity(tree.entries.len()),
            child_trees: Vec::new(),
        };
        for entry in &tree.entries {
            state.expand_entry(dir, depth, entry, &headers, &mut expanded)?;
        }

        self.preload_archive_trees(&expanded.child_trees, state)
            .await?;

        Ok(expanded.items)
    }

    async fn preload_archive_trees(
        &self,
        child_trees: &[Oid],
        state: &mut ArchiveWalkState,
    ) -> Result<(), ReadsError> {
        if child_trees.is_empty() {
            return Ok(());
        }

        let unique_children = dedup_oids(child_trees);
        for chunk in unique_children.chunks(ARCHIVE_TREE_BATCH) {
            let loaded = self.load_trees_batch(chunk).await?;
            if state.tree_cache.len().saturating_add(loaded.len()) > state.max_cache {
                state.tree_cache.clear();
            }
            state.tree_cache.extend(loaded);
        }

        Ok(())
    }

    async fn load_archive_batch<'a>(
        &self,
        batch: &'a [ArchiveEntry],
        limit: u64,
    ) -> Result<Vec<LoadedArchiveEntry<'a>>, ReadsError> {
        let unique = dedup_oids(
            &batch
                .iter()
                .filter(|e| e.kind.is_blob_or_link())
                .map(|e| e.oid)
                .collect::<Vec<_>>(),
        );
        let mut blobs = HashMap::with_capacity(unique.len());
        if !unique.is_empty() {
            let raw = match self.objects.read_batch(&unique, limit).await {
                Ok(map) => map,
                Err(PortError::TooLarge { .. }) => {
                    return Err(ReadsError::ArchiveTooLarge { limit });
                }
                Err(err) => return Err(ReadsError::Port(err)),
            };
            for oid in unique {
                match raw.get(&oid) {
                    Some((ObjectKind::Blob, bytes)) => {
                        blobs.insert(oid, bytes.clone());
                    }
                    Some((actual, _)) => {
                        return Err(ReadsError::ObjectType {
                            oid,
                            expected: ObjectKind::Blob,
                            actual: *actual,
                        });
                    }
                    None => return Err(ReadsError::ObjectNotFound(oid)),
                }
            }
        }

        let mut loaded = Vec::with_capacity(batch.len());
        for entry in batch {
            let item = match entry.kind {
                EntryKind::Tree | EntryKind::Commit => LoadedArchiveEntry::Dir(&entry.path),
                EntryKind::Blob | EntryKind::BlobExecutable => {
                    let bytes = blobs
                        .get(&entry.oid)
                        .ok_or(ReadsError::ObjectNotFound(entry.oid))?
                        .clone();
                    LoadedArchiveEntry::File {
                        path: &entry.path,
                        executable: entry.kind == EntryKind::BlobExecutable,
                        bytes,
                    }
                }
                EntryKind::Link => {
                    let bytes = blobs
                        .get(&entry.oid)
                        .ok_or(ReadsError::ObjectNotFound(entry.oid))?
                        .clone();
                    LoadedArchiveEntry::Link {
                        path: &entry.path,
                        bytes,
                    }
                }
            };
            loaded.push(item);
        }

        Ok(loaded)
    }

    async fn write_tar_entries<W: Write>(
        &self,
        builder: &mut tar::Builder<W>,
        entries: &[ArchiveEntry],
        prefix: &str,
        modified_secs: i64,
        limit: u64,
    ) -> Result<(), ReadsError> {
        let mtime = modified_secs.max(0) as u64;

        let mut root_header = tar::Header::new_gnu();
        root_header.set_entry_type(tar::EntryType::Directory);
        root_header.set_mode(0o755);
        root_header.set_size(0);
        root_header.set_mtime(mtime);
        root_header.set_uid(0);
        root_header.set_gid(0);
        builder
            .append_data(&mut root_header, format!("{prefix}/"), &[][..])
            .map_err(|err| ReadsError::ArchiveError(err.to_string()))?;

        let mut rest = entries;
        while !rest.is_empty() {
            let batch = next_archive_batch(rest);
            rest = &rest[batch.len()..];

            for entry in self.load_archive_batch(batch, limit).await? {
                let mut header = tar::Header::new_gnu();
                header.set_mtime(mtime);
                header.set_uid(0);
                header.set_gid(0);
                match entry {
                    LoadedArchiveEntry::Dir(path) => {
                        header.set_entry_type(tar::EntryType::Directory);
                        header.set_mode(0o755);
                        header.set_size(0);
                        builder
                            .append_data(&mut header, format!("{path}/"), &[][..])
                            .map_err(|err| ReadsError::ArchiveError(err.to_string()))?;
                    }
                    LoadedArchiveEntry::File {
                        path,
                        executable,
                        bytes,
                    } => {
                        header.set_entry_type(tar::EntryType::Regular);
                        header.set_mode(if executable { 0o755 } else { 0o644 });
                        header.set_size(bytes.len() as u64);
                        builder
                            .append_data(&mut header, path, &bytes[..])
                            .map_err(|err| ReadsError::ArchiveError(err.to_string()))?;
                    }
                    LoadedArchiveEntry::Link { path, bytes } => {
                        let target = String::from_utf8_lossy(&bytes);
                        header.set_entry_type(tar::EntryType::Symlink);
                        header.set_mode(0o777);
                        header.set_size(0);
                        builder
                            .append_link(&mut header, path, target.as_ref())
                            .map_err(|err| ReadsError::ArchiveError(err.to_string()))?;
                    }
                }
            }
        }

        Ok(())
    }

    async fn build_tar(
        &self,
        entries: &[ArchiveEntry],
        prefix: &str,
        modified_secs: i64,
        limit: u64,
    ) -> Result<Vec<u8>, ReadsError> {
        let (sink, overflowed) = BoundedCursor::new(limit);
        let mut builder = tar::Builder::new(sink);
        let write_res = self
            .write_tar_entries(&mut builder, entries, prefix, modified_secs, limit)
            .await;
        if overflowed.load(Ordering::SeqCst) {
            return Err(ReadsError::ArchiveTooLarge { limit });
        }
        write_res?;
        let sink = builder
            .into_inner()
            .map_err(|io_err| map_archive_io(&io_err, overflowed.load(Ordering::SeqCst), limit))?;

        sink.finish()
    }

    async fn build_tar_gz(
        &self,
        entries: &[ArchiveEntry],
        prefix: &str,
        modified_secs: i64,
        limit: u64,
    ) -> Result<Vec<u8>, ReadsError> {
        let (sink, overflowed) = BoundedCursor::new(limit);
        let encoder = GzEncoder::new(sink, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let write_res = self
            .write_tar_entries(&mut builder, entries, prefix, modified_secs, limit)
            .await;
        if overflowed.load(Ordering::SeqCst) {
            return Err(ReadsError::ArchiveTooLarge { limit });
        }
        write_res?;
        let encoder = builder
            .into_inner()
            .map_err(|io_err| map_archive_io(&io_err, overflowed.load(Ordering::SeqCst), limit))?;
        let sink = encoder
            .finish()
            .map_err(|io_err| map_archive_io(&io_err, overflowed.load(Ordering::SeqCst), limit))?;

        sink.finish()
    }

    async fn build_zip(
        &self,
        entries: &[ArchiveEntry],
        prefix: &str,
        modified_secs: i64,
        limit: u64,
    ) -> Result<Vec<u8>, ReadsError> {
        let dt = zip_datetime(modified_secs);
        let base_opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .last_modified_time(dt);
        let dir_opts = base_opts.unix_permissions(0o040755);

        let (sink, overflowed) = BoundedCursor::new(limit);
        let mut writer = zip::ZipWriter::new(sink);

        if let Err(err) = writer.add_directory(format!("{prefix}/"), dir_opts) {
            return Err(map_zip_err(err, overflowed.load(Ordering::SeqCst), limit));
        }

        let mut rest = entries;
        while !rest.is_empty() {
            let batch = next_archive_batch(rest);
            rest = &rest[batch.len()..];

            for entry in self.load_archive_batch(batch, limit).await? {
                match entry {
                    LoadedArchiveEntry::Dir(path) => {
                        if let Err(err) = writer.add_directory(format!("{path}/"), dir_opts) {
                            return Err(map_zip_err(err, overflowed.load(Ordering::SeqCst), limit));
                        }
                    }
                    LoadedArchiveEntry::File {
                        path,
                        executable,
                        bytes,
                    } => {
                        let mode = if executable { 0o100755 } else { 0o100644 };
                        write_zip_file(
                            &mut writer,
                            path,
                            &bytes,
                            base_opts.unix_permissions(mode),
                            &overflowed,
                            limit,
                        )?;
                    }
                    LoadedArchiveEntry::Link { path, bytes } => {
                        write_zip_file(
                            &mut writer,
                            path,
                            &bytes,
                            base_opts.unix_permissions(0o120777),
                            &overflowed,
                            limit,
                        )?;
                    }
                }
            }
        }

        let sink = writer
            .finish()
            .map_err(|err| map_zip_err(err, overflowed.load(Ordering::SeqCst), limit))?;

        sink.finish()
    }
}

fn write_zip_file<W: Write + Seek>(
    writer: &mut zip::ZipWriter<W>,
    path: &str,
    bytes: &[u8],
    opts: SimpleFileOptions,
    overflowed: &AtomicBool,
    limit: u64,
) -> Result<(), ReadsError> {
    if let Err(err) = writer.start_file(path, opts) {
        return Err(map_zip_err(err, overflowed.load(Ordering::SeqCst), limit));
    }
    if let Err(err) = writer.write_all(bytes) {
        return Err(map_archive_io(
            &err,
            overflowed.load(Ordering::SeqCst),
            limit,
        ));
    }

    Ok(())
}

fn map_zip_err(err: zip::result::ZipError, overflowed: bool, limit: u64) -> ReadsError {
    if overflowed {
        return ReadsError::ArchiveTooLarge { limit };
    }
    match err {
        zip::result::ZipError::Io(io_err) if io_err.kind() == std::io::ErrorKind::WriteZero => {
            ReadsError::ArchiveTooLarge { limit }
        }
        other => ReadsError::ArchiveError(other.to_string()),
    }
}
