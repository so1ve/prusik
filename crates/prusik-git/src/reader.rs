use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use futures::stream::{self, StreamExt, TryStreamExt};
use prusik_ports::{
    GitMetaReader, GitObjectReader, ObjectData, ObjectHeader, ObjectStore, PackLocation, PackMeta,
    PortError, portable_async_trait,
};
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimitExceeded, PackLimits, RepoDid};

use crate::error::GitError;
use crate::object::{dedup_oids, parse_tag_header};
use crate::pack_format::RawDeltaResolver;

const DEFAULT_COALESCE_GAP_BYTES: u64 = 64 * 1024;
const MAX_TAG_PEEL_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReaderTuning {
    max_whole_pack_cache_bytes: u64,
    max_total_pack_cache_bytes: u64,
    max_coalesce_span_bytes: u64,
    max_concurrent_range_reads: usize,
}

impl ReaderTuning {
    const fn from_limits(limits: PackLimits) -> Self {
        // <= 16 MiB pack cap selects the memory/socket-bounded WASM profile
        // (4 MiB pack cache, 8 MiB total, 256 KiB coalesce span, 6 concurrent).
        if limits.max_pack_bytes <= 16 * 1024 * 1024 {
            Self {
                max_whole_pack_cache_bytes: 4 * 1024 * 1024,
                max_total_pack_cache_bytes: 8 * 1024 * 1024,
                max_coalesce_span_bytes: 256 * 1024,
                max_concurrent_range_reads: 6,
            }
        } else {
            const NATIVE_CAP: u64 = 2 * 1024 * 1024 * 1024;

            let doubled = limits.max_pack_bytes.saturating_mul(2);

            Self {
                max_whole_pack_cache_bytes: limits.max_pack_bytes,
                max_total_pack_cache_bytes: if doubled < NATIVE_CAP {
                    doubled
                } else {
                    NATIVE_CAP
                },
                max_coalesce_span_bytes: 4 * 1024 * 1024,
                max_concurrent_range_reads: 32,
            }
        }
    }
}

/// Canonical object-store key for a repository packfile.
pub fn pack_object_key(repo: &RepoDid, pack_id: &str) -> String {
    format!("packs/{repo}/{pack_id}.pack")
}

/// Merges sorted/overlapping/nearby byte ranges into coalesced windows.
///
/// Adjacent ranges are merged whenever `next.start <= current.end + max_gap`
/// AND `next.end - current.start <= max_span`.
fn coalesce_ranges(ranges: &[Range<u64>], max_gap: u64, max_span: u64) -> Vec<Range<u64>> {
    if ranges.is_empty() {
        return Vec::new();
    }

    let mut sorted: Vec<Range<u64>> = ranges.iter().filter(|r| r.start < r.end).cloned().collect();
    if sorted.is_empty() {
        return Vec::new();
    }

    sorted.sort_unstable_by_key(|r| (r.start, r.end));

    let mut merged: Vec<Range<u64>> = Vec::with_capacity(sorted.len());
    let mut current = sorted[0].clone();

    for next in sorted.into_iter().skip(1) {
        let gap_ok = next.start <= current.end.saturating_add(max_gap);
        let new_end = current.end.max(next.end);
        let span_ok = new_end.saturating_sub(current.start) <= max_span;

        if gap_ok && span_ok {
            current.end = new_end;
        } else {
            merged.push(current);
            current = next;
        }
    }

    merged.push(current);

    merged
}

enum CachedPack {
    Inline(Bytes),
    Remote {
        byte_size: u64,
        hits: u32,
        bytes: Option<Bytes>,
    },
}

#[derive(Default)]
struct PackCache {
    loaded: bool,
    eager_whole_pack: bool,
    packs: HashMap<String, CachedPack>,
    cached_remote_bytes: u64,
    locations: HashMap<Oid, PackLocation>,
}

impl PackCache {
    fn insert_locations(&mut self, locs: Vec<PackLocation>) {
        for loc in locs {
            self.locations.insert(loc.oid, loc);
        }
    }

    fn missing_locations(&self, oids: &[Oid]) -> Vec<Oid> {
        let mut missing: Vec<Oid> = oids
            .iter()
            .copied()
            .filter(|oid| !self.locations.contains_key(oid))
            .collect();
        dedup_oids(&mut missing);

        missing
    }

    /// Walks already-cached locations to find uncached OIDs or uncached
    /// transitive `delta_base` dependencies.
    fn missing_with_bases(&self, unique_oids: &[Oid]) -> Vec<Oid> {
        let mut visited: HashSet<Oid> = HashSet::new();
        let mut stack: Vec<Oid> = unique_oids.to_vec();
        let mut missing = Vec::new();

        while let Some(oid) = stack.pop() {
            if !visited.insert(oid) {
                continue;
            }
            if let Some(loc) = self.locations.get(&oid) {
                if let Some(base) = loc.delta_base
                    && !visited.contains(&base)
                {
                    stack.push(base);
                }
            } else {
                missing.push(oid);
            }
        }

        dedup_oids(&mut missing);

        missing
    }

    /// Collects the transitive location closure for `unique_oids` while
    /// enforcing `limits.max_delta_depth`.
    fn collect_location_closure(
        &self,
        unique_oids: Vec<Oid>,
        limits: PackLimits,
    ) -> Result<HashMap<Oid, PackLocation>, GitError> {
        let mut locations: HashMap<Oid, PackLocation> = HashMap::new();
        let mut frontier: Vec<Oid> = unique_oids;
        let mut depth = 0usize;

        while !frontier.is_empty() {
            limits.check_delta_depth(depth)?;

            let mut next = Vec::new();
            for oid in frontier {
                if let Some(loc) = self.locations.get(&oid) {
                    if let Some(base) = loc.delta_base
                        && !locations.contains_key(&base)
                    {
                        next.push(base);
                    }
                    locations.insert(oid, loc.clone());
                }
            }

            dedup_oids(&mut next);
            next.retain(|oid| !locations.contains_key(oid));
            frontier = next;
            if !frontier.is_empty() {
                depth += 1;
            }
        }

        Ok(locations)
    }

    fn needs_refresh(&self, needed_packs: &HashSet<&str>) -> bool {
        !self.loaded
            || needed_packs
                .iter()
                .any(|pack_id| !self.packs.contains_key(*pack_id))
    }

    fn update_packs(&mut self, packs: Vec<PackMeta>) {
        self.loaded = true;

        for pack in packs {
            if let Some(inline) = pack.inline_bytes {
                self.packs.insert(pack.pack_id, CachedPack::Inline(inline));
            } else {
                self.packs
                    .entry(pack.pack_id)
                    .or_insert(CachedPack::Remote {
                        byte_size: pack.byte_size,
                        hits: 0,
                        bytes: None,
                    });
            }
        }
    }

    fn cached_pack(&self, pack_id: &str) -> Option<Bytes> {
        match self.packs.get(pack_id) {
            Some(
                CachedPack::Inline(bytes)
                | CachedPack::Remote {
                    bytes: Some(bytes), ..
                },
            ) => Some(bytes.clone()),
            _ => None,
        }
    }

    fn plan_whole_pack_cache(
        &mut self,
        pack_id: &str,
        window_count: usize,
        tuning: ReaderTuning,
        planned_whole_bytes: &mut u64,
    ) -> bool {
        let eager = self.eager_whole_pack;
        let cached_bytes = self.cached_remote_bytes;
        let Some(CachedPack::Remote {
            byte_size,
            hits,
            bytes,
        }) = self.packs.get_mut(pack_id)
        else {
            return false;
        };
        if bytes.is_some() {
            return false;
        }

        let prior_hits = *hits;
        *hits = hits.saturating_add(1);

        if !eager && window_count < 2 && prior_hits == 0 {
            return false;
        }

        let pack_size = *byte_size;
        let projected = cached_bytes
            .saturating_add(*planned_whole_bytes)
            .saturating_add(pack_size);

        if pack_size > 0
            && pack_size <= tuning.max_whole_pack_cache_bytes
            && projected <= tuning.max_total_pack_cache_bytes
        {
            *planned_whole_bytes = planned_whole_bytes.saturating_add(pack_size);
            true
        } else {
            false
        }
    }

    fn store_cached_remote_pack(&mut self, pack_id: &str, data: Bytes, tuning: ReaderTuning) {
        let len = data.len() as u64;
        if len > tuning.max_whole_pack_cache_bytes
            || self.cached_remote_bytes.saturating_add(len) > tuning.max_total_pack_cache_bytes
        {
            return;
        }

        if let Some(CachedPack::Remote { bytes, .. }) = self.packs.get_mut(pack_id)
            && bytes.is_none()
        {
            *bytes = Some(data);
            self.cached_remote_bytes = self.cached_remote_bytes.saturating_add(len);
        }
    }
}

enum RemoteFetchJob {
    WholePack {
        pack_id: String,
        key: String,
    },
    Window {
        pack_id: String,
        key: String,
        window: Range<u64>,
    },
}

enum RemoteFetchResult {
    WholePack {
        pack_id: String,
        bytes: Bytes,
    },
    Window {
        pack_id: String,
        window: Range<u64>,
        bytes: Bytes,
    },
}

struct FetchPlan<'a> {
    jobs: Vec<RemoteFetchJob>,
    whole_pack_locs: HashMap<&'a str, Vec<&'a PackLocation>>,
    range_pack_locs: HashMap<&'a str, Vec<&'a PackLocation>>,
}

async fn fetch_remote_job(
    objects: &Arc<dyn ObjectStore>,
    job: RemoteFetchJob,
) -> Result<RemoteFetchResult, GitError> {
    match job {
        RemoteFetchJob::WholePack { pack_id, key } => {
            let Some(bytes) = objects.get(&key).await? else {
                return Err(GitError::Port(PortError::NotFound(key)));
            };

            Ok(RemoteFetchResult::WholePack { pack_id, bytes })
        }
        RemoteFetchJob::Window {
            pack_id,
            key,
            window,
        } => {
            let bytes = objects.get_range(&key, window.clone()).await?;
            let expected_len = (window.end - window.start) as usize;

            if bytes.len() < expected_len {
                return Err(GitError::Pack(format!(
                    "short range read for {key}: expected {expected_len} bytes, got {}",
                    bytes.len()
                )));
            }

            Ok(RemoteFetchResult::Window {
                pack_id,
                window,
                bytes,
            })
        }
    }
}

fn slice_entries_from_pack(
    pack_id: &str,
    pack_bytes: &Bytes,
    pack_locs: &[&PackLocation],
    out: &mut HashMap<Oid, Bytes>,
) -> Result<(), GitError> {
    for loc in pack_locs {
        let start = usize::try_from(loc.pack_offset)
            .map_err(|_| GitError::Pack("pack offset overflow".into()))?;
        let len = usize::try_from(loc.compressed_len)
            .map_err(|_| GitError::Pack("compressed length overflow".into()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| GitError::Pack("pack slice end overflow".into()))?;

        if end > pack_bytes.len() {
            return Err(GitError::Pack(format!(
                "cached pack {pack_id} entry {start}..{end} out of bounds (len {})",
                pack_bytes.len()
            )));
        }

        out.insert(loc.oid, pack_bytes.slice(start..end));
    }

    Ok(())
}

/// Async Git object reader backed by [`GitMetaReader`] + [`ObjectStore`].
///
/// Supports:
/// - Zero-object-store reads from inline hot packs
///   ([`prusik_ports::PackMeta::inline_bytes`]),
/// - Coalesced byte-range reads across adjacent offsets in remote packfiles
///   (R2/S3/FS),
/// - Full `OFS_DELTA` and `REF_DELTA` chain resolution with [`PackLimits`]
///   enforcement.
pub struct PackObjectReader {
    repo: RepoDid,
    format: ObjectFormat,
    meta: Arc<dyn GitMetaReader>,
    objects: Arc<dyn ObjectStore>,
    limits: PackLimits,
    tuning: ReaderTuning,
    cache: Mutex<PackCache>,
}

impl PackObjectReader {
    pub fn new(
        repo: RepoDid,
        format: ObjectFormat,
        meta: Arc<dyn GitMetaReader>,
        objects: Arc<dyn ObjectStore>,
        limits: PackLimits,
    ) -> Self {
        let tuning = ReaderTuning::from_limits(limits);

        Self {
            repo,
            format,
            meta,
            objects,
            limits,
            tuning,
            cache: Mutex::new(PackCache::default()),
        }
    }

    fn lock_cache(&self) -> MutexGuard<'_, PackCache> {
        self.cache.lock().unwrap()
    }

    /// Hints that this reader will scan many objects across packs (e.g.
    /// `build_pack`, `compact_packs`, archives), promoting small remote
    /// packfiles into the per-reader cache on first access instead of issuing
    /// an initial range read first.
    pub fn prefer_whole_pack_cache(&self) {
        self.lock_cache().eager_whole_pack = true;
    }

    pub fn repo(&self) -> &RepoDid {
        &self.repo
    }

    pub const fn format(&self) -> ObjectFormat {
        self.format
    }

    pub fn meta(&self) -> &Arc<dyn GitMetaReader> {
        &self.meta
    }

    pub const fn limits(&self) -> PackLimits {
        self.limits
    }

    /// Resolves [`PackLocation`]s for `oids`, reusing per-reader cached
    /// locations and querying `self.meta` only for uncached OIDs.
    pub async fn lookup_locations(
        &self,
        oids: &[Oid],
    ) -> Result<Vec<Option<PackLocation>>, GitError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }

        let missing = self.lock_cache().missing_locations(oids);
        if !missing.is_empty() {
            let found = self.meta.lookup_objects(&self.repo, &missing, 0).await?;
            self.lock_cache().insert_locations(found);
        }

        let guard = self.lock_cache();

        Ok(oids
            .iter()
            .map(|oid| guard.locations.get(oid).cloned())
            .collect())
    }

    async fn resolve_locations_with_bases(
        &self,
        oids: &[Oid],
        limits: PackLimits,
    ) -> Result<HashMap<Oid, PackLocation>, GitError> {
        let mut unique_oids = oids.to_vec();
        dedup_oids(&mut unique_oids);

        let missing = self.lock_cache().missing_with_bases(&unique_oids);
        if !missing.is_empty() {
            let fetched = self
                .meta
                .lookup_objects(&self.repo, &missing, limits.max_delta_depth)
                .await?;
            self.lock_cache().insert_locations(fetched);
        }

        self.lock_cache()
            .collect_location_closure(unique_oids, limits)
    }

    /// Returns `(kind, uncompressed_size)` from the metadata index without
    /// touching object storage.
    pub async fn header(&self, oid: &Oid) -> Result<Option<ObjectHeader>, GitError> {
        let locs = self.lookup_locations(&[*oid]).await?;

        Ok(locs
            .into_iter()
            .next()
            .flatten()
            .map(|loc| (loc.kind, loc.uncompressed_len)))
    }

    /// Returns `(kind, uncompressed_size)` for all present OIDs in `oids`
    /// without touching object storage. Missing OIDs are omitted.
    pub async fn headers(&self, oids: &[Oid]) -> Result<HashMap<Oid, ObjectHeader>, GitError> {
        let locs = self.lookup_locations(oids).await?;
        let mut out = HashMap::with_capacity(oids.len());
        for loc in locs.into_iter().flatten() {
            out.insert(loc.oid, (loc.kind, loc.uncompressed_len));
        }

        Ok(out)
    }

    /// Reads and fully reconstructs a single Git object up to `max_bytes` in
    /// one metadata round trip.
    ///
    /// `max_bytes` is enforced on the target object (both via metadata
    /// pre-check before touching object storage and after reconstruction),
    /// while any intermediate delta base objects in the chain are resolved
    /// under `self.limits` so small objects delta-compressed against larger
    /// bases succeed.
    pub async fn read(&self, oid: &Oid, max_bytes: u64) -> Result<Option<ObjectData>, GitError> {
        let mut map = self.read_batch_bounded(&[*oid], max_bytes).await?;

        Ok(map.remove(oid))
    }

    /// Reads and resolves a batch of Git objects using inline packs and
    /// coalesced range reads.
    ///
    /// Missing OIDs are omitted from the returned map.
    pub async fn read_batch(&self, oids: &[Oid]) -> Result<HashMap<Oid, ObjectData>, GitError> {
        self.read_batch_bounded(oids, self.limits.max_object_bytes)
            .await
    }

    /// Reads `oids` in a batch, requiring every OID to exist with `expected`
    /// kind.
    pub(crate) async fn read_typed_batch(
        &self,
        oids: &[Oid],
        expected: ObjectKind,
    ) -> Result<Vec<(Oid, Bytes)>, GitError> {
        let fetched = self.read_batch(oids).await?;
        let mut out = Vec::with_capacity(oids.len());

        for &oid in oids {
            let Some((kind, bytes)) = fetched.get(&oid) else {
                return Err(GitError::MissingObject(oid));
            };
            if *kind != expected {
                return Err(GitError::ObjectTypeMismatch {
                    oid,
                    expected,
                    actual: *kind,
                });
            }

            out.push((oid, bytes.clone()));
        }

        Ok(out)
    }

    /// Peels a tag (or chained tags) starting at `oid`, returning every tag
    /// OID traversed alongside `(target_kind, target_oid)`.
    ///
    /// Checks object headers before reading object bytes so non-tag targets
    /// (commits, trees, blobs) are never downloaded or inflated.
    ///
    /// Returns `Ok(None)` when `oid` does not exist or is not a tag, and
    /// `Err(GitError::MissingObject(_))` when a tag points to a missing target.
    pub(crate) async fn peel_tag_chain(
        &self,
        oid: Oid,
    ) -> Result<Option<(Vec<Oid>, ObjectKind, Oid)>, GitError> {
        let mut tag_oids = Vec::new();
        let mut current = oid;

        for depth in 0..=MAX_TAG_PEEL_DEPTH {
            let Some((kind, _)) = self.header(&current).await? else {
                return if depth == 0 {
                    Ok(None)
                } else {
                    Err(GitError::MissingObject(current))
                };
            };

            if kind != ObjectKind::Tag {
                return if depth == 0 {
                    Ok(None)
                } else {
                    Ok(Some((tag_oids, kind, current)))
                };
            }

            if depth == MAX_TAG_PEEL_DEPTH {
                break;
            }

            let Some((_, bytes)) = self.read(&current, self.limits.max_object_bytes).await? else {
                return Err(GitError::MissingObject(current));
            };

            tag_oids.push(current);
            let (next, _) = parse_tag_header(current, &bytes, self.format)?;
            current = next;
        }

        Err(GitError::CorruptObject {
            oid: Some(oid),
            message: format!("tag peeling depth exceeded {MAX_TAG_PEEL_DEPTH} levels"),
        })
    }

    async fn read_batch_bounded(
        &self,
        oids: &[Oid],
        max_bytes: u64,
    ) -> Result<HashMap<Oid, ObjectData>, GitError> {
        if oids.is_empty() {
            return Ok(HashMap::new());
        }

        // Step 1: Resolve all requested OIDs and their transitive `delta_base`
        // chains from per-reader cache + a single metadata round trip.
        let locations = self.resolve_locations_with_bases(oids, self.limits).await?;
        if locations.is_empty() {
            return Ok(HashMap::new());
        }

        // Enforce `max_bytes` on requested target objects BEFORE hitting
        // object storage (intermediate bases remain governed by `self.limits`).
        for oid in oids {
            if let Some(loc) = locations.get(oid) {
                if loc.uncompressed_len > max_bytes {
                    return Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                        actual: loc.uncompressed_len,
                        limit: max_bytes,
                    }));
                }
                self.limits.check_object_bytes(loc.uncompressed_len)?;
            }
        }

        // Step 2: Coalesced fetch of all needed raw pack entries.
        let all_locs: Vec<PackLocation> = locations.values().cloned().collect();
        let raw_slices = self.fetch_entry_slices(&all_locs).await?;

        // Step 3: Decode and inflate entries, resolving intra-pack OFS_DELTA /
        // REF_DELTA chains strictly against indexed `delta_base` metadata.
        let mut resolver = RawDeltaResolver::new(
            &locations,
            &raw_slices,
            HashMap::new(),
            self.format,
            self.limits,
            self.limits.max_delta_depth,
        );
        let mut out = HashMap::with_capacity(oids.len());

        for &oid in oids {
            if !locations.contains_key(&oid) || out.contains_key(&oid) {
                continue;
            }

            let (kind, data) = resolver.resolve(oid, None)?;
            if data.len() as u64 > max_bytes {
                return Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                    actual: data.len() as u64,
                    limit: max_bytes,
                }));
            }

            out.insert(oid, (kind, data));
        }

        Ok(out)
    }

    async fn ensure_pack_cache(&self, needed_packs: &HashSet<&str>) -> Result<(), GitError> {
        if !self.lock_cache().needs_refresh(needed_packs) {
            return Ok(());
        }

        let packs = self.meta.list_packs(&self.repo).await?;
        self.lock_cache().update_packs(packs);

        Ok(())
    }

    fn plan_fetch_jobs<'a>(
        &self,
        by_pack: HashMap<&'a str, Vec<&'a PackLocation>>,
        out: &mut HashMap<Oid, Bytes>,
    ) -> Result<FetchPlan<'a>, GitError> {
        let mut jobs: Vec<RemoteFetchJob> = Vec::new();
        let mut whole_pack_locs: HashMap<&'a str, Vec<&'a PackLocation>> = HashMap::new();
        let mut range_pack_locs: HashMap<&'a str, Vec<&'a PackLocation>> = HashMap::new();
        let mut planned_whole_bytes = 0u64;
        let mut cache = self.lock_cache();

        for (pack_id, pack_locs) in by_pack {
            if let Some(pack_bytes) = cache.cached_pack(pack_id) {
                slice_entries_from_pack(pack_id, &pack_bytes, &pack_locs, out)?;
                continue;
            }

            let ranges: Vec<Range<u64>> = pack_locs
                .iter()
                .map(|loc| loc.pack_offset..loc.pack_offset.saturating_add(loc.compressed_len))
                .collect();
            let coalesced = coalesce_ranges(
                &ranges,
                DEFAULT_COALESCE_GAP_BYTES,
                self.tuning.max_coalesce_span_bytes,
            );
            let key = pack_object_key(&self.repo, pack_id);

            let promote_whole = cache.plan_whole_pack_cache(
                pack_id,
                coalesced.len(),
                self.tuning,
                &mut planned_whole_bytes,
            );

            if promote_whole {
                jobs.push(RemoteFetchJob::WholePack {
                    pack_id: pack_id.to_owned(),
                    key,
                });
                whole_pack_locs.insert(pack_id, pack_locs);
            } else {
                for window in coalesced {
                    jobs.push(RemoteFetchJob::Window {
                        pack_id: pack_id.to_owned(),
                        key: key.clone(),
                        window,
                    });
                }
                range_pack_locs.insert(pack_id, pack_locs);
            }
        }

        Ok(FetchPlan {
            jobs,
            whole_pack_locs,
            range_pack_locs,
        })
    }

    fn assemble_fetched_slices(
        &self,
        results: Vec<RemoteFetchResult>,
        plan: FetchPlan<'_>,
        out: &mut HashMap<Oid, Bytes>,
    ) -> Result<(), GitError> {
        let mut windows_by_pack: HashMap<String, Vec<(Range<u64>, Bytes)>> = HashMap::new();

        for result in results {
            match result {
                RemoteFetchResult::WholePack { pack_id, bytes } => {
                    if let Some(pack_locs) = plan.whole_pack_locs.get(pack_id.as_str()) {
                        slice_entries_from_pack(&pack_id, &bytes, pack_locs, out)?;
                    }
                    self.lock_cache()
                        .store_cached_remote_pack(&pack_id, bytes, self.tuning);
                }

                RemoteFetchResult::Window {
                    pack_id,
                    window,
                    bytes,
                } => {
                    windows_by_pack
                        .entry(pack_id)
                        .or_default()
                        .push((window, bytes));
                }
            }
        }

        for (pack_id, pack_locs) in plan.range_pack_locs {
            let mut fetched_windows = windows_by_pack.remove(pack_id).unwrap_or_default();
            fetched_windows.sort_unstable_by_key(|(w, _)| (w.start, w.end));

            for loc in pack_locs {
                let entry_start = loc.pack_offset;
                let entry_end = loc.pack_offset.saturating_add(loc.compressed_len);
                let idx = fetched_windows.partition_point(|(w, _)| w.start <= entry_start);
                let (win_range, win_bytes) = idx
                    .checked_sub(1)
                    .and_then(|i| fetched_windows.get(i))
                    .filter(|(w, _)| w.start <= entry_start && entry_end <= w.end)
                    .ok_or_else(|| {
                        GitError::Pack(format!(
                            "coalesced window missing entry {entry_start}..{entry_end} in {pack_id}"
                        ))
                    })?;

                let rel_start = (entry_start - win_range.start) as usize;
                let rel_end = (entry_end - win_range.start) as usize;
                out.insert(loc.oid, win_bytes.slice(rel_start..rel_end));
            }
        }

        Ok(())
    }

    pub(crate) async fn fetch_entry_slices(
        &self,
        locations: &[PackLocation],
    ) -> Result<HashMap<Oid, Bytes>, GitError> {
        let needed_packs: HashSet<&str> = locations.iter().map(|l| l.pack_id.as_str()).collect();
        self.ensure_pack_cache(&needed_packs).await?;

        let mut by_pack: HashMap<&str, Vec<&PackLocation>> = HashMap::new();
        for loc in locations {
            by_pack.entry(loc.pack_id.as_str()).or_default().push(loc);
        }

        let mut out = HashMap::with_capacity(locations.len());
        let mut plan = self.plan_fetch_jobs(by_pack, &mut out)?;
        if plan.jobs.is_empty() {
            return Ok(out);
        }

        let objects = Arc::clone(&self.objects);
        let jobs = std::mem::take(&mut plan.jobs);
        let results: Vec<RemoteFetchResult> = stream::iter(jobs)
            .map(|job| {
                let objects = Arc::clone(&objects);
                async move { fetch_remote_job(&objects, job).await }
            })
            .buffer_unordered(self.tuning.max_concurrent_range_reads)
            .try_collect()
            .await?;

        self.assemble_fetched_slices(results, plan, &mut out)?;

        Ok(out)
    }
}

fn map_git_read_error(err: GitError) -> PortError {
    match err {
        GitError::LimitExceeded(PackLimitExceeded::ObjectBytes { limit, .. }) => {
            PortError::TooLarge { limit }
        }
        GitError::LimitExceeded(other) => PortError::InvalidInput(other.to_string()),
        GitError::Port(port) => port,
        e @ GitError::CorruptObject { .. } => PortError::Corrupt(e.to_string()),
        GitError::Pack(message) | GitError::Protocol(message) => PortError::Corrupt(message),
        other => PortError::Internal(other.to_string()),
    }
}

#[portable_async_trait]
impl GitObjectReader for PackObjectReader {
    async fn header(&self, oid: &Oid) -> Result<Option<ObjectHeader>, PortError> {
        Self::header(self, oid).await.map_err(map_git_read_error)
    }

    async fn headers(&self, oids: &[Oid]) -> Result<HashMap<Oid, ObjectHeader>, PortError> {
        Self::headers(self, oids).await.map_err(map_git_read_error)
    }

    async fn read(&self, oid: &Oid, max_bytes: u64) -> Result<Option<ObjectData>, PortError> {
        Self::read(self, oid, max_bytes)
            .await
            .map_err(map_git_read_error)
    }

    async fn read_batch(
        &self,
        oids: &[Oid],
        max_bytes: u64,
    ) -> Result<HashMap<Oid, ObjectData>, PortError> {
        self.read_batch_bounded(oids, max_bytes)
            .await
            .map_err(map_git_read_error)
    }

    fn prefer_whole_pack_cache(&self) {
        Self::prefer_whole_pack_cache(self);
    }
}

#[cfg(test)]
mod tests {
    use prusik_ports::{PackMeta, PackState};
    use prusik_testutil::git_fixtures::{compute_object_oid, make_tag};
    use prusik_testutil::{MemObjectStore, MemRepoTransport, write_pack_from_objects};
    use prusik_types::UnixSeconds;

    use super::*;
    use crate::pack::ingest_pack;

    #[test]
    fn coalesce_ranges_merges_nearby_windows_within_span_limit() {
        let ranges = vec![100..200, 250..300, 1000..1100, 1120..1200];

        assert_eq!(
            coalesce_ranges(&ranges, 100, 500),
            vec![100..300, 1000..1200]
        );
    }

    #[test]
    fn peel_tag_chain_checks_target_header_without_reading_non_tag_bytes() {
        futures::executor::block_on(async {
            let format = ObjectFormat::Sha1;
            let repo = RepoDid::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap();
            let meta = Arc::new(MemRepoTransport::with_repo(repo.clone(), "main").into_store());
            let objects = Arc::new(MemObjectStore::new());
            let limits = PackLimits::native_default();

            let store_pack = |pack_id: &str, objs: &[(ObjectKind, &[u8])], inline: bool| {
                let (repo, meta, objects) = (repo.clone(), Arc::clone(&meta), Arc::clone(&objects));
                let pack_id = pack_id.to_owned();
                let (pack, _) = write_pack_from_objects(format, objs);

                async move {
                    let ing = ingest_pack(pack, &pack_id, format, limits, None, &[])
                        .await
                        .unwrap();

                    let inline_bytes = if inline {
                        Some(ing.pack_bytes.clone())
                    } else {
                        objects.insert(pack_object_key(&repo, &pack_id), ing.pack_bytes.clone());
                        None
                    };

                    meta.add_pack(
                        &repo,
                        &PackMeta {
                            pack_id,
                            level: 0,
                            byte_size: ing.pack_bytes.len() as u64,
                            object_count: ing.object_count,
                            inline_bytes,
                            state: PackState::Active,
                            created_at_secs: UnixSeconds::new(1_700_000_000),
                            clean: false,
                        },
                        &ing.objects,
                        &[],
                    );
                }
            };

            let blob = b"remote tagged blob payload\n".repeat(16);
            let blob_oid = compute_object_oid(format, ObjectKind::Blob, &blob);
            store_pack("blob-remote", &[(ObjectKind::Blob, &blob)], false).await;

            let inner = make_tag(blob_oid, ObjectKind::Blob, "inner", None, "inner\n");
            let inner_oid = compute_object_oid(format, ObjectKind::Tag, &inner);
            let outer = make_tag(inner_oid, ObjectKind::Tag, "outer", None, "outer\n");
            let outer_oid = compute_object_oid(format, ObjectKind::Tag, &outer);
            store_pack(
                "tags-inline",
                &[(ObjectKind::Tag, &inner), (ObjectKind::Tag, &outer)],
                true,
            )
            .await;

            let reader = PackObjectReader::new(
                repo,
                format,
                meta as Arc<dyn GitMetaReader>,
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                limits,
            );

            objects.reset_counts();
            assert_eq!(
                reader.peel_tag_chain(outer_oid).await.unwrap(),
                Some((vec![outer_oid, inner_oid], ObjectKind::Blob, blob_oid))
            );
            assert_eq!(reader.peel_tag_chain(blob_oid).await.unwrap(), None);
            assert_eq!((objects.get_count(), objects.range_read_count()), (0, 0));
        });
    }
}
