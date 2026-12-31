use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use futures::stream::{self, StreamExt, TryStreamExt};
use prusik_ports::{
    GitMetaReader, GitObjectReader, ObjectData, ObjectHeader, ObjectStore, PackLocation, PortError,
    portable_async_trait,
};
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimitExceeded, PackLimits, RepoDid};

use crate::delta::apply_delta;
use crate::error::GitError;
use crate::pack::{RawEntryKind, decode_entry_header, inflate_bounded};

/// Default maximum gap between adjacent pack entries to coalesce into one range
/// read (64 KiB).
const DEFAULT_COALESCE_GAP_BYTES: u64 = 64 * 1024;

/// Maximum byte span of a single coalesced range read window for the WASM
/// profile (256 KiB).
const WASM_MAX_COALESCE_SPAN_BYTES: u64 = 256 * 1024;

/// `max_pack_bytes` threshold separating the memory-constrained WASM profile
/// from native / compute container profiles (16 MiB).
const WASM_PACK_LIMIT_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum single remote packfile byte size eligible for whole-pack caching on
/// the WASM profile (4 MiB).
const WASM_MAX_WHOLE_PACK_CACHE_BYTES: u64 = 4 * 1024 * 1024;

/// Per-reader memory cap for cached remote packfiles on the WASM profile
/// (8 MiB).
const WASM_MAX_TOTAL_PACK_CACHE_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum concurrent remote pack/range fetches on the WASM profile (matches
/// Cloudflare Workers' 6 simultaneous outbound connections limit).
const WASM_MAX_CONCURRENT_RANGE_READS: usize = 6;

/// Upper bound on total per-reader remote pack cache on native / container
/// profiles (2 GiB).
const NATIVE_MAX_TOTAL_PACK_CACHE_CAP_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum coalesced range read window on native / container profiles (4 MiB).
const NATIVE_MAX_COALESCE_SPAN_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum concurrent remote pack/range fetches on native / container profiles.
const NATIVE_MAX_CONCURRENT_RANGE_READS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReaderTuning {
    max_whole_pack_cache_bytes: u64,
    max_total_pack_cache_bytes: u64,
    max_coalesce_span_bytes: u64,
    max_concurrent_range_reads: usize,
}

impl ReaderTuning {
    const fn from_limits(limits: PackLimits) -> Self {
        if limits.max_pack_bytes <= WASM_PACK_LIMIT_THRESHOLD_BYTES {
            Self {
                max_whole_pack_cache_bytes: WASM_MAX_WHOLE_PACK_CACHE_BYTES,
                max_total_pack_cache_bytes: WASM_MAX_TOTAL_PACK_CACHE_BYTES,
                max_coalesce_span_bytes: WASM_MAX_COALESCE_SPAN_BYTES,
                max_concurrent_range_reads: WASM_MAX_CONCURRENT_RANGE_READS,
            }
        } else {
            let doubled = limits.max_pack_bytes.saturating_mul(2);
            let max_total_pack_cache_bytes = if doubled < NATIVE_MAX_TOTAL_PACK_CACHE_CAP_BYTES {
                doubled
            } else {
                NATIVE_MAX_TOTAL_PACK_CACHE_CAP_BYTES
            };
            Self {
                max_whole_pack_cache_bytes: limits.max_pack_bytes,
                max_total_pack_cache_bytes,
                max_coalesce_span_bytes: NATIVE_MAX_COALESCE_SPAN_BYTES,
                max_concurrent_range_reads: NATIVE_MAX_CONCURRENT_RANGE_READS,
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

struct PackCache {
    loaded: bool,
    eager_whole_pack: bool,
    packs: HashMap<String, CachedPack>,
    cached_remote_bytes: u64,
    locations: HashMap<Oid, PackLocation>,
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

fn inflate_and_apply_delta(
    compressed_delta: &[u8],
    declared_size: u64,
    base_bytes: &[u8],
    limits: PackLimits,
    total_inflated: &mut u64,
) -> Result<Bytes, GitError> {
    let (delta, _) = inflate_bounded(compressed_delta, declared_size, limits, total_inflated)?;
    let data = apply_delta(base_bytes, &delta, limits)?;
    *total_inflated = total_inflated.saturating_add(data.len() as u64);
    limits.check_total_inflated_bytes(*total_inflated)?;

    Ok(Bytes::from(data))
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
            cache: Mutex::new(PackCache {
                loaded: false,
                eager_whole_pack: false,
                packs: HashMap::new(),
                cached_remote_bytes: 0,
                locations: HashMap::new(),
            }),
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
        let missing: Vec<Oid> = {
            let guard = self.lock_cache();
            let mut missing = Vec::new();
            for &oid in oids {
                if !guard.locations.contains_key(&oid) {
                    missing.push(oid);
                }
            }
            missing.sort_unstable();
            missing.dedup();
            missing
        };

        if !missing.is_empty() {
            let found = self.meta.lookup_objects(&self.repo, &missing, 0).await?;
            let mut guard = self.lock_cache();
            for loc in found {
                guard.locations.insert(loc.oid, loc);
            }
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
        let mut unique_oids: Vec<Oid> = oids.to_vec();
        unique_oids.sort_unstable();
        unique_oids.dedup();

        // Phase 1: Walk any already-cached locations locally to find uncached
        // OIDs or uncached delta bases.
        let missing: Vec<Oid> = {
            let guard = self.lock_cache();
            let mut visited: HashSet<Oid> = HashSet::new();
            let mut stack: Vec<Oid> = unique_oids.clone();
            let mut missing = Vec::new();
            while let Some(oid) = stack.pop() {
                if !visited.insert(oid) {
                    continue;
                }
                if let Some(loc) = guard.locations.get(&oid) {
                    if let Some(base) = loc.delta_base
                        && !visited.contains(&base)
                    {
                        stack.push(base);
                    }
                } else {
                    missing.push(oid);
                }
            }
            missing.sort_unstable();
            missing.dedup();
            missing
        };

        // Phase 2: Fetch every missing OID and its transitive `delta_base`
        // chain in one metadata round trip.
        if !missing.is_empty() {
            let fetched = self
                .meta
                .lookup_objects(&self.repo, &missing, limits.max_delta_depth)
                .await?;
            let mut guard = self.lock_cache();
            for loc in fetched {
                guard.locations.insert(loc.oid, loc);
            }
        }

        // Phase 3: Collect the transitive location closure for `unique_oids`
        // while enforcing `limits.max_delta_depth`.
        let guard = self.lock_cache();
        let mut locations: HashMap<Oid, PackLocation> = HashMap::new();
        let mut frontier: Vec<Oid> = unique_oids;
        let mut depth = 0usize;
        while !frontier.is_empty() {
            limits.check_delta_depth(depth)?;
            let mut next = Vec::new();
            for oid in frontier {
                if let Some(loc) = guard.locations.get(&oid) {
                    if let Some(base) = loc.delta_base
                        && !locations.contains_key(&base)
                    {
                        next.push(base);
                    }
                    locations.insert(oid, loc.clone());
                }
            }
            next.sort_unstable();
            next.dedup();
            next.retain(|oid| !locations.contains_key(oid));
            frontier = next;
            if !frontier.is_empty() {
                depth += 1;
            }
        }

        Ok(locations)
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

    /// Fetches raw on-disk PACK v2 entry bytes (`[pack_offset .. pack_offset +
    /// compressed_len]`) for a batch of [`PackLocation`]s using inline packs
    /// and coalesced range reads.
    pub(crate) async fn read_raw_entries(
        &self,
        locations: &[PackLocation],
    ) -> Result<HashMap<Oid, Bytes>, GitError> {
        let slices = self.fetch_entry_slices(locations).await?;
        let mut out = HashMap::with_capacity(locations.len());
        for loc in locations {
            if let Some(bytes) = slices.get(&(loc.pack_id.clone(), loc.pack_offset)) {
                out.insert(loc.oid, bytes.clone());
            }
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
        let Some((kind, _)) = self.header(&oid).await? else {
            return Ok(None);
        };
        if kind != ObjectKind::Tag {
            return Ok(None);
        }
        let mut tag_oids = Vec::new();
        let mut current = oid;
        for _ in 0..16 {
            let Some((cur_kind, bytes)) = self.read(&current, self.limits.max_object_bytes).await?
            else {
                return Err(GitError::MissingObject(current));
            };
            if cur_kind != ObjectKind::Tag {
                return Ok(Some((tag_oids, cur_kind, current)));
            }
            tag_oids.push(current);
            let tag = gix_object::TagRef::from_bytes(&bytes, self.format.kind()).map_err(|e| {
                GitError::CorruptObject {
                    oid: Some(current),
                    message: format!("invalid tag object: {e}"),
                }
            })?;
            let next = Oid::from(tag.target());
            let Some((next_kind, _)) = self.header(&next).await? else {
                return Err(GitError::MissingObject(next));
            };
            if next_kind != ObjectKind::Tag {
                return Ok(Some((tag_oids, next_kind, next)));
            }
            current = next;
        }
        Err(GitError::CorruptObject {
            oid: Some(oid),
            message: "tag peeling depth exceeded 16 levels".into(),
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
        let resolved = self.resolve_pack_entries(all_locs, &locations, &raw_slices)?;

        let mut out = HashMap::with_capacity(oids.len());
        for &oid in oids {
            let Some((kind, data)) = resolved.get(&oid) else {
                continue;
            };
            if data.len() as u64 > max_bytes {
                return Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                    actual: data.len() as u64,
                    limit: max_bytes,
                }));
            }
            out.insert(oid, (*kind, data.clone()));
        }

        Ok(out)
    }

    fn resolve_pack_entries(
        &self,
        mut pending: Vec<PackLocation>,
        locations: &HashMap<Oid, PackLocation>,
        raw_slices: &HashMap<(String, u64), Bytes>,
    ) -> Result<HashMap<Oid, ObjectData>, GitError> {
        let mut resolved: HashMap<Oid, ObjectData> = HashMap::with_capacity(locations.len());
        let mut total_inflated = 0u64;

        for _pass in 0..=self.limits.max_delta_depth {
            if pending.is_empty() {
                break;
            }
            let mut next_pending = Vec::new();
            let mut progressed = false;

            for loc in pending {
                if resolved.contains_key(&loc.oid) {
                    continue;
                }
                let raw = raw_slices
                    .get(&(loc.pack_id.clone(), loc.pack_offset))
                    .ok_or_else(|| {
                        GitError::Pack(format!(
                            "missing raw slice for object {} in pack {}",
                            loc.oid, loc.pack_id
                        ))
                    })?;

                if self.try_resolve_entry(
                    &loc,
                    raw,
                    locations,
                    &mut resolved,
                    &mut total_inflated,
                )? {
                    progressed = true;
                } else {
                    next_pending.push(loc);
                }
            }

            pending = next_pending;
            if !progressed && !pending.is_empty() {
                return Err(GitError::Pack(format!(
                    "failed to resolve delta chain for object {}",
                    pending[0].oid
                )));
            }
        }

        if !pending.is_empty() {
            return Err(GitError::LimitExceeded(PackLimitExceeded::DeltaDepth {
                actual: self.limits.max_delta_depth + 1,
                limit: self.limits.max_delta_depth,
            }));
        }

        Ok(resolved)
    }

    fn try_resolve_entry(
        &self,
        loc: &PackLocation,
        raw: &[u8],
        locations: &HashMap<Oid, PackLocation>,
        resolved: &mut HashMap<Oid, ObjectData>,
        total_inflated: &mut u64,
    ) -> Result<bool, GitError> {
        let (entry_kind, declared_size, hdr_len) = decode_entry_header(raw, self.format)?;

        let base_oid = match entry_kind {
            RawEntryKind::Base(kind) => {
                let (data, _) =
                    inflate_bounded(&raw[hdr_len..], declared_size, self.limits, total_inflated)?;
                resolved.insert(loc.oid, (kind, Bytes::from(data)));

                return Ok(true);
            }
            RawEntryKind::OfsDelta { back_offset } => {
                loc.pack_offset
                    .checked_sub(back_offset)
                    .ok_or_else(|| GitError::Pack("OFS_DELTA base offset underflow".into()))?;
                loc.delta_base.ok_or_else(|| GitError::CorruptObject {
                    oid: Some(loc.oid),
                    message: "on-disk OFS_DELTA entry contradicts metadata delta_base=None".into(),
                })?
            }
            RawEntryKind::RefDelta { base_oid } => {
                if loc.delta_base != Some(base_oid) {
                    return Err(GitError::CorruptObject {
                        oid: Some(loc.oid),
                        message: format!(
                            "on-disk REF_DELTA base {base_oid} contradicts metadata {:?}",
                            loc.delta_base
                        ),
                    });
                }
                base_oid
            }
        };

        let Some((base_kind, base_bytes)) = resolved.get(&base_oid).cloned() else {
            if !locations.contains_key(&base_oid) {
                return Err(GitError::MissingDeltaBase(base_oid));
            }

            return Ok(false);
        };

        let bytes = inflate_and_apply_delta(
            &raw[hdr_len..],
            declared_size,
            &base_bytes,
            self.limits,
            total_inflated,
        )?;
        resolved.insert(loc.oid, (base_kind, bytes));

        Ok(true)
    }

    async fn ensure_pack_cache(&self, needed_packs: &HashSet<&str>) -> Result<(), GitError> {
        let needs_refresh = {
            let guard = self.lock_cache();
            !guard.loaded
                || needed_packs
                    .iter()
                    .any(|pack_id| !guard.packs.contains_key(*pack_id))
        };
        if !needs_refresh {
            return Ok(());
        }

        let packs = self.meta.list_packs(&self.repo).await?;
        let mut guard = self.lock_cache();
        guard.loaded = true;
        for pack in packs {
            if let Some(inline) = pack.inline_bytes {
                guard.packs.insert(pack.pack_id, CachedPack::Inline(inline));
            } else {
                guard
                    .packs
                    .entry(pack.pack_id)
                    .or_insert(CachedPack::Remote {
                        byte_size: pack.byte_size,
                        hits: 0,
                        bytes: None,
                    });
            }
        }

        Ok(())
    }

    fn cached_pack(&self, pack_id: &str) -> Option<Bytes> {
        let guard = self.lock_cache();
        match guard.packs.get(pack_id) {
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
        &self,
        pack_id: &str,
        window_count: usize,
        planned_whole_bytes: &mut u64,
    ) -> bool {
        let mut guard = self.lock_cache();
        let eager = guard.eager_whole_pack;
        let cached_bytes = guard.cached_remote_bytes;
        let Some(CachedPack::Remote {
            byte_size,
            hits,
            bytes,
        }) = guard.packs.get_mut(pack_id)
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
            && pack_size <= self.tuning.max_whole_pack_cache_bytes
            && projected <= self.tuning.max_total_pack_cache_bytes
        {
            *planned_whole_bytes = planned_whole_bytes.saturating_add(pack_size);
            true
        } else {
            false
        }
    }

    fn store_cached_remote_pack(&self, pack_id: &str, data: Bytes) {
        let mut guard = self.lock_cache();
        let len = data.len() as u64;
        if len > self.tuning.max_whole_pack_cache_bytes
            || guard.cached_remote_bytes.saturating_add(len)
                > self.tuning.max_total_pack_cache_bytes
        {
            return;
        }
        if let Some(CachedPack::Remote { bytes, .. }) = guard.packs.get_mut(pack_id)
            && bytes.is_none()
        {
            *bytes = Some(data);
            guard.cached_remote_bytes = guard.cached_remote_bytes.saturating_add(len);
        }
    }

    fn slice_entries_from_pack(
        pack_id: &str,
        pack_bytes: &Bytes,
        pack_locs: &[&PackLocation],
        out: &mut HashMap<(String, u64), Bytes>,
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
            out.insert(
                (pack_id.to_string(), loc.pack_offset),
                pack_bytes.slice(start..end),
            );
        }

        Ok(())
    }

    async fn fetch_entry_slices(
        &self,
        locations: &[PackLocation],
    ) -> Result<HashMap<(String, u64), Bytes>, GitError> {
        let needed_packs: HashSet<&str> = locations.iter().map(|l| l.pack_id.as_str()).collect();
        self.ensure_pack_cache(&needed_packs).await?;

        let mut by_pack: HashMap<&str, Vec<&PackLocation>> = HashMap::new();
        for loc in locations {
            by_pack.entry(loc.pack_id.as_str()).or_default().push(loc);
        }

        let mut out = HashMap::with_capacity(locations.len());
        let mut jobs: Vec<RemoteFetchJob> = Vec::new();
        let mut whole_pack_locs: HashMap<&str, Vec<&PackLocation>> = HashMap::new();
        let mut range_pack_locs: HashMap<&str, Vec<&PackLocation>> = HashMap::new();
        let mut planned_whole_bytes = 0u64;

        for (pack_id, pack_locs) in by_pack {
            if let Some(pack_bytes) = self.cached_pack(pack_id) {
                Self::slice_entries_from_pack(pack_id, &pack_bytes, &pack_locs, &mut out)?;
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

            if self.plan_whole_pack_cache(pack_id, coalesced.len(), &mut planned_whole_bytes) {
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

        if jobs.is_empty() {
            return Ok(out);
        }

        let objects = Arc::clone(&self.objects);
        let results: Vec<RemoteFetchResult> = stream::iter(jobs)
            .map(|job| {
                let objects = Arc::clone(&objects);
                async move { fetch_remote_job(&objects, job).await }
            })
            .buffer_unordered(self.tuning.max_concurrent_range_reads)
            .try_collect()
            .await?;

        let mut windows_by_pack: HashMap<String, Vec<(Range<u64>, Bytes)>> = HashMap::new();
        for result in results {
            match result {
                RemoteFetchResult::WholePack { pack_id, bytes } => {
                    if let Some(pack_locs) = whole_pack_locs.get(pack_id.as_str()) {
                        Self::slice_entries_from_pack(&pack_id, &bytes, pack_locs, &mut out)?;
                    }
                    self.store_cached_remote_pack(&pack_id, bytes);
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

        for (pack_id, pack_locs) in range_pack_locs {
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
                out.insert(
                    (pack_id.to_string(), loc.pack_offset),
                    win_bytes.slice(rel_start..rel_end),
                );
            }
        }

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
    use prusik_testutil::{MemObjectStore, MemRepoMetaStore, write_pack_from_objects};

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
            let meta = Arc::new(MemRepoMetaStore::with_repo(repo.clone(), "main"));
            let objects = Arc::new(MemObjectStore::new());
            let limits = PackLimits::native_default();

            // Store target blob in a remote pack so any read() hits
            // ObjectStore.
            let blob = b"remote tagged blob payload\n".repeat(16);
            let blob_oid = compute_object_oid(format, ObjectKind::Blob, &blob);
            let (blob_pack, _) = write_pack_from_objects(format, &[(ObjectKind::Blob, &blob)]);
            let blob_ing = ingest_pack(blob_pack, "blob-remote", format, limits, None, &[])
                .await
                .unwrap();
            objects.insert(
                pack_object_key(&repo, "blob-remote"),
                blob_ing.pack_bytes.clone(),
            );
            meta.add_pack(
                &repo,
                PackMeta {
                    pack_id: "blob-remote".into(),
                    level: 0,
                    byte_size: blob_ing.pack_bytes.len() as u64,
                    object_count: blob_ing.object_count,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: 1_700_000_000,
                    clean: false,
                },
                blob_ing.objects,
                Vec::new(),
            );

            // Store chained annotated tags inline so reading the tags performs
            // 0 ObjectStore operations.
            let inner_tag = make_tag(blob_oid, ObjectKind::Blob, "inner", None, "inner\n");
            let inner_oid = compute_object_oid(format, ObjectKind::Tag, &inner_tag);
            let outer_tag = make_tag(inner_oid, ObjectKind::Tag, "outer", None, "outer\n");
            let outer_oid = compute_object_oid(format, ObjectKind::Tag, &outer_tag);
            let (tag_pack, _) = write_pack_from_objects(
                format,
                &[(ObjectKind::Tag, &inner_tag), (ObjectKind::Tag, &outer_tag)],
            );
            let tag_ing = ingest_pack(tag_pack, "tags-inline", format, limits, None, &[])
                .await
                .unwrap();
            meta.add_pack(
                &repo,
                PackMeta {
                    pack_id: "tags-inline".into(),
                    level: 0,
                    byte_size: tag_ing.pack_bytes.len() as u64,
                    object_count: tag_ing.object_count,
                    inline_bytes: Some(tag_ing.pack_bytes),
                    state: PackState::Active,
                    created_at_secs: 1_700_000_001,
                    clean: false,
                },
                tag_ing.objects,
                Vec::new(),
            );

            let reader = PackObjectReader::new(
                repo,
                format,
                Arc::clone(&meta) as Arc<dyn GitMetaReader>,
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                limits,
            );

            objects.reset_counts();
            let peeled = reader.peel_tag_chain(outer_oid).await.unwrap().unwrap();
            assert_eq!(
                peeled,
                (vec![outer_oid, inner_oid], ObjectKind::Blob, blob_oid)
            );
            assert_eq!(objects.get_count(), 0);
            assert_eq!(objects.range_read_count(), 0);

            assert_eq!(reader.peel_tag_chain(blob_oid).await.unwrap(), None);
            assert_eq!(objects.get_count(), 0);
            assert_eq!(objects.range_read_count(), 0);
        });
    }
}
