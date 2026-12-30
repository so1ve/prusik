use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use prusik_ports::{
    BoxFuture, GitMetaReader, GitObjectReader, ObjectStore, PackLocation, PortError,
};
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimitExceeded, PackLimits, RepoDid};

use crate::delta::apply_delta;
use crate::error::GitError;
use crate::pack::{RawEntryKind, decode_entry_header, inflate_bounded};

/// Default maximum gap between adjacent pack entries to coalesce into one range
/// read (64 KiB).
pub const DEFAULT_COALESCE_GAP_BYTES: u64 = 64 * 1024;

/// Default maximum byte span of a single coalesced range read window (256 KiB).
pub const DEFAULT_MAX_COALESCE_SPAN_BYTES: u64 = 256 * 1024;

/// Maximum single remote packfile byte size eligible for per-request whole-pack
/// caching when accessed across multiple ranges or tree levels (4 MiB).
const MAX_WHOLE_PACK_CACHE_BYTES: u64 = 4 * 1024 * 1024;

/// Per-reader memory cap for cached remote packfiles (8 MiB).
const MAX_TOTAL_PACK_CACHE_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum concurrent range fetches issued to object storage per packfile
/// (matches Cloudflare Workers' 6 simultaneous outbound connections limit).
const MAX_CONCURRENT_RANGE_READS: usize = 6;

/// Canonical object-store key for a repository packfile.
pub fn pack_object_key(repo: &RepoDid, pack_id: &str) -> String {
    format!("packs/{repo}/{pack_id}.pack")
}

/// Merges sorted/overlapping/nearby byte ranges into coalesced windows.
///
/// Adjacent ranges are merged whenever `next.start <= current.end + max_gap`
/// AND `next.end - current.start <= max_span`.
pub fn coalesce_ranges(ranges: &[Range<u64>], max_gap: u64, max_span: u64) -> Vec<Range<u64>> {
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

struct PackCache {
    loaded: bool,
    eager_whole_pack: bool,
    inline_packs: HashMap<String, Bytes>,
    remote_pack_sizes: HashMap<String, u64>,
    remote_pack_hits: HashMap<String, u32>,
    cached_remote_packs: HashMap<String, Bytes>,
    cached_remote_bytes: u64,
    locations: HashMap<Oid, PackLocation>,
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

fn unwind_ofs_delta_stack(
    pack_id: &str,
    mut current: (ObjectKind, Bytes),
    stack: &mut Vec<(u64, Vec<u8>)>,
    limits: PackLimits,
    total_inflated: &mut u64,
    resolved_by_pos: &mut HashMap<(String, u64), (ObjectKind, Bytes)>,
) -> Result<(ObjectKind, Bytes), GitError> {
    while let Some((entry_off, delta)) = stack.pop() {
        let data = apply_delta(&current.1, &delta, limits)?;
        *total_inflated = total_inflated.saturating_add(data.len() as u64);
        limits.check_total_inflated_bytes(*total_inflated)?;
        current = (current.0, Bytes::from(data));
        resolved_by_pos.insert((pack_id.to_string(), entry_off), current.clone());
    }
    Ok(current)
}

fn record_resolved_object(
    loc: &PackLocation,
    kind: ObjectKind,
    bytes: Bytes,
    resolved: &mut HashMap<Oid, (ObjectKind, Bytes)>,
    resolved_by_pos: &mut HashMap<(String, u64), (ObjectKind, Bytes)>,
) {
    resolved.insert(loc.oid, (kind, bytes.clone()));
    resolved_by_pos.insert((loc.pack_id.clone(), loc.pack_offset), (kind, bytes));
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
    coalesce_gap_bytes: u64,
    max_coalesce_span_bytes: u64,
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
        Self {
            repo,
            format,
            meta,
            objects,
            limits,
            coalesce_gap_bytes: DEFAULT_COALESCE_GAP_BYTES,
            max_coalesce_span_bytes: DEFAULT_MAX_COALESCE_SPAN_BYTES,
            cache: Mutex::new(PackCache {
                loaded: false,
                eager_whole_pack: false,
                inline_packs: HashMap::new(),
                remote_pack_sizes: HashMap::new(),
                remote_pack_hits: HashMap::new(),
                cached_remote_packs: HashMap::new(),
                cached_remote_bytes: 0,
                locations: HashMap::new(),
            }),
        }
    }

    /// Hints that this reader will scan many objects across packs (e.g.
    /// `build_pack`), promoting small remote packfiles into the per-reader
    /// cache on first access instead of issuing an initial range read first.
    pub fn prefer_whole_pack_cache(&self) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.eager_whole_pack = true;
    }

    pub fn with_coalescing(mut self, max_gap_bytes: u64, max_span_bytes: u64) -> Self {
        self.coalesce_gap_bytes = max_gap_bytes;
        self.max_coalesce_span_bytes = max_span_bytes;
        self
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

    pub fn objects(&self) -> &Arc<dyn ObjectStore> {
        &self.objects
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
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            let found = self.meta.lookup_objects(&self.repo, &missing).await?;
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for loc in found.into_iter().flatten() {
                guard.locations.insert(loc.oid, loc);
            }
        }

        let guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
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
                .lookup_objects_with_bases(&self.repo, &missing, limits.max_delta_depth)
                .await?;
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for loc in fetched {
                guard.locations.insert(loc.oid, loc);
            }
        }

        // Phase 3: Collect the transitive location closure for `unique_oids`
        // while enforcing `limits.max_delta_depth`.
        let guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    pub async fn header(&self, oid: &Oid) -> Result<Option<(ObjectKind, u64)>, GitError> {
        let locs = self.lookup_locations(&[*oid]).await?;
        Ok(locs
            .into_iter()
            .next()
            .flatten()
            .map(|loc| (loc.kind, loc.uncompressed_len)))
    }

    /// Reads and fully reconstructs a single Git object up to `max_bytes`.
    ///
    /// `max_bytes` is enforced on the target object (both via metadata
    /// pre-check and after reconstruction), while any intermediate delta base
    /// objects in the chain are resolved under `self.limits` so small objects
    /// delta-compressed against larger bases succeed.
    pub async fn read(
        &self,
        oid: &Oid,
        max_bytes: u64,
    ) -> Result<Option<(ObjectKind, Bytes)>, GitError> {
        let Some((kind, size)) = self.header(oid).await? else {
            return Ok(None);
        };
        if size > max_bytes {
            return Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                actual: size,
                limit: max_bytes,
            }));
        }
        let mut map = self.read_batch_with_limits(&[*oid], self.limits).await?;
        let Some((_, data)) = map.remove(oid) else {
            return Ok(None);
        };
        if data.len() as u64 > max_bytes {
            return Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                actual: data.len() as u64,
                limit: max_bytes,
            }));
        }
        Ok(Some((kind, data)))
    }

    /// Reads and resolves a batch of Git objects using inline packs and
    /// coalesced range reads.
    ///
    /// Missing OIDs are omitted from the returned map.
    pub async fn read_batch(
        &self,
        oids: &[Oid],
    ) -> Result<HashMap<Oid, (ObjectKind, Bytes)>, GitError> {
        self.read_batch_with_limits(oids, self.limits).await
    }

    /// Fetches raw on-disk PACK v2 entry bytes (`[pack_offset .. pack_offset +
    /// compressed_len]`) for a batch of [`PackLocation`]s using inline packs
    /// and coalesced range reads.
    pub async fn read_raw_entries(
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

    /// Peels an annotated tag (including chained tags) to its underlying
    /// non-tag target OID.
    ///
    /// Returns `Ok(None)` if `oid` is not a tag object or does not exist.
    pub async fn peel_tag(&self, oid: Oid) -> Result<Option<Oid>, GitError> {
        let Some((kind, _)) = self.header(&oid).await? else {
            return Ok(None);
        };
        if kind != ObjectKind::Tag {
            return Ok(None);
        }
        let mut current = oid;
        for _ in 0..16 {
            let Some((cur_kind, bytes)) = self.read(&current, self.limits.max_object_bytes).await?
            else {
                return Ok(None);
            };
            if cur_kind != ObjectKind::Tag {
                return Ok(Some(current));
            }
            let tag = gix_object::TagRef::from_bytes(&bytes, self.format.kind()).map_err(|e| {
                GitError::CorruptObject {
                    oid: Some(current),
                    message: format!("invalid tag object: {e}"),
                }
            })?;
            current = Oid::from(tag.target());
        }
        Err(GitError::CorruptObject {
            oid: Some(oid),
            message: "tag peeling depth exceeded 16 levels".into(),
        })
    }

    async fn read_batch_with_limits(
        &self,
        oids: &[Oid],
        limits: PackLimits,
    ) -> Result<HashMap<Oid, (ObjectKind, Bytes)>, GitError> {
        if oids.is_empty() {
            return Ok(HashMap::new());
        }

        // Step 1: Resolve all requested OIDs and their transitive `delta_base`
        // chains from per-reader cache + a single metadata round trip.
        let mut locations = self.resolve_locations_with_bases(oids, limits).await?;

        if locations.is_empty() {
            return Ok(HashMap::new());
        }

        // Step 2: Coalesced fetch of all needed raw pack entries.
        let all_locs: Vec<PackLocation> = locations.values().cloned().collect();
        let mut raw_slices = self.fetch_entry_slices(&all_locs).await?;

        // Step 3: Decode and inflate entries, resolving intra-pack OFS_DELTA /
        // REF_DELTA chains.
        let mut resolved: HashMap<Oid, (ObjectKind, Bytes)> =
            HashMap::with_capacity(locations.len());
        let mut resolved_by_pos: HashMap<(String, u64), (ObjectKind, Bytes)> =
            HashMap::with_capacity(locations.len());
        let mut total_inflated = 0u64;

        let mut pending: Vec<PackLocation> = all_locs;
        for _pass in 0..=limits.max_delta_depth {
            if pending.is_empty() {
                break;
            }
            let mut next_pending = Vec::new();
            let mut extra_oid_lookups: Vec<Oid> = Vec::new();
            let mut extra_ofs_reads: Vec<(String, u64, u64)> = Vec::new();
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
                let (entry_kind, declared_size, hdr_len) = decode_entry_header(raw, self.format)?;

                match entry_kind {
                    RawEntryKind::Base(kind) => {
                        let (data, _) = inflate_bounded(
                            &raw[hdr_len..],
                            declared_size,
                            limits,
                            &mut total_inflated,
                        )?;
                        record_resolved_object(
                            &loc,
                            kind,
                            Bytes::from(data),
                            &mut resolved,
                            &mut resolved_by_pos,
                        );
                        progressed = true;
                    }
                    RawEntryKind::OfsDelta { back_offset } => {
                        let base_offset =
                            loc.pack_offset.checked_sub(back_offset).ok_or_else(|| {
                                GitError::Pack("OFS_DELTA base offset underflow".into())
                            })?;
                        let base = resolved_by_pos
                            .get(&(loc.pack_id.clone(), base_offset))
                            .cloned()
                            .or_else(|| loc.delta_base.and_then(|oid| resolved.get(&oid).cloned()));

                        if let Some((base_kind, base_bytes)) = base {
                            let bytes = inflate_and_apply_delta(
                                &raw[hdr_len..],
                                declared_size,
                                &base_bytes,
                                limits,
                                &mut total_inflated,
                            )?;
                            record_resolved_object(
                                &loc,
                                base_kind,
                                bytes,
                                &mut resolved,
                                &mut resolved_by_pos,
                            );
                            progressed = true;
                        } else {
                            if let Some(base_oid) = loc.delta_base {
                                if !locations.contains_key(&base_oid) {
                                    extra_oid_lookups.push(base_oid);
                                }
                            } else {
                                // Fallback when delta_base wasn't recorded:
                                // read intra-pack base directly.
                                extra_ofs_reads.push((
                                    loc.pack_id.clone(),
                                    base_offset,
                                    loc.pack_offset,
                                ));
                            }
                            next_pending.push(loc);
                        }
                    }
                    RawEntryKind::RefDelta { base_oid } => {
                        if let Some((base_kind, base_bytes)) = resolved.get(&base_oid).cloned() {
                            let bytes = inflate_and_apply_delta(
                                &raw[hdr_len..],
                                declared_size,
                                &base_bytes,
                                limits,
                                &mut total_inflated,
                            )?;
                            record_resolved_object(
                                &loc,
                                base_kind,
                                bytes,
                                &mut resolved,
                                &mut resolved_by_pos,
                            );
                            progressed = true;
                        } else {
                            if !locations.contains_key(&base_oid) {
                                extra_oid_lookups.push(base_oid);
                            }
                            next_pending.push(loc);
                        }
                    }
                }
            }

            if !extra_oid_lookups.is_empty() {
                extra_oid_lookups.sort_unstable();
                extra_oid_lookups.dedup();
                let found = self.lookup_locations(&extra_oid_lookups).await?;
                let mut added_locs = Vec::new();
                for (oid, maybe_loc) in extra_oid_lookups.into_iter().zip(found) {
                    let Some(loc) = maybe_loc else {
                        return Err(GitError::MissingDeltaBase(oid));
                    };
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        locations.entry(loc.oid)
                    {
                        entry.insert(loc.clone());
                        added_locs.push(loc);
                    }
                }
                if !added_locs.is_empty() {
                    let extra_slices = self.fetch_entry_slices(&added_locs).await?;
                    raw_slices.extend(extra_slices);
                    next_pending.extend(added_locs);
                    progressed = true;
                }
            }

            if !extra_ofs_reads.is_empty() {
                for (pack_id, base_offset, upper_bound) in extra_ofs_reads {
                    if resolved_by_pos.contains_key(&(pack_id.clone(), base_offset)) {
                        continue;
                    }
                    let obj = self
                        .resolve_ofs_entry_by_offset(
                            &pack_id,
                            base_offset,
                            upper_bound,
                            limits,
                            &mut total_inflated,
                            &mut resolved_by_pos,
                        )
                        .await?;
                    resolved_by_pos.insert((pack_id, base_offset), obj);
                    progressed = true;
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
                actual: limits.max_delta_depth + 1,
                limit: limits.max_delta_depth,
            }));
        }

        let mut out = HashMap::with_capacity(oids.len());
        for &oid in oids {
            if let Some(entry) = resolved.get(&oid) {
                out.insert(oid, entry.clone());
            }
        }
        Ok(out)
    }

    async fn resolve_ofs_entry_by_offset(
        &self,
        pack_id: &str,
        offset: u64,
        upper_bound: u64,
        limits: PackLimits,
        total_inflated: &mut u64,
        resolved_by_pos: &mut HashMap<(String, u64), (ObjectKind, Bytes)>,
    ) -> Result<(ObjectKind, Bytes), GitError> {
        if let Some(existing) = resolved_by_pos.get(&(pack_id.to_string(), offset)) {
            return Ok(existing.clone());
        }

        let mut stack: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut cur_offset = offset;
        let mut cur_upper = upper_bound;

        loop {
            limits.check_delta_depth(stack.len())?;
            if let Some(existing) = resolved_by_pos.get(&(pack_id.to_string(), cur_offset)) {
                return unwind_ofs_delta_stack(
                    pack_id,
                    existing.clone(),
                    &mut stack,
                    limits,
                    total_inflated,
                    resolved_by_pos,
                );
            }

            let slice = self
                .fetch_pack_range(pack_id, cur_offset..cur_upper)
                .await?;
            let (entry_kind, declared_size, hdr_len) = decode_entry_header(&slice, self.format)?;
            let (payload, _) =
                inflate_bounded(&slice[hdr_len..], declared_size, limits, total_inflated)?;

            match entry_kind {
                RawEntryKind::Base(kind) => {
                    let current = (kind, Bytes::from(payload));
                    resolved_by_pos.insert((pack_id.to_string(), cur_offset), current.clone());
                    return unwind_ofs_delta_stack(
                        pack_id,
                        current,
                        &mut stack,
                        limits,
                        total_inflated,
                        resolved_by_pos,
                    );
                }
                RawEntryKind::OfsDelta { back_offset } => {
                    let next_offset = cur_offset.checked_sub(back_offset).ok_or_else(|| {
                        GitError::Pack("OFS_DELTA offset underflow during fallback read".into())
                    })?;
                    stack.push((cur_offset, payload));
                    cur_upper = cur_offset;
                    cur_offset = next_offset;
                }
                RawEntryKind::RefDelta { base_oid } => {
                    return Err(GitError::MissingDeltaBase(base_oid));
                }
            }
        }
    }

    async fn ensure_pack_cache(&self, needed_packs: &HashSet<&str>) -> Result<(), GitError> {
        let needs_refresh = {
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            !guard.loaded
                || needed_packs.iter().any(|pack_id| {
                    !guard.inline_packs.contains_key(*pack_id)
                        && !guard.remote_pack_sizes.contains_key(*pack_id)
                })
        };
        if !needs_refresh {
            return Ok(());
        }

        let packs = self.meta.list_packs(&self.repo).await?;
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.loaded = true;
        for pack in packs {
            if let Some(inline) = pack.inline_bytes {
                guard.inline_packs.insert(pack.pack_id, inline);
            } else {
                guard.remote_pack_sizes.insert(pack.pack_id, pack.byte_size);
            }
        }
        Ok(())
    }

    fn cached_pack(&self, pack_id: &str) -> Option<Bytes> {
        let guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .inline_packs
            .get(pack_id)
            .or_else(|| guard.cached_remote_packs.get(pack_id))
            .cloned()
    }

    fn should_cache_whole_pack(&self, pack_id: &str, window_count: usize) -> bool {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hits = guard
            .remote_pack_hits
            .entry(pack_id.to_owned())
            .or_insert(0);
        let prior_hits = *hits;
        *hits = hits.saturating_add(1);

        if !guard.eager_whole_pack && window_count < 2 && prior_hits == 0 {
            return false;
        }
        let Some(&pack_size) = guard.remote_pack_sizes.get(pack_id) else {
            return false;
        };
        pack_size > 0
            && pack_size <= MAX_WHOLE_PACK_CACHE_BYTES
            && guard.cached_remote_bytes.saturating_add(pack_size) <= MAX_TOTAL_PACK_CACHE_BYTES
    }

    fn store_cached_remote_pack(&self, pack_id: &str, bytes: Bytes) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.cached_remote_packs.contains_key(pack_id) {
            return;
        }
        let len = bytes.len() as u64;
        if len <= MAX_WHOLE_PACK_CACHE_BYTES
            && guard.cached_remote_bytes.saturating_add(len) <= MAX_TOTAL_PACK_CACHE_BYTES
        {
            guard.cached_remote_bytes = guard.cached_remote_bytes.saturating_add(len);
            guard.cached_remote_packs.insert(pack_id.to_owned(), bytes);
        }
    }

    async fn fetch_pack_range(&self, pack_id: &str, range: Range<u64>) -> Result<Bytes, GitError> {
        let mut needed = HashSet::new();
        needed.insert(pack_id);
        self.ensure_pack_cache(&needed).await?;

        if let Some(pack_bytes) = self.cached_pack(pack_id) {
            let start = usize::try_from(range.start)
                .map_err(|_| GitError::Pack("cached pack range start overflow".into()))?;
            let end = usize::try_from(range.end)
                .map_err(|_| GitError::Pack("cached pack range end overflow".into()))?;
            if end > pack_bytes.len() || start > end {
                return Err(GitError::Pack(format!(
                    "cached pack {pack_id} slice {start}..{end} out of bounds (len {})",
                    pack_bytes.len()
                )));
            }
            return Ok(pack_bytes.slice(start..end));
        }

        let key = pack_object_key(&self.repo, pack_id);
        Ok(self.objects.get_range(&key, range).await?)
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
                self.coalesce_gap_bytes,
                self.max_coalesce_span_bytes,
            );
            let key = pack_object_key(&self.repo, pack_id);

            if self.should_cache_whole_pack(pack_id, coalesced.len()) {
                let Some(pack_bytes) = self.objects.get(&key).await? else {
                    return Err(GitError::Port(PortError::NotFound(key)));
                };
                Self::slice_entries_from_pack(pack_id, &pack_bytes, &pack_locs, &mut out)?;
                self.store_cached_remote_pack(pack_id, pack_bytes);
                continue;
            }

            let fetched_windows: Vec<(Range<u64>, Bytes)> = if coalesced.len() <= 1 {
                let mut windows = Vec::with_capacity(coalesced.len());
                for window in coalesced {
                    let data = self.objects.get_range(&key, window.clone()).await?;
                    let expected_len = (window.end - window.start) as usize;
                    if data.len() < expected_len {
                        return Err(GitError::Pack(format!(
                            "short range read for {key}: expected {expected_len} bytes, got {}",
                            data.len()
                        )));
                    }
                    windows.push((window, data));
                }
                windows
            } else {
                let key_ref = &key;
                let objects = Arc::clone(&self.objects);
                stream::iter(coalesced)
                    .map(|window| {
                        let objects = Arc::clone(&objects);
                        async move {
                            let data = objects.get_range(key_ref, window.clone()).await?;
                            let expected_len = (window.end - window.start) as usize;
                            if data.len() < expected_len {
                                return Err(GitError::Pack(format!(
                                    "short range read for {key_ref}: expected {expected_len} bytes, got {}",
                                    data.len()
                                )));
                            }
                            Ok::<_, GitError>((window, data))
                        }
                    })
                    .buffer_unordered(MAX_CONCURRENT_RANGE_READS)
                    .try_collect()
                    .await?
            };

            for loc in pack_locs {
                let entry_start = loc.pack_offset;
                let entry_end = loc.pack_offset.saturating_add(loc.compressed_len);
                let (win_range, win_bytes) = fetched_windows
                    .iter()
                    .find(|(w, _)| w.start <= entry_start && entry_end <= w.end)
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

impl GitObjectReader for PackObjectReader {
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
        Box::pin(async move { Self::header(self, oid).await.map_err(map_git_read_error) })
    }

    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
        Box::pin(async move {
            Self::read(self, oid, max_bytes)
                .await
                .map_err(map_git_read_error)
        })
    }
}
