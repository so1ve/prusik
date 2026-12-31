use std::collections::{HashMap, HashSet, VecDeque};

use bytes::Bytes;
use prusik_ports::{CommitRow, GitMetaReader, PackLocation};
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimits, RepoDid};

use crate::delta::apply_delta_bounded;
use crate::error::GitError;
use crate::fsck::fsck_object;
use crate::hash::{PackHasher, try_compute_object_oid};
use crate::object::{extract_commit_row, iter_tree_children, parse_tag_header};
use crate::pack_format::{
    PACK_HEADER_LEN, RawEntryKind, begin_pack, compress_entry, decode_entry_header, finish_pack,
    inflate_bounded, parse_pack_header,
};
use crate::reader::PackObjectReader;

/// Output of ingesting a packfile (including optional thin-pack repair and
/// commit-graph extraction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestedPack {
    /// Self-contained valid Git PACK v2 bytes with verified trailing checksum.
    pub pack_bytes: Bytes,
    /// Total object count encoded in the PACK header.
    pub object_count: u64,
    /// Exact byte locations for every object present in `pack_bytes`.
    pub objects: Vec<PackLocation>,
    /// Extracted commit-graph metadata rows for all commits in the incoming
    /// pack.
    pub commits: Vec<CommitRow>,
}

struct ParsedEntry {
    offset: u64,
    compressed_len: u64,
    kind: RawEntryKind,
    payload: Vec<u8>,
}

struct ResolvedEntry {
    oid: Oid,
    kind: ObjectKind,
    uncompressed_len: u64,
    data: Option<Bytes>,
    depth: usize,
    delta_base: Option<Oid>,
    remaining_deps: usize,
}

struct ParsedPack {
    payload_end: usize,
    entries: Vec<ParsedEntry>,
    total_inflated: u64,
}

struct ExternalBases {
    objects: HashMap<Oid, (ObjectKind, Bytes)>,
    order: Vec<Oid>,
}

fn parse_raw_pack(
    pack: &[u8],
    format: ObjectFormat,
    limits: PackLimits,
) -> Result<ParsedPack, GitError> {
    limits.check_pack_bytes(pack.len() as u64)?;
    let hash_len = format.hash_len();
    if pack.len() < PACK_HEADER_LEN + hash_len {
        return Err(GitError::Pack(
            "packfile shorter than header + checksum".into(),
        ));
    }
    let header: &[u8; PACK_HEADER_LEN] = pack[..PACK_HEADER_LEN].try_into().unwrap();
    let count = parse_pack_header(header, limits)? as usize;

    let payload_end = pack.len() - hash_len;
    let expected_checksum = Oid::from_bytes(&pack[payload_end..])
        .map_err(|e| GitError::Pack(format!("invalid trailing checksum: {e}")))?;
    let mut hasher = PackHasher::new(format);
    hasher.update(&pack[..payload_end]);
    let actual_checksum = hasher.try_finalize()?;
    if actual_checksum != expected_checksum {
        return Err(GitError::ChecksumMismatch {
            expected: expected_checksum,
            actual: actual_checksum,
        });
    }

    let mut pos = PACK_HEADER_LEN;
    let mut total_inflated = 0u64;
    let mut entries = Vec::with_capacity(count.min(4096));

    for _ in 0..count {
        let entry_offset = pos as u64;
        let (kind, declared_size, hdr_len) = decode_entry_header(&pack[pos..payload_end], format)?;
        pos += hdr_len;
        let (payload, consumed) = inflate_bounded(
            &pack[pos..payload_end],
            declared_size,
            limits,
            &mut total_inflated,
        )?;
        pos += consumed;
        let compressed_len = (pos as u64) - entry_offset;
        entries.push(ParsedEntry {
            offset: entry_offset,
            compressed_len,
            kind,
            payload,
        });
    }

    if pos != payload_end {
        return Err(GitError::Pack(format!(
            "unexpected trailing bytes between last entry ({pos}) and checksum ({payload_end})"
        )));
    }

    Ok(ParsedPack {
        payload_end,
        entries,
        total_inflated,
    })
}

/// Resolves any thin-pack external `REF_DELTA` base chains asynchronously via
/// `reader`, returning all fetched external bases in append order.
async fn resolve_thin_pack_bases(
    resolver: &mut PackResolver,
    reader: Option<&PackObjectReader>,
) -> Result<ExternalBases, GitError> {
    let mut external = ExternalBases {
        objects: HashMap::new(),
        order: Vec::new(),
    };

    resolver.drain_ready(&external.objects)?;
    let mut missing = resolver.missing_ref_bases();

    while !missing.is_empty() {
        let Some(reader) = reader else {
            return Err(GitError::MissingDeltaBase(missing[0]));
        };
        let to_fetch: Vec<Oid> = missing
            .into_iter()
            .filter(|oid| !external.objects.contains_key(oid))
            .collect();
        if to_fetch.is_empty() {
            return Err(GitError::Pack(
                "unresolvable delta cycle in thin packfile".into(),
            ));
        }

        let fetched = reader.read_batch(&to_fetch).await?;
        let mut added_any = false;
        for oid in &to_fetch {
            let Some((kind, bytes)) = fetched.get(oid) else {
                continue;
            };
            resolver.limits.check_object_bytes(bytes.len() as u64)?;
            resolver.add_inflated_bytes(bytes.len() as u64)?;
            external.objects.insert(*oid, (*kind, bytes.clone()));
            external.order.push(*oid);
            resolver.unlock_external_base(*oid);
            added_any = true;
        }
        if !added_any {
            return Err(GitError::MissingDeltaBase(to_fetch[0]));
        }

        resolver.drain_ready(&external.objects)?;
        missing = resolver.missing_ref_bases();
    }

    Ok(external)
}

/// Asynchronously ingests a Git PACK v2:
/// 1. Validates header, checksum, and streaming decompression limits
///    ([`PackLimits`]).
/// 2. Performs thin-pack completion (`fix_thin`): fetches missing `REF_DELTA`
///    base objects from `reader` and appends them to emit a self-contained
///    valid PACK v2 with an updated object count, verified trailing checksum,
///    and exact [`PackLocation`] offsets (returning `pack` zero-copy when no
///    external bases are appended).
/// 3. Extracts [`CommitRow`] metadata for every commit object.
/// 4. When `required_targets` is non-empty, verifies full object
///    connectivity/completeness against the incoming objects and repository
///    metadata store without retaining inflated blob plaintext.
pub async fn ingest_pack(
    pack: Bytes,
    pack_id: &str,
    format: ObjectFormat,
    limits: PackLimits,
    reader: Option<&PackObjectReader>,
    required_targets: &[Oid],
) -> Result<IngestedPack, GitError> {
    let parsed = parse_raw_pack(&pack, format, limits)?;
    let entry_count = parsed.entries.len();
    let payload_end = parsed.payload_end;
    let retain_structured = !required_targets.is_empty();

    let mut resolver = PackResolver::new(
        parsed.entries,
        format,
        limits,
        parsed.total_inflated,
        retain_structured,
    )?;
    let external = resolve_thin_pack_bases(&mut resolver, reader).await?;
    let mut resolved = resolver.into_resolved(pack_id, external.order.len())?;

    // Verify connectivity before finalizing if pushed targets were supplied.
    if !required_targets.is_empty() {
        verify_connectivity_with_blobs(
            required_targets,
            &resolved.incoming_objects,
            &resolved.incoming_blobs,
            reader.map(|r| (r.meta().as_ref(), r.repo())),
            format,
        )
        .await?;
    }
    resolved.incoming_objects.clear();
    resolved.incoming_blobs.clear();

    let (pack_bytes, object_count) = if external.order.is_empty() {
        (pack, entry_count as u64)
    } else {
        resolved.rebuild_with_external_bases(&pack, payload_end, &external)?
    };

    Ok(IngestedPack {
        pack_bytes,
        object_count,
        objects: resolved.locations,
        commits: resolved.commits,
    })
}

async fn verify_connectivity_with_blobs(
    targets: &[Oid],
    incoming: &HashMap<Oid, (ObjectKind, Bytes)>,
    incoming_blobs: &HashSet<Oid>,
    meta: Option<(&dyn GitMetaReader, &RepoDid)>,
    format: ObjectFormat,
) -> Result<(), GitError> {
    let mut visited_incoming: HashSet<Oid> = HashSet::new();
    let mut queue: VecDeque<(Oid, Option<ObjectKind>)> = VecDeque::new();
    let mut external_demands: HashMap<Oid, Vec<ObjectKind>> = HashMap::new();
    let mut external_order: Vec<Oid> = Vec::new();

    for &target in targets {
        if !target.is_null() {
            queue.push_back((target, None));
        }
    }

    while let Some((oid, expected_kind)) = queue.pop_front() {
        let (kind, data) = if let Some((kind, data)) = incoming.get(&oid) {
            (*kind, Some(data.as_ref()))
        } else if incoming_blobs.contains(&oid) {
            (ObjectKind::Blob, None)
        } else {
            if meta.is_none() {
                return Err(GitError::MissingObject(oid));
            }
            match external_demands.entry(oid) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    external_order.push(oid);
                    let mut kinds = Vec::new();
                    if let Some(k) = expected_kind {
                        kinds.push(k);
                    }
                    e.insert(kinds);
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    if let Some(k) = expected_kind
                        && !e.get().contains(&k)
                    {
                        e.get_mut().push(k);
                    }
                }
            }
            continue;
        };
        if let Some(expected) = expected_kind
            && kind != expected
        {
            return Err(GitError::ObjectTypeMismatch {
                oid,
                expected,
                actual: kind,
            });
        }
        if visited_incoming.insert(oid)
            && let Some(data) = data
        {
            collect_object_refs(oid, kind, data, format, &mut queue)?;
        }
    }

    if let Some((meta, repo)) = meta
        && !external_order.is_empty()
    {
        let locations = meta.lookup_objects(repo, &external_order, 0).await?;
        let found_by_oid: HashMap<Oid, PackLocation> =
            locations.into_iter().map(|loc| (loc.oid, loc)).collect();
        for oid in external_order {
            let Some(loc) = found_by_oid.get(&oid) else {
                return Err(GitError::MissingObject(oid));
            };
            if let Some(expected_kinds) = external_demands.get(&oid) {
                for &expected in expected_kinds {
                    if loc.kind != expected {
                        return Err(GitError::ObjectTypeMismatch {
                            oid,
                            expected,
                            actual: loc.kind,
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

fn collect_object_refs(
    oid: Oid,
    kind: ObjectKind,
    data: &[u8],
    format: ObjectFormat,
    queue: &mut VecDeque<(Oid, Option<ObjectKind>)>,
) -> Result<(), GitError> {
    match kind {
        ObjectKind::Blob => Ok(()),
        ObjectKind::Commit => {
            let commit = gix_object::CommitRef::from_bytes(data, format.kind()).map_err(|e| {
                GitError::CorruptObject {
                    oid: Some(oid),
                    message: format!("invalid commit: {e}"),
                }
            })?;
            queue.push_back((Oid::from(commit.tree()), Some(ObjectKind::Tree)));
            for parent in commit.parents() {
                queue.push_back((Oid::from(parent), Some(ObjectKind::Commit)));
            }
            Ok(())
        }
        ObjectKind::Tree => {
            for child in iter_tree_children(oid, data, format) {
                let (child_oid, expected) = child?;
                queue.push_back((child_oid, Some(expected)));
            }
            Ok(())
        }
        ObjectKind::Tag => {
            let (target, expected) = parse_tag_header(oid, data, format)?;
            queue.push_back((target, Some(expected)));
            Ok(())
        }
    }
}

enum ReadyItem {
    Base { idx: usize, kind: ObjectKind },
    DeltaFromEntry { idx: usize, base_idx: usize },
    DeltaFromExternal { idx: usize, base_oid: Oid },
}

struct ResolvedPack {
    pack_id: String,
    entry_count: usize,
    format: ObjectFormat,
    limits: PackLimits,
    commits: Vec<CommitRow>,
    locations: Vec<PackLocation>,
    seen_location_oids: HashSet<Oid>,
    incoming_objects: HashMap<Oid, (ObjectKind, Bytes)>,
    incoming_blobs: HashSet<Oid>,
}

impl ResolvedPack {
    /// Rewrites a thin pack into a self-contained PACK v2 by copying all
    /// original entries at identical offsets (preserving `OFS_DELTA` validity)
    /// and appending compressed external base objects.
    fn rebuild_with_external_bases(
        &mut self,
        pack: &[u8],
        payload_end: usize,
        external: &ExternalBases,
    ) -> Result<(Bytes, u64), GitError> {
        let new_count = self.entry_count + external.order.len();
        self.limits.check_objects(new_count)?;
        let count_u32 = u32::try_from(new_count)
            .map_err(|_| GitError::Pack("repaired pack object count overflows u32".into()))?;

        let mut out = begin_pack(count_u32, pack.len() + external.order.len() * 128);
        out.extend_from_slice(&pack[PACK_HEADER_LEN..payload_end]);

        for &base_oid in &external.order {
            let (base_kind, base_bytes) = external
                .objects
                .get(&base_oid)
                .ok_or(GitError::MissingObject(base_oid))?;
            let offset = out.len() as u64;
            compress_entry(*base_kind, base_bytes, &mut out)?;
            let compressed_len = (out.len() as u64) - offset;
            self.limits
                .check_pack_bytes((out.len() + self.format.hash_len()) as u64)?;

            if self.seen_location_oids.insert(base_oid) {
                self.locations.push(PackLocation {
                    oid: base_oid,
                    kind: *base_kind,
                    pack_id: self.pack_id.clone(),
                    pack_offset: offset,
                    compressed_len,
                    uncompressed_len: base_bytes.len() as u64,
                    delta_base: None,
                });
            }
        }

        let (bytes, _) = finish_pack(self.format, out)?;
        self.limits.check_pack_bytes(bytes.len() as u64)?;
        Ok((bytes, new_count as u64))
    }
}

/// Dependency-indexed $O(N)$ packfile delta resolver.
///
/// Pre-indexes every `OFS_DELTA` and `REF_DELTA` dependency once, processes
/// ready entries in DFS order so delta children consume and release their base
/// blob immediately, and drops inflated blob plaintext as soon as no unresolved
/// dependent still references it.
struct PackResolver {
    entries: Vec<ParsedEntry>,
    resolved: Vec<Option<ResolvedEntry>>,
    ofs_waiting: Vec<Vec<usize>>,
    ref_waiting: HashMap<Oid, Vec<usize>>,
    ready: Vec<ReadyItem>,
    commits: Vec<(usize, CommitRow)>,
    seen_commits: HashSet<Oid>,
    format: ObjectFormat,
    limits: PackLimits,
    total_inflated: u64,
    retain_structured: bool,
}

impl PackResolver {
    fn new(
        entries: Vec<ParsedEntry>,
        format: ObjectFormat,
        limits: PackLimits,
        total_inflated: u64,
        retain_structured: bool,
    ) -> Result<Self, GitError> {
        let len = entries.len();
        let by_offset: HashMap<u64, usize> = entries
            .iter()
            .enumerate()
            .map(|(idx, e)| (e.offset, idx))
            .collect();

        let mut ofs_waiting: Vec<Vec<usize>> = (0..len).map(|_| Vec::new()).collect();
        let mut ref_waiting: HashMap<Oid, Vec<usize>> = HashMap::new();
        let mut ready = Vec::new();

        for (idx, entry) in entries.iter().enumerate() {
            match entry.kind {
                RawEntryKind::Base(kind) => {
                    ready.push(ReadyItem::Base { idx, kind });
                }
                RawEntryKind::OfsDelta { back_offset } => {
                    let base_offset = entry.offset.checked_sub(back_offset).ok_or_else(|| {
                        GitError::Pack("OFS_DELTA offset points before pack start".into())
                    })?;
                    let Some(&base_idx) = by_offset.get(&base_offset) else {
                        return Err(GitError::Pack(format!(
                            "OFS_DELTA base offset {base_offset} does not match any pack entry"
                        )));
                    };
                    ofs_waiting[base_idx].push(idx);
                }
                RawEntryKind::RefDelta { base_oid } => {
                    ref_waiting.entry(base_oid).or_default().push(idx);
                }
            }
        }

        // Reverse initial bases so DFS pops in original pack order while still
        // draining each base's dependent delta subtree immediately.
        ready.reverse();

        Ok(Self {
            entries,
            resolved: (0..len).map(|_| None).collect(),
            ofs_waiting,
            ref_waiting,
            ready,
            commits: Vec::new(),
            seen_commits: HashSet::new(),
            format,
            limits,
            total_inflated,
            retain_structured,
        })
    }

    fn should_keep_bytes(&self, kind: ObjectKind) -> bool {
        self.retain_structured && kind != ObjectKind::Blob
    }

    fn add_inflated_bytes(&mut self, bytes: u64) -> Result<(), GitError> {
        self.total_inflated = self.total_inflated.saturating_add(bytes);
        self.limits
            .check_total_inflated_bytes(self.total_inflated)?;
        Ok(())
    }

    fn unlock_external_base(&mut self, base_oid: Oid) {
        if let Some(children) = self.ref_waiting.remove(&base_oid) {
            for idx in children.into_iter().rev() {
                self.ready
                    .push(ReadyItem::DeltaFromExternal { idx, base_oid });
            }
        }
    }

    fn missing_ref_bases(&self) -> Vec<Oid> {
        let mut waiting: Vec<(usize, Oid)> = self
            .ref_waiting
            .iter()
            .filter_map(|(&oid, children)| {
                children.first().copied().map(|first_idx| (first_idx, oid))
            })
            .collect();
        waiting.sort_unstable_by_key(|(first_idx, _)| *first_idx);
        waiting.into_iter().map(|(_, oid)| oid).collect()
    }

    fn drain_ready(
        &mut self,
        external_bases: &HashMap<Oid, (ObjectKind, Bytes)>,
    ) -> Result<(), GitError> {
        while let Some(item) = self.ready.pop() {
            let (idx, kind, data, depth, delta_base) = match item {
                ReadyItem::Base { idx, kind } => {
                    let data = std::mem::take(&mut self.entries[idx].payload);
                    (idx, kind, data, 0, None)
                }
                ReadyItem::DeltaFromEntry { idx, base_idx } => {
                    let (base_oid, base_kind, depth, reconstructed) = {
                        let base = self.resolved[base_idx]
                            .as_ref()
                            .expect("queued delta base must be resolved");
                        let depth = base.depth + 1;
                        self.limits.check_delta_depth(depth)?;
                        let base_bytes = base
                            .data
                            .as_ref()
                            .expect("base bytes retained while dependents remain");
                        let delta_payload = std::mem::take(&mut self.entries[idx].payload);
                        let reconstructed = apply_delta_bounded(
                            base_bytes,
                            &delta_payload,
                            self.limits,
                            &mut self.total_inflated,
                        )?;
                        (base.oid, base.kind, depth, reconstructed)
                    };

                    let should_keep_base = self.should_keep_bytes(base_kind);
                    if let Some(base) = self.resolved[base_idx].as_mut() {
                        base.remaining_deps = base.remaining_deps.saturating_sub(1);
                        if base.remaining_deps == 0 && !should_keep_base {
                            base.data = None;
                        }
                    }

                    (idx, base_kind, reconstructed, depth, Some(base_oid))
                }
                ReadyItem::DeltaFromExternal { idx, base_oid } => {
                    let (base_kind, base_bytes) = external_bases
                        .get(&base_oid)
                        .ok_or(GitError::MissingDeltaBase(base_oid))?;
                    let depth = 1usize;
                    self.limits.check_delta_depth(depth)?;
                    let delta_payload = std::mem::take(&mut self.entries[idx].payload);
                    let reconstructed = apply_delta_bounded(
                        base_bytes,
                        &delta_payload,
                        self.limits,
                        &mut self.total_inflated,
                    )?;
                    (idx, *base_kind, reconstructed, depth, Some(base_oid))
                }
            };

            let oid = try_compute_object_oid(self.format, kind, &data)?;
            self.finish_entry(idx, oid, kind, Bytes::from(data), depth, delta_base)?;
        }

        Ok(())
    }

    fn finish_entry(
        &mut self,
        idx: usize,
        oid: Oid,
        kind: ObjectKind,
        data: Bytes,
        depth: usize,
        delta_base: Option<Oid>,
    ) -> Result<(), GitError> {
        let uncompressed_len = data.len() as u64;
        fsck_object(oid, kind, &data, self.format)?;
        if kind == ObjectKind::Commit && self.seen_commits.insert(oid) {
            let row = extract_commit_row(oid, &data, self.format)?;
            self.commits.push((idx, row));
        }

        let ofs_children = std::mem::take(&mut self.ofs_waiting[idx]);
        let ref_children = self.ref_waiting.remove(&oid).unwrap_or_default();
        let remaining_deps = ofs_children.len() + ref_children.len();
        let stored_data = if remaining_deps > 0 || self.should_keep_bytes(kind) {
            Some(data)
        } else {
            None
        };

        self.resolved[idx] = Some(ResolvedEntry {
            oid,
            kind,
            uncompressed_len,
            data: stored_data,
            depth,
            delta_base,
            remaining_deps,
        });

        for child_idx in ofs_children.into_iter().chain(ref_children).rev() {
            self.ready.push(ReadyItem::DeltaFromEntry {
                idx: child_idx,
                base_idx: idx,
            });
        }

        Ok(())
    }

    fn into_resolved(
        mut self,
        pack_id: &str,
        appended_len: usize,
    ) -> Result<ResolvedPack, GitError> {
        let entry_count = self.entries.len();
        let total_capacity = entry_count + appended_len;
        let mut locations = Vec::with_capacity(total_capacity);
        let mut seen_location_oids = HashSet::with_capacity(total_capacity);
        let mut incoming_objects: HashMap<Oid, (ObjectKind, Bytes)> = HashMap::new();
        let mut incoming_blobs: HashSet<Oid> = HashSet::new();

        for (entry, res) in self.entries.iter().zip(self.resolved) {
            let res = res.ok_or_else(|| {
                GitError::Pack("unresolvable delta cycle or missing base in packfile".into())
            })?;
            if self.retain_structured {
                if res.kind == ObjectKind::Blob {
                    incoming_blobs.insert(res.oid);
                } else if let Some(data) = res.data {
                    incoming_objects.insert(res.oid, (res.kind, data));
                }
            }
            if seen_location_oids.insert(res.oid) {
                locations.push(PackLocation {
                    oid: res.oid,
                    kind: res.kind,
                    pack_id: pack_id.to_string(),
                    pack_offset: entry.offset,
                    compressed_len: entry.compressed_len,
                    uncompressed_len: res.uncompressed_len,
                    delta_base: res.delta_base,
                });
            }
        }

        self.commits.sort_unstable_by_key(|(idx, _)| *idx);
        let commits = self.commits.into_iter().map(|(_, row)| row).collect();

        Ok(ResolvedPack {
            pack_id: pack_id.to_string(),
            entry_count,
            format: self.format,
            limits: self.limits,
            commits,
            locations,
            seen_location_oids,
            incoming_objects,
            incoming_blobs,
        })
    }
}
