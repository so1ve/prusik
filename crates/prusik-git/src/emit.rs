use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use prusik_ports::PackLocation;
use prusik_types::{ObjectFormat, ObjectKind, Oid, PackLimits};

use crate::delta::apply_delta_bounded;
use crate::error::GitError;
use crate::pack_format::{
    RawEntryKind, begin_pack, compress_entry, decode_entry_header, empty_pack, encode_entry_header,
    encode_ofs_delta_offset, estimate_pack_capacity, finish_pack, inflate_bounded,
    validate_delta_base,
};
use crate::reader::PackObjectReader;

/// Options controlling [`emit_pack_from_locations`].
#[derive(Debug, Clone, Copy, Default)]
pub struct EmitPackOptions<'a> {
    /// When `Some(pack_id)`, records exact output [`PackLocation`] metadata
    /// and enforces `limits.check_pack_bytes` while emitting.
    pub record_pack_id: Option<&'a str>,
    /// When `true`, encodes in-pack deltas as `OFS_DELTA` (type 6) using the
    /// already-emitted base offset instead of `REF_DELTA` (type 7).
    pub allow_ofs_delta: bool,
    /// Optional set of base OIDs confirmed to be held by the client
    /// (`thin-pack` mode). Deltas whose base is in `thin_bases` are emitted as
    /// `REF_DELTA` without including the base object in the output pack.
    pub thin_bases: Option<&'a HashSet<Oid>>,
}

/// Result of emitting a Git PACK v2 via [`emit_pack_from_locations`].
pub struct EmittedPack {
    pub pack_bytes: Bytes,
    pub checksum: Oid,
    /// Populated when `opts.record_pack_id` is `Some(_)`; empty otherwise.
    pub locations: Vec<PackLocation>,
}

/// Orders `oids` so every in-pack delta base precedes its dependents, tracking
/// emitted delta chain depth and breaking cycles or chains exceeding
/// `max_delta_depth`.
///
/// Returns `(ordered, cycle_breaks, depth_breaks, thin_roots_needed)`:
/// - `cycle_breaks`: OIDs whose in-pack `delta_base` edge closes a metadata
///   cycle and must be reconstructed via `reader.read_batch`.
/// - `depth_breaks`: OIDs whose in-pack delta chain would exceed
///   `max_delta_depth`; reconstructing them as full base entries resets their
///   emitted depth to 0 so downstream deltas stay within `max_delta_depth`.
/// - `thin_roots_needed`: external `thin_bases` OIDs needed only to materialize
///   a `depth_breaks` entry whose chain starts at a thin base.
fn order_oids_base_first(
    oids: &[Oid],
    loc_by_oid: &HashMap<Oid, PackLocation>,
    max_delta_depth: usize,
    thin_bases: Option<&HashSet<Oid>>,
) -> (Vec<Oid>, HashSet<Oid>, HashSet<Oid>, HashSet<Oid>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Visit {
        Visiting,
        Done(usize),
    }

    let mut state: HashMap<Oid, Visit> = HashMap::with_capacity(oids.len());
    let mut ordered: Vec<Oid> = Vec::with_capacity(oids.len());
    let mut cycle_breaks: HashSet<Oid> = HashSet::new();
    let mut depth_breaks: HashSet<Oid> = HashSet::new();
    let mut thin_roots_needed: HashSet<Oid> = HashSet::new();

    for &start in oids {
        if state.contains_key(&start) {
            continue;
        }
        let mut chain = Vec::new();
        let mut cur = start;
        let mut base_depth: Option<usize> = None;
        let mut thin_root: Option<Oid> = None;

        loop {
            match state.get(&cur) {
                Some(&Visit::Done(depth)) => {
                    base_depth = Some(depth);
                    break;
                }
                Some(Visit::Visiting) => {
                    if let Some(&prev) = chain.last() {
                        cycle_breaks.insert(prev);
                    }
                    break;
                }
                None => {
                    state.insert(cur, Visit::Visiting);
                    chain.push(cur);
                    let next_base = loc_by_oid
                        .get(&cur)
                        .and_then(|l| l.delta_base)
                        .filter(|base| *base != cur);
                    match next_base {
                        Some(base) if loc_by_oid.contains_key(&base) => cur = base,
                        Some(base) if thin_bases.is_some_and(|tb| tb.contains(&base)) => {
                            base_depth = Some(0);
                            thin_root = Some(base);
                            break;
                        }
                        _ => break,
                    }
                }
            }
        }

        let mut hit_depth_break = false;
        while let Some(oid) = chain.pop() {
            let emitted_depth = match base_depth {
                None => 0,
                Some(prev_depth) => {
                    let next_depth = prev_depth.saturating_add(1);
                    if next_depth > max_delta_depth {
                        depth_breaks.insert(oid);
                        hit_depth_break = true;
                        0
                    } else {
                        next_depth
                    }
                }
            };
            state.insert(oid, Visit::Done(emitted_depth));
            ordered.push(oid);
            base_depth = Some(emitted_depth);
        }
        if hit_depth_break && let Some(root) = thin_root {
            thin_roots_needed.insert(root);
        }
    }

    (ordered, cycle_breaks, depth_breaks, thin_roots_needed)
}

struct UnwoundDeltaChain {
    base: (ObjectKind, Bytes),
    deltas: Vec<(Oid, Vec<u8>)>,
}

/// Reconstructs `depth_breaks` objects from already-fetched `raw_entries` and
/// `reconstructed` objects in base-first `ordered` sequence.
///
/// Each broken node is at most `limits.max_delta_depth + 1` hops from an
/// already-materialized base or prior depth-break node, so this avoids both
/// redundant storage RPCs and `DeltaDepth` failures on cross-pack chains whose
/// raw metadata depth exceeds `limits.max_delta_depth`.
struct DepthBreakMaterializer<'a> {
    loc_by_oid: &'a HashMap<Oid, PackLocation>,
    raw_entries: &'a HashMap<Oid, Bytes>,
    reconstructed: &'a mut HashMap<Oid, (ObjectKind, Bytes)>,
    materialized: HashMap<Oid, (ObjectKind, Bytes)>,
    total_inflated: u64,
    format: ObjectFormat,
    limits: PackLimits,
}

impl DepthBreakMaterializer<'_> {
    fn materialize_all(
        &mut self,
        ordered: &[Oid],
        depth_breaks: &HashSet<Oid>,
    ) -> Result<(), GitError> {
        for &target in ordered {
            if !depth_breaks.contains(&target) || self.reconstructed.contains_key(&target) {
                continue;
            }
            let UnwoundDeltaChain {
                base: mut current_obj,
                deltas: mut delta_stack,
            } = self.unwind_delta_chain(target)?;
            while let Some((oid, delta)) = delta_stack.pop() {
                let data = apply_delta_bounded(
                    &current_obj.1,
                    &delta,
                    self.limits,
                    &mut self.total_inflated,
                )?;
                current_obj = (current_obj.0, Bytes::from(data));
                self.materialized.insert(oid, current_obj.clone());
            }
            self.reconstructed.insert(target, current_obj);
        }

        Ok(())
    }

    /// Walks backwards from `target` to the nearest already-materialized or
    /// raw base object.
    fn unwind_delta_chain(&mut self, target: Oid) -> Result<UnwoundDeltaChain, GitError> {
        let max_hops = self.limits.max_delta_depth.saturating_add(1);
        let mut delta_stack: Vec<(Oid, Vec<u8>)> = Vec::new();
        let mut cur = target;

        loop {
            if let Some(obj) = self
                .reconstructed
                .get(&cur)
                .or_else(|| self.materialized.get(&cur))
                .cloned()
            {
                return Ok(UnwoundDeltaChain {
                    base: obj,
                    deltas: delta_stack,
                });
            }

            let raw = self
                .raw_entries
                .get(&cur)
                .ok_or(GitError::MissingObject(cur))?;
            let (entry_kind, declared_size, hdr_len) = decode_entry_header(raw, self.format)?;
            let (payload, _) = inflate_bounded(
                &raw[hdr_len..],
                declared_size,
                self.limits,
                &mut self.total_inflated,
            )?;

            if let RawEntryKind::Base(kind) = entry_kind {
                let obj = (kind, Bytes::from(payload));
                self.materialized.insert(cur, obj.clone());

                return Ok(UnwoundDeltaChain {
                    base: obj,
                    deltas: delta_stack,
                });
            }

            let loc = self
                .loc_by_oid
                .get(&cur)
                .ok_or(GitError::MissingObject(cur))?;
            let base_oid = validate_delta_base(loc, entry_kind)?;
            delta_stack.push((cur, payload));
            if delta_stack.len() > max_hops {
                return Err(GitError::CorruptObject {
                    oid: Some(target),
                    message: "in-pack delta chain exceeded depth-break bound".into(),
                });
            }
            cur = base_oid;
        }
    }
}

/// Emits a Git PACK v2 for `oids` using zero-decompress raw copying for
/// non-delta base entries and bounded-depth in-pack (or optional `thin-pack`)
/// deltas.
///
/// Deltas whose base is present in `loc_by_oid` (or in `opts.thin_bases`) and
/// whose emitted chain depth stays within `reader.limits().max_delta_depth`
/// are preserved without inflate/deflate:
/// - In-pack deltas emit `OFS_DELTA` when `opts.allow_ofs_delta` is `true`, or
///   `REF_DELTA` otherwise.
/// - External `thin_bases` deltas always emit `REF_DELTA`.
///
/// Only deltas whose base is absent, breaks a metadata cycle, or exceeds
/// `max_delta_depth` are reconstructed and written as standalone base entries.
pub async fn emit_pack_from_locations(
    reader: &PackObjectReader,
    oids: &[Oid],
    loc_by_oid: &HashMap<Oid, PackLocation>,
    opts: EmitPackOptions<'_>,
) -> Result<EmittedPack, GitError> {
    let format = reader.format();
    let limits = reader.limits();
    if oids.is_empty() {
        let (pack_bytes, checksum) = empty_pack(format);
        return Ok(EmittedPack {
            pack_bytes,
            checksum,
            locations: Vec::new(),
        });
    }

    let count = u32::try_from(oids.len())
        .map_err(|_| GitError::Pack("pack object count overflows u32".into()))?;

    let (ordered, cycle_breaks, depth_breaks, thin_roots_needed) =
        order_oids_base_first(oids, loc_by_oid, limits.max_delta_depth, opts.thin_bases);

    let mut raw_copy_locs: Vec<PackLocation> = Vec::with_capacity(ordered.len());
    let mut external_reconstruct_oids: Vec<Oid> = Vec::new();
    for &oid in &ordered {
        let loc = loc_by_oid.get(&oid).ok_or(GitError::MissingObject(oid))?;
        let has_usable_base = loc.delta_base.is_some_and(|base| {
            base != oid
                && !cycle_breaks.contains(&oid)
                && (loc_by_oid.contains_key(&base)
                    || opts.thin_bases.is_some_and(|tb| tb.contains(&base)))
        });
        if loc.delta_base.is_none() || has_usable_base {
            raw_copy_locs.push(loc.clone());
        } else {
            external_reconstruct_oids.push(oid);
        }
    }

    let raw_entries = if !raw_copy_locs.is_empty() {
        reader.read_raw_entries(&raw_copy_locs).await?
    } else {
        HashMap::new()
    };

    let mut reconstructed = if !external_reconstruct_oids.is_empty() {
        reader.read_batch(&external_reconstruct_oids).await?
    } else {
        HashMap::new()
    };

    if !depth_breaks.is_empty() {
        let materialized = if !thin_roots_needed.is_empty() {
            let roots: Vec<Oid> = thin_roots_needed.into_iter().collect();
            reader.read_batch(&roots).await?
        } else {
            HashMap::new()
        };
        DepthBreakMaterializer {
            loc_by_oid,
            raw_entries: &raw_entries,
            reconstructed: &mut reconstructed,
            materialized,
            total_inflated: 0,
            format,
            limits,
        }
        .materialize_all(&ordered, &depth_breaks)?;
    }

    let capacity =
        estimate_pack_capacity(ordered.iter().filter_map(|oid| loc_by_oid.get(oid)), format);
    let mut out = begin_pack(count, capacity);
    let mut new_locations = match opts.record_pack_id {
        Some(_) => Vec::with_capacity(ordered.len()),
        None => Vec::new(),
    };
    let mut emitted_offsets: HashMap<Oid, u64> = if opts.allow_ofs_delta {
        HashMap::with_capacity(ordered.len())
    } else {
        HashMap::new()
    };

    for &oid in &ordered {
        let loc = loc_by_oid.get(&oid).ok_or(GitError::MissingObject(oid))?;
        let offset = out.len() as u64;

        let (kind, uncompressed_len, delta_base) =
            if let Some((reconstructed_kind, bytes)) = reconstructed.get(&oid) {
                compress_entry(*reconstructed_kind, bytes, &mut out)?;
                (*reconstructed_kind, bytes.len() as u64, None)
            } else {
                let raw = raw_entries.get(&oid).ok_or(GitError::MissingObject(oid))?;
                if loc.delta_base.is_some() {
                    let (raw_kind, declared_size, hdr_len) = decode_entry_header(raw, format)?;
                    if let RawEntryKind::Base(disk_kind) = raw_kind {
                        out.extend_from_slice(raw);
                        (disk_kind, loc.uncompressed_len, None)
                    } else {
                        let base_oid = validate_delta_base(loc, raw_kind)?;
                        if opts.allow_ofs_delta
                            && let Some(&base_offset) = emitted_offsets.get(&base_oid)
                            && let Some(back_offset) = offset.checked_sub(base_offset)
                            && back_offset > 0
                        {
                            encode_entry_header(6, declared_size, &mut out);
                            encode_ofs_delta_offset(back_offset, &mut out);
                            out.extend_from_slice(&raw[hdr_len..]);
                        } else {
                            match raw_kind {
                                RawEntryKind::RefDelta { .. } => out.extend_from_slice(raw),
                                RawEntryKind::OfsDelta { .. } => {
                                    encode_entry_header(7, declared_size, &mut out);
                                    out.extend_from_slice(base_oid.as_bytes());
                                    out.extend_from_slice(&raw[hdr_len..]);
                                }
                                RawEntryKind::Base(_) => unreachable!("handled above"),
                            }
                        }
                        (loc.kind, loc.uncompressed_len, Some(base_oid))
                    }
                } else {
                    // Fast-path: verbatim copy of raw compressed non-delta base
                    // entry (zero inflate/deflate, no entry-header re-decode).
                    out.extend_from_slice(raw);
                    (loc.kind, loc.uncompressed_len, None)
                }
            };

        if opts.allow_ofs_delta {
            emitted_offsets.insert(oid, offset);
        }

        if let Some(pack_id) = opts.record_pack_id {
            limits.check_pack_bytes((out.len() + format.hash_len()) as u64)?;
            let compressed_len = (out.len() as u64) - offset;
            new_locations.push(PackLocation {
                oid,
                kind,
                pack_id: pack_id.to_string(),
                pack_offset: offset,
                compressed_len,
                uncompressed_len,
                delta_base,
            });
        }
    }

    let (pack_bytes, checksum) = finish_pack(format, out)?;
    Ok(EmittedPack {
        pack_bytes,
        checksum,
        locations: new_locations,
    })
}
