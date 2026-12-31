use flate2::{Decompress, FlushDecompress, Status as FlateStatus};
use prusik_types::{ObjectFormat, PackLimits};

use crate::error::GitError;
use crate::pack::{PACK_MAGIC, PACK_VERSION};

/// Incremental, O(1)-RAM Git packfile stream boundary detector with strict
/// [`PackLimits`] enforcement.
///
/// Over SSH, `git send-pack` writes the packfile and immediately waits for
/// `report-status` without closing stdin. This framer tracks entry headers,
/// varint bounds, and zlib stream boundaries using a fixed 8 KiB scratch buffer
/// so a streaming upload terminates on the exact final checksum byte without
/// buffering the packfile in memory, deadlocking on EOF, or allowing zlib bombs
/// / varint DoS to spin the runtime.
pub struct PackStreamFramer {
    counters: FramerCounters,
    state: PackFramerState,
}

struct FramerCounters {
    hash_len: usize,
    limits: PackLimits,
    total_pack_bytes: u64,
    total_inflated_bytes: u64,
    objects_remaining: u32,
}

struct HeaderState {
    buf: [u8; 12],
    filled: usize,
}

struct EntryHeaderState {
    first_byte: bool,
    obj_type: u8,
    declared_size: u64,
    shift: u32,
}

impl EntryHeaderState {
    const fn initial() -> Self {
        Self {
            first_byte: true,
            obj_type: 0,
            declared_size: 0,
            shift: 0,
        }
    }
}

struct OfsDeltaState {
    first_byte: bool,
    back_offset: u64,
    declared_size: u64,
}

struct RefDeltaState {
    remaining: usize,
    declared_size: u64,
}

struct ZlibState {
    decomp: Box<Decompress>,
    declared_size: u64,
}

impl ZlibState {
    fn new(declared_size: u64) -> Self {
        Self {
            decomp: Box::new(Decompress::new(true)),
            declared_size,
        }
    }
}

enum PackFramerState {
    Header(HeaderState),
    EntryHeader(EntryHeaderState),
    OfsDeltaOffset(OfsDeltaState),
    RefDeltaBase(RefDeltaState),
    Zlib(ZlibState),
    Trailer { remaining: usize },
    Done,
}

enum StepOutcome {
    Stay,
    NeedMore,
    Transition(PackFramerState),
    Done,
}

/// Result of feeding a chunk into [`PackStreamFramer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackFeedStatus {
    /// Need more bytes from the input stream.
    NeedMore,
    /// Packfile ended cleanly at `consumed` bytes within the fed slice.
    Done { consumed: usize },
}

impl PackStreamFramer {
    pub fn new(format: ObjectFormat, limits: PackLimits) -> Self {
        Self {
            counters: FramerCounters {
                hash_len: format.hash_len(),
                limits,
                total_pack_bytes: 0,
                total_inflated_bytes: 0,
                objects_remaining: 0,
            },
            state: PackFramerState::Header(HeaderState {
                buf: [0u8; 12],
                filled: 0,
            }),
        }
    }

    pub fn feed(&mut self, input: &[u8]) -> Result<PackFeedStatus, GitError> {
        let mut pos = 0usize;
        let mut scratch = [0u8; 8192];

        loop {
            if matches!(self.state, PackFramerState::Done) {
                return Ok(PackFeedStatus::Done { consumed: pos });
            }
            if pos >= input.len() {
                return Ok(PackFeedStatus::NeedMore);
            }

            let outcome = match &mut self.state {
                PackFramerState::Header(state) => self.counters.step_header(state, input, &mut pos),
                PackFramerState::EntryHeader(state) => {
                    self.counters.step_entry_header(state, input, &mut pos)
                }
                PackFramerState::OfsDeltaOffset(state) => {
                    self.counters.step_ofs_delta_offset(state, input, &mut pos)
                }
                PackFramerState::RefDeltaBase(state) => {
                    self.counters.step_ref_delta_base(state, input, &mut pos)
                }
                PackFramerState::Zlib(state) => {
                    self.counters
                        .step_zlib(state, input, &mut pos, &mut scratch)
                }
                PackFramerState::Trailer { remaining } => {
                    self.counters.step_trailer(remaining, input, &mut pos)
                }
                PackFramerState::Done => unreachable!("checked before match"),
            }?;

            match outcome {
                StepOutcome::Stay => {}
                StepOutcome::NeedMore => return Ok(PackFeedStatus::NeedMore),
                StepOutcome::Transition(next) => self.state = next,
                StepOutcome::Done => {
                    self.state = PackFramerState::Done;

                    return Ok(PackFeedStatus::Done { consumed: pos });
                }
            }
        }
    }
}

impl FramerCounters {
    fn account_pack_bytes(&mut self, delta: usize) -> Result<(), GitError> {
        self.total_pack_bytes = self.total_pack_bytes.saturating_add(delta as u64);
        self.limits.check_pack_bytes(self.total_pack_bytes)?;

        Ok(())
    }

    fn next_entry_or_trailer(&self) -> PackFramerState {
        if self.objects_remaining == 0 {
            PackFramerState::Trailer {
                remaining: self.hash_len,
            }
        } else {
            PackFramerState::EntryHeader(EntryHeaderState::initial())
        }
    }

    fn step_header(
        &mut self,
        state: &mut HeaderState,
        input: &[u8],
        pos: &mut usize,
    ) -> Result<StepOutcome, GitError> {
        let take = (12 - state.filled).min(input.len() - *pos);
        state.buf[state.filled..state.filled + take].copy_from_slice(&input[*pos..*pos + take]);
        state.filled += take;
        *pos += take;
        self.account_pack_bytes(take)?;

        if state.filled < 12 {
            return Ok(StepOutcome::Stay);
        }

        let hdr = state.buf;
        if &hdr[0..4] != PACK_MAGIC {
            return Err(GitError::Pack("invalid packfile magic".to_owned()));
        }
        let version = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        if version != PACK_VERSION {
            return Err(GitError::Pack(format!(
                "unsupported packfile version {version}"
            )));
        }
        let count = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        self.limits.check_objects(count as usize)?;
        self.objects_remaining = count;

        Ok(StepOutcome::Transition(self.next_entry_or_trailer()))
    }

    fn step_entry_header(
        &mut self,
        state: &mut EntryHeaderState,
        input: &[u8],
        pos: &mut usize,
    ) -> Result<StepOutcome, GitError> {
        let byte = input[*pos];
        *pos += 1;

        if state.first_byte {
            let kind = (byte >> 4) & 0x07;
            if matches!(kind, 0 | 5) {
                return Err(GitError::Pack(format!("invalid pack entry type {kind}")));
            }
            state.obj_type = kind;
            state.declared_size = u64::from(byte & 0x0f);
            state.shift = 4;
            state.first_byte = false;
        } else {
            let bits = u64::from(byte & 0x7f);
            if state.shift >= 64 || (state.shift > 57 && (bits >> (64 - state.shift)) != 0) {
                return Err(GitError::Pack("pack entry size varint overflow".to_owned()));
            }
            state.declared_size |= bits << state.shift;
            state.shift += 7;
        }
        self.account_pack_bytes(1)?;

        if byte & 0x80 != 0 {
            return Ok(StepOutcome::Stay);
        }

        let size = state.declared_size;
        self.limits.check_object_bytes(size)?;
        self.limits
            .check_total_inflated_bytes(self.total_inflated_bytes.saturating_add(size))?;

        let next = match state.obj_type {
            6 => PackFramerState::OfsDeltaOffset(OfsDeltaState {
                first_byte: true,
                back_offset: 0,
                declared_size: size,
            }),
            7 => PackFramerState::RefDeltaBase(RefDeltaState {
                remaining: self.hash_len,
                declared_size: size,
            }),
            _ => PackFramerState::Zlib(ZlibState::new(size)),
        };

        Ok(StepOutcome::Transition(next))
    }

    fn step_ofs_delta_offset(
        &mut self,
        state: &mut OfsDeltaState,
        input: &[u8],
        pos: &mut usize,
    ) -> Result<StepOutcome, GitError> {
        let byte = input[*pos];
        *pos += 1;

        if state.first_byte {
            state.back_offset = u64::from(byte & 0x7f);
            state.first_byte = false;
        } else {
            state.back_offset = state
                .back_offset
                .checked_add(1)
                .and_then(|v| v.checked_mul(128))
                .ok_or_else(|| {
                    GitError::Pack("pack OFS_DELTA offset varint overflow".to_owned())
                })?
                | u64::from(byte & 0x7f);
        }
        self.account_pack_bytes(1)?;

        if byte & 0x80 != 0 {
            return Ok(StepOutcome::Stay);
        }
        if state.back_offset == 0 {
            return Err(GitError::Pack(
                "pack OFS_DELTA back offset must be positive".to_owned(),
            ));
        }

        Ok(StepOutcome::Transition(PackFramerState::Zlib(
            ZlibState::new(state.declared_size),
        )))
    }

    fn step_ref_delta_base(
        &mut self,
        state: &mut RefDeltaState,
        input: &[u8],
        pos: &mut usize,
    ) -> Result<StepOutcome, GitError> {
        let take = state.remaining.min(input.len() - *pos);
        state.remaining -= take;
        *pos += take;
        self.account_pack_bytes(take)?;

        if state.remaining > 0 {
            return Ok(StepOutcome::Stay);
        }

        Ok(StepOutcome::Transition(PackFramerState::Zlib(
            ZlibState::new(state.declared_size),
        )))
    }

    fn step_zlib(
        &mut self,
        state: &mut ZlibState,
        input: &[u8],
        pos: &mut usize,
        scratch: &mut [u8; 8192],
    ) -> Result<StepOutcome, GitError> {
        let before_in = state.decomp.total_in();
        let before_out = state.decomp.total_out();
        let status = state
            .decomp
            .decompress(&input[*pos..], scratch, FlushDecompress::None)
            .map_err(|err| GitError::Pack(format!("pack zlib stream error: {err}")))?;
        let consumed_in = (state.decomp.total_in() - before_in) as usize;
        let produced_out = state.decomp.total_out() - before_out;
        let total_entry_out = state.decomp.total_out();
        *pos += consumed_in;

        self.account_pack_bytes(consumed_in)?;
        self.total_inflated_bytes = self.total_inflated_bytes.saturating_add(produced_out);

        if total_entry_out > state.declared_size {
            return Err(GitError::Pack(format!(
                "pack entry inflated bytes {total_entry_out} exceed declared size {}",
                state.declared_size
            )));
        }
        self.limits
            .check_total_inflated_bytes(self.total_inflated_bytes)?;

        match status {
            FlateStatus::StreamEnd => {
                if total_entry_out != state.declared_size {
                    return Err(GitError::Pack(format!(
                        "pack entry inflated size {total_entry_out} does not match declared size {}",
                        state.declared_size
                    )));
                }
                self.objects_remaining -= 1;

                Ok(StepOutcome::Transition(self.next_entry_or_trailer()))
            }
            FlateStatus::Ok | FlateStatus::BufError if consumed_in == 0 && produced_out == 0 => {
                Ok(StepOutcome::NeedMore)
            }
            FlateStatus::Ok | FlateStatus::BufError => Ok(StepOutcome::Stay),
        }
    }

    fn step_trailer(
        &mut self,
        remaining: &mut usize,
        input: &[u8],
        pos: &mut usize,
    ) -> Result<StepOutcome, GitError> {
        let take = (*remaining).min(input.len() - *pos);
        *remaining -= take;
        *pos += take;
        self.account_pack_bytes(take)?;

        if *remaining > 0 {
            return Ok(StepOutcome::Stay);
        }

        Ok(StepOutcome::Done)
    }
}

#[cfg(test)]
mod tests {
    use prusik_testutil::git_fixtures::zlib_compress;
    use prusik_testutil::write_pack_from_objects;
    use prusik_types::{ObjectKind, PackLimitExceeded};

    use super::*;
    use crate::pack::{begin_pack, empty_pack, encode_entry_header};

    #[test]
    fn pack_stream_framer_handles_empty_sha1_sha256_and_byte_by_byte_packs() {
        let limits = PackLimits::native_default();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let (empty, _) = empty_pack(format);
            let mut framer = PackStreamFramer::new(format, limits);
            assert_eq!(
                framer.feed(&empty).unwrap(),
                PackFeedStatus::Done {
                    consumed: empty.len()
                }
            );

            // Multi-object pack with trailing extra bytes, fed 1 byte at a
            // time.
            let (pack, _) = write_pack_from_objects(
                format,
                &[
                    (ObjectKind::Blob, b"hello prusik ssh\n"),
                    (ObjectKind::Blob, b"second blob content with more bytes"),
                ],
            );
            let mut with_trailing = pack.to_vec();
            with_trailing.extend_from_slice(b"EXTRA_TRAILING");

            let mut framer = PackStreamFramer::new(format, limits);
            let mut total_consumed = 0usize;
            for byte in with_trailing.chunks(1) {
                match framer.feed(byte).unwrap() {
                    PackFeedStatus::NeedMore => total_consumed += 1,
                    PackFeedStatus::Done { consumed } => {
                        total_consumed += consumed;
                        break;
                    }
                }
            }
            assert_eq!(total_consumed, pack.len());
        }
    }

    #[test]
    fn pack_stream_framer_rejects_zlib_bomb_size_mismatch_varint_overflow_and_caps() {
        let default_limits = PackLimits::native_default();
        let tight = PackLimits {
            max_object_bytes: 4096,
            max_total_inflated_bytes: 8192,
            max_objects: 2,
            max_pack_bytes: 1024,
            max_delta_depth: 50,
        };

        // 1. Zlib bomb: header claims 64 bytes, compressed stream inflates to 1
        //    MiB.
        let mut bomb = begin_pack(1, 1024);
        encode_entry_header(3, 64, &mut bomb);
        bomb.extend_from_slice(&zlib_compress(&vec![0u8; 1024 * 1024]));
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, default_limits);
        assert!(matches!(framer.feed(&bomb), Err(GitError::Pack(_))));

        // 2. Declared size exceeding `max_object_bytes` rejected immediately at
        //    header.
        let mut oversized_hdr = begin_pack(1, 32);
        encode_entry_header(3, 8192, &mut oversized_hdr);
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, tight);
        assert!(matches!(
            framer.feed(&oversized_hdr),
            Err(GitError::LimitExceeded(
                PackLimitExceeded::ObjectBytes { .. }
            ))
        ));

        // 3. Under-inflated entry (declared 100 bytes, actual 5 bytes) rejected
        //    on StreamEnd.
        let mut under = begin_pack(1, 64);
        encode_entry_header(3, 100, &mut under);
        under.extend_from_slice(&zlib_compress(b"hello"));
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, default_limits);
        assert!(matches!(framer.feed(&under), Err(GitError::Pack(_))));

        // 4. EntryHeader size varint overflow (10 continuation bytes).
        let mut bad_size_varint = begin_pack(1, 32);
        bad_size_varint.push(0x80 | (3 << 4) | 0x0f);
        bad_size_varint.extend_from_slice(&[0xff; 10]);
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, default_limits);
        assert!(matches!(
            framer.feed(&bad_size_varint),
            Err(GitError::Pack(_))
        ));

        // 5. OFS_DELTA zero back-offset and varint overflow.
        let mut zero_ofs = begin_pack(1, 32);
        encode_entry_header(6, 4, &mut zero_ofs);
        zero_ofs.push(0x00);
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, default_limits);
        assert!(matches!(framer.feed(&zero_ofs), Err(GitError::Pack(_))));

        let mut overflow_ofs = begin_pack(1, 32);
        encode_entry_header(6, 4, &mut overflow_ofs);
        overflow_ofs.extend_from_slice(&[0xff; 10]);
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, default_limits);
        assert!(matches!(framer.feed(&overflow_ofs), Err(GitError::Pack(_))));

        let mut zero_cont_ofs = begin_pack(1, 32);
        encode_entry_header(6, 4, &mut zero_cont_ofs);
        zero_cont_ofs.extend_from_slice(&[0x80; 11]);
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, default_limits);
        assert!(matches!(
            framer.feed(&zero_cont_ofs),
            Err(GitError::Pack(_))
        ));

        // 6. Object count exceeding `max_objects` rejected at header.
        let too_many_objs = begin_pack(3, 12);
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, tight);
        assert!(matches!(
            framer.feed(&too_many_objs),
            Err(GitError::LimitExceeded(PackLimitExceeded::Objects { .. }))
        ));

        // 7. Cumulative inflated bytes exceeding `max_total_inflated_bytes`.
        let (two_blob_pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, &[b'a'; 600]),
                (ObjectKind::Blob, &[b'b'; 600]),
            ],
        );
        let tight_inflated = PackLimits {
            max_object_bytes: 1000,
            max_total_inflated_bytes: 1000,
            max_objects: 10,
            max_pack_bytes: 100_000,
            max_delta_depth: 50,
        };
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, tight_inflated);
        assert!(matches!(
            framer.feed(&two_blob_pack),
            Err(GitError::LimitExceeded(
                PackLimitExceeded::TotalInflatedBytes { .. }
            ))
        ));

        // 8. Total compressed pack bytes exceeding `max_pack_bytes`.
        let tight_pack = PackLimits {
            max_pack_bytes: 20,
            ..default_limits
        };
        let mut framer = PackStreamFramer::new(ObjectFormat::Sha1, tight_pack);
        assert!(matches!(
            framer.feed(&two_blob_pack),
            Err(GitError::LimitExceeded(PackLimitExceeded::PackBytes { .. }))
        ));
    }
}
