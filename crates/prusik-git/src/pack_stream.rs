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
    hash_len: usize,
    limits: PackLimits,
    total_pack_bytes: u64,
    total_inflated_bytes: u64,
    state: PackFramerState,
    objects_remaining: u32,
}

enum PackFramerState {
    Header {
        buf: [u8; 12],
        filled: usize,
    },
    EntryHeader {
        first_byte: bool,
        obj_type: u8,
        declared_size: u64,
        shift: u32,
    },
    OfsDeltaOffset {
        first_byte: bool,
        back_offset: u64,
        declared_size: u64,
    },
    RefDeltaBase {
        remaining: usize,
        declared_size: u64,
    },
    Zlib {
        decomp: Box<Decompress>,
        declared_size: u64,
    },
    Trailer {
        remaining: usize,
    },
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
            hash_len: format.hash_len(),
            limits,
            total_pack_bytes: 0,
            total_inflated_bytes: 0,
            state: PackFramerState::Header {
                buf: [0u8; 12],
                filled: 0,
            },
            objects_remaining: 0,
        }
    }

    fn account_pack_bytes(&mut self, delta: usize) -> Result<(), GitError> {
        self.total_pack_bytes = self.total_pack_bytes.saturating_add(delta as u64);
        self.limits.check_pack_bytes(self.total_pack_bytes)?;
        Ok(())
    }

    pub fn feed(&mut self, input: &[u8]) -> Result<PackFeedStatus, GitError> {
        let mut pos = 0usize;
        let mut scratch = [0u8; 8192];

        loop {
            let prev_pos = pos;
            match &mut self.state {
                PackFramerState::Done => {
                    return Ok(PackFeedStatus::Done { consumed: pos });
                }
                PackFramerState::Header { buf, filled } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let take = (12 - *filled).min(input.len() - pos);
                    buf[*filled..*filled + take].copy_from_slice(&input[pos..pos + take]);
                    *filled += take;
                    pos += take;
                    let completed_header = (*filled == 12).then_some(*buf);
                    self.account_pack_bytes(pos - prev_pos)?;
                    if let Some(hdr) = completed_header {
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
                        self.state = if count == 0 {
                            PackFramerState::Trailer {
                                remaining: self.hash_len,
                            }
                        } else {
                            PackFramerState::EntryHeader {
                                first_byte: true,
                                obj_type: 0,
                                declared_size: 0,
                                shift: 0,
                            }
                        };
                    }
                }
                PackFramerState::EntryHeader {
                    first_byte,
                    obj_type,
                    declared_size,
                    shift,
                } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let byte = input[pos];
                    pos += 1;
                    if *first_byte {
                        let kind = (byte >> 4) & 0x07;
                        if matches!(kind, 0 | 5) {
                            return Err(GitError::Pack(format!("invalid pack entry type {kind}")));
                        }
                        *obj_type = kind;
                        *declared_size = u64::from(byte & 0x0f);
                        *shift = 4;
                        *first_byte = false;
                    } else {
                        let bits = u64::from(byte & 0x7f);
                        if *shift >= 64 || (*shift > 57 && (bits >> (64 - *shift)) != 0) {
                            return Err(GitError::Pack(
                                "pack entry size varint overflow".to_owned(),
                            ));
                        }
                        *declared_size |= bits << *shift;
                        *shift += 7;
                    }
                    let finished = byte & 0x80 == 0;
                    let kind = *obj_type;
                    let size = *declared_size;
                    self.account_pack_bytes(pos - prev_pos)?;
                    if finished {
                        self.limits.check_object_bytes(size)?;
                        self.limits.check_total_inflated_bytes(
                            self.total_inflated_bytes.saturating_add(size),
                        )?;
                        self.state = match kind {
                            6 => PackFramerState::OfsDeltaOffset {
                                first_byte: true,
                                back_offset: 0,
                                declared_size: size,
                            },
                            7 => PackFramerState::RefDeltaBase {
                                remaining: self.hash_len,
                                declared_size: size,
                            },
                            _ => PackFramerState::Zlib {
                                decomp: Box::new(Decompress::new(true)),
                                declared_size: size,
                            },
                        };
                    }
                }
                PackFramerState::OfsDeltaOffset {
                    first_byte,
                    back_offset,
                    declared_size,
                } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let byte = input[pos];
                    pos += 1;
                    if *first_byte {
                        *back_offset = u64::from(byte & 0x7f);
                        *first_byte = false;
                    } else {
                        *back_offset = back_offset
                            .checked_add(1)
                            .and_then(|v| v.checked_mul(128))
                            .ok_or_else(|| {
                                GitError::Pack("pack OFS_DELTA offset varint overflow".to_owned())
                            })?
                            | u64::from(byte & 0x7f);
                    }
                    let finished = byte & 0x80 == 0;
                    let offset = *back_offset;
                    let size = *declared_size;
                    self.account_pack_bytes(pos - prev_pos)?;
                    if finished {
                        if offset == 0 {
                            return Err(GitError::Pack(
                                "pack OFS_DELTA back offset must be positive".to_owned(),
                            ));
                        }
                        self.state = PackFramerState::Zlib {
                            decomp: Box::new(Decompress::new(true)),
                            declared_size: size,
                        };
                    }
                }
                PackFramerState::RefDeltaBase {
                    remaining,
                    declared_size,
                } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let take = (*remaining).min(input.len() - pos);
                    *remaining -= take;
                    pos += take;
                    let done_base = *remaining == 0;
                    let size = *declared_size;
                    self.account_pack_bytes(pos - prev_pos)?;
                    if done_base {
                        self.state = PackFramerState::Zlib {
                            decomp: Box::new(Decompress::new(true)),
                            declared_size: size,
                        };
                    }
                }
                PackFramerState::Zlib {
                    decomp,
                    declared_size,
                } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let before_in = decomp.total_in();
                    let before_out = decomp.total_out();
                    let status = decomp
                        .decompress(&input[pos..], &mut scratch, FlushDecompress::None)
                        .map_err(|err| GitError::Pack(format!("pack zlib stream error: {err}")))?;
                    let consumed_in = (decomp.total_in() - before_in) as usize;
                    let produced_out = decomp.total_out() - before_out;
                    let total_entry_out = decomp.total_out();
                    let expected_size = *declared_size;
                    pos += consumed_in;

                    self.account_pack_bytes(pos - prev_pos)?;
                    self.total_inflated_bytes =
                        self.total_inflated_bytes.saturating_add(produced_out);

                    if total_entry_out > expected_size {
                        return Err(GitError::Pack(format!(
                            "pack entry inflated bytes {total_entry_out} exceed declared size {expected_size}"
                        )));
                    }
                    self.limits
                        .check_total_inflated_bytes(self.total_inflated_bytes)?;

                    match status {
                        FlateStatus::StreamEnd => {
                            if total_entry_out != expected_size {
                                return Err(GitError::Pack(format!(
                                    "pack entry inflated size {total_entry_out} does not match declared size {expected_size}"
                                )));
                            }
                            self.objects_remaining -= 1;
                            self.state = if self.objects_remaining == 0 {
                                PackFramerState::Trailer {
                                    remaining: self.hash_len,
                                }
                            } else {
                                PackFramerState::EntryHeader {
                                    first_byte: true,
                                    obj_type: 0,
                                    declared_size: 0,
                                    shift: 0,
                                }
                            };
                        }
                        FlateStatus::Ok => {}
                        FlateStatus::BufError => {
                            if consumed_in == 0 && produced_out == 0 {
                                return Ok(PackFeedStatus::NeedMore);
                            }
                        }
                    }
                }
                PackFramerState::Trailer { remaining } => {
                    if pos >= input.len() {
                        return Ok(PackFeedStatus::NeedMore);
                    }
                    let take = (*remaining).min(input.len() - pos);
                    *remaining -= take;
                    pos += take;
                    let done_trailer = *remaining == 0;
                    self.account_pack_bytes(pos - prev_pos)?;
                    if done_trailer {
                        self.state = PackFramerState::Done;
                        return Ok(PackFeedStatus::Done { consumed: pos });
                    }
                }
            }
        }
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
