use flate2::{Decompress, FlushDecompress, Status as FlateStatus};
use prusik_types::{ObjectFormat, PackLimits};

use crate::error::GitError;
use crate::pack_format::{EntryHeaderDecoder, OfsDeltaDecoder, PACK_HEADER_LEN, parse_pack_header};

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
    objects_remaining: u32,
    state: PackFramerState,
}

enum PackFramerState {
    Header {
        buf: [u8; PACK_HEADER_LEN],
        filled: usize,
    },
    EntryHeader(EntryHeaderDecoder),
    OfsDeltaOffset {
        decoder: OfsDeltaDecoder,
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

impl PackFramerState {
    fn zlib(declared_size: u64) -> Self {
        Self::Zlib {
            decomp: Box::new(Decompress::new(true)),
            declared_size,
        }
    }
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
            objects_remaining: 0,
            state: PackFramerState::Header {
                buf: [0u8; PACK_HEADER_LEN],
                filled: 0,
            },
        }
    }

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
            PackFramerState::EntryHeader(EntryHeaderDecoder::new())
        }
    }

    fn skip_bytes(
        &mut self,
        remaining: &mut usize,
        input: &[u8],
        pos: &mut usize,
    ) -> Result<bool, GitError> {
        let take = (*remaining).min(input.len() - *pos);
        *remaining -= take;
        *pos += take;
        self.account_pack_bytes(take)?;

        Ok(*remaining == 0)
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

            let next_state = match &mut self.state {
                PackFramerState::Header { buf, filled } => {
                    let take = (PACK_HEADER_LEN - *filled).min(input.len() - pos);
                    buf[*filled..*filled + take].copy_from_slice(&input[pos..pos + take]);
                    *filled += take;
                    pos += take;

                    let completed = (*filled == PACK_HEADER_LEN).then_some(*buf);
                    self.account_pack_bytes(take)?;

                    if let Some(hdr) = completed {
                        self.objects_remaining = parse_pack_header(&hdr, self.limits)?;
                        Some(self.next_entry_or_trailer())
                    } else {
                        None
                    }
                }

                PackFramerState::EntryHeader(decoder) => {
                    let byte = input[pos];
                    pos += 1;
                    let finished = decoder.push_byte(byte)?;
                    self.account_pack_bytes(1)?;

                    if let Some((obj_type, size)) = finished {
                        self.limits.check_object_bytes(size)?;
                        self.limits.check_total_inflated_bytes(
                            self.total_inflated_bytes.saturating_add(size),
                        )?;

                        Some(match obj_type {
                            6 => PackFramerState::OfsDeltaOffset {
                                decoder: OfsDeltaDecoder::new(),
                                declared_size: size,
                            },
                            7 => PackFramerState::RefDeltaBase {
                                remaining: self.hash_len,
                                declared_size: size,
                            },
                            _ => PackFramerState::zlib(size),
                        })
                    } else {
                        None
                    }
                }

                PackFramerState::OfsDeltaOffset {
                    decoder,
                    declared_size,
                } => {
                    let byte = input[pos];
                    pos += 1;
                    let declared_size = *declared_size;
                    let finished = decoder.push_byte(byte)?;
                    self.account_pack_bytes(1)?;

                    finished.map(|_| PackFramerState::zlib(declared_size))
                }

                PackFramerState::RefDeltaBase {
                    remaining,
                    declared_size,
                } => {
                    let mut rem = *remaining;
                    let declared_size = *declared_size;
                    let done = self.skip_bytes(&mut rem, input, &mut pos)?;
                    if let PackFramerState::RefDeltaBase { remaining, .. } = &mut self.state {
                        *remaining = rem;
                    }

                    done.then(|| PackFramerState::zlib(declared_size))
                }

                PackFramerState::Zlib { .. } => {
                    let Some(next) = self.step_zlib(input, &mut pos, &mut scratch)? else {
                        return Ok(PackFeedStatus::NeedMore);
                    };
                    next
                }

                PackFramerState::Trailer { remaining } => {
                    let mut rem = *remaining;
                    let done = self.skip_bytes(&mut rem, input, &mut pos)?;
                    if let PackFramerState::Trailer { remaining } = &mut self.state {
                        *remaining = rem;
                    }

                    if done {
                        self.state = PackFramerState::Done;
                        return Ok(PackFeedStatus::Done { consumed: pos });
                    }

                    None
                }

                PackFramerState::Done => unreachable!("checked before match"),
            };

            if let Some(next) = next_state {
                self.state = next;
            }
        }
    }

    /// Returns `Ok(None)` when more input is required, `Ok(Some(Some(next)))`
    /// on stream end, or `Ok(Some(None))` to keep decompressing.
    fn step_zlib(
        &mut self,
        input: &[u8],
        pos: &mut usize,
        scratch: &mut [u8; 8192],
    ) -> Result<Option<Option<PackFramerState>>, GitError> {
        let PackFramerState::Zlib {
            decomp,
            declared_size,
        } = &mut self.state
        else {
            unreachable!();
        };

        let declared_size = *declared_size;
        let before_in = decomp.total_in();
        let before_out = decomp.total_out();
        let status = decomp
            .decompress(&input[*pos..], scratch, FlushDecompress::None)
            .map_err(|err| GitError::Pack(format!("pack zlib stream error: {err}")))?;

        let consumed_in = (decomp.total_in() - before_in) as usize;
        let produced_out = decomp.total_out() - before_out;
        let total_entry_out = decomp.total_out();
        *pos += consumed_in;

        self.account_pack_bytes(consumed_in)?;
        self.total_inflated_bytes = self.total_inflated_bytes.saturating_add(produced_out);

        if total_entry_out > declared_size {
            return Err(GitError::Pack(format!(
                "pack entry inflated bytes {total_entry_out} exceed declared size {declared_size}"
            )));
        }

        self.limits
            .check_total_inflated_bytes(self.total_inflated_bytes)?;

        match status {
            FlateStatus::StreamEnd => {
                if total_entry_out != declared_size {
                    return Err(GitError::Pack(format!(
                        "pack entry inflated size {total_entry_out} does not match declared size {declared_size}"
                    )));
                }

                self.objects_remaining -= 1;
                Ok(Some(Some(self.next_entry_or_trailer())))
            }
            FlateStatus::Ok | FlateStatus::BufError if consumed_in == 0 && produced_out == 0 => {
                Ok(None)
            }
            FlateStatus::Ok | FlateStatus::BufError => Ok(Some(None)),
        }
    }
}

#[cfg(test)]
mod tests {
    use prusik_testutil::git_fixtures::zlib_compress;
    use prusik_testutil::write_pack_from_objects;
    use prusik_types::{ObjectKind, PackLimitExceeded};

    use super::*;
    use crate::pack_format::{begin_pack, empty_pack, encode_entry_header};

    #[test]
    fn pack_stream_framer_handles_empty_sha1_sha256_and_byte_by_byte_packs() {
        let limits = PackLimits::native_default();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let (empty, _) = empty_pack(format);
            assert_eq!(
                PackStreamFramer::new(format, limits).feed(&empty).unwrap(),
                PackFeedStatus::Done {
                    consumed: empty.len()
                }
            );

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
        type LimitCase = (Vec<u8>, PackLimits, fn(&PackLimitExceeded) -> bool);

        let default = PackLimits::native_default();
        let tight = PackLimits {
            max_object_bytes: 4096,
            max_total_inflated_bytes: 8192,
            max_objects: 2,
            max_pack_bytes: 1024,
            max_delta_depth: 50,
        };
        let entry = |kind: u8, size: u64, tail: &[u8]| {
            let mut buf = begin_pack(1, 64);
            encode_entry_header(kind, size, &mut buf);
            buf.extend_from_slice(tail);

            buf
        };

        let mut bad_size_varint = begin_pack(1, 32);
        bad_size_varint.push(0x80 | (3 << 4) | 0x0f);
        bad_size_varint.extend_from_slice(&[0xff; 10]);

        for payload in [
            entry(3, 64, &zlib_compress(&vec![0u8; 1024 * 1024])),
            entry(3, 100, &zlib_compress(b"hello")),
            bad_size_varint,
            entry(6, 4, &[0x00]),
            entry(6, 4, &[0xff; 10]),
            entry(6, 4, &[0x80; 11]),
        ] {
            assert!(matches!(
                PackStreamFramer::new(ObjectFormat::Sha1, default).feed(&payload),
                Err(GitError::Pack(_))
            ));
        }

        let (two_blob_pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, &[b'a'; 600]),
                (ObjectKind::Blob, &[b'b'; 600]),
            ],
        );

        let limit_cases: &[LimitCase] = &[
            (entry(3, 8192, &[]), tight, |e| {
                matches!(e, PackLimitExceeded::ObjectBytes { .. })
            }),
            (begin_pack(3, 12), tight, |e| {
                matches!(e, PackLimitExceeded::Objects { .. })
            }),
            (
                two_blob_pack.to_vec(),
                PackLimits {
                    max_object_bytes: 1000,
                    max_total_inflated_bytes: 1000,
                    ..default
                },
                |e| matches!(e, PackLimitExceeded::TotalInflatedBytes { .. }),
            ),
            (
                two_blob_pack.to_vec(),
                PackLimits {
                    max_pack_bytes: 20,
                    ..default
                },
                |e| matches!(e, PackLimitExceeded::PackBytes { .. }),
            ),
        ];

        for (payload, limits, check) in limit_cases {
            let err = PackStreamFramer::new(ObjectFormat::Sha1, *limits)
                .feed(payload)
                .unwrap_err();
            assert!(matches!(err, GitError::LimitExceeded(ref e) if check(e)));
        }
    }
}
