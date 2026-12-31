use prusik_types::PackLimits;

use crate::error::GitError;

const INITIAL_ALLOC_CAP: usize = 64 * 1024;

/// Decodes a Git packfile delta header varint (7-bit little-endian
/// continuation).
fn read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, GitError> {
    let slice = bytes
        .get(*pos..)
        .ok_or_else(|| GitError::Pack("truncated delta size header".into()))?;
    let (value, rest) = unsigned_varint::decode::u64(slice).map_err(|err| match err {
        unsigned_varint::decode::Error::Insufficient => {
            GitError::Pack("truncated delta size header".into())
        }
        unsigned_varint::decode::Error::Overflow => {
            GitError::Pack("delta size varint overflow".into())
        }
        unsigned_varint::decode::Error::NotMinimal => {
            GitError::Pack("non-canonical delta size varint".into())
        }
        _ => GitError::Pack(format!("invalid delta size varint: {err}")),
    })?;
    *pos = bytes.len() - rest.len();

    Ok(value)
}

/// Applies a Git binary delta instruction stream onto `base`, enforcing
/// `limits.max_object_bytes` before allocating output memory.
pub fn apply_delta(base: &[u8], delta: &[u8], limits: PackLimits) -> Result<Vec<u8>, GitError> {
    let mut pos = 0usize;
    let base_len = read_varint(delta, &mut pos)?;
    let result_len = read_varint(delta, &mut pos)?;

    if base_len != base.len() as u64 {
        return Err(GitError::Pack(format!(
            "delta base length mismatch: delta expects {base_len}, got {}",
            base.len()
        )));
    }
    limits.check_object_bytes(result_len)?;
    let target_len = usize::try_from(result_len)
        .map_err(|_| GitError::Pack("delta result length exceeds platform usize".into()))?;

    let mut out = Vec::with_capacity(target_len.min(INITIAL_ALLOC_CAP));
    while pos < delta.len() {
        let op = delta[pos];
        pos += 1;
        if op & 0x80 != 0 {
            let mut copy_offset = 0usize;
            let mut copy_size = 0usize;
            for bit in 0..4 {
                if op & (1 << bit) != 0 {
                    let b = *delta
                        .get(pos)
                        .ok_or_else(|| GitError::Pack("truncated delta copy offset".into()))?;
                    pos += 1;
                    copy_offset |= (b as usize) << (8 * bit);
                }
            }
            for bit in 0..3 {
                if op & (1 << (4 + bit)) != 0 {
                    let b = *delta
                        .get(pos)
                        .ok_or_else(|| GitError::Pack("truncated delta copy size".into()))?;
                    pos += 1;
                    copy_size |= (b as usize) << (8 * bit);
                }
            }
            if copy_size == 0 {
                copy_size = 0x1_0000;
            }
            let copy_end = copy_offset
                .checked_add(copy_size)
                .ok_or_else(|| GitError::Pack("delta copy range overflow".into()))?;
            let slice = base
                .get(copy_offset..copy_end)
                .ok_or_else(|| GitError::Pack("delta copy range out of bounds".into()))?;
            if out.len().saturating_add(slice.len()) > target_len {
                return Err(GitError::Pack(
                    "delta copy exceeds declared result size".into(),
                ));
            }
            out.extend_from_slice(slice);
        } else if op != 0 {
            let insert_len = op as usize;
            let insert_end = pos
                .checked_add(insert_len)
                .ok_or_else(|| GitError::Pack("delta insert overflow".into()))?;
            let slice = delta
                .get(pos..insert_end)
                .ok_or_else(|| GitError::Pack("truncated delta insert payload".into()))?;
            pos = insert_end;
            if out.len().saturating_add(slice.len()) > target_len {
                return Err(GitError::Pack(
                    "delta insert exceeds declared result size".into(),
                ));
            }
            out.extend_from_slice(slice);
        } else {
            return Err(GitError::Pack("reserved delta opcode 0x00".into()));
        }
    }

    if out.len() != target_len {
        return Err(GitError::Pack(format!(
            "delta result size mismatch: expected {target_len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Applies a Git binary delta onto `base` and charges the reconstructed object
/// length against `total_inflated` / `limits`.
pub fn apply_delta_bounded(
    base: &[u8],
    delta: &[u8],
    limits: PackLimits,
    total_inflated: &mut u64,
) -> Result<Vec<u8>, GitError> {
    let data = apply_delta(base, delta, limits)?;
    *total_inflated = total_inflated.saturating_add(data.len() as u64);
    limits.check_total_inflated_bytes(*total_inflated)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use prusik_testutil::{encode_copy_insert_delta, encode_varint};
    use prusik_types::PackLimitExceeded;

    use super::*;

    #[test]
    fn delta_parser_rejects_truncated_malformed_and_expansion_bomb_streams() {
        let base = b"hello world from prusik delta parser";
        let limits = PackLimits::native_default();
        let valid = encode_copy_insert_delta(base.len(), 0, base.len(), b"!");
        assert_eq!(
            apply_delta(base, &valid, limits).unwrap(),
            b"hello world from prusik delta parser!"
        );

        for len in 0..valid.len() {
            assert!(
                apply_delta(base, &valid[..len], limits).is_err(),
                "expected error on delta truncated to {len} bytes"
            );
        }

        let malformed: &[&[u8]] = &[
            &[],
            &[0x80, 0x00, 0x01, 0x01, b'a'], // non-canonical base varint
            &[base.len() as u8, 0x01, 0x00], // reserved opcode 0x00
            &[(base.len() as u8) + 1, 0x01, 0x01, b'a'], // base length mismatch
            &[base.len() as u8, 0x05, 0x81], // truncated copy offset byte
            &[base.len() as u8, 0x05, 0x90], // truncated copy size byte
            &[base.len() as u8, 0x10, 0x91, 0xfe, 0x10], // copy offset out of bounds
            &[base.len() as u8, 0x05, 0x05, b'a', b'b'], // truncated insert payload
            &[base.len() as u8, 0x01, 0x02, b'a', b'b'], // insert exceeds declared result len
        ];
        for input in malformed {
            assert!(apply_delta(base, input, limits).is_err());
        }

        // Delta expansion bomb: 1 KiB base + tiny delta claiming 256 KiB via
        // copies.
        let bomb_base = vec![b'Z'; 1024];
        let mut bomb_delta = Vec::new();
        encode_varint(bomb_base.len() as u64, &mut bomb_delta);
        encode_varint(256 * 1024, &mut bomb_delta);
        for _ in 0..256 {
            bomb_delta.push(0x80 | 0x20);
            bomb_delta.push(0x04);
        }
        let tight = PackLimits {
            max_object_bytes: 32 * 1024,
            ..limits
        };
        assert!(matches!(
            apply_delta(&bomb_base, &bomb_delta, tight),
            Err(GitError::LimitExceeded(PackLimitExceeded::ObjectBytes {
                actual: 262_144,
                limit: 32_768
            }))
        ));
    }
}
