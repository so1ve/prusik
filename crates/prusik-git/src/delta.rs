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

/// Encodes a Git delta varint into `out`.
pub fn encode_varint(value: u64, out: &mut Vec<u8>) {
    let mut buf = unsigned_varint::encode::u64_buffer();
    out.extend_from_slice(unsigned_varint::encode::u64(value, &mut buf));
}

/// Encodes a valid Git binary delta that copies `base[copy_offset..copy_offset
/// + copy_len]` and appends `insert_suffix`.
pub fn encode_copy_insert_delta(
    base_len: usize,
    copy_offset: usize,
    copy_len: usize,
    insert_suffix: &[u8],
) -> Vec<u8> {
    let result_len = copy_len + insert_suffix.len();
    let mut delta = Vec::new();
    encode_varint(base_len as u64, &mut delta);
    encode_varint(result_len as u64, &mut delta);

    if copy_len > 0 {
        let mut remaining = copy_len;
        let mut cur_off = copy_offset;
        while remaining > 0 {
            let chunk = remaining.min(0x1_0000);
            let mut op = 0x80u8;
            let mut params = Vec::with_capacity(7);
            for bit in 0..4 {
                let b = ((cur_off >> (8 * bit)) & 0xff) as u8;
                if b != 0 {
                    op |= 1 << bit;
                    params.push(b);
                }
            }
            if chunk != 0x1_0000 {
                for bit in 0..3 {
                    let b = ((chunk >> (8 * bit)) & 0xff) as u8;
                    if b != 0 {
                        op |= 1 << (4 + bit);
                        params.push(b);
                    }
                }
            }
            delta.push(op);
            delta.extend_from_slice(&params);
            cur_off += chunk;
            remaining -= chunk;
        }
    }

    for chunk in insert_suffix.chunks(0x7f) {
        delta.push(chunk.len() as u8);
        delta.extend_from_slice(chunk);
    }
    delta
}
