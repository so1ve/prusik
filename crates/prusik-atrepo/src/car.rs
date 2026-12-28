use std::collections::HashSet;
use std::io::Cursor;

use cid::Cid;
use ipld_core::ipld::Ipld;

use crate::{AtrepoError, decode, encode, map};

/// Decoded CAR v1 archive header roots and `(Cid, raw_block_bytes)` blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCar {
    pub roots: Vec<Cid>,
    pub blocks: Vec<(Cid, Vec<u8>)>,
}

fn write_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(input: &[u8], offset: &mut usize) -> Result<u64, AtrepoError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let &byte = input
            .get(*offset)
            .ok_or_else(|| AtrepoError::Car("unexpected EOF reading varint".into()))?;
        *offset += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift >= 64 {
            return Err(AtrepoError::Car("varint overflow".into()));
        }
    }
}

/// Encodes a CAR v1 archive with one or more roots and deduplicated blocks.
pub fn encode_car<'a>(
    roots: &[Cid],
    blocks: impl IntoIterator<Item = (&'a Cid, &'a [u8])>,
) -> Result<Vec<u8>, AtrepoError> {
    let header = encode(&map([
        (
            "roots",
            Ipld::List(roots.iter().copied().map(Ipld::Link).collect()),
        ),
        ("version", Ipld::Integer(1)),
    ]))?;
    let mut out = Vec::new();
    write_varint(header.len() as u64, &mut out);
    out.extend_from_slice(&header);

    let mut seen = HashSet::new();
    for (cid, data) in blocks {
        if !seen.insert(*cid) {
            continue;
        }
        let cid_bytes = cid.to_bytes();
        write_varint((cid_bytes.len() + data.len()) as u64, &mut out);
        out.extend_from_slice(&cid_bytes);
        out.extend_from_slice(data);
    }
    Ok(out)
}

/// Encodes a single-root CAR v1 archive.
pub fn car<'a>(
    root: Cid,
    blocks: impl IntoIterator<Item = (&'a Cid, &'a [u8])>,
) -> Result<Vec<u8>, AtrepoError> {
    encode_car(&[root], blocks)
}

/// Decodes a CAR v1 archive into its roots and block list.
pub fn decode_car(bytes: &[u8]) -> Result<DecodedCar, AtrepoError> {
    let mut offset = 0usize;
    let header_len = usize::try_from(read_varint(bytes, &mut offset)?)
        .map_err(|_| AtrepoError::Car("header length overflow".into()))?;
    let header_end = offset
        .checked_add(header_len)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| AtrepoError::Car("truncated CAR header".into()))?;
    let Ipld::Map(header) = decode(&bytes[offset..header_end])? else {
        return Err(AtrepoError::Car("CAR header is not a CBOR map".into()));
    };
    offset = header_end;

    match header.get("version") {
        Some(Ipld::Integer(1)) => {}
        _ => {
            return Err(AtrepoError::Car(
                "unsupported CAR version (expected 1)".into(),
            ));
        }
    }
    let Ipld::List(root_values) = header
        .get("roots")
        .ok_or_else(|| AtrepoError::Car("CAR header missing 'roots'".into()))?
    else {
        return Err(AtrepoError::Car("CAR header 'roots' is not a list".into()));
    };
    let mut roots = Vec::with_capacity(root_values.len());
    for item in root_values {
        match item {
            Ipld::Link(c) => roots.push(*c),
            _ => return Err(AtrepoError::Car("CAR root entry is not a CID link".into())),
        }
    }

    let mut blocks = Vec::new();
    while offset < bytes.len() {
        let section_len = usize::try_from(read_varint(bytes, &mut offset)?)
            .map_err(|_| AtrepoError::Car("section length overflow".into()))?;
        let section_end = offset
            .checked_add(section_len)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| AtrepoError::Car("truncated CAR block section".into()))?;
        let section = &bytes[offset..section_end];
        let mut cursor = Cursor::new(section);
        let cid = Cid::read_bytes(&mut cursor)
            .map_err(|e| AtrepoError::Car(format!("invalid block CID: {e}")))?;
        let cid_len = cursor.position() as usize;
        blocks.push((cid, section[cid_len..].to_vec()));
        offset = section_end;
    }

    Ok(DecodedCar { roots, blocks })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cid_of;

    #[test]
    fn car_v1_round_trips_and_deduplicates_blocks() {
        let b1 = encode(&Ipld::String("block-one".into())).unwrap();
        let c1 = cid_of(&b1);
        let b2 = encode(&Ipld::String("block-two".into())).unwrap();
        let c2 = cid_of(&b2);

        let bytes = car(
            c1,
            [
                (&c1, b1.as_slice()),
                (&c2, b2.as_slice()),
                (&c1, b1.as_slice()),
            ],
        )
        .unwrap();
        let decoded = decode_car(&bytes).unwrap();
        assert_eq!(decoded.roots, vec![c1]);
        assert_eq!(decoded.blocks, vec![(c1, b1), (c2, b2)]);
    }
}
