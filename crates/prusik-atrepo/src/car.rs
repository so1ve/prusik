use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;

use cid::Cid;
use ipld_core::ipld::Ipld;
use prusik_ports::StoredRecord;

use crate::{AtrepoError, decode, encode, map};

/// Decoded CAR v1 archive header roots and `(Cid, raw_block_bytes)` blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCar {
    pub roots: Vec<Cid>,
    pub blocks: Vec<(Cid, Vec<u8>)>,
}

fn write_varint(value: u64, out: &mut Vec<u8>) {
    let mut buf = unsigned_varint::encode::u64_buffer();
    out.extend_from_slice(unsigned_varint::encode::u64(value, &mut buf));
}

fn read_varint(input: &[u8], offset: &mut usize) -> Result<u64, AtrepoError> {
    let slice = input
        .get(*offset..)
        .ok_or_else(|| AtrepoError::Car("unexpected EOF reading varint".into()))?;
    let (value, rest) = unsigned_varint::decode::u64(slice).map_err(|err| match err {
        unsigned_varint::decode::Error::Insufficient => {
            AtrepoError::Car("unexpected EOF reading varint".into())
        }
        unsigned_varint::decode::Error::Overflow => AtrepoError::Car("varint overflow".into()),
        unsigned_varint::decode::Error::NotMinimal => {
            AtrepoError::Car("non-canonical varint encoding".into())
        }
        _ => AtrepoError::Car(format!("invalid varint: {err}")),
    })?;
    *offset = input.len() - rest.len();

    Ok(value)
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

/// Exports a repository's signed commit, MST nodes (full tree or single-path
/// inclusion/exclusion proof when `path_filter` is `Some`), and record blocks
/// into a CAR v1 archive.
pub fn export_repo_car(
    root_cid: Cid,
    commit_bytes: &[u8],
    records: &[StoredRecord],
    path_filter: Option<&str>,
) -> Result<Vec<u8>, AtrepoError> {
    let filter = path_filter.filter(|s| !s.is_empty());
    let mut record_cids: BTreeMap<String, Cid> = BTreeMap::new();
    let mut target_block: Option<(Cid, &[u8])> = None;
    let mut all_record_blocks: Vec<(Cid, &[u8])> = Vec::new();
    if filter.is_none() {
        all_record_blocks.reserve(records.len());
    }

    for rec in records {
        let key = format!("{}/{}", rec.collection.as_str(), rec.rkey.as_str());
        let cid = rec.cid.cid();
        if let Some(target) = filter {
            if key == target {
                target_block = Some((cid, rec.body.as_ref()));
            }
        } else {
            all_record_blocks.push((cid, rec.body.as_ref()));
        }
        record_cids.insert(key, cid);
    }

    let tree = match filter {
        Some(target) => crate::mst::proof(&record_cids, target)?,
        None => crate::mst::build(&record_cids)?,
    };

    let record_blocks: Vec<(Cid, &[u8])> = match filter {
        Some(_) => target_block.into_iter().collect(),
        None => all_record_blocks,
    };

    let blocks = std::iter::once((&root_cid, commit_bytes))
        .chain(tree.nodes.iter().map(|(c, b)| (c, b.as_slice())))
        .chain(record_blocks.iter().map(|(c, b)| (c, *b)));

    car(root_cid, blocks)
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

    #[test]
    fn export_repo_car_supports_full_and_filtered_proof_exports() {
        use prusik_types::{RecordBody, RecordCollection, RecordRkey};

        let commit_bytes = encode(&Ipld::String("commit".into())).unwrap();
        let root_cid = cid_of(&commit_bytes);
        let b1 = RecordBody::from_cbor(&"first").unwrap();
        let b2 = RecordBody::from_cbor(&"second").unwrap();
        let records = vec![
            StoredRecord {
                collection: RecordCollection::new("org.tangled.track.ticket").unwrap(),
                rkey: RecordRkey::new("1").unwrap(),
                cid: b1.cid(),
                body: b1.into_bytes().into(),
            },
            StoredRecord {
                collection: RecordCollection::new("org.tangled.track.ticket").unwrap(),
                rkey: RecordRkey::new("2").unwrap(),
                cid: b2.cid(),
                body: b2.into_bytes().into(),
            },
        ];

        let full =
            decode_car(&export_repo_car(root_cid, &commit_bytes, &records, None).unwrap()).unwrap();
        assert_eq!(full.roots, vec![root_cid]);
        assert!(full.blocks.iter().any(|(c, _)| *c == records[0].cid.cid()));
        assert!(full.blocks.iter().any(|(c, _)| *c == records[1].cid.cid()));

        let proof = decode_car(
            &export_repo_car(
                root_cid,
                &commit_bytes,
                &records,
                Some("org.tangled.track.ticket/1"),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(proof.blocks.iter().any(|(c, _)| *c == records[0].cid.cid()));
        assert!(!proof.blocks.iter().any(|(c, _)| *c == records[1].cid.cid()));
    }

    #[test]
    fn decode_car_rejects_non_canonical_overlong_varints() {
        // Non-canonical zero length (`0x80 0x00`) in CAR header length prefix.
        let err = decode_car(&[0x80, 0x00]).unwrap_err();
        assert!(matches!(err, AtrepoError::Car(_)));

        // Non-canonical varint (`0x81 0x00` encoding 1) in block section
        // prefix.
        let b1 = encode(&Ipld::String("block".into())).unwrap();
        let c1 = cid_of(&b1);
        let mut valid = car(c1, [(&c1, b1.as_slice())]).unwrap();
        // Truncate right after valid header and append an overlong section
        // length.
        let mut off = 0;
        let hdr_len = read_varint(&valid, &mut off).unwrap() as usize;
        valid.truncate(off + hdr_len);
        valid.extend_from_slice(&[0x80, 0x00]);
        let err = decode_car(&valid).unwrap_err();
        assert!(matches!(err, AtrepoError::Car(_)));
    }

    #[test]
    fn decode_car_rejects_every_truncation_and_malformed_header_without_panicking() {
        let b1 = encode(&Ipld::String("block-one".into())).unwrap();
        let c1 = cid_of(&b1);
        let valid = car(c1, [(&c1, b1.as_slice())]).unwrap();
        let mut hdr_end = 0;
        let hdr_len = read_varint(&valid, &mut hdr_end).unwrap() as usize;
        hdr_end += hdr_len;

        // Every strict prefix truncation except the exact header boundary (a
        // valid 0-block CAR) must return Err cleanly (zero panics).
        for len in 0..valid.len() {
            let res = decode_car(&valid[..len]);
            if len == hdr_end {
                let dec = res.unwrap();
                assert_eq!(dec.roots, vec![c1]);
                assert!(dec.blocks.is_empty());
            } else {
                assert!(
                    res.is_err(),
                    "expected CAR decode error at truncated length {len} of {}",
                    valid.len()
                );
            }
        }

        // Non-map CBOR header.
        let non_map = encode(&Ipld::Integer(1)).unwrap();
        let mut bad_non_map = Vec::new();
        write_varint(non_map.len() as u64, &mut bad_non_map);
        bad_non_map.extend_from_slice(&non_map);
        assert!(decode_car(&bad_non_map).is_err());

        // Unsupported CAR version 2.
        let v2_hdr = encode(&map([
            ("roots", Ipld::List(vec![Ipld::Link(c1)])),
            ("version", Ipld::Integer(2)),
        ]))
        .unwrap();
        let mut bad_v2 = Vec::new();
        write_varint(v2_hdr.len() as u64, &mut bad_v2);
        bad_v2.extend_from_slice(&v2_hdr);
        assert!(decode_car(&bad_v2).is_err());

        // Missing roots field and non-link root entry.
        let missing_roots = encode(&map([("version", Ipld::Integer(1))])).unwrap();
        let mut bad_missing = Vec::new();
        write_varint(missing_roots.len() as u64, &mut bad_missing);
        bad_missing.extend_from_slice(&missing_roots);
        assert!(decode_car(&bad_missing).is_err());

        let non_link_roots = encode(&map([
            ("roots", Ipld::List(vec![Ipld::String("not-a-cid".into())])),
            ("version", Ipld::Integer(1)),
        ]))
        .unwrap();
        let mut bad_root_type = Vec::new();
        write_varint(non_link_roots.len() as u64, &mut bad_root_type);
        bad_root_type.extend_from_slice(&non_link_roots);
        assert!(decode_car(&bad_root_type).is_err());

        // Varint overflow (10 continuation bytes) and bogus block CID.
        assert!(decode_car(&[0xff; 10]).is_err());
        let mut bad_block_cid = valid.clone();
        let mut off = 0;
        let hdr_len = read_varint(&bad_block_cid, &mut off).unwrap() as usize;
        bad_block_cid.truncate(off + hdr_len);
        write_varint(2, &mut bad_block_cid);
        bad_block_cid.extend_from_slice(&[0xff, 0xff]);
        assert!(decode_car(&bad_block_cid).is_err());
    }
}
