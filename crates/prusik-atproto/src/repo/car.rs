use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;

use cid::Cid;
use ipld_core::ipld::Ipld;
use prusik_ports::StoredRecord;
use serde::Deserialize;

use super::{encode, map, mst};
use crate::AtprotoError;

/// Decoded CAR v1 archive header roots and `(Cid, raw_block_bytes)` blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCar {
    pub roots: Vec<Cid>,
    pub blocks: Vec<(Cid, Vec<u8>)>,
}

#[derive(Deserialize)]
struct CarHeader {
    version: u64,
    roots: Vec<Cid>,
}

fn write_varint(value: u64, out: &mut Vec<u8>) {
    let mut buf = unsigned_varint::encode::u64_buffer();
    out.extend_from_slice(unsigned_varint::encode::u64(value, &mut buf));
}

fn read_varint(input: &[u8], offset: &mut usize) -> Result<u64, AtprotoError> {
    let slice = input
        .get(*offset..)
        .ok_or_else(|| AtprotoError::Internal("CAR error: unexpected EOF reading varint".into()))?;
    let (value, rest) = unsigned_varint::decode::u64(slice).map_err(|err| {
        let msg = match err {
            unsigned_varint::decode::Error::Insufficient => "unexpected EOF reading varint".into(),
            unsigned_varint::decode::Error::Overflow => "varint overflow".into(),
            unsigned_varint::decode::Error::NotMinimal => "non-canonical varint encoding".into(),
            _ => format!("invalid varint: {err}"),
        };

        AtprotoError::Internal(format!("CAR error: {msg}"))
    })?;
    *offset = input.len() - rest.len();

    Ok(value)
}

/// Encodes a single-root CAR v1 archive with deduplicated blocks.
pub fn car<'a>(
    root: Cid,
    blocks: impl IntoIterator<Item = (&'a Cid, &'a [u8])>,
) -> Result<Vec<u8>, AtprotoError> {
    let header = encode(&map([
        ("roots", Ipld::List(vec![Ipld::Link(root)])),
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

/// Exports a repository's signed commit, MST nodes (full tree or single-path
/// inclusion/exclusion proof when `path_filter` is `Some`), and record blocks
/// into a CAR v1 archive.
pub fn export_repo_car(
    root_cid: Cid,
    commit_bytes: &[u8],
    records: &[StoredRecord],
    path_filter: Option<&str>,
) -> Result<Vec<u8>, AtprotoError> {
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
        Some(target) => mst::proof(&record_cids, target)?,
        None => mst::build(&record_cids)?,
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
pub fn decode_car(bytes: &[u8]) -> Result<DecodedCar, AtprotoError> {
    let mut offset = 0usize;
    let header_len = usize::try_from(read_varint(bytes, &mut offset)?)
        .map_err(|_| AtprotoError::Internal("CAR error: header length overflow".into()))?;
    let header_end = offset
        .checked_add(header_len)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| AtprotoError::Internal("CAR error: truncated CAR header".into()))?;
    let header: CarHeader = serde_ipld_dagcbor::from_slice(&bytes[offset..header_end])
        .map_err(|e| AtprotoError::Internal(format!("CAR error: invalid CAR header: {e}")))?;
    offset = header_end;

    if header.version != 1 {
        return Err(AtprotoError::Internal(
            "CAR error: unsupported CAR version (expected 1)".into(),
        ));
    }

    let mut blocks = Vec::new();
    while offset < bytes.len() {
        let section_len = usize::try_from(read_varint(bytes, &mut offset)?)
            .map_err(|_| AtprotoError::Internal("CAR error: section length overflow".into()))?;
        let section_end = offset
            .checked_add(section_len)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| {
                AtprotoError::Internal("CAR error: truncated CAR block section".into())
            })?;
        let section = &bytes[offset..section_end];
        let mut cursor = Cursor::new(section);
        let cid = Cid::read_bytes(&mut cursor)
            .map_err(|e| AtprotoError::Internal(format!("CAR error: invalid block CID: {e}")))?;
        let cid_len = cursor.position() as usize;
        blocks.push((cid, section[cid_len..].to_vec()));
        offset = section_end;
    }

    Ok(DecodedCar {
        roots: header.roots,
        blocks,
    })
}

#[cfg(test)]
mod tests {
    use prusik_types::{RecordBody, RecordCollection, RecordRkey, dag_cbor_cid};

    use super::*;

    fn framed_hdr(hdr: &Ipld) -> Vec<u8> {
        let enc = encode(hdr).unwrap();
        let mut out = Vec::new();
        write_varint(enc.len() as u64, &mut out);
        out.extend_from_slice(&enc);

        out
    }

    #[test]
    fn car_round_trip_repo_export_and_malformed_rejection() {
        let b1 = encode(&Ipld::String("block-one".into())).unwrap();
        let b2 = encode(&Ipld::String("block-two".into())).unwrap();
        let (c1, c2) = (dag_cbor_cid(&b1), dag_cbor_cid(&b2));

        let valid = car(
            c1,
            [
                (&c1, b1.as_slice()),
                (&c2, b2.as_slice()),
                (&c1, b1.as_slice()),
            ],
        )
        .unwrap();
        let dec = decode_car(&valid).unwrap();
        assert_eq!(
            (dec.roots, dec.blocks),
            (vec![c1], vec![(c1, b1.clone()), (c2, b2)])
        );

        let r1 = RecordBody::from_cbor(&"first").unwrap();
        let r2 = RecordBody::from_cbor(&"second").unwrap();

        let records = vec![
            StoredRecord {
                collection: RecordCollection::new("org.tangled.track.ticket").unwrap(),
                rkey: RecordRkey::new("1").unwrap(),
                cid: r1.cid(),
                body: r1.into_bytes().into(),
            },
            StoredRecord {
                collection: RecordCollection::new("org.tangled.track.ticket").unwrap(),
                rkey: RecordRkey::new("2").unwrap(),
                cid: r2.cid(),
                body: r2.into_bytes().into(),
            },
        ];

        let full = decode_car(&export_repo_car(c1, &b1, &records, None).unwrap()).unwrap();
        assert!(full.blocks.iter().any(|(c, _)| *c == records[0].cid.cid()));
        assert!(full.blocks.iter().any(|(c, _)| *c == records[1].cid.cid()));

        let proof = decode_car(
            &export_repo_car(c1, &b1, &records, Some("org.tangled.track.ticket/1")).unwrap(),
        )
        .unwrap();
        assert!(proof.blocks.iter().any(|(c, _)| *c == records[0].cid.cid()));
        assert!(!proof.blocks.iter().any(|(c, _)| *c == records[1].cid.cid()));

        let single = car(c1, [(&c1, b1.as_slice())]).unwrap();
        let mut hdr_end = 0;
        hdr_end += read_varint(&single, &mut hdr_end).unwrap() as usize;

        for len in 0..single.len() {
            let res = decode_car(&single[..len]);
            if len == hdr_end {
                assert!(res.unwrap().blocks.is_empty());
            } else {
                assert!(res.is_err(), "len={len}");
            }
        }

        let mut overlong_sec = single[..hdr_end].to_vec();
        overlong_sec.extend_from_slice(&[0x80, 0x00]);
        let mut bad_cid = single[..hdr_end].to_vec();
        write_varint(2, &mut bad_cid);
        bad_cid.extend_from_slice(&[0xff, 0xff]);

        for bad in [
            vec![0x80, 0x00],
            vec![0xff; 10],
            overlong_sec,
            bad_cid,
            framed_hdr(&Ipld::Integer(1)),
            framed_hdr(&map([
                ("roots", Ipld::List(vec![Ipld::Link(c1)])),
                ("version", Ipld::Integer(2)),
            ])),
            framed_hdr(&map([("version", Ipld::Integer(1))])),
            framed_hdr(&map([
                ("roots", Ipld::List(vec![Ipld::String("not-a-cid".into())])),
                ("version", Ipld::Integer(1)),
            ])),
        ] {
            assert!(decode_car(&bad).is_err());
        }
    }
}
