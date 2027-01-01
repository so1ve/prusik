//! Binary wire codec for transferring SQLite result rows (`Vec<SqlRow>`)
//! across the Cloudflare Workers JS ↔ WASM boundary with zero JSON overhead.

use prusik_ports::PortError;

use crate::session::{SqlRow, SqlValue};

const TAG_NULL: u8 = 0;
const TAG_INT: u8 = 1;
const TAG_TEXT: u8 = 2;
const TAG_BLOB: u8 = 3;

/// Encodes `rows` into the compact little-endian binary wire format.
#[cfg(any(test, feature = "test-support"))]
pub fn encode_rows(rows: &[SqlRow]) -> Vec<u8> {
    let row_count = u32::try_from(rows.len()).expect("row count exceeds u32::MAX");
    let col_count_usize = rows.first().map(SqlRow::len).unwrap_or(0);
    let col_count = u16::try_from(col_count_usize).expect("column count exceeds u16::MAX");

    let mut out = Vec::with_capacity(6 + rows.len() * col_count_usize * 9);
    out.extend_from_slice(&row_count.to_le_bytes());
    out.extend_from_slice(&col_count.to_le_bytes());

    for row in rows {
        assert_eq!(
            row.len(),
            col_count_usize,
            "all rows in encode_rows must have identical column count"
        );

        for cell in row.values() {
            match cell {
                SqlValue::Null => out.push(TAG_NULL),
                SqlValue::Int(v) => {
                    out.push(TAG_INT);
                    out.extend_from_slice(&v.to_le_bytes());
                }

                SqlValue::Text(s) => {
                    let len = u32::try_from(s.len()).expect("text cell exceeds u32::MAX");
                    out.push(TAG_TEXT);
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(s.as_bytes());
                }

                SqlValue::Blob(b) => {
                    let len = u32::try_from(b.len()).expect("blob cell exceeds u32::MAX");
                    out.push(TAG_BLOB);
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(b);
                }
            }
        }
    }

    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PortError> {
        let Some((head, tail)) = self.0.split_at_checked(n) else {
            return Err(PortError::Corrupt("truncated sql row buffer".to_owned()));
        };
        self.0 = tail;

        Ok(head)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], PortError> {
        Ok(self.take(N)?.try_into().unwrap())
    }
}

/// Decodes a binary-encoded row batch back into `Vec<SqlRow>`, rejecting
/// truncated, trailing, unknown-tag, or invalid-UTF-8 payloads with
/// [`PortError::Corrupt`].
pub fn decode_rows(bytes: &[u8]) -> Result<Vec<SqlRow>, PortError> {
    let mut r = Reader(bytes);
    let row_count = u32::from_le_bytes(r.read_array()?) as usize;
    let col_count = u16::from_le_bytes(r.read_array()?) as usize;

    let total_cells = row_count
        .checked_mul(col_count)
        .ok_or_else(|| PortError::Corrupt("sql row cell count overflow".to_owned()))?;

    if total_cells > r.0.len() {
        return Err(PortError::Corrupt(format!(
            "sql row buffer too short for {row_count}x{col_count} cells ({} bytes remaining)",
            r.0.len()
        )));
    }

    if row_count > 0 && col_count == 0 {
        return Err(PortError::Corrupt(
            "non-empty sql row batch cannot have zero columns".to_owned(),
        ));
    }

    let mut rows = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        let mut cells = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            let value = match r.read_array::<1>()?[0] {
                TAG_NULL => SqlValue::Null,
                TAG_INT => SqlValue::Int(i64::from_le_bytes(r.read_array()?)),
                TAG_TEXT => {
                    let len = u32::from_le_bytes(r.read_array()?) as usize;
                    let text = std::str::from_utf8(r.take(len)?).map_err(|err| {
                        PortError::Corrupt(format!("invalid UTF-8 in sql text cell: {err}"))
                    })?;
                    SqlValue::Text(text.to_owned())
                }

                TAG_BLOB => {
                    let len = u32::from_le_bytes(r.read_array()?) as usize;
                    SqlValue::Blob(r.take(len)?.to_vec())
                }

                other => {
                    return Err(PortError::Corrupt(format!(
                        "unknown sql value tag: {other}"
                    )));
                }
            };

            cells.push(value);
        }

        rows.push(SqlRow(cells));
    }

    if !r.0.is_empty() {
        return Err(PortError::Corrupt(format!(
            "trailing {} bytes after decoded sql rows",
            r.0.len()
        )));
    }

    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_malformed_frames() {
        assert_eq!(
            decode_rows(&encode_rows(&[])).unwrap(),
            Vec::<SqlRow>::new()
        );
        assert_eq!(
            decode_rows(&[0, 0, 0, 0, 3, 0]).unwrap(),
            Vec::<SqlRow>::new()
        );

        let rows = vec![SqlRow(vec![
            SqlValue::Null,
            SqlValue::Int(i64::MIN),
            SqlValue::Int(i64::MAX),
            SqlValue::Text("hello 世界 🦀".into()),
            SqlValue::Blob(vec![0x00, 0xff]),
        ])];
        let encoded = encode_rows(&rows);

        assert_eq!(decode_rows(&encoded).unwrap(), rows);

        for len in 0..encoded.len() {
            assert!(matches!(
                decode_rows(&encoded[..len]),
                Err(PortError::Corrupt(_))
            ));
        }

        let mut trailing = encoded;
        trailing.push(0);

        for bad in [
            trailing.as_slice(),
            &[1, 0, 0, 0, 1, 0, 99],
            &[1, 0, 0, 0, 1, 0, TAG_TEXT, 2, 0, 0, 0, 0xff, 0xfe],
            &[0xff, 0xff, 0xff, 0x7f, 1, 0, TAG_NULL],
            &[1, 0, 0, 0, 0, 0],
        ] {
            assert!(matches!(decode_rows(bad), Err(PortError::Corrupt(_))));
        }
    }
}
