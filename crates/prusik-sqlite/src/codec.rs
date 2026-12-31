//! Binary wire codec for transferring SQLite result rows (`Vec<SqlRow>`)
//! across the Cloudflare Workers JS ↔ WASM boundary with zero JSON overhead.
//!
//! Format (all multi-byte integers little-endian):
//! - `u32` `row_count`
//! - `u16` `col_count`
//! - `row_count * col_count` cells in row-major order:
//!   - `0u8` -> [`SqlValue::Null`]
//!   - `1u8` + `i64` -> [`SqlValue::Int`]
//!   - `2u8` + `u32` `byte_len` + UTF-8 bytes -> [`SqlValue::Text`]
//!   - `3u8` + `u32` `byte_len` + raw bytes -> [`SqlValue::Blob`]

use prusik_ports::PortError;

use crate::session::{SqlRow, SqlValue};

const TAG_NULL: u8 = 0;
const TAG_INT: u8 = 1;
const TAG_TEXT: u8 = 2;
const TAG_BLOB: u8 = 3;
#[cfg(any(test, feature = "test-support"))]
const HEADER_LEN: usize = 6;

/// Encodes a slice of [`SqlRow`]s into the compact little-endian binary wire
/// format.
///
/// # Panics
///
/// Panics if rows have mismatched column counts, or if row/column/cell lengths
/// exceed the binary frame integer limits (`u32` / `u16`).
#[cfg(any(test, feature = "test-support"))]
pub fn encode_rows(rows: &[SqlRow]) -> Vec<u8> {
    let row_count = u32::try_from(rows.len()).expect("row count exceeds u32::MAX");
    let col_count_usize = rows.first().map(SqlRow::len).unwrap_or(0);
    let col_count = u16::try_from(col_count_usize).expect("column count exceeds u16::MAX");

    let mut total_size = HEADER_LEN;
    for row in rows {
        assert_eq!(
            row.len(),
            col_count_usize,
            "all rows in encode_rows must have identical column count"
        );
        for cell in row.values() {
            total_size += match cell {
                SqlValue::Null => 1,
                SqlValue::Int(_) => 1 + 8,
                SqlValue::Text(s) => 1 + 4 + s.len(),
                SqlValue::Blob(b) => 1 + 4 + b.len(),
            };
        }
    }

    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&row_count.to_le_bytes());
    out.extend_from_slice(&col_count.to_le_bytes());

    for row in rows {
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

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PortError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(|| PortError::Corrupt("truncated sql row buffer".to_owned()))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, PortError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16_le(&mut self) -> Result<u16, PortError> {
        let raw = self.take(2)?;
        Ok(u16::from_le_bytes([raw[0], raw[1]]))
    }

    fn read_u32_le(&mut self) -> Result<u32, PortError> {
        let raw = self.take(4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn read_i64_le(&mut self) -> Result<i64, PortError> {
        let raw = self.take(8)?;
        Ok(i64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }
}

/// Decodes a binary-encoded row batch back into `Vec<SqlRow>`, rejecting
/// truncated, trailing, unknown-tag, or invalid-UTF-8 payloads with
/// [`PortError::Corrupt`].
pub fn decode_rows(bytes: &[u8]) -> Result<Vec<SqlRow>, PortError> {
    let mut reader = Reader::new(bytes);
    let row_count = reader.read_u32_le()? as usize;
    let col_count = reader.read_u16_le()? as usize;

    let total_cells = row_count
        .checked_mul(col_count)
        .ok_or_else(|| PortError::Corrupt("sql row cell count overflow".to_owned()))?;
    if total_cells > reader.remaining() {
        return Err(PortError::Corrupt(format!(
            "sql row buffer too short for {row_count}x{col_count} cells ({} bytes remaining)",
            reader.remaining()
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
            let tag = reader.read_u8()?;
            let value = match tag {
                TAG_NULL => SqlValue::Null,
                TAG_INT => SqlValue::Int(reader.read_i64_le()?),
                TAG_TEXT => {
                    let len = reader.read_u32_le()? as usize;
                    let raw = reader.take(len)?;
                    let text = std::str::from_utf8(raw).map_err(|err| {
                        PortError::Corrupt(format!("invalid UTF-8 in sql text cell: {err}"))
                    })?;
                    SqlValue::Text(text.to_owned())
                }
                TAG_BLOB => {
                    let len = reader.read_u32_le()? as usize;
                    let raw = reader.take(len)?;
                    SqlValue::Blob(raw.to_vec())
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

    if reader.remaining() != 0 {
        return Err(PortError::Corrupt(format!(
            "trailing {} bytes after decoded sql rows",
            reader.remaining()
        )));
    }

    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_empty_and_boundary_values() {
        let empty = encode_rows(&[]);
        assert_eq!(empty, vec![0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_rows(&empty).unwrap(), Vec::<SqlRow>::new());

        // Empty row set with non-zero col_count (e.g. from JS
        // cursor.columnNames.length)
        let empty_with_cols = [0, 0, 0, 0, 3, 0];
        assert_eq!(decode_rows(&empty_with_cols).unwrap(), Vec::<SqlRow>::new());

        let rows = vec![
            SqlRow(vec![
                SqlValue::Null,
                SqlValue::Int(-3_600),
                SqlValue::Int(1_700_000_000_000_000),
                SqlValue::Int(i64::MIN),
                SqlValue::Int(i64::MAX),
                SqlValue::Text(String::new()),
                SqlValue::Text("hello 世界 🦀".to_owned()),
                SqlValue::Blob(Vec::new()),
                SqlValue::Blob(vec![0x00, 0xff, 0x7f, 0x80]),
            ]),
            SqlRow(vec![
                SqlValue::Int(0),
                SqlValue::Int(1),
                SqlValue::Null,
                SqlValue::Text("second".to_owned()),
                SqlValue::Blob(vec![42]),
                SqlValue::Null,
                SqlValue::Null,
                SqlValue::Blob(vec![]),
                SqlValue::Text("end".to_owned()),
            ]),
        ];

        let encoded = encode_rows(&rows);
        let decoded = decode_rows(&encoded).unwrap();
        assert_eq!(decoded, rows);
    }

    #[test]
    fn rejects_truncated_corrupt_and_trailing_frames() {
        let rows = vec![SqlRow(vec![
            SqlValue::Null,
            SqlValue::Int(-3_600),
            SqlValue::Text("abc".to_owned()),
            SqlValue::Blob(vec![1, 2, 3]),
        ])];
        let encoded = encode_rows(&rows);

        // Every strict prefix fails cleanly with Corrupt.
        for len in 0..encoded.len() {
            assert!(
                matches!(decode_rows(&encoded[..len]), Err(PortError::Corrupt(_))),
                "expected Corrupt for truncated length {len}"
            );
        }

        // Trailing bytes rejected.
        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert!(matches!(
            decode_rows(&with_trailing),
            Err(PortError::Corrupt(_))
        ));

        // Unknown value tag rejected.
        let bad_tag = [1, 0, 0, 0, 1, 0, 99];
        assert!(matches!(decode_rows(&bad_tag), Err(PortError::Corrupt(_))));

        // Invalid UTF-8 in text cell rejected.
        let bad_utf8 = [1, 0, 0, 0, 1, 0, TAG_TEXT, 2, 0, 0, 0, 0xff, 0xfe];
        assert!(matches!(decode_rows(&bad_utf8), Err(PortError::Corrupt(_))));

        // Huge bogus row_count rejected without OOM allocation.
        let bogus_rows = [0xff, 0xff, 0xff, 0x7f, 1, 0, TAG_NULL];
        assert!(matches!(
            decode_rows(&bogus_rows),
            Err(PortError::Corrupt(_))
        ));

        // Non-empty rows with 0 columns rejected.
        let zero_cols = [1, 0, 0, 0, 0, 0];
        assert!(matches!(
            decode_rows(&zero_cols),
            Err(PortError::Corrupt(_))
        ));
    }
}
