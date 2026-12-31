use std::str::FromStr;

use prusik_macros::FromRow;

mod mock_sql {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PortError {
        Corrupt(String),
    }

    #[derive(Debug, Clone)]
    pub enum Cell {
        Text(String),
        Int(i64),
        Blob(Vec<u8>),
        Null,
    }

    pub trait FromCell: Sized {
        fn from_cell(cell: &Cell) -> Result<Self, PortError>;
    }

    impl FromCell for String {
        fn from_cell(cell: &Cell) -> Result<Self, PortError> {
            match cell {
                Cell::Text(s) => Ok(s.clone()),
                _ => Err(PortError::Corrupt("expected text".into())),
            }
        }
    }

    impl FromCell for i64 {
        fn from_cell(cell: &Cell) -> Result<Self, PortError> {
            match cell {
                Cell::Int(v) => Ok(*v),
                _ => Err(PortError::Corrupt("expected int".into())),
            }
        }
    }

    impl FromCell for Vec<u8> {
        fn from_cell(cell: &Cell) -> Result<Self, PortError> {
            match cell {
                Cell::Blob(b) => Ok(b.clone()),
                _ => Err(PortError::Corrupt("expected blob".into())),
            }
        }
    }

    impl<T: FromCell> FromCell for Option<T> {
        fn from_cell(cell: &Cell) -> Result<Self, PortError> {
            match cell {
                Cell::Null => Ok(None),
                other => T::from_cell(other).map(Some),
            }
        }
    }

    pub struct SqlRow(pub Vec<Cell>);

    impl SqlRow {
        pub fn get<T: FromCell>(&self, idx: usize) -> Result<T, PortError> {
            let cell = self
                .0
                .get(idx)
                .ok_or_else(|| PortError::Corrupt(format!("column {idx} out of bounds")))?;
            T::from_cell(cell)
        }
    }

    pub trait FromRow: Sized {
        fn from_row(row: &SqlRow) -> Result<Self, PortError>;
    }
}

use mock_sql::{Cell, FromRow as MockFromRow, PortError, SqlRow};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tag(u16);

impl FromStr for Tag {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.strip_prefix("tag:")
            .ok_or_else(|| format!("bad tag {s}"))?
            .parse::<u16>()
            .map(Self)
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp(i64);

impl Stamp {
    const fn new(v: i64) -> Self {
        Self(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BlobBuf(Vec<u8>);

impl From<Vec<u8>> for BlobBuf {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

fn parse_non_empty_blob(bytes: &[u8]) -> Result<usize, &'static str> {
    if bytes.is_empty() {
        Err("empty blob")
    } else {
        Ok(bytes.len())
    }
}

fn parse_positive_i64(raw: i64) -> Result<u32, &'static str> {
    u32::try_from(raw)
        .ok()
        .filter(|&v| v > 0)
        .ok_or("expected positive integer")
}

#[derive(Debug, PartialEq, Eq, FromRow)]
#[from_row(crate = "mock_sql")]
struct SampleRow {
    id: String,
    #[row(from_str)]
    tag: Tag,
    #[row(from_str)]
    opt_tag: Option<Tag>,
    #[row(try_from = "i64")]
    size: u64,
    #[row(map(from = "i64", with = "Stamp::new"))]
    expires: Option<Stamp>,
    #[row(bytes)]
    payload: BlobBuf,
    #[row(bool_int)]
    active: bool,
    #[row(parse(from = "&[u8]", with = "parse_non_empty_blob"))]
    blob_len: usize,
    #[row(parse(from = "i64", with = "parse_positive_i64"))]
    level: Option<u32>,
}

#[test]
fn from_row_decodes_live_modes_optional_nulls_and_corrupt_errors() {
    let row = SqlRow(vec![
        Cell::Text("r1".into()),
        Cell::Text("tag:42".into()),
        Cell::Text("tag:7".into()),
        Cell::Int(1024),
        Cell::Int(1_700_000_500),
        Cell::Blob(vec![1, 2, 3]),
        Cell::Int(1),
        Cell::Blob(vec![9, 9, 9, 9]),
        Cell::Int(3),
    ]);
    assert_eq!(
        <SampleRow as MockFromRow>::from_row(&row).unwrap(),
        SampleRow {
            id: "r1".into(),
            tag: Tag(42),
            opt_tag: Some(Tag(7)),
            size: 1024,
            expires: Some(Stamp(1_700_000_500)),
            payload: BlobBuf(vec![1, 2, 3]),
            active: true,
            blob_len: 4,
            level: Some(3),
        }
    );

    let with_nulls = SqlRow(vec![
        Cell::Text("r2".into()),
        Cell::Text("tag:1".into()),
        Cell::Null,
        Cell::Int(0),
        Cell::Null,
        Cell::Blob(vec![]),
        Cell::Int(0),
        Cell::Blob(vec![7]),
        Cell::Null,
    ]);
    let decoded_nulls = SampleRow::from_row(&with_nulls).unwrap();
    assert_eq!(decoded_nulls.opt_tag, None);
    assert_eq!(decoded_nulls.expires, None);
    assert!(!decoded_nulls.active);
    assert_eq!(decoded_nulls.level, None);

    // Invalid FromStr, TryFrom, and parse values map to PortError::Corrupt.
    for mut bad in [
        with_nulls.0.clone(),
        with_nulls.0.clone(),
        with_nulls.0.clone(),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, mut cells)| {
        match i {
            0 => cells[1] = Cell::Text("nope".into()),
            1 => cells[3] = Cell::Int(-5),
            _ => cells[7] = Cell::Blob(vec![]),
        }
        cells
    }) {
        assert!(matches!(
            SampleRow::from_row(&SqlRow(std::mem::take(&mut bad))),
            Err(PortError::Corrupt(_))
        ));
    }
}
