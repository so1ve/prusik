use std::str::FromStr;

use prusik_macros::FromRow;

mod mock_sql {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PortError {
        Corrupt(String),
        Internal(String),
    }

    #[derive(Debug, Clone)]
    pub enum Cell {
        Text(String),
        Int(i64),
        Blob(Vec<u8>),
        Null,
    }

    #[derive(Debug)]
    pub struct SqlErr(pub String);

    pub fn map_sql(err: SqlErr) -> PortError {
        PortError::Internal(err.0)
    }

    pub trait FromCell: Sized {
        fn from_cell(cell: &Cell) -> Result<Self, SqlErr>;
    }

    impl FromCell for String {
        fn from_cell(cell: &Cell) -> Result<Self, SqlErr> {
            match cell {
                Cell::Text(s) => Ok(s.clone()),
                _ => Err(SqlErr("expected text".into())),
            }
        }
    }

    impl FromCell for i64 {
        fn from_cell(cell: &Cell) -> Result<Self, SqlErr> {
            match cell {
                Cell::Int(v) => Ok(*v),
                _ => Err(SqlErr("expected int".into())),
            }
        }
    }

    impl FromCell for Vec<u8> {
        fn from_cell(cell: &Cell) -> Result<Self, SqlErr> {
            match cell {
                Cell::Blob(b) => Ok(b.clone()),
                _ => Err(SqlErr("expected blob".into())),
            }
        }
    }

    impl<T: FromCell> FromCell for Option<T> {
        fn from_cell(cell: &Cell) -> Result<Self, SqlErr> {
            match cell {
                Cell::Null => Ok(None),
                other => T::from_cell(other).map(Some),
            }
        }
    }

    pub struct Row<'a>(pub &'a [Cell]);

    impl Row<'_> {
        pub fn get<I: Into<usize>, T: FromCell>(&self, idx: I) -> Result<T, SqlErr> {
            let idx = idx.into();
            let cell = self
                .0
                .get(idx)
                .ok_or_else(|| SqlErr(format!("column {idx} out of bounds")))?;
            T::from_cell(cell)
        }
    }

    pub trait FromRow: Sized {
        fn from_row(row: &Row<'_>) -> Result<Self, PortError>;
    }
}

use mock_sql::{Cell, FromRow as MockFromRow, PortError, Row};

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

fn parse_prefixed_num(raw: &str) -> Result<u32, String> {
    raw.strip_prefix('n')
        .ok_or_else(|| format!("missing prefix in {raw}"))?
        .parse::<u32>()
        .map_err(|e| e.to_string())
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
    #[row(try_from = "i64")]
    opt_count: Option<u32>,
    #[row(map(from = "i64", with = "Stamp::new"))]
    created: Stamp,
    #[row(map(from = "i64", with = "Stamp::new"))]
    expires: Option<Stamp>,
    #[row(bytes)]
    payload: BlobBuf,
    #[row(bytes)]
    opt_payload: Option<BlobBuf>,
    #[row(bool_int)]
    active: bool,
    #[row(bool_int)]
    opt_flag: Option<bool>,
    #[row(parse(from = "&[u8]", with = "parse_non_empty_blob"))]
    blob_len: usize,
    #[row(parse(from = "&str", with = "parse_prefixed_num"))]
    opt_num: Option<u32>,
    #[row(parse = "parse_positive_i64")]
    level: u32,
    #[row(skip)]
    skipped: u8,
    #[row(default)]
    defaulted: Option<String>,
}

#[test]
fn from_row_decodes_all_modes_and_optional_nulls() {
    let row = Row(&[
        Cell::Text("r1".into()),
        Cell::Text("tag:42".into()),
        Cell::Text("tag:7".into()),
        Cell::Int(1024),
        Cell::Int(9),
        Cell::Int(1_700_000_000),
        Cell::Int(1_700_000_500),
        Cell::Blob(vec![1, 2, 3]),
        Cell::Blob(vec![4, 5]),
        Cell::Int(1),
        Cell::Int(0),
        Cell::Blob(vec![9, 9, 9, 9]),
        Cell::Text("n55".into()),
        Cell::Int(3),
    ]);
    let decoded = <SampleRow as MockFromRow>::from_row(&row).unwrap();
    assert_eq!(
        decoded,
        SampleRow {
            id: "r1".into(),
            tag: Tag(42),
            opt_tag: Some(Tag(7)),
            size: 1024,
            opt_count: Some(9),
            created: Stamp(1_700_000_000),
            expires: Some(Stamp(1_700_000_500)),
            payload: BlobBuf(vec![1, 2, 3]),
            opt_payload: Some(BlobBuf(vec![4, 5])),
            active: true,
            opt_flag: Some(false),
            blob_len: 4,
            opt_num: Some(55),
            level: 3,
            skipped: 0,
            defaulted: None,
        }
    );

    let with_nulls = Row(&[
        Cell::Text("r2".into()),
        Cell::Text("tag:1".into()),
        Cell::Null,
        Cell::Int(0),
        Cell::Null,
        Cell::Int(10),
        Cell::Null,
        Cell::Blob(vec![]),
        Cell::Null,
        Cell::Int(0),
        Cell::Null,
        Cell::Blob(vec![7]),
        Cell::Null,
        Cell::Int(1),
    ]);
    let decoded_nulls = SampleRow::from_row(&with_nulls).unwrap();
    assert_eq!(decoded_nulls.opt_tag, None);
    assert_eq!(decoded_nulls.opt_count, None);
    assert_eq!(decoded_nulls.expires, None);
    assert_eq!(decoded_nulls.opt_payload, None);
    assert!(!decoded_nulls.active);
    assert_eq!(decoded_nulls.opt_flag, None);
    assert_eq!(decoded_nulls.opt_num, None);
}

#[test]
fn from_row_maps_parse_and_try_from_errors_to_corrupt() {
    let bad_tag = Row(&[
        Cell::Text("r1".into()),
        Cell::Text("nope".into()),
        Cell::Null,
        Cell::Int(1),
        Cell::Null,
        Cell::Int(1),
        Cell::Null,
        Cell::Blob(vec![]),
        Cell::Null,
        Cell::Int(0),
        Cell::Null,
        Cell::Blob(vec![1]),
        Cell::Null,
        Cell::Int(1),
    ]);
    assert!(matches!(
        SampleRow::from_row(&bad_tag),
        Err(PortError::Corrupt(_))
    ));

    let neg_size = Row(&[
        Cell::Text("r1".into()),
        Cell::Text("tag:1".into()),
        Cell::Null,
        Cell::Int(-5),
        Cell::Null,
        Cell::Int(1),
        Cell::Null,
        Cell::Blob(vec![]),
        Cell::Null,
        Cell::Int(0),
        Cell::Null,
        Cell::Blob(vec![1]),
        Cell::Null,
        Cell::Int(1),
    ]);
    assert!(matches!(
        SampleRow::from_row(&neg_size),
        Err(PortError::Corrupt(_))
    ));

    let empty_blob = Row(&[
        Cell::Text("r1".into()),
        Cell::Text("tag:1".into()),
        Cell::Null,
        Cell::Int(5),
        Cell::Null,
        Cell::Int(1),
        Cell::Null,
        Cell::Blob(vec![]),
        Cell::Null,
        Cell::Int(0),
        Cell::Null,
        Cell::Blob(vec![]),
        Cell::Null,
        Cell::Int(1),
    ]);
    assert!(matches!(
        SampleRow::from_row(&empty_blob),
        Err(PortError::Corrupt(_))
    ));
}

#[derive(Debug, PartialEq, Eq, FromRow)]
#[from_row(crate = "mock_sql")]
struct AllSkippedRow {
    #[row(skip)]
    a: u32,
}

#[test]
fn all_skipped_row_compiles_without_unused_row_warning() {
    let row = Row(&[]);
    assert_eq!(
        AllSkippedRow::from_row(&row).unwrap(),
        AllSkippedRow { a: 0 }
    );
}
