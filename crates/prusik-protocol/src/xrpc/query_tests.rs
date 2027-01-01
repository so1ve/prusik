use prusik_macros::XrpcQuery;
use prusik_types::{RecordCollection, RecordRkey, RepoDid, Tid, WireError};

use super::types::{GetRecordParams, SyncGetRepoParams};
use super::{DecodeQuery, decode_query_str, encode_query_str, parse_query_str};

const TEST_LIMIT_DEFAULT: u32 = 50;
const TEST_LIMIT_MAX: u32 = 100;

#[test]
fn derived_protocol_query_types_round_trip_and_validate() {
    let get = GetRecordParams {
        repo: "did:plc:alice".into(),
        collection: "org.tangled.repo.declaration".into(),
        rkey: "demo".into(),
        cid: Some("bafy123".into()),
    };
    let encoded = encode_query_str(&get);
    assert_eq!(
        encoded,
        "repo=did%3Aplc%3Aalice&collection=org.tangled.repo.declaration&rkey=demo&cid=bafy123"
    );
    assert_eq!(decode_query_str::<GetRecordParams>(&encoded).unwrap(), get);
    assert_eq!(
        decode_query_str::<GetRecordParams>(
            "?repo=did%3Aplc%3Aalice&collection=app.bsky.feed.post&rkey=1&cid="
        )
        .unwrap()
        .cid,
        None
    );

    for (raw, expected) in [
        (
            "repo=did:plc:a&collection=app.bsky.a",
            "missing rkey parameter",
        ),
        (
            "repo=&collection=app.bsky.a&rkey=1",
            "missing repo parameter",
        ),
    ] {
        assert_eq!(
            decode_query_str::<GetRecordParams>(raw)
                .unwrap_err()
                .message(),
            expected
        );
    }

    let did = RepoDid::new("did:plc:repo11111111111111111111").unwrap();
    let sync = SyncGetRepoParams {
        did: did.clone(),
        since: Some(Tid::from_parts(1_700_000_000_000_000, 7).unwrap()),
    };

    assert_eq!(
        decode_query_str::<SyncGetRepoParams>(&encode_query_str(&sync)).unwrap(),
        sync
    );
    assert!(
        decode_query_str::<SyncGetRepoParams>("did=not-a-did")
            .unwrap_err()
            .message()
            .contains("invalid did")
    );
    assert!(
        decode_query_str::<SyncGetRepoParams>(&format!("did={}&since=bad-tid", did.as_str()))
            .unwrap_err()
            .message()
            .contains("invalid since")
    );
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
#[query(decode_only)]
struct ListRecordsLike {
    collection: RecordCollection,
    rkey: Option<RecordRkey>,
    #[query(limit(default = TEST_LIMIT_DEFAULT, max = TEST_LIMIT_MAX))]
    limit: u32,
    cursor: Option<String>,
    #[query(default)]
    reverse: bool,
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
#[query(decode_only)]
struct StrictLimitAndOptLimit {
    #[query(limit(default = 100, max = 1000, strict))]
    limit: usize,
    #[query(limit(default = 10, max = 100, strict))]
    signed_limit: i32,
    #[query(rename = "pageSize", opt_limit)]
    page_size: Option<usize>,
    #[query(rename = "ref", default)]
    refspec: String,
}

#[test]
fn limit_clamping_strict_limits_and_default_bool() {
    for (q, limit, rev) in [
        ("collection=org.tangled.track.ticket", 50, false),
        (
            "collection=org.tangled.track.ticket&limit=0&reverse=1",
            1,
            true,
        ),
        (
            "collection=org.tangled.track.ticket&limit=9999&reverse=true",
            100,
            true,
        ),
        (
            "collection=org.tangled.track.ticket&limit=&reverse=yes",
            50,
            false,
        ),
    ] {
        let parsed: ListRecordsLike = decode_query_str(q).unwrap();
        assert_eq!((parsed.limit, parsed.reverse), (limit, rev), "{q}");
    }

    assert_eq!(
        decode_query_str::<ListRecordsLike>("collection=org.tangled.track.ticket&limit=-5")
            .unwrap_err()
            .message(),
        "limit must be a positive integer"
    );

    assert_eq!(
        decode_query_str::<StrictLimitAndOptLimit>("").unwrap(),
        StrictLimitAndOptLimit {
            limit: 100,
            signed_limit: 10,
            page_size: None,
            refspec: String::new()
        }
    );
    assert_eq!(
        decode_query_str::<StrictLimitAndOptLimit>("limit=250&signed_limit=1&pageSize=25&ref=main")
            .unwrap(),
        StrictLimitAndOptLimit {
            limit: 250,
            signed_limit: 1,
            page_size: Some(25),
            refspec: "main".into()
        }
    );

    for (q, msg) in [
        ("limit=0", "limit must be between 1 and 1000"),
        ("limit=1001", "limit must be between 1 and 1000"),
        ("signed_limit=-5", "signed_limit must be between 1 and 100"),
        ("pageSize=abc", "pageSize must be an integer"),
    ] {
        assert_eq!(
            decode_query_str::<StrictLimitAndOptLimit>(q)
                .unwrap_err()
                .message(),
            msg
        );
    }
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
#[query(decode_only)]
struct CsvParams {
    #[query(csv)]
    paths: Vec<String>,
    #[query(csv(non_empty, max = 3))]
    ids: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortOrder {
    Asc,
    Desc,
}

fn parse_order(raw: Option<&str>) -> Result<SortOrder, WireError> {
    match raw {
        None | Some("") | Some("asc") => Ok(SortOrder::Asc),
        Some("desc") => Ok(SortOrder::Desc),
        Some(_) => Err(WireError::invalid_request("order must be 'asc' or 'desc'")),
    }
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
#[query(decode_only, rename_all = "camelCase")]
struct CustomParserQuery {
    repo_did: RepoDid,
    #[query(parse = "parse_order")]
    sort_order: SortOrder,
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
struct EmptyParams;

#[test]
fn csv_custom_parse_camel_case_and_unit_struct() {
    let parsed: CsvParams =
        decode_query_str("paths=src/a.rs,+src/b.rs,&paths=README.md&ids=1,2&ids=3,,,").unwrap();
    assert_eq!(parsed.paths, ["src/a.rs", "src/b.rs", "README.md"]);
    assert_eq!(parsed.ids, [1, 2, 3]);

    for (q, msg) in [
        ("paths=a&ids=,,", "missing ids parameter"),
        ("ids=1,2,3,not-a-number", "requested ids exceeds limit 3"),
        ("ids=1,oops", "invalid ids: oops"),
    ] {
        assert_eq!(decode_query_str::<CsvParams>(q).unwrap_err().message(), msg);
    }

    let c1: CustomParserQuery = decode_query_str("repoDid=did%3Aplc%3Aabc&sortOrder=desc").unwrap();
    assert_eq!(
        (c1.repo_did.as_str(), c1.sort_order),
        ("did:plc:abc", SortOrder::Desc)
    );
    assert_eq!(
        decode_query_str::<CustomParserQuery>("repoDid=did%3Aplc%3Aabc")
            .unwrap()
            .sort_order,
        SortOrder::Asc
    );
    assert_eq!(
        decode_query_str::<CustomParserQuery>("repoDid=did%3Aplc%3Aabc&sortOrder=sideways")
            .unwrap_err()
            .message(),
        "order must be 'asc' or 'desc'"
    );
    assert_eq!(
        EmptyParams::decode_query(&parse_query_str("ignored=1")).unwrap(),
        EmptyParams
    );
    assert_eq!(encode_query_str(&EmptyParams), "");
}
