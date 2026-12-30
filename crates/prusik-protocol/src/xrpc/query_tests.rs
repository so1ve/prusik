use prusik_macros::XrpcQuery;
use prusik_types::{RecordCollection, RecordRkey, RepoDid, Tid, WireError};

use super::types::{GetRecordParams, SyncGetRepoParams};
use super::{DecodeQuery, decode_query_str, encode_query_str, parse_query_str};

const TEST_LIMIT_DEFAULT: u32 = 50;
const TEST_LIMIT_MAX: u32 = 100;

#[test]
fn derived_protocol_query_types_round_trip_and_validate() {
    let get = GetRecordParams {
        repo: "did:plc:alice".to_owned(),
        collection: "org.tangled.repo.declaration".to_owned(),
        rkey: "demo".to_owned(),
        cid: Some("bafy123".to_owned()),
    };
    let encoded = encode_query_str(&get);
    assert_eq!(
        encoded,
        "repo=did%3Aplc%3Aalice&collection=org.tangled.repo.declaration&rkey=demo&cid=bafy123"
    );
    assert_eq!(decode_query_str::<GetRecordParams>(&encoded).unwrap(), get);

    // Leading `?` and empty optional `cid=` decode to `None`.
    let decoded_no_cid: GetRecordParams =
        decode_query_str("?repo=did%3Aplc%3Aalice&collection=app.bsky.feed.post&rkey=1&cid=")
            .unwrap();
    assert_eq!(decoded_no_cid.cid, None);

    // Missing or empty required field fails with `missing <key> parameter`.
    let missing_rkey =
        decode_query_str::<GetRecordParams>("repo=did:plc:a&collection=app.bsky.a").unwrap_err();
    assert_eq!(missing_rkey.code(), "InvalidRequest");
    assert_eq!(missing_rkey.message(), "missing rkey parameter");

    let empty_repo =
        decode_query_str::<GetRecordParams>("repo=&collection=app.bsky.a&rkey=1").unwrap_err();
    assert_eq!(empty_repo.message(), "missing repo parameter");

    let did = RepoDid::new("did:plc:repo11111111111111111111").unwrap();
    let tid = Tid::from_parts(1_700_000_000_000_000, 7).unwrap();
    let sync = SyncGetRepoParams {
        did: did.clone(),
        since: Some(tid),
    };
    let sync_q = encode_query_str(&sync);
    assert_eq!(
        decode_query_str::<SyncGetRepoParams>(&sync_q).unwrap(),
        sync
    );

    let sync_no_since: SyncGetRepoParams =
        decode_query_str(&format!("did={}", did.as_str())).unwrap();
    assert_eq!(sync_no_since.since, None);

    let bad_did = decode_query_str::<SyncGetRepoParams>("did=not-a-did").unwrap_err();
    assert_eq!(bad_did.code(), "InvalidRequest");
    assert!(bad_did.message().contains("invalid did parameter"));

    let bad_since =
        decode_query_str::<SyncGetRepoParams>(&format!("did={}&since=bad-tid", did.as_str()))
            .unwrap_err();
    assert_eq!(bad_since.code(), "InvalidRequest");
    assert!(bad_since.message().contains("invalid since parameter"));
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
struct ListRecordsLike {
    collection: RecordCollection,
    rkey: Option<RecordRkey>,
    #[query(limit(default = TEST_LIMIT_DEFAULT, max = TEST_LIMIT_MAX))]
    limit: u32,
    cursor: Option<String>,
    #[query(default)]
    reverse: bool,
}

#[test]
fn limit_clamping_and_default_bool_behave_as_specified() {
    let defaults: ListRecordsLike =
        decode_query_str("collection=org.tangled.track.ticket").unwrap();
    assert_eq!(defaults.limit, 50);
    assert_eq!(defaults.cursor, None);
    assert!(!defaults.reverse);
    // `false` bool is omitted on encode.
    assert_eq!(
        encode_query_str(&defaults),
        "collection=org.tangled.track.ticket&limit=50"
    );

    let clamped_low: ListRecordsLike =
        decode_query_str("collection=org.tangled.track.ticket&limit=0&reverse=1").unwrap();
    assert_eq!(clamped_low.limit, 1);
    assert!(clamped_low.reverse);
    assert_eq!(
        encode_query_str(&clamped_low),
        "collection=org.tangled.track.ticket&limit=1&reverse=true"
    );

    let clamped_high: ListRecordsLike =
        decode_query_str("collection=org.tangled.track.ticket&limit=9999&reverse=true").unwrap();
    assert_eq!(clamped_high.limit, 100);
    assert!(clamped_high.reverse);

    let non_true_bool: ListRecordsLike =
        decode_query_str("collection=org.tangled.track.ticket&limit=&reverse=yes").unwrap();
    assert_eq!(non_true_bool.limit, 50);
    assert!(!non_true_bool.reverse);

    let bad_limit =
        decode_query_str::<ListRecordsLike>("collection=org.tangled.track.ticket&limit=-5")
            .unwrap_err();
    assert_eq!(bad_limit.message(), "limit must be a positive integer");
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
struct StrictLimitAndOptLimit {
    #[query(limit(default = 100, max = 1000, strict))]
    limit: usize,
    #[query(rename = "pageSize", opt_limit)]
    page_size: Option<usize>,
    #[query(rename = "ref", default)]
    refspec: String,
    #[query(skip)]
    internal_cap: Option<u64>,
}

#[test]
fn strict_limit_opt_limit_default_string_rename_and_skip() {
    let def: StrictLimitAndOptLimit = decode_query_str("").unwrap();
    assert_eq!(
        def,
        StrictLimitAndOptLimit {
            limit: 100,
            page_size: None,
            refspec: String::new(),
            internal_cap: None,
        }
    );
    assert_eq!(encode_query_str(&def), "limit=100");

    let custom: StrictLimitAndOptLimit =
        decode_query_str("limit=250&pageSize=25&ref=main").unwrap();
    assert_eq!(
        custom,
        StrictLimitAndOptLimit {
            limit: 250,
            page_size: Some(25),
            refspec: "main".to_owned(),
            internal_cap: None,
        }
    );
    assert_eq!(encode_query_str(&custom), "limit=250&pageSize=25&ref=main");

    let zero = decode_query_str::<StrictLimitAndOptLimit>("limit=0").unwrap_err();
    assert_eq!(zero.message(), "limit must be between 1 and 1000");

    let over = decode_query_str::<StrictLimitAndOptLimit>("limit=1001").unwrap_err();
    assert_eq!(over.message(), "limit must be between 1 and 1000");

    let bad_opt = decode_query_str::<StrictLimitAndOptLimit>("pageSize=abc").unwrap_err();
    assert_eq!(bad_opt.message(), "pageSize must be an integer");
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
struct CsvParams {
    #[query(csv)]
    paths: Vec<String>,
    #[query(csv(non_empty, max = 3))]
    ids: Vec<u32>,
}

#[test]
fn csv_splitting_limits_and_round_trip() {
    let parsed: CsvParams =
        decode_query_str("paths=src/a.rs,+src/b.rs,&paths=README.md&ids=1,2&ids=3").unwrap();
    assert_eq!(parsed.paths, vec!["src/a.rs", "src/b.rs", "README.md"]);
    assert_eq!(parsed.ids, vec![1, 2, 3]);

    let encoded = encode_query_str(&parsed);
    assert_eq!(decode_query_str::<CsvParams>(&encoded).unwrap(), parsed);

    // Optional `paths` may be empty; `ids` is `non_empty`.
    let no_paths: CsvParams = decode_query_str("ids=7").unwrap();
    assert!(no_paths.paths.is_empty());
    assert_eq!(no_paths.ids, vec![7]);
    assert_eq!(encode_query_str(&no_paths), "ids=7");

    let missing_ids = decode_query_str::<CsvParams>("paths=a&ids=,,").unwrap_err();
    assert_eq!(missing_ids.message(), "missing ids parameter");

    let too_many = decode_query_str::<CsvParams>("ids=1,2,3,4").unwrap_err();
    assert_eq!(too_many.message(), "requested 4 ids exceeds limit 3");

    let bad_id = decode_query_str::<CsvParams>("ids=1,oops").unwrap_err();
    assert_eq!(bad_id.message(), "invalid ids: oops");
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

#[test]
fn custom_parse_rename_all_and_decode_only() {
    let parsed: CustomParserQuery =
        decode_query_str("repoDid=did%3Aplc%3Aabc&sortOrder=desc").unwrap();
    assert_eq!(parsed.repo_did.as_str(), "did:plc:abc");
    assert_eq!(parsed.sort_order, SortOrder::Desc);

    let default_order: CustomParserQuery = decode_query_str("repoDid=did%3Aplc%3Aabc").unwrap();
    assert_eq!(default_order.sort_order, SortOrder::Asc);

    let bad = decode_query_str::<CustomParserQuery>("repoDid=did%3Aplc%3Aabc&sortOrder=sideways")
        .unwrap_err();
    assert_eq!(bad.message(), "order must be 'asc' or 'desc'");
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
struct EmptyParams;

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
struct AllSkippedParams {
    #[query(skip)]
    flag: bool,
}

#[test]
fn unit_and_all_skipped_structs_work_cleanly() {
    let pairs = parse_query_str("ignored=1");
    assert_eq!(EmptyParams::decode_query(&pairs).unwrap(), EmptyParams);
    assert_eq!(encode_query_str(&EmptyParams), "");

    let skipped = AllSkippedParams::decode_query(&pairs).unwrap();
    assert_eq!(skipped, AllSkippedParams { flag: false });
    assert_eq!(encode_query_str(&skipped), "");
}
