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

#[test]
fn limit_clamping_and_default_bool_behave_as_specified() {
    let defaults: ListRecordsLike =
        decode_query_str("collection=org.tangled.track.ticket").unwrap();
    assert_eq!(defaults.limit, 50);
    assert_eq!(defaults.cursor, None);
    assert!(!defaults.reverse);

    let clamped_low: ListRecordsLike =
        decode_query_str("collection=org.tangled.track.ticket&limit=0&reverse=1").unwrap();
    assert_eq!(clamped_low.limit, 1);
    assert!(clamped_low.reverse);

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
fn strict_limit_rejects_zero_negative_and_overflow() {
    let def: StrictLimitAndOptLimit = decode_query_str("").unwrap();
    assert_eq!(
        def,
        StrictLimitAndOptLimit {
            limit: 100,
            signed_limit: 10,
            page_size: None,
            refspec: String::new(),
        }
    );

    let custom: StrictLimitAndOptLimit =
        decode_query_str("limit=250&signed_limit=1&pageSize=25&ref=main").unwrap();
    assert_eq!(custom.limit, 250);
    assert_eq!(custom.signed_limit, 1);
    assert_eq!(custom.page_size, Some(25));
    assert_eq!(custom.refspec, "main");

    let zero = decode_query_str::<StrictLimitAndOptLimit>("limit=0").unwrap_err();
    assert_eq!(zero.message(), "limit must be between 1 and 1000");

    let over = decode_query_str::<StrictLimitAndOptLimit>("limit=1001").unwrap_err();
    assert_eq!(over.message(), "limit must be between 1 and 1000");

    let negative = decode_query_str::<StrictLimitAndOptLimit>("signed_limit=-5").unwrap_err();
    assert_eq!(negative.message(), "signed_limit must be between 1 and 100");

    let bad_opt = decode_query_str::<StrictLimitAndOptLimit>("pageSize=abc").unwrap_err();
    assert_eq!(bad_opt.message(), "pageSize must be an integer");
}

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
#[query(decode_only)]
struct CsvParams {
    #[query(csv)]
    paths: Vec<String>,
    #[query(csv(non_empty, max = 3))]
    ids: Vec<u32>,
}

#[test]
fn csv_splitting_bails_before_parsing_past_max() {
    let parsed: CsvParams =
        decode_query_str("paths=src/a.rs,+src/b.rs,&paths=README.md&ids=1,2&ids=3,,,").unwrap();
    assert_eq!(parsed.paths, vec!["src/a.rs", "src/b.rs", "README.md"]);
    assert_eq!(parsed.ids, vec![1, 2, 3]);

    let missing_ids = decode_query_str::<CsvParams>("paths=a&ids=,,").unwrap_err();
    assert_eq!(missing_ids.message(), "missing ids parameter");

    // Must reject on item max + 1 BEFORE calling seg.parse::<u32>() so an
    // invalid item after `max` valid items triggers the max-exceeded error
    // rather than a parse error.
    let too_many_with_invalid_tail =
        decode_query_str::<CsvParams>("ids=1,2,3,not-a-number").unwrap_err();
    assert_eq!(
        too_many_with_invalid_tail.message(),
        "requested ids exceeds limit 3"
    );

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

#[derive(Debug, PartialEq, Eq, XrpcQuery)]
struct EmptyParams;

#[test]
fn custom_parse_camel_case_and_unit_struct_work_cleanly() {
    let parsed: CustomParserQuery =
        decode_query_str("repoDid=did%3Aplc%3Aabc&sortOrder=desc").unwrap();
    assert_eq!(parsed.repo_did.as_str(), "did:plc:abc");
    assert_eq!(parsed.sort_order, SortOrder::Desc);

    let default_order: CustomParserQuery = decode_query_str("repoDid=did%3Aplc%3Aabc").unwrap();
    assert_eq!(default_order.sort_order, SortOrder::Asc);

    let bad = decode_query_str::<CustomParserQuery>("repoDid=did%3Aplc%3Aabc&sortOrder=sideways")
        .unwrap_err();
    assert_eq!(bad.message(), "order must be 'asc' or 'desc'");

    let pairs = parse_query_str("ignored=1");
    assert_eq!(EmptyParams::decode_query(&pairs).unwrap(), EmptyParams);
    assert_eq!(encode_query_str(&EmptyParams), "");
}

#[test]
fn private_query_helpers_cover_direct_decode_and_encode_contracts() {
    use super::__private::{
        append_query_param, decode_csv, decode_default, decode_default_bool, decode_limit,
        decode_opt_limit, decode_optional, decode_required,
    };

    let pairs = parse_query_str("a=42&b=&flag=1&list=1,2,3");
    assert_eq!(decode_required::<u32>(&pairs, "a").unwrap(), 42);
    assert_eq!(
        decode_required::<u32>(&pairs, "b").unwrap_err().message(),
        "missing b parameter"
    );
    assert_eq!(decode_optional::<u32>(&pairs, "b").unwrap(), None);
    assert_eq!(decode_default::<u32>(&pairs, "b").unwrap(), 0);
    assert!(decode_default_bool(&pairs, "flag"));
    assert!(!decode_default_bool(&pairs, "missing"));
    assert_eq!(decode_limit::<u32>(&pairs, "a", 10, 20, false).unwrap(), 20);
    assert_eq!(
        decode_limit::<u32>(&pairs, "a", 10, 20, true)
            .unwrap_err()
            .message(),
        "a must be between 1 and 20"
    );
    assert_eq!(decode_opt_limit::<u32>(&pairs, "a").unwrap(), Some(42));
    assert_eq!(
        decode_csv::<u32>(&pairs, "list", true, Some(3)).unwrap(),
        vec![1, 2, 3]
    );

    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    append_query_param(&mut ser, "k", &42u32);
    assert_eq!(ser.finish(), "k=42");
}
