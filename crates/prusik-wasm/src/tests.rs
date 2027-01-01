use http::Method;
use prusik_ports::PortError;
use prusik_sqlite::{MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT};

use crate::do_bridge::{
    js_f64_to_i64, js_f64_to_u64, map_host_err, safe_i64_to_f64, safe_u64_to_f64,
};
use crate::dto::{
    WasmHttpRequest, deserialize_headers_json, header_map_from_pairs, header_map_to_pairs,
};

#[test]
fn js_safe_integer_conversions_and_host_error_mapping() {
    assert_eq!(js_f64_to_i64(0.0, "v").unwrap(), 0);
    assert_eq!(
        js_f64_to_i64(MAX_PORTABLE_SQL_INT as f64, "v").unwrap(),
        MAX_PORTABLE_SQL_INT
    );
    assert_eq!(
        js_f64_to_i64(MIN_PORTABLE_SQL_INT as f64, "v").unwrap(),
        MIN_PORTABLE_SQL_INT
    );
    for bad in [f64::NAN, f64::INFINITY, 1.5, 1e20] {
        assert!(js_f64_to_i64(bad, "v").is_err(), "{bad}");
    }

    assert_eq!(js_f64_to_u64(0.0, "v").unwrap(), 0);
    assert_eq!(
        js_f64_to_u64(MAX_PORTABLE_SQL_INT as f64, "v").unwrap(),
        MAX_PORTABLE_SQL_INT as u64
    );
    for bad in [-1.0, 2.25, f64::NAN] {
        assert!(js_f64_to_u64(bad, "v").is_err(), "{bad}");
    }

    assert_eq!(
        safe_i64_to_f64(MAX_PORTABLE_SQL_INT, "v").unwrap(),
        MAX_PORTABLE_SQL_INT as f64
    );
    assert!(safe_i64_to_f64(MAX_PORTABLE_SQL_INT + 1, "v").is_err());
    assert!(safe_i64_to_f64(MIN_PORTABLE_SQL_INT - 1, "v").is_err());

    assert_eq!(
        safe_u64_to_f64(MAX_PORTABLE_SQL_INT as u64, "v").unwrap(),
        MAX_PORTABLE_SQL_INT as f64
    );
    assert!(safe_u64_to_f64(MAX_PORTABLE_SQL_INT as u64 + 1, "v").is_err());

    for msg in [
        "UNIQUE constraint failed: repos.did",
        "PRIMARY KEY constraint failed",
    ] {
        assert!(matches!(
            map_host_err(msg.to_owned()),
            PortError::AlreadyExists(_)
        ));
    }

    assert!(matches!(
        map_host_err("database is locked".to_owned()),
        PortError::Internal(_)
    ));
}

#[test]
fn wasm_http_request_and_header_marshalling() {
    let req = WasmHttpRequest {
        method: "POST".to_owned(),
        path: "/xrpc/test".to_owned(),
        query: Some("a=1".to_owned()),
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("bad header".to_owned(), "ignored".to_owned()),
        ],
    }
    .into_core_request(b"body".to_vec())
    .unwrap();
    assert_eq!(req.method, Method::POST);
    assert_eq!(req.body.as_ref(), b"body");
    assert_eq!(
        header_map_to_pairs(&req.headers),
        vec![("content-type".to_owned(), "application/json".to_owned())]
    );

    let bad = WasmHttpRequest {
        method: "BAD METHOD".to_owned(),
        path: "/".to_owned(),
        query: None,
        headers: Vec::new(),
    };
    assert!(bad.into_core_request(Vec::new()).is_err());

    let parsed = deserialize_headers_json(r#"[["x-a","1"],["x-b","2"]]"#).unwrap();
    assert_eq!(
        header_map_to_pairs(&parsed),
        header_map_to_pairs(&header_map_from_pairs(vec![
            ("x-a".to_owned(), "1".to_owned()),
            ("x-b".to_owned(), "2".to_owned()),
        ]))
    );
    assert!(matches!(
        deserialize_headers_json("not-json"),
        Err(PortError::Corrupt(_))
    ));
}
