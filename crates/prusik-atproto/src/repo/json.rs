use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use cid::Cid;
use ipld_core::ipld::Ipld;
use serde_json::{Number, Value, json};

use crate::AtprotoError;

/// Converts ATProto JSON into an [`Ipld`] value.
///
/// Recognizes `{"$link": "<cid>"}` and `{"$bytes": "<base64>"}` wrappers and
/// rejects floating-point numbers per the ATProto data model.
pub fn json_to_ipld(value: &Value) -> Result<Ipld, AtprotoError> {
    Ok(match value {
        Value::Null => Ipld::Null,
        Value::Bool(b) => Ipld::Bool(*b),
        Value::Number(num) => match num.as_i64() {
            Some(integer) => Ipld::Integer(integer.into()),
            None => {
                return Err(AtprotoError::Internal(
                    "ATProto records cannot contain floating-point or out-of-range integers".into(),
                ));
            }
        },
        Value::String(s) => Ipld::String(s.clone()),
        Value::Array(items) => {
            Ipld::List(items.iter().map(json_to_ipld).collect::<Result<_, _>>()?)
        }
        Value::Object(obj) => match (obj.len(), obj.get("$link"), obj.get("$bytes")) {
            (1, Some(Value::String(link)), _) => Ipld::Link(
                Cid::try_from(link.as_str())
                    .map_err(|e| AtprotoError::Internal(format!("invalid $link CID: {e}")))?,
            ),
            (1, _, Some(Value::String(bytes))) => Ipld::Bytes(
                STANDARD_NO_PAD
                    .decode(bytes.trim_end_matches('='))
                    .map_err(|e| AtprotoError::Internal(format!("invalid $bytes base64: {e}")))?,
            ),
            _ => {
                let mut map = BTreeMap::new();
                for (k, v) in obj {
                    map.insert(k.clone(), json_to_ipld(v)?);
                }

                Ipld::Map(map)
            }
        },
    })
}

/// Converts an [`Ipld`] value into ATProto JSON (`$link` for CIDs, unpadded
/// `$bytes` for byte arrays).
pub fn ipld_to_json(value: &Ipld) -> Value {
    match value {
        Ipld::Null => Value::Null,
        Ipld::Bool(b) => Value::Bool(*b),
        Ipld::Integer(i) => i64::try_from(*i)
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(i.to_string())),
        Ipld::Float(f) => Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Ipld::String(s) => Value::String(s.clone()),
        Ipld::Bytes(b) => json!({ "$bytes": STANDARD_NO_PAD.encode(b) }),
        Ipld::List(items) => Value::Array(items.iter().map(ipld_to_json).collect()),
        Ipld::Map(entries) => Value::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), ipld_to_json(v)))
                .collect(),
        ),
        Ipld::Link(cid) => json!({ "$link": cid.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use prusik_types::dag_cbor_cid;

    use super::*;
    use crate::repo::{decode, encode};

    #[test]
    fn json_ipld_round_trip_handles_links_bytes_and_rejects_floats() {
        let cid = dag_cbor_cid(&encode(&Ipld::String("hello".into())).unwrap());
        let input = json!({
            "$type": "org.tangled.repo.manifest",
            "count": 42,
            "flag": true,
            "ref": { "$link": cid.to_string() },
            "raw": { "$bytes": "aGVsbG8" },
            "nested": [null, "ok"],
        });

        let ipld = json_to_ipld(&input).unwrap();
        let cbor = encode(&ipld).unwrap();
        let decoded = decode(&cbor).unwrap();
        assert_eq!(decoded, ipld);
        assert_eq!(ipld_to_json(&decoded), input);

        // Padded base64 is accepted on decode and normalized to unpadded on
        // output
        let padded = json!({ "$bytes": "aGVsbG8=" });
        assert_eq!(
            json_to_ipld(&padded).unwrap(),
            Ipld::Bytes(b"hello".to_vec())
        );

        // Floats are rejected
        assert!(json_to_ipld(&json!({ "ratio": 1.5 })).is_err());
        assert!(json_to_ipld(&json!({ "$link": "not-a-cid" })).is_err());
        assert!(json_to_ipld(&json!({ "$bytes": "!!!invalid!!!" })).is_err());
    }
}
