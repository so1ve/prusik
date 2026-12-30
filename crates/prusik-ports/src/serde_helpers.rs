pub mod base64_bytes {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(value: &Bytes, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&STANDARD.encode(value))
        } else {
            value.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Bytes, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let encoded = String::deserialize(deserializer)?;
            STANDARD
                .decode(encoded)
                .map(Bytes::from)
                .map_err(serde::de::Error::custom)
        } else {
            Bytes::deserialize(deserializer)
        }
    }
}

pub mod opt_base64_bytes {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Option<Bytes>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => {
                if serializer.is_human_readable() {
                    serializer.serialize_some(&STANDARD.encode(bytes))
                } else {
                    serializer.serialize_some(bytes)
                }
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Bytes>, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let encoded = Option::<String>::deserialize(deserializer)?;
            match encoded {
                Some(raw) => STANDARD
                    .decode(raw)
                    .map(|vec| Some(Bytes::from(vec)))
                    .map_err(serde::de::Error::custom),
                None => Ok(None),
            }
        } else {
            Option::<Bytes>::deserialize(deserializer)
        }
    }
}

pub mod opt_nullable {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T, S>(value: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: Serialize,
        S: Serializer,
    {
        match value {
            Some(Some(inner)) => serializer.serialize_some(inner),
            Some(None) | None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        T: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }
}

pub mod plain_blob_cid {
    use prusik_types::BlobCid;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(value: &BlobCid, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&value.to_string())
        } else {
            value.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BlobCid, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let raw = String::deserialize(deserializer)?;
            BlobCid::parse(&raw)
                .ok_or_else(|| serde::de::Error::custom(format!("invalid blob cid: {raw}")))
        } else {
            BlobCid::deserialize(deserializer)
        }
    }
}

pub mod plain_blob_cid_vec {
    use prusik_types::BlobCid;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(values: &[BlobCid], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            let strings: Vec<String> = values.iter().map(ToString::to_string).collect();
            strings.serialize(serializer)
        } else {
            values.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<BlobCid>, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let strings = Vec::<String>::deserialize(deserializer)?;
            strings
                .into_iter()
                .map(|raw| {
                    BlobCid::parse(&raw)
                        .ok_or_else(|| serde::de::Error::custom(format!("invalid blob cid: {raw}")))
                })
                .collect()
        } else {
            Vec::<BlobCid>::deserialize(deserializer)
        }
    }
}

pub mod sha256_hex {
    use prusik_types::Sha256Digest;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(value: &Sha256Digest, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&value.to_hex())
        } else {
            value.bytes().serialize(serializer)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Sha256Digest, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let raw = String::deserialize(deserializer)?;
            Sha256Digest::from_hex(&raw).map_err(serde::de::Error::custom)
        } else {
            let bytes = <[u8; 32]>::deserialize(deserializer)?;
            Ok(Sha256Digest::new(bytes))
        }
    }
}
