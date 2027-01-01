use std::fmt;

use crate::error::ParseError;
use crate::git::RepoName;
use crate::record::MST_KEY_MAX_BYTES;
use crate::tid::{TID_LEN, Tid};

const MAX_DID_BYTES: usize = 2048;
const MAX_NSID_BYTES: usize = 317;
const MAX_AUTHORITY_BYTES: usize = 253;
const MAX_RKEY_BYTES: usize = 512;
const MAX_LABEL_KEY_BYTES: usize = 64;

fn validate_did(value: &str) -> Option<String> {
    if value.len() > MAX_DID_BYTES {
        return None;
    }

    let rest = value.strip_prefix("did:")?;
    let (method, msid) = rest.split_once(':')?;
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }

    if msid.is_empty() || msid.ends_with(':') || msid.ends_with('%') {
        return None;
    }

    let bytes = msid.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return None;
            }
            i += 3;
            continue;
        }

        if !matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b':') {
            return None;
        }

        i += 1;
    }

    if method == "web" {
        let (authority, path) = match msid.split_once(':') {
            Some((a, p)) => (a, Some(p)),
            None => (msid, None),
        };
        if authority.is_empty() {
            return None;
        }

        let authority = lowercase_preserving_percent(authority);

        Some(match path {
            Some(path) => format!("did:web:{authority}:{path}"),
            None => format!("did:web:{authority}"),
        })
    } else {
        Some(value.to_string())
    }
}

fn lowercase_preserving_percent(authority: &str) -> String {
    let mut out = String::with_capacity(authority.len());
    let mut pending = 0u8;

    for ch in authority.chars() {
        if pending > 0 {
            pending -= 1;
            out.push(ch);
        } else if ch == '%' {
            pending = 2;
            out.push(ch);
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }

    out
}

fn is_valid_rkey(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_RKEY_BYTES
        && value != "."
        && value != ".."
        && value.bytes().all(|b| {
            matches!(
                b,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' | b':'
            )
        })
}

fn is_valid_nsid(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_NSID_BYTES {
        return false;
    }

    let Some((authority, name)) = value.rsplit_once('.') else {
        return false;
    };
    if authority.len() > MAX_AUTHORITY_BYTES {
        return false;
    }

    let mut auth_segments = 0usize;
    for (idx, seg) in authority.split('.').enumerate() {
        if seg.is_empty()
            || seg.len() > 63
            || seg.starts_with('-')
            || seg.ends_with('-')
            || (idx == 0 && seg.as_bytes()[0].is_ascii_digit())
            || !seg
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return false;
        }
        auth_segments += 1;
    }

    if auth_segments < 2 || name.is_empty() || name.len() > 63 {
        return false;
    }

    let name_bytes = name.as_bytes();

    name_bytes[0].is_ascii_alphabetic() && name_bytes[1..].iter().all(u8::is_ascii_alphanumeric)
}

fn validate_handle(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > MAX_AUTHORITY_BYTES {
        return None;
    }

    let mut count = 0usize;
    let mut last_label = "";

    for label in value.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }

        last_label = label;
        count += 1;
    }

    if count < 2 || last_label.as_bytes()[0].is_ascii_digit() {
        return None;
    }

    Some(value.to_ascii_lowercase())
}

fn is_valid_label_key(value: &str) -> bool {
    value.len() <= MAX_LABEL_KEY_BYTES && is_valid_rkey(value)
}

fn is_ported_did_web(value: &str) -> bool {
    matches!(value.strip_prefix("did:web:"), Some(rest) if rest.contains(':'))
}

macro_rules! impl_string_wire_traits {
    ($name:ident) => {
        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.pad(self.as_str())
            }
        }

        impl ::core::convert::AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl ::core::str::FromStr for $name {
            type Err = $crate::error::ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(::serde::de::Error::custom)
            }
        }
    };
}

macro_rules! validated_id {
    ($name:ident, $label:literal, check $f:expr) => {
        $crate::ids::validated_id!(@define $name, $label, |raw: String| {
            if ($f)(&raw) { Ok(raw) } else { Err(raw) }
        });
    };
    ($name:ident, $label:literal, transform $f:expr) => {
        $crate::ids::validated_id!(@define $name, $label, |raw: String| ($f)(&raw).ok_or(raw));
    };
    (@define $name:ident, $label:literal, $validate:expr) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, $crate::error::ParseError> {
                let raw = value.into();

                ($validate)(raw)
                    .map(Self)
                    .map_err(|bad| $crate::error::ParseError::invalid($label, bad))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        $crate::ids::impl_string_wire_traits!($name);
    };
}

pub(crate) use impl_string_wire_traits;
pub(crate) use validated_id;

validated_id!(RepoDid, "repo DID", transform validate_did);
validated_id!(AccountDid, "account DID", transform validate_did);
validated_id!(KnotId, "knot DID", transform validate_did);
validated_id!(ServiceDid, "service DID", transform validate_did);
validated_id!(Handle, "handle", transform validate_handle);
validated_id!(Nsid, "NSID", check is_valid_nsid);
validated_id!(RecordCollection, "record collection", check |s: &str| {
    let max_len = MST_KEY_MAX_BYTES - TID_LEN - 1;
    is_valid_nsid(s) && s.len() <= max_len
});
validated_id!(RepoRkey, "repo record key", check is_valid_rkey);
validated_id!(LabelKey, "label key", check is_valid_label_key);
validated_id!(DidRkey, "DID record key", transform |s: &str| {
    if is_ported_did_web(s) {
        return None;
    }

    let did = validate_did(s)?;

    is_valid_rkey(&did).then_some(did)
});

impl KnotId {
    /// Builds a `did:web:<hostname>` knot identifier from a bare domain name.
    pub fn from_hostname(hostname: &str) -> Result<Self, ParseError> {
        if hostname.is_empty() || hostname.contains([':', '/']) {
            return Err(ParseError::invalid("knot hostname", hostname));
        }

        Self::new(format!("did:web:{hostname}"))
    }
}

impl RepoRkey {
    pub fn from_repo_name(name: &RepoName) -> Result<Self, ParseError> {
        let raw = name.as_str();
        if !is_valid_rkey(raw) {
            return Err(ParseError::invalid("repo record key", raw));
        }

        Ok(Self(raw.to_ascii_lowercase()))
    }
}

macro_rules! impl_newtype_from {
    ($from:ident => $to:ident) => {
        impl From<$from> for $to {
            fn from(value: $from) -> Self {
                Self(value.0)
            }
        }
    };
    ($from:ident => $to:ident, ref) => {
        impl_newtype_from!($from => $to);

        impl From<&$from> for $to {
            fn from(value: &$from) -> Self {
                Self(value.0.clone())
            }
        }
    };
}

impl_newtype_from!(RepoDid => AccountDid, ref);
impl_newtype_from!(AccountDid => ServiceDid, ref);
impl_newtype_from!(ServiceDid => AccountDid, ref);
impl_newtype_from!(RepoDid => ServiceDid, ref);
impl_newtype_from!(KnotId => ServiceDid, ref);
impl_newtype_from!(DidRkey => RepoDid);
impl_newtype_from!(RecordCollection => Nsid);

/// ATProto record key within a repository collection: a minted TID, a
/// label/slug key, or a DID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordRkey(String);

impl RecordRkey {
    pub fn new(value: impl Into<String>) -> Result<Self, ParseError> {
        let value = value.into();
        if Tid::new(&value).is_ok() {
            return Ok(Self(value));
        }

        if is_ported_did_web(&value) {
            return Err(ParseError::invalid("record key", value));
        }

        if let Ok(did) = DidRkey::new(value.clone()) {
            return Ok(Self(did.into_string()));
        }

        LabelKey::new(value).map(|k| Self(k.into_string()))
    }

    pub fn minted(tid: Tid) -> Self {
        Self(tid.as_str().to_owned())
    }

    pub fn composed(key: LabelKey) -> Self {
        Self(key.into_string())
    }

    pub fn subject(did: DidRkey) -> Self {
        Self(did.into_string())
    }

    pub fn self_key() -> Self {
        Self("self".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_label_key(&self) -> Option<LabelKey> {
        DidRkey::new(&self.0)
            .is_err()
            .then(|| LabelKey(self.0.clone()))
    }
}

impl_string_wire_traits!(RecordRkey);

/// Validated `at://<authority>[/<collection>[/<rkey>]]` URI.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtUri(String);

impl AtUri {
    pub fn new(value: impl Into<String>) -> Result<Self, ParseError> {
        let raw = value.into();
        let rest = raw
            .strip_prefix("at://")
            .ok_or_else(|| ParseError::invalid("at-uri", &raw))?;
        let mut parts = rest.split('/');
        let authority = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ParseError::invalid("at-uri", &raw))?;
        if validate_did(authority).is_none() && validate_handle(authority).is_none() {
            return Err(ParseError::invalid("at-uri", &raw));
        }

        let col = parts.next();
        let rkey = parts.next();
        let valid = parts.next().is_none()
            && match (col, rkey) {
                (None, None) => true,
                (Some(c), None) => is_valid_nsid(c),
                (Some(c), Some(r)) => is_valid_nsid(c) && is_valid_rkey(r),
                (None, Some(_)) => false,
            };
        if !valid {
            return Err(ParseError::invalid("at-uri", &raw));
        }

        Ok(Self(raw))
    }

    pub fn from_parts(authority: &str, collection: &str, rkey: &str) -> Result<Self, ParseError> {
        Self::new(format!("at://{authority}/{collection}/{rkey}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn authority(&self) -> &str {
        self.0[5..].split('/').next().unwrap()
    }

    pub fn collection(&self) -> Option<&str> {
        self.0[5..].split('/').nth(1)
    }

    pub fn rkey(&self) -> Option<&str> {
        self.0[5..].split('/').nth(2)
    }
}

impl fmt::Debug for AtUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AtUri").field(&self.0).finish()
    }
}

impl_string_wire_traits!(AtUri);

/// Candidate repo rkeys and names extracted from a clone URL segment (with
/// optional `.git`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClonePath {
    rkeys: Vec<RepoRkey>,
    names: Vec<RepoName>,
}

impl ClonePath {
    pub fn parse(raw: &str) -> Option<Self> {
        let segments = || std::iter::once(raw).chain(raw.strip_suffix(".git"));
        let rkeys: Vec<RepoRkey> = segments()
            .filter_map(|seg| RepoRkey::new(seg).ok())
            .collect();
        let names: Vec<RepoName> = segments()
            .filter_map(|seg| RepoName::new(seg).ok())
            .collect();

        (!rkeys.is_empty() || !names.is_empty()).then_some(Self { rkeys, names })
    }

    pub fn rkeys(&self) -> impl Iterator<Item = &RepoRkey> {
        self.rkeys.iter()
    }

    pub fn names(&self) -> impl Iterator<Item = &RepoName> {
        self.names.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_and_knot_id_validation() {
        for (input, expected) in [
            (
                "did:plc:7iza6de2dwap2sbkpav7c6c6",
                "did:plc:7iza6de2dwap2sbkpav7c6c6",
            ),
            ("did:web:OYSTER.Cafe", "did:web:oyster.cafe"),
            ("did:web:LocalHost%3A3000", "did:web:localhost%3A3000"),
        ] {
            assert_eq!(RepoDid::new(input).unwrap().as_str(), expected);
        }

        let svc = ServiceDid::new("did:web:Spindle.Example.COM").unwrap();
        assert_eq!(ServiceDid::from(AccountDid::from(&svc)), svc);
        assert_eq!(
            ServiceDid::from(KnotId::from_hostname("knot.example.com").unwrap()).as_str(),
            "did:web:knot.example.com"
        );

        for bad in [
            "",
            "not-a-did",
            "did:",
            "did:PLC:abc",
            "did:plc:",
            "did:plc:abc:",
            "did:plc:abc%",
            "did:plc:abc%2",
            "did:plc:abc%ZZ",
            "did:web::path",
            "at://did:plc:abc",
        ] {
            assert!(RepoDid::new(bad).is_err(), "{bad:?}");
        }

        for bad in ["knot.example.com:8443", "knot.example.com/path", ""] {
            assert!(KnotId::from_hostname(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rkey_handle_nsid_and_at_uri_validation() {
        for ok in ["anemone", "3lubrptx57d22", "with-dash_and.dot~tilde:colon"] {
            assert!(RepoRkey::new(ok).is_ok(), "{ok:?}");
        }

        let long_rkey = "x".repeat(513);
        for bad in [".", "..", "a/b", "space bar", "", long_rkey.as_str()] {
            assert!(RepoRkey::new(bad).is_err(), "{bad:?}");
        }

        for (raw, is_label) in [
            ("3lubrptx57d22", true),
            ("wont-fix.2", true),
            ("did:plc:squid", false),
        ] {
            assert_eq!(
                RecordRkey::new(raw).unwrap().as_label_key().is_some(),
                is_label
            );
        }

        for bad in ["did:web:knot.example.com:8080", "", ".", ".."] {
            assert!(RecordRkey::new(bad).is_err(), "{bad:?}");
        }

        assert_eq!(
            Handle::new("Alice.Example.COM").unwrap().as_str(),
            "alice.example.com"
        );
        assert_eq!(Handle::new("123.example").unwrap().as_str(), "123.example");

        let long_label = format!("{}.com", "a".repeat(64));
        for bad in [
            "",
            "localhost",
            "a.123",
            "a.",
            ".a",
            "a..b",
            "-a.example",
            "a-.example",
            "a.-example",
            "a.example-",
            "a_b.example",
            long_label.as_str(),
        ] {
            assert!(Handle::new(bad).is_err(), "{bad:?}");
        }

        for ok in [
            "org.tangled.repo.manifest",
            "com.atproto.sync.subscribeRepos",
        ] {
            assert!(Nsid::new(ok).is_ok(), "{ok:?}");
        }

        for bad in [
            "org.tangled",
            "1org.tangled.foo",
            "org.Tangled.foo",
            "org.tangled.1foo",
            "org.tangled.",
            ".org.tangled.foo",
            "org..tangled.foo",
        ] {
            assert!(Nsid::new(bad).is_err(), "{bad:?}");
        }

        assert!(RecordCollection::new("org.tangled.track.ticket").is_ok());

        let seg = "a".repeat(57);
        assert!(RecordCollection::new(format!("org.tangled.{seg}.{seg}.{seg}.{seg}")).is_err());

        let full = AtUri::new("at://did:plc:squid/org.tangled.track.ticket/3lubrptx57d22").unwrap();
        assert_eq!(
            (full.authority(), full.collection(), full.rkey()),
            (
                "did:plc:squid",
                Some("org.tangled.track.ticket"),
                Some("3lubrptx57d22")
            )
        );

        let repo_only = AtUri::new("at://did:plc:squid").unwrap();
        assert_eq!((repo_only.collection(), repo_only.rkey()), (None, None));
        assert!(AtUri::new("https://example.com").is_err());
        assert!(AtUri::new("at://did:plc:squid/bad/rkey/extra").is_err());
    }

    #[test]
    fn clone_path_handles_dot_git_and_validation_boundaries() {
        for (raw, exp_rkeys, exp_names) in [
            ("prusik", &["prusik"][..], &["prusik"][..]),
            (
                "prusik.git",
                &["prusik.git", "prusik"],
                &["prusik.git", "prusik"],
            ),
            (
                "foo.git.git",
                &["foo.git.git", "foo.git"],
                &["foo.git.git", "foo.git"],
            ),
            (".git", &[".git"], &[".git"]),
            ("c++.git", &[], &["c++.git", "c++"]),
            ("..git", &["..git"], &[]),
        ] {
            let parsed = ClonePath::parse(raw).unwrap();
            assert_eq!(
                parsed.rkeys().map(RepoRkey::as_str).collect::<Vec<_>>(),
                exp_rkeys,
                "{raw}"
            );
            assert_eq!(
                parsed.names().map(RepoName::as_str).collect::<Vec<_>>(),
                exp_names,
                "{raw}"
            );
        }

        for bad in ["", ".", "..", "a/b", "a/b.git"] {
            assert!(ClonePath::parse(bad).is_none(), "{bad:?}");
        }
    }
}
