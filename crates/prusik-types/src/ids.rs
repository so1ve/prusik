use std::fmt;

use chrono::{DateTime, FixedOffset, SecondsFormat};
use serde::{Deserialize, Serialize};

use crate::error::ParseError;
use crate::git::RepoName;
use crate::record::{MST_KEY_MAX_BYTES, RECORD_RKEY_BYTES};
use crate::tid::Tid;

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
    !value.is_empty()
        && value.len() <= MAX_LABEL_KEY_BYTES
        && value != "."
        && value != ".."
        && value.bytes().all(|b| {
            matches!(
                b,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' | b':'
            )
        })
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
    let max_len = MST_KEY_MAX_BYTES - RECORD_RKEY_BYTES - 1;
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
        Self::new(name.as_str())?;
        Self::new(name.as_str().to_lowercase())
    }
}

impl From<RepoDid> for AccountDid {
    fn from(value: RepoDid) -> Self {
        Self(value.0)
    }
}

impl From<&RepoDid> for AccountDid {
    fn from(value: &RepoDid) -> Self {
        Self(value.0.clone())
    }
}

impl From<AccountDid> for ServiceDid {
    fn from(value: AccountDid) -> Self {
        Self(value.0)
    }
}

impl From<&AccountDid> for ServiceDid {
    fn from(value: &AccountDid) -> Self {
        Self(value.0.clone())
    }
}

impl From<ServiceDid> for AccountDid {
    fn from(value: ServiceDid) -> Self {
        Self(value.0)
    }
}

impl From<&ServiceDid> for AccountDid {
    fn from(value: &ServiceDid) -> Self {
        Self(value.0.clone())
    }
}

impl From<RepoDid> for ServiceDid {
    fn from(value: RepoDid) -> Self {
        Self(value.0)
    }
}

impl From<&RepoDid> for ServiceDid {
    fn from(value: &RepoDid) -> Self {
        Self(value.0.clone())
    }
}

impl From<KnotId> for ServiceDid {
    fn from(value: KnotId) -> Self {
        Self(value.0)
    }
}

impl From<&KnotId> for ServiceDid {
    fn from(value: &KnotId) -> Self {
        Self(value.0.clone())
    }
}

impl From<DidRkey> for RepoDid {
    fn from(value: DidRkey) -> Self {
        Self(value.0)
    }
}

impl From<RecordCollection> for Nsid {
    fn from(value: RecordCollection) -> Self {
        Self(value.0)
    }
}

/// ATProto record key within a repository collection: a minted TID, a
/// label/slug key, or a DID.
///
/// Equality, ordering, and hashing compare by canonical string value
/// ([`Self::as_str`]) rather than variant discriminant so `RecordAddress`
/// ordering matches ATProto MST key order.
#[derive(Debug, Clone)]
pub enum RecordRkey {
    Minted(Tid),
    Composed(LabelKey),
    Subject(DidRkey),
}

impl RecordRkey {
    pub fn new(value: impl Into<String>) -> Result<Self, ParseError> {
        let value = value.into();
        if let Ok(tid) = Tid::new(&value) {
            return Ok(Self::Minted(tid));
        }
        if is_ported_did_web(&value) {
            return Err(ParseError::invalid("record key", value));
        }
        if let Ok(did) = DidRkey::new(value.clone()) {
            return Ok(Self::Subject(did));
        }
        LabelKey::new(value).map(Self::Composed)
    }

    pub const fn minted(tid: Tid) -> Self {
        Self::Minted(tid)
    }

    pub const fn composed(key: LabelKey) -> Self {
        Self::Composed(key)
    }

    pub const fn subject(did: DidRkey) -> Self {
        Self::Subject(did)
    }

    pub fn self_key() -> Self {
        Self::Composed(LabelKey("self".to_owned()))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Minted(tid) => tid.as_str(),
            Self::Composed(key) => key.as_str(),
            Self::Subject(did) => did.as_str(),
        }
    }

    pub fn as_label_key(&self) -> Option<LabelKey> {
        match self {
            Self::Composed(key) => Some(key.clone()),
            Self::Minted(tid) => Some(LabelKey(tid.as_str().to_owned())),
            Self::Subject(_) => None,
        }
    }
}

impl PartialEq for RecordRkey {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for RecordRkey {}

impl PartialOrd for RecordRkey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RecordRkey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl std::hash::Hash for RecordRkey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl_string_wire_traits!(RecordRkey);

/// Validated `at://<authority>[/<collection>[/<rkey>]]` URI.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtUri {
    raw: String,
    authority_end: usize,
    collection_range: Option<(usize, usize)>,
    rkey_start: Option<usize>,
}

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
        let authority_end = 5 + authority.len();

        let collection_part = parts.next();
        let rkey_part = parts.next();
        if parts.next().is_some() {
            return Err(ParseError::invalid("at-uri", &raw));
        }

        let (collection_range, rkey_start) = match (collection_part, rkey_part) {
            (None, None) => (None, None),
            (Some(col), None) => {
                if !is_valid_nsid(col) {
                    return Err(ParseError::invalid("at-uri", &raw));
                }
                let start = authority_end + 1;
                (Some((start, start + col.len())), None)
            }
            (Some(col), Some(rkey)) => {
                if !is_valid_nsid(col) || !is_valid_rkey(rkey) {
                    return Err(ParseError::invalid("at-uri", &raw));
                }
                let col_start = authority_end + 1;
                let col_end = col_start + col.len();
                (Some((col_start, col_end)), Some(col_end + 1))
            }
            (None, Some(_)) => unreachable!(),
        };

        Ok(Self {
            raw,
            authority_end,
            collection_range,
            rkey_start,
        })
    }

    pub fn from_parts(authority: &str, collection: &str, rkey: &str) -> Result<Self, ParseError> {
        Self::new(format!("at://{authority}/{collection}/{rkey}"))
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn authority(&self) -> &str {
        &self.raw[5..self.authority_end]
    }

    pub fn collection(&self) -> Option<&str> {
        self.collection_range.map(|(s, e)| &self.raw[s..e])
    }

    pub fn rkey(&self) -> Option<&str> {
        self.rkey_start.map(|s| &self.raw[s..])
    }
}

impl fmt::Debug for AtUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AtUri").field(&self.raw).finish()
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

/// Unix timestamp in whole seconds.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct UnixSeconds(pub i64);

impl UnixSeconds {
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> i64 {
        self.0
    }

    pub const fn saturating_add_secs(self, secs: i64) -> Self {
        Self(self.0.saturating_add(secs))
    }

    /// Formats this timestamp with `offset_seconds` (seconds east of UTC,
    /// falling back to UTC if out of range) as RFC 3339 whole seconds (using
    /// `Z` for UTC).
    pub fn to_rfc3339(self, offset_seconds: i32) -> String {
        let offset = FixedOffset::east_opt(offset_seconds)
            .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
        DateTime::from_timestamp(self.0, 0)
            .unwrap_or_default()
            .with_timezone(&offset)
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    /// Formats this timestamp in UTC as RFC 3339 whole seconds (`...Z`).
    pub fn to_rfc3339_utc(self) -> String {
        self.to_rfc3339(0)
    }
}

impl fmt::Display for UnixSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_validation_and_canonicalization() {
        assert_eq!(
            RepoDid::new("did:plc:7iza6de2dwap2sbkpav7c6c6")
                .unwrap()
                .as_str(),
            "did:plc:7iza6de2dwap2sbkpav7c6c6"
        );

        // did:web authority is lowercased while preserving %XX hex escapes
        assert_eq!(
            RepoDid::new("did:web:OYSTER.Cafe").unwrap().as_str(),
            "did:web:oyster.cafe"
        );
        assert_eq!(
            KnotId::new("did:web:LocalHost%3A3000").unwrap().as_str(),
            "did:web:localhost%3A3000"
        );
        let svc = ServiceDid::new("did:web:Spindle.Example.COM").unwrap();
        assert_eq!(svc.as_str(), "did:web:spindle.example.com");
        let acc = AccountDid::from(&svc);
        assert_eq!(ServiceDid::from(acc), svc);
        assert_eq!(
            ServiceDid::from(KnotId::from_hostname("knot.example.com").unwrap()).as_str(),
            "did:web:knot.example.com"
        );
        assert!(ServiceDid::new("not-a-did").is_err());

        let invalid = [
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
        ];
        for bad in invalid {
            assert!(RepoDid::new(bad).is_err(), "expected invalid DID: {bad:?}");
        }
    }

    #[test]
    fn knot_id_from_hostname() {
        let knot = KnotId::from_hostname("knot.example.com").unwrap();
        assert_eq!(knot.as_str(), "did:web:knot.example.com");
        assert!(KnotId::from_hostname("knot.example.com:8443").is_err());
        assert!(KnotId::from_hostname("knot.example.com/path").is_err());
        assert!(KnotId::from_hostname("").is_err());
    }

    #[test]
    fn rkey_and_record_rkey_validation() {
        assert!(RepoRkey::new("anemone").is_ok());
        assert!(RepoRkey::new("3lubrptx57d22").is_ok());
        assert!(RepoRkey::new("with-dash_and.dot~tilde:colon").is_ok());
        assert!(RepoRkey::new(".").is_err());
        assert!(RepoRkey::new("..").is_err());
        assert!(RepoRkey::new("a/b").is_err());
        assert!(RepoRkey::new("space bar").is_err());
        assert!(RepoRkey::new("").is_err());
        assert!(RepoRkey::new("x".repeat(513)).is_err());

        let tid_rkey = RecordRkey::new("3lubrptx57d22").unwrap();
        assert!(matches!(tid_rkey, RecordRkey::Minted(_)));
        assert!(tid_rkey.as_label_key().is_some());

        let slug_rkey = RecordRkey::new("wont-fix.2").unwrap();
        assert!(matches!(slug_rkey, RecordRkey::Composed(_)));
        assert!(slug_rkey.as_label_key().is_some());

        let did_rkey = RecordRkey::new("did:plc:squid").unwrap();
        assert!(matches!(did_rkey, RecordRkey::Subject(_)));
        assert!(did_rkey.as_label_key().is_none());

        assert!(RecordRkey::new("did:web:knot.example.com:8080").is_err());
        assert!(RecordRkey::new("").is_err());
        assert!(RecordRkey::new(".").is_err());
        assert!(RecordRkey::new("..").is_err());
    }

    #[test]
    fn handle_validation_and_canonicalization() {
        assert_eq!(
            Handle::new("Alice.Example.COM").unwrap().as_str(),
            "alice.example.com"
        );
        assert_eq!(Handle::new("123.example").unwrap().as_str(), "123.example");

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
            &format!("{}.com", "a".repeat(64)),
        ] {
            assert!(
                Handle::new(bad).is_err(),
                "expected invalid handle: {bad:?}"
            );
        }
    }

    #[test]
    fn nsid_and_record_collection_validation() {
        assert!(Nsid::new("org.tangled.repo.manifest").is_ok());
        assert!(Nsid::new("com.atproto.sync.subscribeRepos").is_ok());
        assert!(Nsid::new("org.tangled").is_err()); // only 2 segments
        assert!(Nsid::new("1org.tangled.foo").is_err()); // TLD starts with digit
        assert!(Nsid::new("org.Tangled.foo").is_err()); // uppercase in authority
        assert!(Nsid::new("org.tangled.1foo").is_err()); // name starts with digit
        assert!(Nsid::new("org.tangled.").is_err()); // empty name
        assert!(Nsid::new(".org.tangled.foo").is_err()); // empty leading segment
        assert!(Nsid::new("org..tangled.foo").is_err()); // empty middle segment

        assert!(RecordCollection::new("org.tangled.track.ticket").is_ok());
        // Overruns MST key when paired with a 13-byte TID
        let too_long = format!(
            "org.tangled.{}.{}.{}.{}",
            "a".repeat(57),
            "a".repeat(57),
            "a".repeat(57),
            "a".repeat(57),
        );
        assert!(RecordCollection::new(too_long).is_err());
    }

    #[test]
    fn at_uri_parsing() {
        let full = AtUri::new("at://did:plc:squid/org.tangled.track.ticket/3lubrptx57d22").unwrap();
        assert_eq!(full.authority(), "did:plc:squid");
        assert_eq!(full.collection(), Some("org.tangled.track.ticket"));
        assert_eq!(full.rkey(), Some("3lubrptx57d22"));

        let repo_only = AtUri::new("at://did:plc:squid").unwrap();
        assert_eq!(repo_only.collection(), None);
        assert_eq!(repo_only.rkey(), None);

        assert!(AtUri::new("https://example.com").is_err());
        assert!(AtUri::new("at://did:plc:squid/bad/rkey/extra").is_err());
    }

    #[test]
    fn clone_path_handles_dot_git_and_validation_boundaries() {
        let plain = ClonePath::parse("prusik").unwrap();
        let rkeys: Vec<&str> = plain.rkeys().map(RepoRkey::as_str).collect();
        let names: Vec<&str> = plain.names().map(RepoName::as_str).collect();
        assert_eq!(rkeys, ["prusik"]);
        assert_eq!(names, ["prusik"]);

        let suffixed = ClonePath::parse("prusik.git").unwrap();
        let rkeys: Vec<&str> = suffixed.rkeys().map(RepoRkey::as_str).collect();
        let names: Vec<&str> = suffixed.names().map(RepoName::as_str).collect();
        assert_eq!(rkeys, ["prusik.git", "prusik"]);
        assert_eq!(names, ["prusik.git", "prusik"]);

        // Double `.git` strips only the trailing suffix.
        let double = ClonePath::parse("foo.git.git").unwrap();
        let names: Vec<&str> = double.names().map(RepoName::as_str).collect();
        assert_eq!(names, ["foo.git.git", "foo.git"]);

        // Literal `.git`: stripped empty segment is dropped; raw `.git` stays.
        let bare_dot_git = ClonePath::parse(".git").unwrap();
        let rkeys: Vec<&str> = bare_dot_git.rkeys().map(RepoRkey::as_str).collect();
        let names: Vec<&str> = bare_dot_git.names().map(RepoName::as_str).collect();
        assert_eq!(rkeys, [".git"]);
        assert_eq!(names, [".git"]);

        // Valid RepoName (`c++`) that is not a valid RepoRkey.
        let cpp = ClonePath::parse("c++.git").unwrap();
        assert_eq!(cpp.rkeys().count(), 0);
        let names: Vec<&str> = cpp.names().map(RepoName::as_str).collect();
        assert_eq!(names, ["c++.git", "c++"]);

        // `..git` is invalid as RepoName (contains `..`) and strips to `.`
        // (invalid for both), leaving only the raw RepoRkey candidate.
        let dot_dot_git = ClonePath::parse("..git").unwrap();
        let rkeys: Vec<&str> = dot_dot_git.rkeys().map(RepoRkey::as_str).collect();
        assert_eq!(rkeys, ["..git"]);
        assert_eq!(dot_dot_git.names().count(), 0);

        for bad in ["", ".", "..", "a/b", "a/b.git"] {
            assert!(ClonePath::parse(bad).is_none(), "expected None for {bad:?}");
        }
    }

    #[test]
    fn unix_seconds_formats_rfc3339_utc_and_offsets() {
        let ts = UnixSeconds::new(1_700_000_000);
        assert_eq!(ts.to_rfc3339_utc(), "2023-11-14T22:13:20Z");
        assert_eq!(
            ts.to_rfc3339(5 * 3600 + 30 * 60),
            "2023-11-15T03:43:20+05:30"
        );
        assert_eq!(ts.to_rfc3339(-7 * 3600), "2023-11-14T15:13:20-07:00");
        // Out-of-range offset falls back to UTC.
        assert_eq!(ts.to_rfc3339(i32::MAX), "2023-11-14T22:13:20Z");
    }
}
