use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ParseError;

/// Git object hash format supported by a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObjectFormat {
    #[default]
    Sha1,
    Sha256,
}

impl ObjectFormat {
    pub const fn from_kind(kind: gix_hash::Kind) -> Self {
        match kind {
            gix_hash::Kind::Sha256 => Self::Sha256,
            _ => Self::Sha1,
        }
    }

    pub const fn kind(self) -> gix_hash::Kind {
        match self {
            Self::Sha1 => gix_hash::Kind::Sha1,
            Self::Sha256 => gix_hash::Kind::Sha256,
        }
    }

    pub fn from_capability(token: &str) -> Option<Self> {
        match token {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub const fn capability(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub const fn as_str(self) -> &'static str {
        self.capability()
    }

    pub const fn hash_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    pub const fn hex_len(self) -> usize {
        self.hash_len() * 2
    }

    pub const fn null_oid(self) -> Oid {
        Oid(gix_hash::ObjectId::null(self.kind()))
    }

    pub fn empty_tree(self) -> Oid {
        Oid(gix_hash::ObjectId::empty_tree(self.kind()))
    }
}

impl fmt::Display for ObjectFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ObjectFormat {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_capability(s).ok_or_else(|| ParseError::invalid("object format", s))
    }
}

/// Kind of a Git object stored in a packfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum ObjectKind {
    Commit = 1,
    Tree = 2,
    Blob = 3,
    Tag = 4,
}

impl ObjectKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Commit),
            2 => Some(Self::Tree),
            3 => Some(Self::Blob),
            4 => Some(Self::Tag),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Git object identifier supporting both 20-byte SHA-1 and 32-byte SHA-256
/// digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Oid(gix_hash::ObjectId);

impl Oid {
    pub const fn null(format: ObjectFormat) -> Self {
        format.null_oid()
    }

    pub const fn null_sha1() -> Self {
        Self(gix_hash::ObjectId::null(gix_hash::Kind::Sha1))
    }

    pub const fn null_sha256() -> Self {
        Self(gix_hash::ObjectId::null(gix_hash::Kind::Sha256))
    }

    pub fn is_null(self) -> bool {
        self.0.is_null()
    }

    pub fn format(self) -> ObjectFormat {
        ObjectFormat::from_kind(self.0.kind())
    }

    /// Parses a 40-char (SHA-1) or 64-char (SHA-256) hexadecimal object ID.
    pub fn from_hex(hex: &str) -> Result<Self, ParseError> {
        gix_hash::ObjectId::from_hex(hex.as_bytes())
            .map(Self)
            .map_err(|_| ParseError::invalid("oid", hex))
    }

    /// Constructs an OID from raw digest bytes (20 bytes for SHA-1, 32 bytes
    /// for SHA-256).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ParseError> {
        gix_hash::ObjectId::try_from(bytes)
            .map(Self)
            .map_err(|_| ParseError::invalid("oid bytes", format!("{} bytes", bytes.len())))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn object_id(self) -> gix_hash::ObjectId {
        self.0
    }

    pub fn to_hex(self) -> String {
        self.0.to_hex().to_string()
    }
}

impl From<gix_hash::ObjectId> for Oid {
    fn from(value: gix_hash::ObjectId) -> Self {
        Self(value)
    }
}

impl From<Oid> for gix_hash::ObjectId {
    fn from(value: Oid) -> Self {
        value.0
    }
}

impl FromStr for Oid {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0.to_hex(), f)
    }
}

impl Serialize for Oid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Oid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let hex = String::deserialize(deserializer)?;
        Self::from_hex(&hex).map_err(serde::de::Error::custom)
    }
}

/// Compare-and-swap transition for a Git reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RefTransition {
    Create { new: Oid },
    Advance { old: Oid, new: Oid },
    Delete { old: Oid },
}

impl RefTransition {
    pub fn old_oid(self) -> Option<Oid> {
        match self {
            Self::Create { .. } => None,
            Self::Advance { old, .. } | Self::Delete { old } => Some(old),
        }
    }

    pub fn new_oid(self) -> Option<Oid> {
        match self {
            Self::Create { new } | Self::Advance { new, .. } => Some(new),
            Self::Delete { .. } => None,
        }
    }
}

/// Maximum byte length of a validated Git [`RefName`].
pub const MAX_REF_NAME_BYTES: usize = 1024;

fn is_valid_ref_name(value: &str) -> bool {
    value.len() <= MAX_REF_NAME_BYTES
        && value.starts_with("refs/")
        && !value.ends_with('.')
        && !value.contains("..")
        && !value.contains("@{")
        && value.split('/').all(|component| {
            !component.is_empty() && !component.starts_with('.') && !component.ends_with(".lock")
        })
        && value.chars().all(|c| {
            !c.is_control()
                && !matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\' | '\u{7f}')
        })
}

fn is_valid_repo_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value != "."
        && value != ".."
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains("..")
        && value.chars().all(|c| !c.is_control() && !c.is_whitespace())
}

fn is_valid_repo_path(value: &str) -> bool {
    !value.is_empty()
        && value
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != ".." && !part.contains('\0'))
}

macro_rules! validated_git_string {
    ($name:ident, $label:literal, $validate:expr) => {
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, ParseError> {
                let value = value.into();
                if $validate(&value) {
                    Ok(Self(value))
                } else {
                    Err(ParseError::invalid($label, value))
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.pad(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

validated_git_string!(RefName, "ref name", is_valid_ref_name);
validated_git_string!(RepoName, "repo name", is_valid_repo_name);
validated_git_string!(RepoPath, "repo path", is_valid_repo_path);
validated_git_string!(BranchName, "branch name", |value: &str| {
    value.len() <= 244 && is_valid_ref_name(&format!("refs/heads/{value}"))
});
validated_git_string!(TagName, "tag name", |value: &str| {
    is_valid_ref_name(&format!("refs/tags/{value}"))
});

impl RefName {
    pub fn branch_name(&self) -> Option<BranchName> {
        self.0
            .strip_prefix("refs/heads/")
            .and_then(|s| BranchName::new(s).ok())
    }

    pub fn tag_name(&self) -> Option<TagName> {
        self.0
            .strip_prefix("refs/tags/")
            .and_then(|s| TagName::new(s).ok())
    }

    pub fn is_head(&self) -> bool {
        self.0.starts_with("refs/heads/")
    }

    pub fn is_tag(&self) -> bool {
        self.0.starts_with("refs/tags/")
    }

    pub fn is_keep(&self) -> bool {
        self.0.starts_with("refs/tngl/keep/")
    }

    /// Returns the knot-reserved namespace prefix (`"refs/tngl"`,
    /// `"refs/cobs"`, `"refs/cob-checkpoints"`, `"refs/hidden"`,
    /// `"refs/atproto"`, or `"refs/knot"`) if `name` targets a reserved
    /// internal namespace, matching exact top-level segments after `refs/`.
    pub fn reserved_namespace_str(name: &str) -> Option<&'static str> {
        let rest = name.strip_prefix("refs/")?;
        let segment = rest.split('/').next()?;
        match segment {
            "cobs" => Some("refs/cobs"),
            "cob-checkpoints" => Some("refs/cob-checkpoints"),
            "hidden" => Some("refs/hidden"),
            "atproto" => Some("refs/atproto"),
            "tngl" => Some("refs/tngl"),
            "knot" => Some("refs/knot"),
            _ => None,
        }
    }

    pub fn reserved_namespace(&self) -> Option<&'static str> {
        Self::reserved_namespace_str(&self.0)
    }

    pub fn is_reserved(&self) -> bool {
        self.reserved_namespace().is_some()
    }

    /// Returns `true` if `name` is a `refs/*` reference outside all
    /// knot-reserved internal namespaces.
    pub fn is_public_str(name: &str) -> bool {
        name.starts_with("refs/") && Self::reserved_namespace_str(name).is_none()
    }

    /// Returns `true` if this reference is outside all knot-reserved internal
    /// namespaces and visible to public clients.
    pub fn is_public(&self) -> bool {
        !self.is_reserved()
    }
}

impl BranchName {
    pub fn head_ref(&self) -> RefName {
        RefName(format!("refs/heads/{}", self.0))
    }
}

impl TagName {
    pub fn tag_ref(&self) -> RefName {
        RefName(format!("refs/tags/{}", self.0))
    }
}

impl RepoPath {
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    pub fn names_dot_git(&self) -> bool {
        self.components()
            .any(|part| part.eq_ignore_ascii_case(".git"))
    }

    pub fn parent(&self) -> Option<Self> {
        self.0
            .rsplit_once('/')
            .map(|(dir, _)| Self(dir.to_string()))
    }

    pub fn file_name(&self) -> &str {
        self.0
            .rsplit_once('/')
            .map(|(_, name)| name)
            .unwrap_or(&self.0)
    }
}

/// Resource limits enforced while ingesting and inflating Git packfiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackLimits {
    pub max_object_bytes: u64,
    pub max_total_inflated_bytes: u64,
    pub max_objects: usize,
    pub max_pack_bytes: u64,
    pub max_delta_depth: usize,
}

impl Default for PackLimits {
    fn default() -> Self {
        Self::native_default()
    }
}

impl PackLimits {
    /// Default limits for native server / container execution.
    pub const fn native_default() -> Self {
        Self {
            max_object_bytes: 512 * 1024 * 1024,
            max_total_inflated_bytes: 4 * 1024 * 1024 * 1024,
            max_objects: 2_000_000,
            max_pack_bytes: 1024 * 1024 * 1024,
            max_delta_depth: 50,
        }
    }

    /// Tighter limits for Cloudflare Workers WASM fast-path execution (128 MB
    /// isolate budget).
    pub const fn wasm_fast_path() -> Self {
        Self {
            max_object_bytes: 16 * 1024 * 1024,
            max_total_inflated_bytes: 48 * 1024 * 1024,
            max_objects: 2_000,
            max_pack_bytes: 8 * 1024 * 1024,
            max_delta_depth: 50,
        }
    }

    pub const fn check_pack_bytes(self, bytes: u64) -> Result<(), PackLimitExceeded> {
        if bytes > self.max_pack_bytes {
            Err(PackLimitExceeded::PackBytes {
                actual: bytes,
                limit: self.max_pack_bytes,
            })
        } else {
            Ok(())
        }
    }

    pub const fn check_objects(self, count: usize) -> Result<(), PackLimitExceeded> {
        if count > self.max_objects {
            Err(PackLimitExceeded::Objects {
                actual: count,
                limit: self.max_objects,
            })
        } else {
            Ok(())
        }
    }

    pub const fn check_object_bytes(self, bytes: u64) -> Result<(), PackLimitExceeded> {
        if bytes > self.max_object_bytes {
            Err(PackLimitExceeded::ObjectBytes {
                actual: bytes,
                limit: self.max_object_bytes,
            })
        } else {
            Ok(())
        }
    }

    pub const fn check_total_inflated_bytes(self, bytes: u64) -> Result<(), PackLimitExceeded> {
        if bytes > self.max_total_inflated_bytes {
            Err(PackLimitExceeded::TotalInflatedBytes {
                actual: bytes,
                limit: self.max_total_inflated_bytes,
            })
        } else {
            Ok(())
        }
    }

    pub const fn check_delta_depth(self, depth: usize) -> Result<(), PackLimitExceeded> {
        if depth > self.max_delta_depth {
            Err(PackLimitExceeded::DeltaDepth {
                actual: depth,
                limit: self.max_delta_depth,
            })
        } else {
            Ok(())
        }
    }
}

/// Violation returned when a packfile exceeds [`PackLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PackLimitExceeded {
    #[error("pack size {actual} exceeds limit of {limit} bytes")]
    PackBytes { actual: u64, limit: u64 },
    #[error("pack object count {actual} exceeds limit of {limit}")]
    Objects { actual: usize, limit: usize },
    #[error("object size {actual} exceeds limit of {limit} bytes")]
    ObjectBytes { actual: u64, limit: u64 },
    #[error("total inflated size {actual} exceeds limit of {limit} bytes")]
    TotalInflatedBytes { actual: u64, limit: u64 },
    #[error("delta chain depth {actual} exceeds limit of {limit}")]
    DeltaDepth { actual: usize, limit: usize },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_supports_sha1_and_sha256() {
        let sha1_hex = "0123456789abcdef0123456789abcdef01234567";
        let sha1 = Oid::from_hex(sha1_hex).expect("valid SHA-1 hex");
        assert_eq!(sha1.format(), ObjectFormat::Sha1);
        assert_eq!(sha1.as_bytes().len(), 20);
        assert_eq!(sha1.to_hex(), sha1_hex);
        assert_eq!(sha1.to_string(), sha1_hex);
        assert!(!sha1.is_null());

        let sha256_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sha256 = Oid::from_hex(sha256_hex).expect("valid SHA-256 hex");
        assert_eq!(sha256.format(), ObjectFormat::Sha256);
        assert_eq!(sha256.as_bytes().len(), 32);
        assert_eq!(sha256.to_hex(), sha256_hex);
        assert!(!sha256.is_null());

        // Raw byte round-trip
        assert_eq!(Oid::from_bytes(sha1.as_bytes()).unwrap(), sha1);
        assert_eq!(Oid::from_bytes(sha256.as_bytes()).unwrap(), sha256);
        assert!(Oid::from_bytes(&[0u8; 16]).is_err());

        // gix_hash::ObjectId round-trip
        let gix1: gix_hash::ObjectId = sha1.into();
        assert_eq!(Oid::from(gix1), sha1);
        let gix256: gix_hash::ObjectId = sha256.into();
        assert_eq!(Oid::from(gix256), sha256);

        // Null OIDs
        assert!(Oid::null(ObjectFormat::Sha1).is_null());
        assert_eq!(Oid::null_sha1().to_hex(), "0".repeat(40));
        assert!(Oid::null(ObjectFormat::Sha256).is_null());
        assert_eq!(Oid::null_sha256().to_hex(), "0".repeat(64));

        // Invalid hex
        assert!(Oid::from_hex("").is_err());
        assert!(Oid::from_hex("zz").is_err());
        assert!(Oid::from_hex(&"a".repeat(39)).is_err());
        assert!(Oid::from_hex(&"a".repeat(42)).is_err());
    }

    #[test]
    fn object_format_serde_and_capabilities() {
        assert_eq!(ObjectFormat::default(), ObjectFormat::Sha1);
        assert_eq!(ObjectFormat::Sha1.capability(), "sha1");
        assert_eq!(ObjectFormat::Sha256.capability(), "sha256");
        assert_eq!(
            ObjectFormat::from_capability("sha256"),
            Some(ObjectFormat::Sha256)
        );
        assert_eq!(ObjectFormat::from_capability("md5"), None);
        assert_eq!(
            serde_json::to_string(&ObjectFormat::Sha256).unwrap(),
            "\"sha256\""
        );
        assert_eq!(
            serde_json::from_str::<ObjectFormat>("\"sha1\"").unwrap(),
            ObjectFormat::Sha1
        );
        assert!(serde_json::from_str::<ObjectFormat>("\"blake3\"").is_err());
    }

    #[test]
    fn ref_branch_tag_and_repo_name_validation() {
        assert!(RefName::new("refs/heads/main").is_ok());
        assert!(RefName::new("refs/heads/feature/x").is_ok());
        assert!(RefName::new("refs/tngl/keep/abc").unwrap().is_keep());
        assert!(RefName::new("refs/heads/bad..name").is_err());
        assert!(RefName::new("refs/heads/space bar").is_err());
        assert!(RefName::new("refs/heads/.hidden").is_err());
        assert!(RefName::new("refs/x.lock/y").is_err());
        assert!(RefName::new("refs/heads/ends.").is_err());
        assert!(RefName::new("refs/heads//double").is_err());
        assert!(RefName::new("refs/heads/trailing/").is_err());
        assert!(RefName::new("HEAD").is_err());
        assert!(RefName::new("main").is_err());

        let prefix = "refs/heads/";
        let max_len_ref = format!("{prefix}{}", "a".repeat(MAX_REF_NAME_BYTES - prefix.len()));
        assert_eq!(max_len_ref.len(), MAX_REF_NAME_BYTES);
        assert!(RefName::new(&max_len_ref).is_ok());
        let over_len_ref = format!("{max_len_ref}a");
        assert_eq!(over_len_ref.len(), MAX_REF_NAME_BYTES + 1);
        assert!(RefName::new(&over_len_ref).is_err());

        let branch = BranchName::new("main").unwrap();
        assert_eq!(branch.head_ref().as_str(), "refs/heads/main");
        assert_eq!(branch.head_ref().branch_name(), Some(branch));
        assert!(BranchName::new("a".repeat(244)).is_ok());
        assert!(BranchName::new("a".repeat(245)).is_err());
        assert!(BranchName::new("").is_err());

        let tag = TagName::new("v1.0.0").unwrap();
        assert_eq!(tag.tag_ref().as_str(), "refs/tags/v1.0.0");
        assert_eq!(tag.tag_ref().tag_name(), Some(tag));
        assert!(TagName::new("v1.lock").is_err());

        assert!(RepoName::new("prusik").is_ok());
        assert!(RepoName::new("c++").is_ok());
        assert!(RepoName::new("a/b").is_err());
        assert!(RepoName::new("..").is_err());
        assert!(RepoName::new("../escape").is_err());
        assert!(RepoName::new("a".repeat(101)).is_err());

        for reserved in [
            "refs/tngl/keep/pr-1",
            "refs/cobs/item",
            "refs/cob-checkpoints/cp",
            "refs/hidden/secret",
            "refs/atproto/head",
            "refs/knot/internal",
            "refs/knot",
        ] {
            let ref_name = RefName::new(reserved).unwrap();
            assert!(ref_name.is_reserved(), "{reserved}");
            assert!(!ref_name.is_public(), "{reserved}");
            assert!(!RefName::is_public_str(reserved), "{reserved}");
        }
        for public in [
            "refs/heads/main",
            "refs/heads/knot",
            "refs/heads/hidden",
            "refs/tags/tngl",
            "refs/tngl-other/foo",
        ] {
            let ref_name = RefName::new(public).unwrap();
            assert!(!ref_name.is_reserved(), "{public}");
            assert!(ref_name.is_public(), "{public}");
            assert!(RefName::is_public_str(public), "{public}");
        }
        assert!(!RefName::is_public_str("HEAD"));

        let oid = Oid::from_hex("0123456789abcdef0123456789abcdef01234567").unwrap();
        let tr = RefTransition::Create { new: oid };
        let val = serde_json::to_value(tr).unwrap();
        assert_eq!(val["kind"], "create");
        assert_eq!(val["new"], oid.to_hex());
        assert_eq!(serde_json::from_value::<RefTransition>(val).unwrap(), tr);
    }

    #[test]
    fn pack_limits_enforce_thresholds() {
        let limits = PackLimits::wasm_fast_path();
        assert!(limits.check_pack_bytes(limits.max_pack_bytes).is_ok());
        assert!(limits.check_pack_bytes(limits.max_pack_bytes + 1).is_err());
        assert!(limits.check_objects(limits.max_objects).is_ok());
        assert!(limits.check_objects(limits.max_objects + 1).is_err());
        assert!(limits.check_object_bytes(limits.max_object_bytes).is_ok());
        assert!(
            limits
                .check_object_bytes(limits.max_object_bytes + 1)
                .is_err()
        );
        assert!(
            limits
                .check_total_inflated_bytes(limits.max_total_inflated_bytes + 1)
                .is_err()
        );
        assert!(
            limits
                .check_delta_depth(limits.max_delta_depth + 1)
                .is_err()
        );
    }
}
