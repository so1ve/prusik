use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ParseError;
use crate::ids::validated_id;

/// Git object hash format supported by a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObjectFormat {
    #[default]
    Sha1,
    Sha256,
}

impl ObjectFormat {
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

    pub fn is_null(self) -> bool {
        self.0.is_null()
    }

    pub fn format(self) -> ObjectFormat {
        match self.0.kind() {
            gix_hash::Kind::Sha256 => ObjectFormat::Sha256,
            _ => ObjectFormat::Sha1,
        }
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

validated_id!(RefName, "ref name", check is_valid_ref_name);
validated_id!(RepoName, "repo name", check is_valid_repo_name);
validated_id!(RepoPath, "repo path", check is_valid_repo_path);
validated_id!(BranchName, "branch name", check |value: &str| {
    value.len() <= 244 && is_valid_ref_name(&format!("refs/heads/{value}"))
});
validated_id!(TagName, "tag name", check |value: &str| {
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

    /// Returns the knot-reserved namespace prefix (`"refs/tngl"`,
    /// `"refs/cobs"`, `"refs/cob-checkpoints"`, `"refs/hidden"`,
    /// `"refs/atproto"`, or `"refs/knot"`) if this ref targets a reserved
    /// internal namespace, matching exact top-level segments after `refs/`.
    pub fn reserved_namespace(&self) -> Option<&'static str> {
        match self.0.strip_prefix("refs/")?.split('/').next()? {
            "cobs" => Some("refs/cobs"),
            "cob-checkpoints" => Some("refs/cob-checkpoints"),
            "hidden" => Some("refs/hidden"),
            "atproto" => Some("refs/atproto"),
            "tngl" => Some("refs/tngl"),
            "knot" => Some("refs/knot"),
            _ => None,
        }
    }

    pub fn is_reserved(&self) -> bool {
        self.reserved_namespace().is_some()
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

macro_rules! pack_limit_check {
    ($($fn_name:ident($ty:ty) => $field:ident / $variant:ident),+ $(,)?) => {
        $(
            pub const fn $fn_name(self, actual: $ty) -> Result<(), PackLimitExceeded> {
                if actual > self.$field {
                    Err(PackLimitExceeded::$variant { actual, limit: self.$field })
                } else {
                    Ok(())
                }
            }
        )+
    };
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

    pack_limit_check!(
        check_pack_bytes(u64) => max_pack_bytes / PackBytes,
        check_objects(usize) => max_objects / Objects,
        check_object_bytes(u64) => max_object_bytes / ObjectBytes,
        check_total_inflated_bytes(u64) => max_total_inflated_bytes / TotalInflatedBytes,
        check_delta_depth(usize) => max_delta_depth / DeltaDepth,
    );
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
    fn ref_branch_tag_and_repo_name_validation() {
        let max_ref = format!("refs/heads/{}", "a".repeat(MAX_REF_NAME_BYTES - 11));
        let over_ref = format!("{max_ref}a");

        for ok in ["refs/heads/main", "refs/heads/feature/x", max_ref.as_str()] {
            assert!(RefName::new(ok).is_ok(), "{ok}");
        }

        for bad in [
            "refs/heads/bad..name",
            "refs/heads/space bar",
            "refs/heads/.hidden",
            "refs/x.lock/y",
            "refs/heads/ends.",
            "refs/heads//double",
            "refs/heads/trailing/",
            "HEAD",
            "main",
            over_ref.as_str(),
        ] {
            assert!(RefName::new(bad).is_err(), "{bad}");
        }

        let branch = BranchName::new("main").unwrap();
        assert_eq!(branch.head_ref().branch_name(), Some(branch));
        assert!(BranchName::new("a".repeat(244)).is_ok());
        assert!(BranchName::new("a".repeat(245)).is_err());
        assert!(BranchName::new("").is_err());

        let tag = TagName::new("v1.0.0").unwrap();
        assert_eq!(tag.tag_ref().tag_name(), Some(tag));
        assert!(TagName::new("v1.lock").is_err());

        for ok in ["prusik", "c++"] {
            assert!(RepoName::new(ok).is_ok(), "{ok}");
        }

        let long_repo = "a".repeat(101);
        for bad in ["a/b", "..", "../escape", long_repo.as_str()] {
            assert!(RepoName::new(bad).is_err(), "{bad}");
        }

        for (r, reserved) in [
            ("refs/tngl/keep/pr-1", true),
            ("refs/cobs/item", true),
            ("refs/cob-checkpoints/cp", true),
            ("refs/hidden/secret", true),
            ("refs/atproto/head", true),
            ("refs/knot/internal", true),
            ("refs/knot", true),
            ("refs/heads/main", false),
            ("refs/heads/knot", false),
            ("refs/heads/hidden", false),
            ("refs/tags/tngl", false),
            ("refs/tngl-other/foo", false),
        ] {
            let rn = RefName::new(r).unwrap();
            assert_eq!(rn.is_reserved(), reserved, "{r}");
            assert_eq!(rn.is_public(), !reserved, "{r}");
        }

        let oid = Oid::from_hex("0123456789abcdef0123456789abcdef01234567").unwrap();
        let tr = RefTransition::Create { new: oid };
        let val = serde_json::to_value(tr).unwrap();

        assert_eq!(
            val,
            serde_json::json!({ "kind": "create", "new": oid.to_hex() })
        );
        assert_eq!(serde_json::from_value::<RefTransition>(val).unwrap(), tr);
    }
}
