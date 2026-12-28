use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ParseError;

/// Repository visibility. Private repositories must never emit frames to the
/// public Firehose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    #[default]
    Public,
    Private,
}

impl Visibility {
    pub const fn is_public(self) -> bool {
        matches!(self, Self::Public)
    }

    pub const fn is_private(self) -> bool {
        matches!(self, Self::Private)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }
}

impl fmt::Display for Visibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Visibility {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "public" => Ok(Self::Public),
            "private" => Ok(Self::Private),
            _ => Err(ParseError::invalid("visibility", s)),
        }
    }
}

/// Knot-level repository creation admission policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdmissionPolicy {
    #[default]
    Closed,
    Open,
}

/// Repository social contribution policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContributionPolicy {
    #[default]
    Anyone,
    Collaborators,
    Members,
}

impl ContributionPolicy {
    pub const fn allows(self, role: RepoRole) -> bool {
        match (self, role) {
            (_, RepoRole::Owner | RepoRole::Collaborator)
            | (Self::Anyone, _)
            | (Self::Members, RepoRole::Member | RepoRole::KnotAdmin { is_member: true }) => true,
            (Self::Members, RepoRole::KnotAdmin { is_member: false } | RepoRole::Stranger)
            | (Self::Collaborators, _) => false,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anyone => "anyone",
            Self::Collaborators => "collaborators",
            Self::Members => "members",
        }
    }
}

impl fmt::Display for ContributionPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Effective role of an actor with respect to a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoRole {
    Owner,
    Collaborator,
    KnotAdmin {
        is_member: bool,
    },
    Member,
    #[default]
    Stranger,
}

impl RepoRole {
    pub const fn can_push(self) -> bool {
        matches!(self, Self::Owner | Self::Collaborator)
    }

    pub const fn can_moderate(self) -> bool {
        matches!(
            self,
            Self::Owner | Self::Collaborator | Self::KnotAdmin { .. }
        )
    }
}

/// Tangled 1.0 Knot capability tokens advertised by
/// `org.tangled.knot.describeKnot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Capability {
    Tangled1_0,
    KnotAcl,
    RepoDidInput,
    KnotKeepCommit,
    AtprotoFirehose,
    KnotRepoTokenMint,
    KnotLink,
    KnotSocialWrites,
    Tfm,
    KnotPrivateRepos,
    KnotRepoWriteTokens,
    KnotFoster,
}

impl Capability {
    pub const fn token(self) -> &'static str {
        match self {
            Self::Tangled1_0 => "tangled1.0",
            Self::KnotAcl => "knot-acl",
            Self::RepoDidInput => "repo-did-input",
            Self::KnotKeepCommit => "knot-keepcommit",
            Self::AtprotoFirehose => "atproto-firehose",
            Self::KnotRepoTokenMint => "knot-repo-token-mint",
            Self::KnotLink => "knot-link",
            Self::KnotSocialWrites => "knot-social-writes",
            Self::Tfm => "tfm",
            Self::KnotPrivateRepos => "knot-private-repos",
            Self::KnotRepoWriteTokens => "knot-repo-write-tokens",
            Self::KnotFoster => "knot-foster",
        }
    }

    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "tangled1.0" => Some(Self::Tangled1_0),
            "knot-acl" => Some(Self::KnotAcl),
            "repo-did-input" => Some(Self::RepoDidInput),
            "knot-keepcommit" => Some(Self::KnotKeepCommit),
            "atproto-firehose" => Some(Self::AtprotoFirehose),
            "knot-repo-token-mint" => Some(Self::KnotRepoTokenMint),
            "knot-link" => Some(Self::KnotLink),
            "knot-social-writes" => Some(Self::KnotSocialWrites),
            "tfm" => Some(Self::Tfm),
            "knot-private-repos" => Some(Self::KnotPrivateRepos),
            "knot-repo-write-tokens" => Some(Self::KnotRepoWriteTokens),
            "knot-foster" => Some(Self::KnotFoster),
            _ => None,
        }
    }

    /// Capabilities advertised by the Milestone 1 core implementation.
    pub fn milestone1_defaults() -> Vec<Self> {
        vec![
            Self::Tangled1_0,
            Self::KnotAcl,
            Self::KnotKeepCommit,
            Self::AtprotoFirehose,
            Self::KnotSocialWrites,
        ]
    }

    /// Capabilities advertised by the Milestone 3 full Tangled 1.0
    /// implementation (matching `knot2`'s served set including `tfm` and
    /// `knot-foster`, while retaining `knot-keepcommit` for Milestone 1
    /// compatibility).
    pub fn milestone3_defaults() -> Vec<Self> {
        vec![
            Self::Tangled1_0,
            Self::KnotAcl,
            Self::RepoDidInput,
            Self::KnotKeepCommit,
            Self::AtprotoFirehose,
            Self::KnotRepoTokenMint,
            Self::KnotLink,
            Self::KnotSocialWrites,
            Self::Tfm,
            Self::KnotPrivateRepos,
            Self::KnotRepoWriteTokens,
            Self::KnotFoster,
        ]
    }

    /// Full standard Tangled 1.0 capability list (optionally including
    /// `knot-foster`).
    pub fn all_standard(foster: bool) -> Vec<Self> {
        let mut caps = vec![
            Self::Tangled1_0,
            Self::KnotAcl,
            Self::RepoDidInput,
            Self::AtprotoFirehose,
            Self::KnotRepoTokenMint,
            Self::KnotLink,
            Self::KnotSocialWrites,
            Self::Tfm,
            Self::KnotPrivateRepos,
            Self::KnotRepoWriteTokens,
        ];
        if foster {
            caps.push(Self::KnotFoster);
        }
        caps
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

impl FromStr for Capability {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_token(s).ok_or_else(|| ParseError::invalid("capability", s))
    }
}

impl Serialize for Capability {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.token())
    }
}

impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = String::deserialize(deserializer)?;
        Self::from_token(&token).ok_or_else(|| serde::de::Error::custom("unknown capability token"))
    }
}

/// Lifecycle state of an asynchronous repository import or fork job.
///
/// Serializes directly to the Tangled 1.0 `org.tangled.repo.getImportStatus`
/// wire strings (`"fetching"`, `"present"`, `"partial"`, `"failed"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImportStatusKind {
    #[default]
    Fetching,
    Present,
    Partial,
    Failed,
}

impl ImportStatusKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fetching => "fetching",
            Self::Present => "present",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }

    pub const fn is_in_progress(self) -> bool {
        matches!(self, Self::Fetching)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Present | Self::Partial | Self::Failed)
    }

    pub const fn can_retry(self) -> bool {
        matches!(self, Self::Partial | Self::Failed)
    }
}

impl fmt::Display for ImportStatusKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ImportStatusKind {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "fetching" => Ok(Self::Fetching),
            "present" => Ok(Self::Present),
            "partial" => Ok(Self::Partial),
            "failed" => Ok(Self::Failed),
            _ => Err(ParseError::invalid("import status", s)),
        }
    }
}

/// State machine phase for a Tangled foster-knot repository handover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HandoverPhase {
    #[default]
    None,
    Pending,
    Acked,
    Completed,
    Cancelled,
    Quarantined,
}

impl HandoverPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pending => "pending",
            Self::Acked => "acked",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Quarantined => "quarantined",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Acked)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled | Self::Quarantined)
    }
}

impl fmt::Display for HandoverPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HandoverPhase {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "pending" => Ok(Self::Pending),
            "acked" => Ok(Self::Acked),
            "completed" => Ok(Self::Completed),
            "cancelled" => Ok(Self::Cancelled),
            "quarantined" => Ok(Self::Quarantined),
            _ => Err(ParseError::invalid("handover phase", s)),
        }
    }
}

/// Optional per-repository and per-owner storage byte quotas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StorageQuota {
    pub max_repo_bytes: Option<u64>,
    pub max_owner_bytes: Option<u64>,
}

impl StorageQuota {
    pub const fn unlimited() -> Self {
        Self {
            max_repo_bytes: None,
            max_owner_bytes: None,
        }
    }

    pub const fn allows_repo_bytes(self, total_bytes: u64) -> bool {
        match self.max_repo_bytes {
            Some(limit) => total_bytes <= limit,
            None => true,
        }
    }

    pub const fn allows_owner_bytes(self, total_bytes: u64) -> bool {
        match self.max_owner_bytes {
            Some(limit) => total_bytes <= limit,
            None => true,
        }
    }
}

/// Breakdown of storage consumed by a repository across Git packs, Git LFS
/// objects, and ATProto blobs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StorageUsage {
    pub pack_bytes: u64,
    pub lfs_bytes: u64,
    pub blob_bytes: u64,
}

impl StorageUsage {
    pub const fn total_bytes(self) -> u64 {
        self.pack_bytes
            .saturating_add(self.lfs_bytes)
            .saturating_add(self.blob_bytes)
    }

    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            pack_bytes: self.pack_bytes.saturating_add(other.pack_bytes),
            lfs_bytes: self.lfs_bytes.saturating_add(other.lfs_bytes),
            blob_bytes: self.blob_bytes.saturating_add(other.blob_bytes),
        }
    }
}

/// Access scope granted by a minted repository token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenScope {
    #[default]
    Read,
    Write,
}

impl TokenScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    pub const fn allows_write(self) -> bool {
        matches!(self, Self::Write)
    }
}

impl fmt::Display for TokenScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TokenScope {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            _ => Err(ParseError::invalid("token scope", s)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visibility_round_trip() {
        assert_eq!(Visibility::default(), Visibility::Public);
        assert_eq!(
            serde_json::to_string(&Visibility::Private).unwrap(),
            "\"private\""
        );
        assert_eq!("public".parse::<Visibility>().unwrap(), Visibility::Public);
        assert_eq!(
            "private".parse::<Visibility>().unwrap(),
            Visibility::Private
        );
        assert!("secret".parse::<Visibility>().is_err());
    }

    #[test]
    fn capability_tokens_round_trip() {
        for cap in Capability::all_standard(true) {
            let token = cap.token();
            assert_eq!(Capability::from_token(token), Some(cap));
            let json = serde_json::to_string(&cap).unwrap();
            assert_eq!(serde_json::from_str::<Capability>(&json).unwrap(), cap);
        }
        assert_eq!(Capability::from_token("unknown-cap"), None);
        let m1: Vec<&str> = Capability::milestone1_defaults()
            .into_iter()
            .map(Capability::token)
            .collect();
        assert_eq!(
            m1,
            vec![
                "tangled1.0",
                "knot-acl",
                "knot-keepcommit",
                "atproto-firehose",
                "knot-social-writes",
            ]
        );
        let m3: Vec<&str> = Capability::milestone3_defaults()
            .into_iter()
            .map(Capability::token)
            .collect();
        assert_eq!(
            m3,
            vec![
                "tangled1.0",
                "knot-acl",
                "repo-did-input",
                "knot-keepcommit",
                "atproto-firehose",
                "knot-repo-token-mint",
                "knot-link",
                "knot-social-writes",
                "tfm",
                "knot-private-repos",
                "knot-repo-write-tokens",
                "knot-foster",
            ]
        );
    }

    #[test]
    fn m3_policy_enums_and_storage_types_round_trip() {
        for status in [
            ImportStatusKind::Fetching,
            ImportStatusKind::Present,
            ImportStatusKind::Partial,
            ImportStatusKind::Failed,
        ] {
            let json = serde_json::to_string(&status).unwrap();
            assert_eq!(
                serde_json::from_str::<ImportStatusKind>(&json).unwrap(),
                status
            );
            assert_eq!(
                status.to_string().parse::<ImportStatusKind>().unwrap(),
                status
            );
        }
        assert!(ImportStatusKind::Fetching.is_in_progress());
        assert!(!ImportStatusKind::Fetching.is_terminal());
        assert!(ImportStatusKind::Present.is_terminal());
        assert!(!ImportStatusKind::Present.can_retry());
        assert!(ImportStatusKind::Partial.is_terminal());
        assert!(ImportStatusKind::Partial.can_retry());
        assert!(ImportStatusKind::Failed.is_terminal());
        assert!(ImportStatusKind::Failed.can_retry());
        assert!("bogus".parse::<ImportStatusKind>().is_err());

        for phase in [
            HandoverPhase::None,
            HandoverPhase::Pending,
            HandoverPhase::Acked,
            HandoverPhase::Completed,
            HandoverPhase::Cancelled,
            HandoverPhase::Quarantined,
        ] {
            let json = serde_json::to_string(&phase).unwrap();
            assert_eq!(serde_json::from_str::<HandoverPhase>(&json).unwrap(), phase);
            assert_eq!(phase.to_string().parse::<HandoverPhase>().unwrap(), phase);
        }
        assert!(HandoverPhase::Pending.is_active());
        assert!(HandoverPhase::Acked.is_active());
        assert!(!HandoverPhase::None.is_active());
        assert!(HandoverPhase::Completed.is_terminal());
        assert!(HandoverPhase::Cancelled.is_terminal());
        assert!(HandoverPhase::Quarantined.is_terminal());
        assert!("unknown".parse::<HandoverPhase>().is_err());

        for scope in [TokenScope::Read, TokenScope::Write] {
            let json = serde_json::to_string(&scope).unwrap();
            assert_eq!(serde_json::from_str::<TokenScope>(&json).unwrap(), scope);
            assert_eq!(scope.to_string().parse::<TokenScope>().unwrap(), scope);
        }
        assert!(!TokenScope::Read.allows_write());
        assert!(TokenScope::Write.allows_write());
        assert!("admin".parse::<TokenScope>().is_err());

        let quota = StorageQuota {
            max_repo_bytes: Some(1_000),
            max_owner_bytes: Some(5_000),
        };
        assert!(quota.allows_repo_bytes(1_000));
        assert!(!quota.allows_repo_bytes(1_001));
        assert!(quota.allows_owner_bytes(5_000));
        assert!(!quota.allows_owner_bytes(5_001));
        assert!(StorageQuota::unlimited().allows_repo_bytes(u64::MAX));
        assert!(StorageQuota::unlimited().allows_owner_bytes(u64::MAX));

        let usage = StorageUsage {
            pack_bytes: 100,
            lfs_bytes: 200,
            blob_bytes: 50,
        };
        assert_eq!(usage.total_bytes(), 350);
        let doubled = usage.saturating_add(usage);
        assert_eq!(doubled.total_bytes(), 700);
        let json = serde_json::to_string(&usage).unwrap();
        assert_eq!(serde_json::from_str::<StorageUsage>(&json).unwrap(), usage);
    }

    #[test]
    fn contribution_policy_respects_knot_admin_membership() {
        let admin_member = RepoRole::KnotAdmin { is_member: true };
        let admin_outsider = RepoRole::KnotAdmin { is_member: false };

        assert!(admin_member.can_moderate());
        assert!(admin_outsider.can_moderate());
        assert!(!admin_member.can_push());
        assert!(!admin_outsider.can_push());

        assert!(ContributionPolicy::Members.allows(admin_member));
        assert!(!ContributionPolicy::Members.allows(admin_outsider));
        assert!(ContributionPolicy::Members.allows(RepoRole::Member));
        assert!(ContributionPolicy::Members.allows(RepoRole::Owner));
        assert!(ContributionPolicy::Members.allows(RepoRole::Collaborator));
        assert!(!ContributionPolicy::Members.allows(RepoRole::Stranger));

        assert!(ContributionPolicy::Anyone.allows(admin_outsider));
        assert!(ContributionPolicy::Anyone.allows(RepoRole::Stranger));

        assert!(!ContributionPolicy::Collaborators.allows(admin_member));
        assert!(ContributionPolicy::Collaborators.allows(RepoRole::Owner));
        assert!(ContributionPolicy::Collaborators.allows(RepoRole::Collaborator));
    }
}
