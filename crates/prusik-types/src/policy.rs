use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ParseError;

macro_rules! impl_str_enum {
    (
        $name:ident, $label:literal, $to_str:ident => {
            $($variant:ident => $wire:literal),+ $(,)?
        }
    ) => {
        impl $name {
            pub const fn $to_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.$to_str())
            }
        }

        impl FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(ParseError::invalid($label, s)),
                }
            }
        }
    };
    (
        $name:ident, $label:literal, $to_str:ident, $from_opt:ident => {
            $($variant:ident => $wire:literal),+ $(,)?
        }
    ) => {
        impl_str_enum!($name, $label, $to_str => { $($variant => $wire),+ });

        impl $name {
            pub fn $from_opt(value: &str) -> Option<Self> {
                value.parse().ok()
            }
        }
    };
}

/// Repository visibility. Private repositories must never emit frames to the
/// public Firehose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    #[default]
    Public,
    Private,
}

impl_str_enum!(Visibility, "visibility", as_str => {
    Public => "public",
    Private => "private",
});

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
            | (Self::Members, RepoRole::Member | RepoRole::KnotAdmin) => true,
            (Self::Members, RepoRole::Stranger) | (Self::Collaborators, _) => false,
        }
    }
}

impl_str_enum!(ContributionPolicy, "contribution policy", as_str => {
    Anyone => "anyone",
    Collaborators => "collaborators",
    Members => "members",
});

/// Effective role of an actor with respect to a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoRole {
    Owner,
    Collaborator,
    KnotAdmin,
    Member,
    #[default]
    Stranger,
}

impl RepoRole {
    pub const fn can_push(self) -> bool {
        matches!(self, Self::Owner | Self::Collaborator)
    }

    pub const fn can_moderate(self) -> bool {
        matches!(self, Self::Owner | Self::Collaborator | Self::KnotAdmin)
    }
}

/// Tangled 1.0 Knot capability tokens advertised by
/// `org.tangled.knot.describeKnot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    #[serde(rename = "tangled1.0")]
    Tangled1_0,
    KnotAcl,
    RepoDidInput,
    AtprotoFirehose,
    KnotRepoTokenMint,
    KnotLink,
    KnotSocialWrites,
    Tfm,
    KnotPrivateRepos,
    KnotRepoWriteTokens,
    KnotFoster,
}

impl_str_enum!(Capability, "capability", token, from_token => {
    Tangled1_0 => "tangled1.0",
    KnotAcl => "knot-acl",
    RepoDidInput => "repo-did-input",
    AtprotoFirehose => "atproto-firehose",
    KnotRepoTokenMint => "knot-repo-token-mint",
    KnotLink => "knot-link",
    KnotSocialWrites => "knot-social-writes",
    Tfm => "tfm",
    KnotPrivateRepos => "knot-private-repos",
    KnotRepoWriteTokens => "knot-repo-write-tokens",
    KnotFoster => "knot-foster",
});

impl Capability {
    /// Default Tangled 1.0 capabilities advertised by
    /// `org.tangled.knot.describeKnot`.
    pub fn knot_defaults() -> Vec<Self> {
        vec![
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
        ]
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

impl_str_enum!(ImportStatusKind, "import status", as_str => {
    Fetching => "fetching",
    Present => "present",
    Partial => "partial",
    Failed => "failed",
});

/// State machine phase for a Tangled foster-knot repository handover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HandoverPhase {
    Pending,
    Acked,
    Completed,
    Cancelled,
}

impl HandoverPhase {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Acked)
    }
}

impl_str_enum!(HandoverPhase, "handover phase", as_str => {
    Pending => "pending",
    Acked => "acked",
    Completed => "completed",
    Cancelled => "cancelled",
});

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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contribution_policy_respects_knot_admin_privileges() {
        assert!(RepoRole::KnotAdmin.can_moderate());
        assert!(!RepoRole::KnotAdmin.can_push());

        assert!(ContributionPolicy::Members.allows(RepoRole::KnotAdmin));
        assert!(ContributionPolicy::Members.allows(RepoRole::Member));
        assert!(ContributionPolicy::Members.allows(RepoRole::Owner));
        assert!(ContributionPolicy::Members.allows(RepoRole::Collaborator));
        assert!(!ContributionPolicy::Members.allows(RepoRole::Stranger));

        assert!(ContributionPolicy::Anyone.allows(RepoRole::KnotAdmin));
        assert!(ContributionPolicy::Anyone.allows(RepoRole::Stranger));

        assert!(!ContributionPolicy::Collaborators.allows(RepoRole::KnotAdmin));
        assert!(ContributionPolicy::Collaborators.allows(RepoRole::Owner));
        assert!(ContributionPolicy::Collaborators.allows(RepoRole::Collaborator));
    }

    #[test]
    fn handover_phase_round_trips_and_rejects_removed_variants() {
        for (phase, raw, active) in [
            (HandoverPhase::Pending, "pending", true),
            (HandoverPhase::Acked, "acked", true),
            (HandoverPhase::Completed, "completed", false),
            (HandoverPhase::Cancelled, "cancelled", false),
        ] {
            assert_eq!(phase.as_str(), raw);
            assert_eq!(phase.to_string(), raw);
            assert_eq!(phase.is_active(), active);
            assert_eq!(raw.parse::<HandoverPhase>().unwrap(), phase);
            let encoded = serde_json::to_string(&phase).unwrap();
            assert_eq!(encoded, format!("\"{raw}\""));
            assert_eq!(
                serde_json::from_str::<HandoverPhase>(&encoded).unwrap(),
                phase
            );
        }

        for removed in ["none", "quarantined"] {
            assert!(removed.parse::<HandoverPhase>().is_err());
            assert!(serde_json::from_str::<HandoverPhase>(&format!("\"{removed}\"")).is_err());
        }
    }

    #[test]
    fn capability_defaults_and_tokens_align_with_tangled_1_0() {
        let defaults = Capability::knot_defaults();
        let tokens: Vec<&str> = defaults.iter().map(|cap| cap.token()).collect();
        assert_eq!(
            tokens,
            vec![
                "tangled1.0",
                "knot-acl",
                "repo-did-input",
                "atproto-firehose",
                "knot-repo-token-mint",
                "knot-link",
                "knot-social-writes",
                "tfm",
                "knot-private-repos",
                "knot-repo-write-tokens",
            ]
        );
        assert!(!tokens.contains(&"knot-keepcommit"));
        assert!(!tokens.contains(&"knot-foster"));

        for cap in defaults {
            let token = cap.token();
            assert_eq!(Capability::from_token(token), Some(cap));
            assert_eq!(token.parse::<Capability>().unwrap(), cap);
            assert_eq!(cap.to_string(), token);
            let encoded = serde_json::to_string(&cap).unwrap();
            assert_eq!(encoded, format!("\"{token}\""));
            assert_eq!(serde_json::from_str::<Capability>(&encoded).unwrap(), cap);
        }

        assert_eq!(Capability::from_token("knot-keepcommit"), None);
        assert!("knot-keepcommit".parse::<Capability>().is_err());
        assert!(serde_json::from_str::<Capability>("\"knot-keepcommit\"").is_err());

        assert_eq!(
            Capability::from_token("knot-foster"),
            Some(Capability::KnotFoster)
        );
        assert_eq!(Capability::KnotFoster.token(), "knot-foster");
        assert_eq!(
            "knot-foster".parse::<Capability>().unwrap(),
            Capability::KnotFoster
        );
        assert_eq!(
            serde_json::to_string(&Capability::KnotFoster).unwrap(),
            "\"knot-foster\""
        );
        assert_eq!(
            serde_json::from_str::<Capability>("\"knot-foster\"").unwrap(),
            Capability::KnotFoster
        );
    }
}
