//! `org.tangled.repo.manifest` record schema, validation, and transition
//! effects.

use prusik_types::{
    AccountDid, ContributionPolicy, RecordBody, RepoDid, RepoName, UnixSeconds, Visibility,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use url::Url;

use super::common::{
    MAX_DESCRIPTION_GRAPHEMES, MAX_TOPIC_BYTES, MAX_TOPICS, decode_record, encode_cbor, graphemes,
    kind_matches,
};
use crate::{
    MANIFEST_COLLECTION, MANIFEST_DECLARATION_TYPE, SocialError, SocialResult, format_created_at,
};

/// Upstream fork/mirror source declared on a repository manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type", deny_unknown_fields)]
pub enum ManifestSource {
    #[serde(rename = "org.tangled.repo.defs#sourceTangled")]
    Tangled { did: RepoDid },
    #[serde(rename = "org.tangled.repo.defs#sourceExternal")]
    External { uri: Url },
}

/// Optional mutable fields on `org.tangled.repo.manifest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestMeta {
    pub spindle: Option<AccountDid>,
    pub description: Option<String>,
    pub website: Option<Url>,
    pub topics: Option<Vec<String>>,
    pub source: Option<ManifestSource>,
    pub contribution_policy: Option<ContributionPolicy>,
    pub visibility: Option<Visibility>,
}

impl ManifestMeta {
    pub fn validate(&self) -> SocialResult<()> {
        if let Some(desc) = &self.description {
            let count = graphemes(desc);
            if count == 0 {
                return Err(SocialError::invalid_request("Description is empty"));
            }
            if count > MAX_DESCRIPTION_GRAPHEMES {
                return Err(SocialError::invalid_request(format!(
                    "Description of {count} graphemes is over the {MAX_DESCRIPTION_GRAPHEMES} \
                     grapheme limit"
                )));
            }
        }
        if let Some(topics) = &self.topics {
            if topics.len() > MAX_TOPICS {
                return Err(SocialError::invalid_request(format!(
                    "{} topics are over the {MAX_TOPICS} limit",
                    topics.len()
                )));
            }
            for topic in topics {
                if topic.len() > MAX_TOPIC_BYTES {
                    return Err(SocialError::invalid_request(format!(
                        "Topic of {} bytes is over the {MAX_TOPIC_BYTES} byte limit",
                        topic.len()
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Side-effects derived when applying a validated `org.tangled.repo.manifest`
/// update.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestEffects {
    /// New contribution policy if changed.
    pub policy: Option<ContributionPolicy>,
    /// `true` when transitioning a private repository to public.
    pub publish: bool,
    /// Updated description value if changed.
    pub description: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestDeclarationIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    owner: AccountDid,
    name: RepoName,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestDraftIn {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    declaration: ManifestDeclarationIn,
    #[serde(default)]
    spindle: Option<AccountDid>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    website: Option<Url>,
    #[serde(default)]
    topics: Option<Vec<String>>,
    #[serde(default)]
    source: Option<ManifestSource>,
    #[serde(rename = "contributionPolicy", default)]
    contribution_policy: Option<ContributionPolicy>,
    #[serde(default)]
    visibility: Option<Visibility>,
    #[serde(rename = "createdAt", default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

/// Validated `org.tangled.repo.manifest` update draft before comparison with
/// current repo state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestUpdateInput {
    pub owner: AccountDid,
    pub name: RepoName,
    pub meta: ManifestMeta,
}

impl ManifestUpdateInput {
    pub fn parse(value: Value) -> SocialResult<Self> {
        let draft: ManifestDraftIn = decode_record(value, MANIFEST_COLLECTION)?;
        kind_matches(draft.kind.as_deref(), MANIFEST_COLLECTION)?;
        if let Some(decl_kind) = draft.declaration.kind.as_deref()
            && decl_kind != MANIFEST_DECLARATION_TYPE
        {
            return Err(SocialError::invalid_request(format!(
                "manifest declaration `$type` is {decl_kind}, expected {MANIFEST_DECLARATION_TYPE}"
            )));
        }
        let meta = ManifestMeta {
            spindle: draft.spindle,
            description: draft.description,
            website: draft.website,
            topics: draft.topics,
            source: draft.source,
            contribution_policy: draft.contribution_policy,
            visibility: draft.visibility,
        };
        meta.validate()?;
        Ok(Self {
            owner: draft.declaration.owner,
            name: draft.declaration.name,
            meta,
        })
    }

    /// Validates this draft against the existing immutable declaration,
    /// visibility, and contribution policy, returning computed
    /// [`ManifestEffects`].
    pub fn validate_against(
        &self,
        expected_owner: &AccountDid,
        expected_name: &RepoName,
        current_visibility: Visibility,
        current_policy: Option<ContributionPolicy>,
        current_description: Option<&str>,
    ) -> SocialResult<ManifestEffects> {
        if &self.owner != expected_owner || &self.name != expected_name {
            return Err(SocialError::invalid_request(format!(
                "a manifest's declaration is immutable: expected ({}, {}), got ({}, {})",
                expected_owner.as_str(),
                expected_name.as_str(),
                self.owner.as_str(),
                self.name.as_str()
            )));
        }
        let mut effects = ManifestEffects::default();
        match (current_policy, self.meta.contribution_policy) {
            (Some(_), None) => {
                return Err(SocialError::invalid_request(
                    "clearing the manifest's contributionPolicy isn't supported; set it to a policy",
                ));
            }
            (old, Some(new)) if old != Some(new) => {
                effects.policy = Some(new);
            }
            _ => {}
        }
        match (current_visibility, self.meta.visibility) {
            (Visibility::Public, Some(Visibility::Private)) => {
                return Err(SocialError::invalid_request(
                    "a public repo can't be made private because its data is already out on the \
                     firehose",
                ));
            }
            (Visibility::Private, None) => {
                return Err(SocialError::invalid_request(
                    "a private repo's manifest has to say its visibility, and setting it to \
                     public publishes the repo",
                ));
            }
            (Visibility::Private, Some(Visibility::Public)) => {
                effects.publish = true;
            }
            _ => {}
        }
        if self.meta.description.as_deref() != current_description {
            effects.description = Some(self.meta.description.clone());
        }
        Ok(effects)
    }
}

/// Canonical `org.tangled.repo.manifest` record ready for DAG-CBOR encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRecord {
    pub owner: AccountDid,
    pub name: RepoName,
    pub meta: ManifestMeta,
    pub created_at: String,
    pub editor: AccountDid,
}

impl ManifestRecord {
    pub fn new(
        owner: AccountDid,
        name: RepoName,
        meta: ManifestMeta,
        created_at: UnixSeconds,
        editor: AccountDid,
    ) -> SocialResult<Self> {
        meta.validate()?;
        Ok(Self {
            owner,
            name,
            meta,
            created_at: format_created_at(created_at)?,
            editor,
        })
    }

    pub fn with_created_at(
        owner: AccountDid,
        name: RepoName,
        meta: ManifestMeta,
        created_at: String,
        editor: AccountDid,
    ) -> SocialResult<Self> {
        meta.validate()?;
        Ok(Self {
            owner,
            name,
            meta,
            created_at,
            editor,
        })
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }
}

#[derive(Serialize)]
struct DeclarationEncoding<'a> {
    #[serde(rename = "$type")]
    kind: &'static str,
    owner: &'a AccountDid,
    name: &'a RepoName,
}

#[derive(Serialize)]
struct ManifestEncoding<'a> {
    #[serde(rename = "$type")]
    record_type: &'static str,
    declaration: DeclarationEncoding<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spindle: &'a Option<AccountDid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    website: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    topics: &'a Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: &'a Option<ManifestSource>,
    #[serde(rename = "contributionPolicy", skip_serializing_if = "Option::is_none")]
    contribution_policy: Option<ContributionPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    visibility: Option<Visibility>,
    #[serde(rename = "createdAt")]
    created_at: &'a str,
    #[serde(rename = "x-tngl-editor")]
    editor: &'a AccountDid,
}

impl Serialize for ManifestRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ManifestEncoding {
            record_type: MANIFEST_COLLECTION,
            declaration: DeclarationEncoding {
                kind: MANIFEST_DECLARATION_TYPE,
                owner: &self.owner,
                name: &self.name,
            },
            spindle: &self.meta.spindle,
            description: &self.meta.description,
            website: self.meta.website.as_ref().map(Url::as_str),
            topics: &self.meta.topics,
            source: &self.meta.source,
            contribution_policy: self.meta.contribution_policy,
            visibility: self.meta.visibility,
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}
