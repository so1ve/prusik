//! `org.tangled.repo.manifest` record schema, validation, and transition
//! effects.

use prusik_types::{
    AccountDid, ContributionPolicy, RepoDid, RepoName, UnixSeconds, Visibility, WireError,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use url::Url;

use super::super::{MANIFEST_COLLECTION, MANIFEST_DECLARATION_TYPE, SocialResult};
use super::common::{
    MAX_DESCRIPTION_GRAPHEMES, MAX_TOPIC_BYTES, MAX_TOPICS, decode_record, graphemes, kind_matches,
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
                return Err(WireError::invalid_request("Description is empty"));
            }
            if count > MAX_DESCRIPTION_GRAPHEMES {
                return Err(WireError::invalid_request(format!(
                    "Description of {count} graphemes is over the {MAX_DESCRIPTION_GRAPHEMES} \
                     grapheme limit"
                )));
            }
        }

        if let Some(topics) = &self.topics {
            if topics.len() > MAX_TOPICS {
                return Err(WireError::invalid_request(format!(
                    "{} topics are over the {MAX_TOPICS} limit",
                    topics.len()
                )));
            }

            for topic in topics {
                if topic.len() > MAX_TOPIC_BYTES {
                    return Err(WireError::invalid_request(format!(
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
    pub policy: Option<ContributionPolicy>,
    pub publish: bool,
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
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ManifestIn {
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
    #[serde(default)]
    contribution_policy: Option<ContributionPolicy>,
    #[serde(default)]
    visibility: Option<Visibility>,
    #[serde(default)]
    _created_at: Option<IgnoredAny>,
    #[serde(rename = "x-tngl-editor", default)]
    _editor: Option<IgnoredAny>,
}

struct ManifestDeclaration<'a> {
    owner: &'a AccountDid,
    name: &'a RepoName,
}

impl Serialize for ManifestDeclaration<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            MANIFEST_DECLARATION_TYPE,
            ("owner" => self.owner),
            ("name" => self.name),
        )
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
            created_at: created_at.to_rfc3339_utc(),
            editor,
        })
    }

    pub fn parse_update(value: Value, editor: AccountDid) -> SocialResult<Self> {
        let draft: ManifestIn = decode_record(value, MANIFEST_COLLECTION)?;
        kind_matches(draft.kind.as_deref(), MANIFEST_COLLECTION)?;

        if let Some(decl_kind) = draft.declaration.kind.as_deref()
            && decl_kind != MANIFEST_DECLARATION_TYPE
        {
            return Err(WireError::invalid_request(format!(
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
            created_at: String::new(),
            editor,
        })
    }

    pub fn validate_against(
        &self,
        expected_owner: &AccountDid,
        expected_name: &RepoName,
        current_visibility: Visibility,
        current_policy: Option<ContributionPolicy>,
        current_description: Option<&str>,
    ) -> SocialResult<ManifestEffects> {
        if &self.owner != expected_owner || &self.name != expected_name {
            return Err(WireError::invalid_request(format!(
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
                return Err(WireError::invalid_request(
                    "clearing the manifest's contributionPolicy isn't supported; set it to a policy",
                ));
            }
            (old, Some(new)) if old != Some(new) => effects.policy = Some(new),
            _ => {}
        }

        match (current_visibility, self.meta.visibility) {
            (Visibility::Public, Some(Visibility::Private)) => {
                return Err(WireError::invalid_request(
                    "a public repo can't be made private because its data is already out on the \
                     firehose",
                ));
            }
            (Visibility::Private, None) => {
                return Err(WireError::invalid_request(
                    "a private repo's manifest has to say its visibility, and setting it to \
                     public publishes the repo",
                ));
            }
            (Visibility::Private, Some(Visibility::Public)) => effects.publish = true,
            _ => {}
        }

        if self.meta.description.as_deref() != current_description {
            effects.description = Some(self.meta.description.clone());
        }

        Ok(effects)
    }
}

impl Serialize for ManifestRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            MANIFEST_COLLECTION,
            ("declaration" => ManifestDeclaration { owner: &self.owner, name: &self.name }),
            ("spindle" => ? self.meta.spindle),
            ("description" => ? self.meta.description),
            ("website" => ? self.meta.website),
            ("topics" => ? self.meta.topics),
            ("source" => ? self.meta.source),
            ("contributionPolicy" => ? self.meta.contribution_policy),
            ("visibility" => ? self.meta.visibility),
            ("createdAt" => self.created_at),
            ("x-tngl-editor" => self.editor),
        )
    }
}

/// Decodes the configured `spindle` service identifier from a stored DAG-CBOR
/// `org.tangled.repo.manifest` record body.
pub fn decode_manifest_spindle(cbor_body: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Stored {
        #[serde(default)]
        spindle: Option<String>,
    }

    serde_ipld_dagcbor::from_slice::<Stored>(cbor_body)
        .ok()?
        .spindle
        .filter(|s| !s.is_empty())
}
