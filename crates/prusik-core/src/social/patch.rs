//! `org.tangled.review.patch` record encoding, `submitPatch` validation and
//! write planning, and injective `refs/tngl/keep/*` ref naming.

use prusik_ports::{HostedRepo, RepoMetaStore, SocialRecordMeta, SwapCondition};
use prusik_types::{
    AccountDid, BranchName, Oid, RecordAddress, RecordBody, RecordCid, RecordRkey, RefName,
    RepoDid, UnixSeconds, WireError,
};
use serde::{Deserialize, Serialize, Serializer};

use super::acl::{NOT_PATCH_AUTHORITY, Opening, SocialAction, authorize_collection};
use super::engine::{PreparedRecordWrite, RecordWritePlan, SocialActor, load_live_social};
use super::records::{OidInput, TaggedOid, encode_cbor, serialize_tagged_map};
use super::{
    PATCH_COLLECTION, PATCH_SOURCE_TYPE, SocialCollection, SocialResult, TICKET_COLLECTION,
    patch_collection, ticket_collection,
};

pub const KEEP_REF_PREFIX: &str = "refs/tngl/keep/";
const MAX_ANCESTRY_WALK: usize = 100_000;

/// Injectively percent-encodes `%`, `:`, and `~` in a ref path component
/// (`%` -> `%25`, `:` -> `%3a`, `~` -> `%7e`), matching Tangled 1.0 `knot2` and
/// `naut`.
pub fn encode_ref_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            ':' => out.push_str("%3a"),
            '~' => out.push_str("%7e"),
            other => out.push(other),
        }
    }

    out
}

/// Builds a keep-ref pinning `commit` for any social record address:
/// `refs/tngl/keep/{enc(repo)}/{collection}/{enc(rkey)}/{oid}`.
pub fn keep_ref(repo: &RepoDid, address: &RecordAddress, commit: Oid) -> SocialResult<RefName> {
    RefName::new(format!(
        "{KEEP_REF_PREFIX}{}/{}/{}/{}",
        encode_ref_component(repo.as_str()),
        address.collection().as_str(),
        encode_ref_component(address.rkey().as_str()),
        commit.to_hex(),
    ))
    .map_err(|err| {
        WireError::invalid_request(format!("record doesn't map to a usable keep ref: {err}"))
    })
}

/// Builds a keep-ref specifically for an `org.tangled.review.patch` record:
/// `refs/tngl/keep/{enc(repo)}/org.tangled.review.patch/{enc(rkey)}/{oid}`.
pub fn patch_keep_ref(repo: &RepoDid, rkey: &RecordRkey, commit: Oid) -> SocialResult<RefName> {
    let address = RecordAddress::new(patch_collection(), rkey.clone())
        .map_err(|err| WireError::invalid_request(err.to_string()))?;
    keep_ref(repo, &address, commit)
}

/// Computes the keep-ref pins (`base` and `head`, deduplicated when `base ==
/// head`) for a submitted patch.
pub fn patch_keep_refs(
    repo: &RepoDid,
    rkey: &RecordRkey,
    base: Oid,
    head: Oid,
) -> SocialResult<Vec<(RefName, Oid)>> {
    let mut pins = vec![(patch_keep_ref(repo, rkey, base)?, base)];
    if head != base {
        pins.push((patch_keep_ref(repo, rkey, head)?, head));
    }

    Ok(pins)
}

/// Request payload for `POST /xrpc/org.tangled.review.submitPatch`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitPatchInput {
    pub repo: RepoDid,
    pub(crate) patch: SubmitPatchDraft,
}

/// Nested `patch` object inside [`SubmitPatchInput`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct SubmitPatchDraft {
    pub ticket: RecordRkey,
    pub base: OidInput,
    pub head: OidInput,
    pub source_repo: RepoDid,
    #[serde(default)]
    pub source_branch: Option<BranchName>,
}

/// Validated `submitPatch` parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSubmitPatch {
    pub ticket: RecordRkey,
    pub base: Oid,
    pub head: Oid,
    pub source_repo: RepoDid,
    pub source_branch: Option<BranchName>,
}

impl SubmitPatchDraft {
    pub(crate) fn validate(self) -> SocialResult<ValidatedSubmitPatch> {
        let base = self.base.validate()?;
        let head = self.head.validate()?;
        if base.format() != head.format() {
            return Err(WireError::invalid_request(format!(
                "patch base ({}) and head ({}) use different Git object hash formats",
                base.format(),
                head.format()
            )));
        }

        Ok(ValidatedSubmitPatch {
            ticket: self.ticket,
            base,
            head,
            source_repo: self.source_repo,
            source_branch: self.source_branch,
        })
    }
}

/// Optional source repository and branch recorded on an
/// `org.tangled.review.patch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchSource {
    pub repo: RepoDid,
    pub branch: BranchName,
}

impl Serialize for PatchSource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            PATCH_SOURCE_TYPE,
            ("repo" => self.repo),
            ("branch" => self.branch),
        )
    }
}

/// Canonical immutable `org.tangled.review.patch` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchRecord {
    pub ticket: RecordRkey,
    pub base: Oid,
    pub head: Oid,
    pub source: Option<PatchSource>,
    pub created_at: String,
    pub editor: AccountDid,
}

impl PatchRecord {
    pub fn new(
        ticket: RecordRkey,
        base: Oid,
        head: Oid,
        source: Option<PatchSource>,
        created_at: UnixSeconds,
        editor: AccountDid,
    ) -> Self {
        Self {
            ticket,
            base,
            head,
            source,
            created_at: created_at.to_rfc3339_utc(),
            editor,
        }
    }

    pub fn body(&self) -> SocialResult<RecordBody> {
        encode_cbor(self)
    }

    /// Encodes this patch record to canonical DAG-CBOR and derives its
    /// content-addressed `rkey = record_cid` and [`RecordAddress`].
    pub fn encode_addressed(&self) -> SocialResult<(RecordAddress, RecordBody, RecordCid)> {
        let body = self.body()?;
        let cid = body.cid();
        let rkey = RecordRkey::new(cid.to_string()).map_err(|err| {
            WireError::internal(format!(
                "a patch's record key is its record's CID, and {cid} wouldn't parse as one: {err}"
            ))
        })?;
        let address = RecordAddress::new(patch_collection(), rkey)
            .map_err(|err| WireError::internal(err.to_string()))?;

        Ok((address, body, cid))
    }
}

impl Serialize for PatchRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_tagged_map!(
            serializer,
            PATCH_COLLECTION,
            ("ticket" => self.ticket),
            ("base" => TaggedOid(self.base)),
            ("head" => TaggedOid(self.head)),
            ("source" => ? self.source),
            ("createdAt" => self.created_at),
            ("x-tngl-editor" => self.editor),
        )
    }
}

/// Checks whether `ancestor` is reachable from `descendant` by walking
/// commit-graph parent edges indexed in
/// [`RepoMetaStore::prefetch_commit_graph`].
async fn is_ancestor_in_meta(
    meta: &dyn RepoMetaStore,
    repo: &RepoDid,
    ancestor: Oid,
    descendant: Oid,
    max_commits: usize,
) -> SocialResult<bool> {
    let limit = if ancestor == descendant {
        1
    } else {
        max_commits
    };
    if limit == 0 {
        return Ok(false);
    }
    let rows = meta
        .prefetch_commit_graph(repo, &[descendant], &[ancestor], limit)
        .await?;

    Ok(rows
        .iter()
        .any(|row| row.oid == ancestor || row.parents.contains(&ancestor)))
}

/// Validates and plans an `org.tangled.review.submitPatch` operation against
/// [`RepoMetaStore`].
pub async fn plan_submit_patch(
    hosted: &HostedRepo,
    input: SubmitPatchInput,
    actor: SocialActor<'_>,
    now: UnixSeconds,
    meta: &dyn RepoMetaStore,
) -> SocialResult<PreparedRecordWrite> {
    let repo = &hosted.did;
    let validated = input.patch.validate()?;
    authorize_collection(
        &actor.standing,
        SocialCollection::Patch,
        SocialAction::Open,
        true,
    )?;

    if validated.base.format() != hosted.object_format {
        return Err(WireError::invalid_request(format!(
            "patch commits use {}, but repository uses {}",
            validated.base.format(),
            hosted.object_format
        )));
    }

    let ticket_col = ticket_collection();
    let (_ticket_record, ticket_entry) =
        load_live_social(meta, repo, &ticket_col, &validated.ticket, true).await?;
    if let Some(ref entry) = ticket_entry
        && entry.parent.is_some()
    {
        return Err(WireError::invalid_request(format!(
            "a patch's ticket must be a top-level ticket, and at://{}/{}/{} isn't",
            repo.as_str(),
            TICKET_COLLECTION,
            validated.ticket.as_str()
        )));
    }
    let is_ticket_author = ticket_entry
        .as_ref()
        .is_some_and(|e| e.author == *actor.did);
    if !Opening::Contribution.admits_edit(&actor.standing, is_ticket_author) {
        return Err(WireError::forbidden(NOT_PATCH_AUTHORITY));
    }

    if meta.get_commit(repo, validated.base).await?.is_none() {
        return Err(WireError::invalid_request(format!(
            "the patch's base {} isn't a commit in this repository",
            validated.base
        )));
    }
    if meta.get_commit(repo, validated.head).await?.is_none() {
        return Err(WireError::invalid_request(format!(
            "the patch's head {} isn't a commit in this repository",
            validated.head
        )));
    }
    if !is_ancestor_in_meta(
        meta,
        repo,
        validated.base,
        validated.head,
        MAX_ANCESTRY_WALK,
    )
    .await?
    {
        return Err(WireError::invalid_request(format!(
            "a patch is the range {}..{}, and its base isn't an ancestor of its head",
            validated.base, validated.head
        )));
    }

    if validated.source_repo == *repo
        && let Some(branch) = &validated.source_branch
    {
        let refs = meta.list_refs(repo).await?;
        let Some(&tip) = refs.refs.get(&branch.head_ref()) else {
            return Err(WireError::invalid_request(format!(
                "the patch's source branch {} isn't a branch of this repository",
                branch.as_str()
            )));
        };
        if !is_ancestor_in_meta(meta, repo, validated.head, tip, MAX_ANCESTRY_WALK).await? {
            return Err(WireError::invalid_request(format!(
                "the patch's head {} isn't on its source branch {}",
                validated.head,
                branch.as_str()
            )));
        }
    }

    let source = validated.source_branch.map(|branch| PatchSource {
        repo: validated.source_repo,
        branch,
    });
    let record = PatchRecord::new(
        validated.ticket.clone(),
        validated.base,
        validated.head,
        source,
        now,
        actor.did.clone(),
    );
    let (address, body, cid) = record.encode_addressed()?;

    match meta
        .get_social_entry(repo, address.collection(), address.rkey())
        .await?
    {
        Some(entry) if !entry.erased => {
            return Ok(PreparedRecordWrite::NoOpExisting { address, cid });
        }
        Some(_) => {
            return Err(WireError::conflict(format!(
                "a patch was erased at {}, and an erased patch's key stays retired",
                address.at_uri(repo)
            )));
        }
        None => {}
    }

    let keep_refs = patch_keep_refs(repo, address.rkey(), validated.base, validated.head)?;
    let parent = format!("{TICKET_COLLECTION}/{}", validated.ticket.as_str());

    Ok(
        RecordWritePlan::put(address, body, SwapCondition::MustNotExist)
            .with_social(Some(SocialRecordMeta {
                author: actor.did.clone(),
                parent: Some(parent),
                erased: false,
            }))
            .with_keep_refs(keep_refs)
            .into_prepared(),
    )
}
