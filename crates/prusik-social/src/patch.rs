//! `org.tangled.review.patch` record encoding, `submitPatch` input validation,
//! and injective `refs/tngl/keep/*` ref naming.

use prusik_types::{
    AccountDid, BranchName, Oid, RecordAddress, RecordBody, RecordCid, RecordRkey, RefName,
    RepoDid, UnixSeconds,
};
use serde::{Deserialize, Serialize, Serializer};

use crate::records::{OidEncoding, OidInput, encode_cbor};
use crate::{
    GIT_OID_TYPE, PATCH_COLLECTION, PATCH_SOURCE_TYPE, SocialError, SocialResult,
    format_created_at, patch_collection,
};

pub const KEEP_REF_PREFIX: &str = "refs/tngl/keep/";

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
        SocialError::invalid_request(format!("record doesn't map to a usable keep ref: {err}"))
    })
}

/// Builds a keep-ref specifically for an `org.tangled.review.patch` record:
/// `refs/tngl/keep/{enc(repo)}/org.tangled.review.patch/{enc(rkey)}/{oid}`.
pub fn patch_keep_ref(repo: &RepoDid, rkey: &RecordRkey, commit: Oid) -> SocialResult<RefName> {
    let address = RecordAddress::new(patch_collection(), rkey.clone())
        .map_err(|err| SocialError::invalid_request(err.to_string()))?;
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
    pub patch: SubmitPatchDraft,
}

/// Nested `patch` object inside [`SubmitPatchInput`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmitPatchDraft {
    pub ticket: RecordRkey,
    pub base: OidInput,
    pub head: OidInput,
    pub source_repo: RepoDid,
    #[serde(default)]
    pub source_branch: Option<BranchName>,
}

impl SubmitPatchInput {
    /// Parses raw JSON bytes for `org.tangled.review.submitPatch` and validates
    /// OID `$type` tags.
    pub fn from_json_slice(bytes: &[u8]) -> SocialResult<(RepoDid, ValidatedSubmitPatch)> {
        let input: Self = serde_json::from_slice(bytes)
            .map_err(|err| SocialError::invalid_request(format!("Invalid request body: {err}")))?;
        let validated = input.patch.validate()?;
        Ok((input.repo, validated))
    }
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
    pub fn validate(self) -> SocialResult<ValidatedSubmitPatch> {
        let base = self.base.validate()?;
        let head = self.head.validate()?;
        if base.format() != head.format() {
            return Err(SocialError::invalid_request(format!(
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
    ) -> SocialResult<Self> {
        Ok(Self {
            ticket,
            base,
            head,
            source,
            created_at: format_created_at(created_at)?,
            editor,
        })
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
            SocialError::internal(format!(
                "a patch's record key is its record's CID, and {cid} wouldn't parse as one: {err}"
            ))
        })?;
        let address = RecordAddress::new(patch_collection(), rkey)
            .map_err(|err| SocialError::internal(err.to_string()))?;
        Ok((address, body, cid))
    }
}

impl Serialize for PatchRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct PatchSourceEncoding<'a> {
            #[serde(rename = "$type")]
            kind: &'static str,
            repo: &'a RepoDid,
            branch: &'a BranchName,
        }
        #[derive(Serialize)]
        struct PatchEncoding<'a> {
            #[serde(rename = "$type")]
            record_type: &'static str,
            ticket: &'a RecordRkey,
            base: OidEncoding<'a>,
            head: OidEncoding<'a>,
            #[serde(skip_serializing_if = "Option::is_none")]
            source: Option<PatchSourceEncoding<'a>>,
            #[serde(rename = "createdAt")]
            created_at: &'a str,
            #[serde(rename = "x-tngl-editor")]
            editor: &'a AccountDid,
        }
        PatchEncoding {
            record_type: PATCH_COLLECTION,
            ticket: &self.ticket,
            base: OidEncoding {
                kind: GIT_OID_TYPE,
                oid: &self.base,
            },
            head: OidEncoding {
                kind: GIT_OID_TYPE,
                oid: &self.head,
            },
            source: self.source.as_ref().map(|src| PatchSourceEncoding {
                kind: PATCH_SOURCE_TYPE,
                repo: &src.repo,
                branch: &src.branch,
            }),
            created_at: &self.created_at,
            editor: &self.editor,
        }
        .serialize(serializer)
    }
}
