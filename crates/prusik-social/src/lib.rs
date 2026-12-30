#![forbid(unsafe_code)]
//! Tangled 1.0 social record validation, blob admission, patch keep-ref
//! helpers, and repository ACL evaluation.
//!
//! This crate is 100% portable and compiles cleanly on both native targets and
//! `wasm32-unknown-unknown`.

pub mod acl;
pub mod blobs;
pub mod engine;
pub mod patch;
pub mod records;
pub mod refs;

use std::fmt;
use std::ops::Deref;

use prusik_ports::PortError;
use prusik_types::{ParseError, RecordCid, RecordCollection, UnixSeconds, WireError};

/// Compact heap-boxed wrapper around [`WireError`] keeping `Result<T,
/// SocialError>` small on the stack while converting seamlessly to and from
/// [`WireError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocialError(Box<WireError>);

impl SocialError {
    pub fn new(error: WireError) -> Self {
        Self(Box::new(error))
    }

    pub fn into_wire(self) -> WireError {
        *self.0
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(WireError::invalid_request(message))
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(WireError::forbidden(message))
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(WireError::not_found(message))
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(WireError::conflict(message))
    }

    pub fn invalid_swap(
        uri: impl Into<String>,
        cid: RecordCid,
        message: impl Into<String>,
    ) -> Self {
        Self::new(WireError::invalid_swap(uri, cid, message))
    }

    pub fn request_too_large(message: impl Into<String>) -> Self {
        Self::new(WireError::request_too_large(message))
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(WireError::internal(message))
    }
}

impl Deref for SocialError {
    type Target = WireError;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<WireError> for SocialError {
    fn as_ref(&self) -> &WireError {
        &self.0
    }
}

impl fmt::Display for SocialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for SocialError {}

impl From<WireError> for SocialError {
    fn from(error: WireError) -> Self {
        Self::new(error)
    }
}

impl From<SocialError> for WireError {
    fn from(error: SocialError) -> Self {
        *error.0
    }
}

impl From<PortError> for SocialError {
    fn from(error: PortError) -> Self {
        Self::new(WireError::from(error))
    }
}

impl From<ParseError> for SocialError {
    fn from(error: ParseError) -> Self {
        Self::new(WireError::from(error))
    }
}

pub type SocialResult<T> = Result<T, SocialError>;

// ── Tangled 1.0 collection NSIDs
// ──────────────────────────────────────────────

pub const MANIFEST_COLLECTION: &str = "org.tangled.repo.manifest";
pub const GIT_REFS_COLLECTION: &str = "org.tangled.git.refs";
pub const COLLABORATOR_COLLECTION: &str = "org.tangled.graph.collaborator";
pub const TICKET_COLLECTION: &str = "org.tangled.track.ticket";
pub const COMMENT_COLLECTION: &str = "org.tangled.feed.comment";
pub const REACTION_COLLECTION: &str = "org.tangled.feed.reaction";
pub const LABEL_DEF_COLLECTION: &str = "org.tangled.label.definition";
pub const ARTIFACT_COLLECTION: &str = "org.tangled.repo.artifact";
pub const PATCH_COLLECTION: &str = "org.tangled.review.patch";
pub const INDEXER_ALLOW_COLLECTION: &str = "org.tangled.space.indexer.allow";
pub const INDEXER_BLOCKS_COLLECTION: &str = "org.tangled.space.indexer.blocks";

pub const SELF_RKEY: &str = "self";

// ── Tangled 1.0 lexicon $type identifiers
// ─────────────────────────────────────

pub const MANIFEST_DECLARATION_TYPE: &str = "org.tangled.repo.manifest#declaration";
pub const SOURCE_TANGLED_TYPE: &str = "org.tangled.repo.defs#sourceTangled";
pub const SOURCE_EXTERNAL_TYPE: &str = "org.tangled.repo.defs#sourceExternal";
pub const INLINE_MARKUP_TYPE: &str = "org.tangled.markup.markdown#inline";
pub const MARKDOWN_TYPE: &str = "org.tangled.markup.markdown";
pub const MENTION_USER_TYPE: &str = "org.tangled.markup.markdown#mentionUser";
pub const MENTION_RECORD_TYPE: &str = "org.tangled.markup.markdown#mentionRecord";
pub const IMAGE_EMBED_TYPE: &str = "org.tangled.markup.embed.image";
pub const VIDEO_EMBED_TYPE: &str = "org.tangled.markup.embed.video";
pub const COMMIT_EMBED_TYPE: &str = "org.tangled.embed.commit";
pub const GIT_OID_TYPE: &str = "org.tangled.git.oid";
pub const LABEL_TOKEN_TYPE: &str = "org.tangled.label.defs#labelToken";
pub const PATCH_SOURCE_TYPE: &str = "org.tangled.review.patch#source";
pub const STRONG_REF_TYPE: &str = "com.atproto.repo.strongRef";

// ── XRPC procedure NSIDs
// ──────────────────────────────────────────────────────

pub const CREATE_RECORD_NSID: &str = "com.atproto.repo.createRecord";
pub const PUT_RECORD_NSID: &str = "com.atproto.repo.putRecord";
pub const DELETE_RECORD_NSID: &str = "com.atproto.repo.deleteRecord";
pub const UPLOAD_BLOB_NSID: &str = "com.atproto.repo.uploadBlob";
pub const SUBMIT_PATCH_NSID: &str = "org.tangled.review.submitPatch";
pub const LIST_RECORD_VERSIONS_NSID: &str = "org.tangled.repo.listRecordVersions";

/// Standard guidance appended to contribution-policy denials.
pub const REMEDY: &str = "Please ask the repo owner to add you as a collaborator, or to open the contribution policy to members or anyone, thanks.";

// ── Typed RecordCollection helpers
// ────────────────────────────────────────────

macro_rules! collection_fn {
    ($fn_name:ident, $const_name:ident) => {
        pub fn $fn_name() -> RecordCollection {
            RecordCollection::new($const_name).expect("Tangled collection constant is a valid NSID")
        }
    };
}

collection_fn!(manifest_collection, MANIFEST_COLLECTION);
collection_fn!(git_refs_collection, GIT_REFS_COLLECTION);
collection_fn!(collaborator_collection, COLLABORATOR_COLLECTION);
collection_fn!(ticket_collection, TICKET_COLLECTION);
collection_fn!(comment_collection, COMMENT_COLLECTION);
collection_fn!(reaction_collection, REACTION_COLLECTION);
collection_fn!(label_def_collection, LABEL_DEF_COLLECTION);
collection_fn!(artifact_collection, ARTIFACT_COLLECTION);
collection_fn!(patch_collection, PATCH_COLLECTION);
collection_fn!(indexer_allow_collection, INDEXER_ALLOW_COLLECTION);
collection_fn!(indexer_blocks_collection, INDEXER_BLOCKS_COLLECTION);

/// All 9 repository social collections with version chains (matching
/// Tangled 1.0 `knot_cobs::social_collections`).
pub fn social_collections() -> [RecordCollection; 9] {
    [
        ticket_collection(),
        comment_collection(),
        reaction_collection(),
        label_def_collection(),
        patch_collection(),
        manifest_collection(),
        artifact_collection(),
        indexer_allow_collection(),
        indexer_blocks_collection(),
    ]
}

/// Returns `true` when `collection` is one of the 9 Tangled 1.0 social
/// collections that maintains a `org.tangled.repo.listRecordVersions` chain.
pub fn is_versioned_social_collection(collection: &str) -> bool {
    matches!(
        collection,
        TICKET_COLLECTION
            | COMMENT_COLLECTION
            | REACTION_COLLECTION
            | LABEL_DEF_COLLECTION
            | PATCH_COLLECTION
            | MANIFEST_COLLECTION
            | ARTIFACT_COLLECTION
            | INDEXER_ALLOW_COLLECTION
            | INDEXER_BLOCKS_COLLECTION
    )
}

/// Formats a [`UnixSeconds`] timestamp as canonical RFC 3339 whole-seconds UTC
/// (`...Z`).
pub fn format_created_at(time: UnixSeconds) -> SocialResult<String> {
    chrono::DateTime::from_timestamp(time.get(), 0)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .ok_or_else(|| {
            SocialError::internal(format!(
                "timestamp {} is outside the RFC 3339 range",
                time.get()
            ))
        })
}

pub use acl::{Opening, Permission, SocialAction};
pub use blobs::{
    BLOB_CSP, ClaimedBlob, MAX_ARTIFACT_BYTES, MAX_IMAGE_BYTES, MAX_UPLOAD_BYTES, MAX_VIDEO_BYTES,
    MarkupEmbed, OCTET_STREAM, SNIFF_BYTES, blob_object_key, detect_mime, is_html_mime, sniff_mime,
    validate_blob_mime, validate_upload_blob, verify_blob_admission,
};
pub use engine::{
    PreparedRecordWrite, RecordWritePlan, WriteRecordInput, is_ancestor_in_meta,
    plan_create_record, plan_delete_record, plan_put_record, plan_submit_patch,
};
pub use patch::{
    KEEP_REF_PREFIX, PatchRecord, PatchSource, SubmitPatchDraft, SubmitPatchInput,
    ValidatedSubmitPatch, encode_ref_component, keep_ref, patch_keep_ref, patch_keep_refs,
};
pub use records::{
    ArtifactDraft, ArtifactRecord, CollaboratorRecord, CommentDraft, CommentRecord,
    DEFAULT_INDEXER_READ_LXMS, INDEXER_READ_LXMS, IndexerAllowDraft, IndexerAllowRecord,
    IndexerBlocksDraft, IndexerBlocksRecord, LabelColor, LabelDefDraft, LabelDefRecord, LabelName,
    LabelToken, MAX_INDEXER_TTL_SECS, MIN_INDEXER_TTL_SECS, ManifestEffects, ManifestMeta,
    ManifestRecord, ManifestSource, ManifestUpdateInput, MarkdownMarkup, Mention, MentionRef,
    ReactionDraft, ReactionKind, ReactionRecord, StrongRef, TargetBranch, TicketDraft,
    TicketRecord, TicketState, decode_indexer_blocks, is_indexer_read_lxm,
};
pub use refs::{RefsRecord, decode_refs_bytes, encode_refs_bytes};
