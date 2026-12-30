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

use prusik_types::{RecordCollection, WireError};

pub type SocialResult<T> = Result<T, WireError>;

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

pub use acl::{Opening, SocialAction};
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
pub use refs::{RefsRecord, encode_refs_bytes};
