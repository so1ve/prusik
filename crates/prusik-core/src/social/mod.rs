//! Tangled 1.0 social record validation, blob admission, patch keep-ref
//! helpers, and repository ACL evaluation.
//!
//! This module is 100% portable and compiles cleanly on both native targets and
//! `wasm32-unknown-unknown`.

pub mod acl;
pub mod blobs;
pub mod engine;
pub mod patch;
pub mod records;
pub mod refs;

use prusik_types::{RecordCollection, Visibility, WireError};

pub type SocialResult<T> = Result<T, WireError>;

// Tangled 1.0 collection NSIDs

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

// Tangled 1.0 lexicon $type identifiers

pub const MANIFEST_DECLARATION_TYPE: &str = "org.tangled.repo.manifest#declaration";
pub const INLINE_MARKUP_TYPE: &str = "org.tangled.markup.markdown#inline";
pub const MARKDOWN_TYPE: &str = "org.tangled.markup.markdown";
pub const IMAGE_EMBED_TYPE: &str = "org.tangled.markup.embed.image";
pub const VIDEO_EMBED_TYPE: &str = "org.tangled.markup.embed.video";
pub const COMMIT_EMBED_TYPE: &str = "org.tangled.embed.commit";
pub const GIT_OID_TYPE: &str = "org.tangled.git.oid";
pub const LABEL_TOKEN_TYPE: &str = "org.tangled.label.defs#labelToken";
pub const PATCH_SOURCE_TYPE: &str = "org.tangled.review.patch#source";
pub const STRONG_REF_TYPE: &str = "com.atproto.repo.strongRef";

/// Standard guidance appended to contribution-policy denials.
pub const REMEDY: &str = "Please ask the repo owner to add you as a collaborator, or to open the contribution policy to members or anyone, thanks.";

// Declarative Tangled 1.0 collection metadata table

const FLAG_VERSIONED: u8 = 1 << 0;
const FLAG_PRIVATE_ONLY: u8 = 1 << 1;
const FLAG_CREATE: u8 = 1 << 2;
const FLAG_PUT: u8 = 1 << 3;
const FLAG_DELETE: u8 = 1 << 4;
const FLAG_MINTS_RKEY: u8 = 1 << 5;

const FLAGS_CRUD: u8 = FLAG_VERSIONED | FLAG_CREATE | FLAG_PUT | FLAG_DELETE;
const FLAGS_MINTED_CREATE_DELETE: u8 = FLAG_VERSIONED | FLAG_CREATE | FLAG_DELETE | FLAG_MINTS_RKEY;

#[derive(Clone, Copy)]
struct CollectionMeta {
    nsid: &'static str,
    noun: &'static str,
    opening: Option<Opening>,
    flags: u8,
}

impl CollectionMeta {
    const fn new(
        nsid: &'static str,
        noun: &'static str,
        opening: Option<Opening>,
        flags: u8,
    ) -> Self {
        Self {
            nsid,
            noun,
            opening,
            flags,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SocialCollection {
    Manifest,
    GitRefs,
    Collaborator,
    Ticket,
    Comment,
    Reaction,
    LabelDef,
    Artifact,
    Patch,
    IndexerAllow,
    IndexerBlocks,
}

impl SocialCollection {
    pub(crate) fn parse(collection: &str) -> Option<Self> {
        match collection {
            MANIFEST_COLLECTION => Some(Self::Manifest),
            GIT_REFS_COLLECTION => Some(Self::GitRefs),
            COLLABORATOR_COLLECTION => Some(Self::Collaborator),
            TICKET_COLLECTION => Some(Self::Ticket),
            COMMENT_COLLECTION => Some(Self::Comment),
            REACTION_COLLECTION => Some(Self::Reaction),
            LABEL_DEF_COLLECTION => Some(Self::LabelDef),
            ARTIFACT_COLLECTION => Some(Self::Artifact),
            PATCH_COLLECTION => Some(Self::Patch),
            INDEXER_ALLOW_COLLECTION => Some(Self::IndexerAllow),
            INDEXER_BLOCKS_COLLECTION => Some(Self::IndexerBlocks),
            _ => None,
        }
    }

    pub(crate) fn parse_or_err(collection: &str) -> SocialResult<Self> {
        Self::parse(collection).ok_or_else(|| {
            WireError::invalid_request(format!(
                "{collection} isn't a collection this knot takes contributed records for"
            ))
        })
    }

    const fn meta(self) -> CollectionMeta {
        use CollectionMeta as M;
        match self {
            Self::Manifest => M::new(
                MANIFEST_COLLECTION,
                "manifest",
                Some(Opening::Ownership),
                FLAG_VERSIONED | FLAG_PUT,
            ),
            Self::GitRefs => M::new(GIT_REFS_COLLECTION, "record", None, 0),
            Self::Collaborator => M::new(
                COLLABORATOR_COLLECTION,
                "collaborator",
                Some(Opening::Ownership),
                FLAG_CREATE | FLAG_DELETE,
            ),
            Self::Ticket => M::new(
                TICKET_COLLECTION,
                "ticket",
                Some(Opening::Contribution),
                FLAGS_CRUD | FLAG_MINTS_RKEY,
            ),
            Self::Comment => M::new(
                COMMENT_COLLECTION,
                "comment",
                Some(Opening::Contribution),
                FLAGS_CRUD | FLAG_MINTS_RKEY,
            ),
            Self::Reaction => M::new(
                REACTION_COLLECTION,
                "reaction",
                Some(Opening::Reaction),
                FLAGS_MINTED_CREATE_DELETE,
            ),
            Self::LabelDef => M::new(
                LABEL_DEF_COLLECTION,
                "label def",
                Some(Opening::Collaboration),
                FLAGS_CRUD,
            ),
            Self::Artifact => M::new(
                ARTIFACT_COLLECTION,
                "artifact",
                Some(Opening::Triage),
                FLAGS_MINTED_CREATE_DELETE,
            ),
            Self::Patch => M::new(
                PATCH_COLLECTION,
                "patch",
                Some(Opening::Contribution),
                FLAG_VERSIONED | FLAG_DELETE,
            ),
            Self::IndexerAllow => M::new(
                INDEXER_ALLOW_COLLECTION,
                "indexer allow entry",
                Some(Opening::IndexerAllow),
                FLAG_VERSIONED | FLAG_PRIVATE_ONLY | FLAG_CREATE | FLAG_PUT,
            ),
            Self::IndexerBlocks => M::new(
                INDEXER_BLOCKS_COLLECTION,
                "indexer blocks",
                Some(Opening::Ownership),
                FLAG_VERSIONED | FLAG_PRIVATE_ONLY | FLAG_PUT,
            ),
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        self.meta().nsid
    }

    pub(crate) fn to_collection(self) -> RecordCollection {
        RecordCollection::new(self.as_str()).unwrap()
    }

    pub(crate) const fn opening(self) -> Option<Opening> {
        self.meta().opening
    }

    pub(crate) const fn noun(self) -> &'static str {
        self.meta().noun
    }

    pub(crate) const fn is_versioned(self) -> bool {
        self.meta().flags & FLAG_VERSIONED != 0
    }

    pub(crate) const fn is_private_only(self) -> bool {
        self.meta().flags & FLAG_PRIVATE_ONLY != 0
    }

    pub(crate) const fn supports_write(self, is_create: bool) -> bool {
        let mask = if is_create { FLAG_CREATE } else { FLAG_PUT };
        self.meta().flags & mask != 0
    }

    pub(crate) const fn supports_delete(self) -> bool {
        self.meta().flags & FLAG_DELETE != 0
    }

    pub(crate) const fn mints_rkey(self) -> bool {
        self.meta().flags & FLAG_MINTS_RKEY != 0
    }

    pub(crate) fn validate_write(self, is_create: bool, rkey: Option<&str>) -> SocialResult<()> {
        if !self.supports_write(is_create) {
            let msg = match (self, is_create) {
                (Self::Manifest, true) => {
                    "the repository manifest already exists at rkey self; edit it with putRecord"
                }
                (Self::IndexerBlocks, true) => {
                    "a private repo already has its indexer blocks, edit them with putRecord"
                }
                (Self::GitRefs, true) => {
                    "org.tangled.git.refs is knot-managed and cannot be created directly"
                }
                (Self::GitRefs, false) => {
                    "org.tangled.git.refs is knot-managed and cannot be edited directly"
                }
                (Self::Patch, true) => "submitPatch makes a patch and deleteRecord removes it",
                (Self::Patch, false) => {
                    "submitPatch makes a patch and deleteRecord removes it; a patch is immutable, \
                     so resubmit a new patch with submitPatch"
                }
                (Self::Reaction, false) => {
                    "createRecord makes a reaction and deleteRecord removes it; a reaction is \
                     never edited"
                }
                (Self::Collaborator, false) => "a grant is never edited; delete and recreate",
                (Self::Artifact, false) => {
                    "an artifact is never edited; delete it and create a new one"
                }
                _ => unreachable!("every unsupported write pair is handled explicitly"),
            };
            return Err(WireError::invalid_request(msg));
        }

        if is_create && self.mints_rkey() && rkey.is_some() {
            return Err(WireError::invalid_request(format!(
                "this knot mints the record key for {}; please leave rkey out",
                self.as_str()
            )));
        }

        Ok(())
    }

    pub(crate) fn validate_delete(self) -> SocialResult<()> {
        if self.supports_delete() {
            return Ok(());
        }
        match self {
            Self::Manifest | Self::GitRefs => Err(WireError::invalid_request(format!(
                "{} cannot be deleted",
                self.as_str()
            ))),
            Self::IndexerAllow => Err(WireError::invalid_request(
                "block the indexer instead of deleting its entry",
            )),
            Self::IndexerBlocks => Err(WireError::invalid_request(
                "a private repo always has its indexer blocks, put an empty list to unblock every \
                 indexer",
            )),
            _ => unreachable!("every undeletable collection is handled explicitly"),
        }
    }

    pub(crate) fn validate_visibility(self, visibility: Visibility) -> SocialResult<()> {
        if !self.is_private_only() || visibility == Visibility::Private {
            return Ok(());
        }
        let msg = match self {
            Self::IndexerAllow => "only private repositories have indexer allow lists",
            Self::IndexerBlocks => "only private repositories have indexer blocks",
            _ => unreachable!("every private-only collection is handled explicitly"),
        };
        Err(WireError::invalid_request(msg))
    }
}

// Typed RecordCollection helpers

macro_rules! collection_fn {
    ($fn_name:ident, $variant:ident) => {
        pub fn $fn_name() -> RecordCollection {
            SocialCollection::$variant.to_collection()
        }
    };
}

collection_fn!(manifest_collection, Manifest);
collection_fn!(git_refs_collection, GitRefs);
collection_fn!(collaborator_collection, Collaborator);
collection_fn!(ticket_collection, Ticket);
collection_fn!(comment_collection, Comment);
collection_fn!(reaction_collection, Reaction);
collection_fn!(label_def_collection, LabelDef);
collection_fn!(artifact_collection, Artifact);
collection_fn!(patch_collection, Patch);
collection_fn!(indexer_allow_collection, IndexerAllow);
collection_fn!(indexer_blocks_collection, IndexerBlocks);

/// Returns `true` when `collection` is one of the 9 Tangled 1.0 social
/// collections that maintains a `org.tangled.repo.listRecordVersions` chain.
pub fn is_versioned_social_collection(collection: &str) -> bool {
    SocialCollection::parse(collection).is_some_and(SocialCollection::is_versioned)
}

pub use acl::{Opening, SocialAction};
pub use blobs::{
    BLOB_CSP, ClaimedBlob, MAX_ARTIFACT_BYTES, MAX_IMAGE_BYTES, MAX_UPLOAD_BYTES, MAX_VIDEO_BYTES,
    MarkupEmbed, OCTET_STREAM, SNIFF_BYTES, blob_object_key, detect_mime, is_html_mime, sniff_mime,
    validate_blob_mime, validate_upload_blob, verify_blob_admission,
};
pub use engine::{
    PreparedRecordWrite, RecordWritePlan, SocialActor, WriteRecordInput, plan_create_record,
    plan_delete_record, plan_put_record,
};
pub use patch::{
    KEEP_REF_PREFIX, PatchRecord, PatchSource, SubmitPatchInput, ValidatedSubmitPatch,
    encode_ref_component, keep_ref, patch_keep_ref, patch_keep_refs, plan_submit_patch,
};
pub use records::{
    ArtifactRecord, CollaboratorRecord, CommentRecord, DecodedIndexerAllow, IndexerAllowRecord,
    IndexerBlocksRecord, LabelColor, LabelDefRecord, LabelName, LabelToken, MAX_INDEXER_TTL_SECS,
    MIN_INDEXER_TTL_SECS, ManifestEffects, ManifestMeta, ManifestRecord, ManifestSource,
    MarkdownMarkup, Mention, MentionRef, ReactionKind, ReactionRecord, StrongRef, TargetBranch,
    TicketRecord, TicketState, decode_indexer_allow, decode_indexer_blocks,
    decode_manifest_spindle,
};
pub use refs::{RefsRecord, encode_refs_bytes};
