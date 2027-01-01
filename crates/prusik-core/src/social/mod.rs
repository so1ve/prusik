//! Tangled 1.0 social record validation, blob admission, patch keep-ref
//! helpers, and repository ACL evaluation.
//!
//! This module is 100% portable and compiles cleanly on both native targets and
//! `wasm32-unknown-unknown`.

/// Serializes a CBOR/JSON map with a constant `"$type"` tag and required or
/// optional (`?`) fields directly through [`serde::Serializer::serialize_map`].
///
/// Unlike `#[serde(flatten)]`, entries serialize directly without intermediate
/// content buffering, preserving native DAG-CBOR tag-42 CID links on
/// [`prusik_types::BlobCid`] and [`ClaimedBlob`].
macro_rules! serialize_tagged_map {
    ($serializer:expr, $type_tag:expr, $( $entry:tt ),* $(,)?) => {{
        let mut map = serde::Serializer::serialize_map($serializer, None)?;
        serde::ser::SerializeMap::serialize_entry(&mut map, "$type", $type_tag)?;
        $(
            serialize_tagged_map!(@entry map, $entry);
        )*

        serde::ser::SerializeMap::end(map)
    }};
    (@entry $map:ident, ($key:expr => ? $val:expr)) => {
        if let Some(value) = &$val {
            serde::ser::SerializeMap::serialize_entry(&mut $map, $key, value)?;
        }
    };
    (@entry $map:ident, ($key:expr => $val:expr)) => {
        serde::ser::SerializeMap::serialize_entry(&mut $map, $key, &$val)?;
    };
}

mod acl;
pub mod blobs;
mod engine;
mod patch;
mod records;
mod refs;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SocialCollection {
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
    fn parse(collection: &str) -> Option<Self> {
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

    fn parse_or_err(collection: &str) -> SocialResult<Self> {
        Self::parse(collection).ok_or_else(|| {
            WireError::invalid_request(format!(
                "{collection} isn't a collection this knot takes contributed records for"
            ))
        })
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => MANIFEST_COLLECTION,
            Self::GitRefs => GIT_REFS_COLLECTION,
            Self::Collaborator => COLLABORATOR_COLLECTION,
            Self::Ticket => TICKET_COLLECTION,
            Self::Comment => COMMENT_COLLECTION,
            Self::Reaction => REACTION_COLLECTION,
            Self::LabelDef => LABEL_DEF_COLLECTION,
            Self::Artifact => ARTIFACT_COLLECTION,
            Self::Patch => PATCH_COLLECTION,
            Self::IndexerAllow => INDEXER_ALLOW_COLLECTION,
            Self::IndexerBlocks => INDEXER_BLOCKS_COLLECTION,
        }
    }

    fn to_collection(self) -> RecordCollection {
        RecordCollection::new(self.as_str()).unwrap()
    }

    const fn opening(self) -> Option<Opening> {
        match self {
            Self::Manifest | Self::Collaborator | Self::IndexerBlocks => Some(Opening::Ownership),
            Self::GitRefs => None,
            Self::Ticket | Self::Comment | Self::Patch => Some(Opening::Contribution),
            Self::Reaction => Some(Opening::Reaction),
            Self::LabelDef => Some(Opening::Collaboration),
            Self::Artifact => Some(Opening::Triage),
            Self::IndexerAllow => Some(Opening::IndexerAllow),
        }
    }

    const fn noun(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::GitRefs => "record",
            Self::Collaborator => "collaborator",
            Self::Ticket => "ticket",
            Self::Comment => "comment",
            Self::Reaction => "reaction",
            Self::LabelDef => "label def",
            Self::Artifact => "artifact",
            Self::Patch => "patch",
            Self::IndexerAllow => "indexer allow entry",
            Self::IndexerBlocks => "indexer blocks",
        }
    }

    const fn is_versioned(self) -> bool {
        !matches!(self, Self::GitRefs | Self::Collaborator)
    }

    fn validate_write(self, is_create: bool, rkey: Option<&str>) -> SocialResult<()> {
        let disallowed = match (self, is_create) {
            (Self::Manifest, true) => {
                Some("the repository manifest already exists at rkey self; edit it with putRecord")
            }
            (Self::IndexerBlocks, true) => {
                Some("a private repo already has its indexer blocks, edit them with putRecord")
            }
            (Self::GitRefs, true) => {
                Some("org.tangled.git.refs is knot-managed and cannot be created directly")
            }
            (Self::GitRefs, false) => {
                Some("org.tangled.git.refs is knot-managed and cannot be edited directly")
            }
            (Self::Patch, true) => Some("submitPatch makes a patch and deleteRecord removes it"),
            (Self::Patch, false) => Some(
                "submitPatch makes a patch and deleteRecord removes it; a patch is immutable, \
                 so resubmit a new patch with submitPatch",
            ),
            (Self::Reaction, false) => Some(
                "createRecord makes a reaction and deleteRecord removes it; a reaction is \
                 never edited",
            ),
            (Self::Collaborator, false) => Some("a grant is never edited; delete and recreate"),
            (Self::Artifact, false) => {
                Some("an artifact is never edited; delete it and create a new one")
            }
            _ => None,
        };
        if let Some(msg) = disallowed {
            return Err(WireError::invalid_request(msg));
        }

        if is_create
            && matches!(
                self,
                Self::Ticket | Self::Comment | Self::Reaction | Self::Artifact
            )
            && rkey.is_some()
        {
            return Err(WireError::invalid_request(format!(
                "this knot mints the record key for {}; please leave rkey out",
                self.as_str()
            )));
        }

        Ok(())
    }

    fn validate_delete(self) -> SocialResult<()> {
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
            _ => Ok(()),
        }
    }

    fn validate_visibility(self, visibility: Visibility) -> SocialResult<()> {
        if visibility == Visibility::Private {
            return Ok(());
        }

        match self {
            Self::IndexerAllow => Err(WireError::invalid_request(
                "only private repositories have indexer allow lists",
            )),
            Self::IndexerBlocks => Err(WireError::invalid_request(
                "only private repositories have indexer blocks",
            )),
            _ => Ok(()),
        }
    }
}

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

pub use acl::{Opening, contributes};
pub use blobs::{ClaimedBlob, blob_object_key, validate_upload_blob};
pub use engine::{
    PreparedRecordWrite, SocialActor, WriteRecordInput, plan_create_record, plan_delete_record,
    plan_put_record,
};
pub use patch::{SubmitPatchInput, plan_submit_patch};
pub use records::{
    IndexerAllowRecord, IndexerBlocksRecord, MAX_INDEXER_TTL_SECS, MIN_INDEXER_TTL_SECS,
    ManifestMeta, ManifestRecord, ManifestSource, decode_indexer_allow, decode_indexer_blocks,
    decode_manifest_spindle,
};
pub use refs::RefsRecord;

#[cfg(test)]
pub use self::{
    acl::SocialAction,
    blobs::{MarkupEmbed, detect_mime, is_html_mime, sniff_mime, verify_blob_admission},
    engine::RecordWritePlan,
    patch::{PatchRecord, PatchSource, encode_ref_component, keep_ref, patch_keep_refs},
    records::{
        CommentRecord, DecodedIndexerAllow, MarkdownMarkup, ReactionKind, ReactionRecord,
        StrongRef, TicketRecord, TicketState,
    },
    refs::encode_refs_bytes,
};
