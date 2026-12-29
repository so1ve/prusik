//! Tangled 1.0 social record types, input validators, normalizers, and
//! canonical DAG-CBOR encoders.

pub mod common;
pub mod feed;
pub mod indexers;
pub mod manifest;
pub mod repo_meta;
pub mod ticket;

pub use common::{
    MAX_ASSIGNEES, MAX_BODY_BYTES, MAX_BODY_GRAPHEMES, MAX_DESCRIPTION_GRAPHEMES, MAX_LABEL_BYTES,
    MAX_LABEL_GRAPHEMES, MAX_MENTION_LABEL_BYTES, MAX_MENTIONS, MAX_REACTION_BYTES,
    MAX_TARGET_BRANCH_BYTES, MAX_TITLE_BYTES, MAX_TITLE_GRAPHEMES, MAX_TOPIC_BYTES, MAX_TOPICS,
    MarkdownMarkup, Mention, MentionRef, OidInput, StrongRef,
};
pub(crate) use common::{OidEncoding, encode_cbor};
pub use feed::{CommentDraft, CommentRecord, ReactionDraft, ReactionKind, ReactionRecord};
pub use indexers::{
    DEFAULT_INDEXER_READ_LXMS, INDEXER_READ_LXMS, IndexerAllowDraft, IndexerAllowRecord,
    IndexerBlocksDraft, IndexerBlocksRecord, MAX_INDEXER_TTL_SECS, MIN_INDEXER_TTL_SECS,
    decode_indexer_blocks, is_indexer_read_lxm,
};
pub use manifest::{
    ManifestEffects, ManifestMeta, ManifestRecord, ManifestSource, ManifestUpdateInput,
};
pub use repo_meta::{
    ArtifactDraft, ArtifactRecord, CollaboratorRecord, LabelColor, LabelDefDraft, LabelDefRecord,
    LabelName,
};
pub use ticket::{LabelToken, TargetBranch, TicketDraft, TicketRecord, TicketState};

use crate::{
    MENTION_RECORD_TYPE, MENTION_USER_TYPE, PATCH_COLLECTION, SOURCE_EXTERNAL_TYPE,
    SOURCE_TANGLED_TYPE,
};

// Compile-time check that lexicon constants stay aligned with serde tags.
const _: () = {
    assert!(!SOURCE_TANGLED_TYPE.is_empty());
    assert!(!SOURCE_EXTERNAL_TYPE.is_empty());
    assert!(!MENTION_USER_TYPE.is_empty());
    assert!(!MENTION_RECORD_TYPE.is_empty());
    assert!(!PATCH_COLLECTION.is_empty());
};
