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
pub(crate) use common::{StrongRefIn, TaggedOid, encode_cbor, serialize_tagged_map};
pub(crate) use feed::{CommentDraft, ReactionDraft};
pub use feed::{CommentRecord, ReactionKind, ReactionRecord};
pub use indexers::{
    DecodedIndexerAllow, IndexerAllowRecord, IndexerBlocksRecord, MAX_INDEXER_TTL_SECS,
    MIN_INDEXER_TTL_SECS, decode_indexer_allow, decode_indexer_blocks,
};
pub(crate) use indexers::{IndexerAllowDraft, IndexerBlocksDraft};
pub(crate) use manifest::ManifestUpdateInput;
pub use manifest::{
    ManifestEffects, ManifestMeta, ManifestRecord, ManifestSource, decode_manifest_spindle,
};
pub(crate) use repo_meta::{ArtifactDraft, LabelDefDraft};
pub use repo_meta::{ArtifactRecord, CollaboratorRecord, LabelColor, LabelDefRecord, LabelName};
pub(crate) use ticket::TicketDraft;
pub use ticket::{LabelToken, TargetBranch, TicketRecord, TicketState};
