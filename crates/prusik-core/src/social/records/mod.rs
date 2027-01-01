//! Tangled 1.0 social record types, input validators, normalizers, and
//! canonical DAG-CBOR encoders.

macro_rules! impl_str_deserialize {
    ($ty:ty) => {
        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(|err| serde::de::Error::custom(err.message()))
            }
        }
    };
}

mod common;
mod feed;
mod indexers;
mod manifest;
mod repo_meta;
mod ticket;

pub use common::{OidInput, StrongRef, StrongRefIn, TaggedOid, encode_cbor};
pub use feed::{CommentRecord, ReactionRecord};
pub use indexers::{
    IndexerAllowRecord, IndexerBlocksRecord, MAX_INDEXER_TTL_SECS, MIN_INDEXER_TTL_SECS,
    decode_indexer_allow, decode_indexer_blocks,
};
pub use manifest::{
    ManifestEffects, ManifestMeta, ManifestRecord, ManifestSource, decode_manifest_spindle,
};
pub use repo_meta::{ArtifactRecord, CollaboratorRecord, LabelDefRecord};
pub use ticket::{LabelToken, TargetBranch, TicketRecord, TicketState};

#[cfg(test)]
pub use self::{common::MarkdownMarkup, feed::ReactionKind, indexers::DecodedIndexerAllow};

macro_rules! impl_record_body {
    ($($ty:ty),* $(,)?) => {
        $(
            impl $ty {
                pub fn body(&self) -> super::SocialResult<prusik_types::RecordBody> {
                    encode_cbor(self)
                }
            }
        )*
    };
}

impl_record_body!(
    TicketRecord,
    CommentRecord,
    ReactionRecord,
    CollaboratorRecord,
    LabelDefRecord,
    ArtifactRecord,
    ManifestRecord,
    IndexerAllowRecord,
    IndexerBlocksRecord,
);
