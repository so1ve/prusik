use prusik_types::{ObjectFormat, ObjectKind, Oid};

use crate::error::GitError;

/// Computes the raw digest of `bytes` under `format` (with SHA-1 collision
/// detection via `sha1dc`).
pub fn try_hash_bytes(format: ObjectFormat, bytes: &[u8]) -> Result<Oid, GitError> {
    let mut hasher = gix_hash::hasher(format.kind());
    hasher.update(bytes);

    hasher
        .try_finalize()
        .map(Oid::from)
        .map_err(|err| GitError::CorruptObject {
            oid: None,
            message: err.to_string(),
        })
}

/// Computes the canonical Git object hash (`"<kind> <len>\0<data>"`) for
/// `format`, returning an error if SHA-1 collision detection triggers.
pub fn try_compute_object_oid(
    format: ObjectFormat,
    kind: ObjectKind,
    data: &[u8],
) -> Result<Oid, GitError> {
    gix_object::compute_hash(format.kind(), kind_to_gix(kind), data)
        .map(Oid::from)
        .map_err(|err| GitError::CorruptObject {
            oid: None,
            message: err.to_string(),
        })
}

const fn kind_to_gix(kind: ObjectKind) -> gix_object::Kind {
    match kind {
        ObjectKind::Commit => gix_object::Kind::Commit,
        ObjectKind::Tree => gix_object::Kind::Tree,
        ObjectKind::Blob => gix_object::Kind::Blob,
        ObjectKind::Tag => gix_object::Kind::Tag,
    }
}

pub const fn kind_from_gix(kind: gix_object::Kind) -> ObjectKind {
    match kind {
        gix_object::Kind::Commit => ObjectKind::Commit,
        gix_object::Kind::Tree => ObjectKind::Tree,
        gix_object::Kind::Blob => ObjectKind::Blob,
        gix_object::Kind::Tag => ObjectKind::Tag,
    }
}
