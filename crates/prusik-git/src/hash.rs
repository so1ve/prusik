use prusik_types::{ObjectFormat, ObjectKind, Oid};

use crate::error::GitError;

/// Incremental packfile / Git object hasher supporting both SHA-1 (with
/// collision-attack detection via `sha1dc`) and SHA-256.
pub struct PackHasher(gix_hash::Hasher);

impl PackHasher {
    pub fn new(format: ObjectFormat) -> Self {
        Self(gix_hash::hasher(format.kind()))
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Finalizes the digest, returning an error if SHA-1 collision detection
    /// triggers.
    pub fn try_finalize(self) -> Result<Oid, GitError> {
        self.0
            .try_finalize()
            .map(Oid::from)
            .map_err(|err| GitError::CorruptObject {
                oid: None,
                message: err.to_string(),
            })
    }

    pub fn finalize(self) -> Oid {
        self.try_finalize()
            .expect("pack hashing detected SHA-1 collision attack")
    }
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

/// Computes the canonical Git object hash (`"<kind> <len>\0<data>"`) for
/// `format`.
pub fn compute_object_oid(format: ObjectFormat, kind: ObjectKind, data: &[u8]) -> Oid {
    try_compute_object_oid(format, kind, data)
        .expect("object hashing detected SHA-1 collision attack")
}

pub const fn kind_to_gix(kind: ObjectKind) -> gix_object::Kind {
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
