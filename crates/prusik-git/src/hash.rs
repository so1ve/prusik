use prusik_types::{ObjectFormat, ObjectKind, Oid};
use sha1::Digest as _;

/// Incremental packfile / Git object hasher supporting both SHA-1 and SHA-256.
pub enum PackHasher {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
}

impl PackHasher {
    pub fn new(format: ObjectFormat) -> Self {
        match format {
            ObjectFormat::Sha1 => Self::Sha1(sha1::Sha1::new()),
            ObjectFormat::Sha256 => Self::Sha256(sha2::Sha256::new()),
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(h) => h.update(bytes),
            Self::Sha256(h) => h.update(bytes),
        }
    }

    pub fn finalize(self) -> Oid {
        match self {
            Self::Sha1(h) => {
                let digest = h.finalize();
                Oid::from_bytes(&digest).expect("SHA-1 digest is always 20 bytes")
            }
            Self::Sha256(h) => {
                let digest = h.finalize();
                Oid::from_bytes(&digest).expect("SHA-256 digest is always 32 bytes")
            }
        }
    }
}

/// Computes the canonical Git object hash (`"<kind> <len>\0<data>"`) for
/// `format`.
pub fn compute_object_oid(format: ObjectFormat, kind: ObjectKind, data: &[u8]) -> Oid {
    let mut hasher = PackHasher::new(format);
    let header = format!("{} {}\0", kind.as_str(), data.len());
    hasher.update(header.as_bytes());
    hasher.update(data);
    hasher.finalize()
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
