use gix_object::tree::EntryKind;
use prusik_ports::CommitRow;
use prusik_types::{ObjectFormat, ObjectKind, Oid};

use crate::error::GitError;
use crate::hash::kind_from_gix;

/// Sorts and deduplicates a vector of [`Oid`]s in place.
pub fn dedup_oids(oids: &mut Vec<Oid>) {
    oids.sort_unstable();
    oids.dedup();
}

/// Extracts [`CommitRow`] metadata from raw Git commit object bytes.
pub fn extract_commit_row(
    oid: Oid,
    data: &[u8],
    format: ObjectFormat,
) -> Result<CommitRow, GitError> {
    let corrupt = |ctx: &str, e: &dyn std::fmt::Display| GitError::CorruptObject {
        oid: Some(oid),
        message: format!("invalid commit {ctx}: {e}"),
    };

    let commit = gix_object::CommitRef::from_bytes(data, format.kind())
        .map_err(|e| corrupt("object", &e))?;

    let tree_oid = Oid::from(commit.tree());
    let parents: Vec<Oid> = commit.parents().map(Oid::from).collect();
    let author_time = commit
        .author()
        .map_err(|e| corrupt("author", &e))?
        .time()
        .map_err(|e| corrupt("author timestamp", &e))?
        .seconds;
    let committer_time = commit
        .committer()
        .map_err(|e| corrupt("committer", &e))?
        .time()
        .map_err(|e| GitError::CorruptObject {
            oid: Some(oid),
            message: format!("invalid commit committer timestamp: {e}"),
        })?
        .seconds;

    let author_line = String::from_utf8_lossy(commit.author.as_ref())
        .trim()
        .to_string();
    let summary = String::from_utf8_lossy(commit.message().summary().as_ref()).into_owned();

    Ok(CommitRow {
        oid,
        tree_oid,
        parents,
        author_time,
        committer_time,
        author_line,
        summary,
    })
}

/// Parses an annotated tag object header, returning `(target_oid,
/// target_kind)`.
pub fn parse_tag_header(
    oid: Oid,
    bytes: &[u8],
    format: ObjectFormat,
) -> Result<(Oid, ObjectKind), GitError> {
    let tag = gix_object::TagRef::from_bytes(bytes, format.kind()).map_err(|e| {
        GitError::CorruptObject {
            oid: Some(oid),
            message: format!("invalid tag object: {e}"),
        }
    })?;

    Ok((Oid::from(tag.target()), kind_from_gix(tag.target_kind)))
}

/// Parses the target OID from a raw Git annotated tag object, returning `None`
/// if the tag is malformed or its target OID format does not match `format`.
pub fn parse_tag_target(bytes: &[u8], format: ObjectFormat) -> Option<Oid> {
    let tag = gix_object::TagRef::from_bytes(bytes, format.kind()).ok()?;
    let oid = Oid::from(tag.target());

    (oid.format() == format).then_some(oid)
}

/// Iterates child `(oid, kind)` references inside a raw Git tree object,
/// skipping submodule gitlinks (`160000` / [`EntryKind::Commit`]).
pub fn iter_tree_children<'a>(
    oid: Oid,
    bytes: &'a [u8],
    format: ObjectFormat,
) -> impl Iterator<Item = Result<(Oid, ObjectKind), GitError>> + 'a {
    gix_object::TreeRefIter::from_bytes(bytes, format.kind()).filter_map(move |entry| {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                return Some(Err(GitError::CorruptObject {
                    oid: Some(oid),
                    message: format!("invalid tree entry: {e}"),
                }));
            }
        };

        let child_kind = match entry.mode.kind() {
            EntryKind::Commit => return None,
            EntryKind::Tree => ObjectKind::Tree,
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => ObjectKind::Blob,
        };

        Some(Ok((Oid::from(entry.oid.to_owned()), child_kind)))
    })
}
