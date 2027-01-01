use std::io::Write;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use prusik_ports::{PortError, RepoGitSnapshot, write_commit_line, write_snapshot_object_line};

/// Encodes a [`RepoGitSnapshot`] as gzip-compressed compact NDJSON suitable
/// for out-of-band staging in shared object storage.
pub fn encode_git_snapshot_ndjson_gz(snapshot: &RepoGitSnapshot) -> Result<Bytes, PortError> {
    let mut raw = Vec::new();
    serde_json::to_writer(
        &mut raw,
        &(
            "h",
            snapshot.object_format,
            &snapshot.default_branch,
            &snapshot.refs,
            &snapshot.packs,
        ),
    )
    .map_err(|err| PortError::Internal(format!("failed to encode git snapshot header: {err}")))?;

    raw.push(b'\n');

    for loc in &snapshot.objects {
        write_snapshot_object_line(&mut raw, loc)?;
    }

    for row in &snapshot.commits {
        write_commit_line(&mut raw, row)?;
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(&raw)
        .map_err(|err| PortError::Internal(format!("failed to gzip git snapshot: {err}")))?;
    let compressed = encoder
        .finish()
        .map_err(|err| PortError::Internal(format!("failed to finish git snapshot gzip: {err}")))?;

    Ok(Bytes::from(compressed))
}
