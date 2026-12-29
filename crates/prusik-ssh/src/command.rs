//! Tangled 1.0 SSH `exec` command and repository path parsing.

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use prusik_types::{ClonePath, RepoDid};

use crate::identity::OwnerClaim;

/// Characters percent-encoded in a single URL path segment (preserving RFC 3986
/// `pchar` characters including `:` so `did:plc:...` stays verbatim).
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}');

/// Direction of a `git-lfs-transfer` SSH session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferOp {
    Upload,
    Download,
}

impl TransferOp {
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "upload" => Some(Self::Upload),
            "download" => Some(Self::Download),
            _ => None,
        }
    }
}

/// Supported Tangled 1.0 SSH `exec` commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshCommand {
    UploadPack,
    ReceivePack,
    UploadArchive,
    LfsTransfer(TransferOp),
}

impl SshCommand {
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::ReceivePack | Self::LfsTransfer(TransferOp::Upload)
        )
    }
}

/// Parsed repository path from an SSH `exec` command, matching `prusik-core`'s
/// Git Smart HTTP and `/_internal/ssh/repo-access` `(seg1, seg2)` addressing:
/// - Exact `RepoDid` (`seg2 == None`, `.git` NOT stripped)
/// - `<owner>/<name>` (`seg2 == Some(name)`, where `<owner>` is `AccountDid` or
///   `Handle` and `<name>` preserves optional `.git` for `ClonePath` lookup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPathTarget {
    pub seg1: String,
    pub seg2: Option<String>,
}

impl RepoPathTarget {
    /// Formats a Smart HTTP / LFS route path such as
    /// `/{seg1}/info/refs?service=git-upload-pack` or
    /// `/{seg1}/{seg2}/git-receive-pack`.
    pub fn http_path(&self, suffix: &str) -> String {
        let suffix = suffix.trim_start_matches('/');
        let s1 = utf8_percent_encode(&self.seg1, PATH_SEGMENT_ENCODE_SET);
        match &self.seg2 {
            Some(seg2) => {
                let s2 = utf8_percent_encode(seg2, PATH_SEGMENT_ENCODE_SET);
                format!("/{s1}/{s2}/{suffix}")
            }
            None => format!("/{s1}/{suffix}"),
        }
    }
}

/// Parses a raw SSH `exec` command payload into an [`SshCommand`] and
/// [`RepoPathTarget`].
pub fn parse_exec_command(command: &[u8]) -> Option<(SshCommand, RepoPathTarget)> {
    let text = std::str::from_utf8(command).ok()?.trim();
    if let Some(rest) = text.strip_prefix("git-lfs-transfer ") {
        let (path, op_token) = rest.trim().rsplit_once(' ')?;
        let op = TransferOp::parse(op_token.trim())?;
        return Some((SshCommand::LfsTransfer(op), parse_repo_path(path)?));
    }

    let (cmd, rest) = [
        ("git-upload-pack ", SshCommand::UploadPack),
        ("git upload-pack ", SshCommand::UploadPack),
        ("git-receive-pack ", SshCommand::ReceivePack),
        ("git receive-pack ", SshCommand::ReceivePack),
        ("git-upload-archive ", SshCommand::UploadArchive),
        ("git upload-archive ", SshCommand::UploadArchive),
    ]
    .into_iter()
    .find_map(|(prefix, cmd)| text.strip_prefix(prefix).map(|rest| (cmd, rest)))?;

    Some((cmd, parse_repo_path(rest)?))
}

/// Parses a Tangled 1.0 repository clone path argument.
pub fn parse_repo_path(raw: &str) -> Option<RepoPathTarget> {
    let path = raw
        .trim()
        .trim_matches('\'')
        .trim_matches('"')
        .trim_start_matches('/');
    if path.is_empty()
        || path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }

    match path.split_once('/') {
        Some((owner_raw, name_raw)) => {
            if owner_raw.is_empty() || name_raw.is_empty() || name_raw.contains('/') {
                return None;
            }
            let owner = OwnerClaim::parse(owner_raw)?;
            let _ = ClonePath::parse(name_raw)?;
            Some(RepoPathTarget {
                seg1: owner.as_str().to_owned(),
                seg2: Some(name_raw.to_owned()),
            })
        }
        None => {
            // Exact RepoDid only — do NOT strip `.git`.
            let did = RepoDid::new(path).ok()?;
            Some(RepoPathTarget {
                seg1: did.into_string(),
                seg2: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_supported_git_and_lfs_commands() {
        assert_eq!(
            parse_exec_command(b"git-upload-pack '/so1ve.dev/prusik.git'"),
            Some((
                SshCommand::UploadPack,
                RepoPathTarget {
                    seg1: "so1ve.dev".into(),
                    seg2: Some("prusik.git".into()),
                }
            ))
        );
        assert_eq!(
            parse_exec_command(b"git upload-pack \"did:plc:abc123/my-repo\""),
            Some((
                SshCommand::UploadPack,
                RepoPathTarget {
                    seg1: "did:plc:abc123".into(),
                    seg2: Some("my-repo".into()),
                }
            ))
        );
        assert_eq!(
            parse_exec_command(b"git-receive-pack 'did:plc:repo123'"),
            Some((
                SshCommand::ReceivePack,
                RepoPathTarget {
                    seg1: "did:plc:repo123".into(),
                    seg2: None,
                }
            ))
        );
        assert_eq!(
            parse_exec_command(b"git receive-pack '/did:plc:repo123'"),
            Some((
                SshCommand::ReceivePack,
                RepoPathTarget {
                    seg1: "did:plc:repo123".into(),
                    seg2: None,
                }
            ))
        );
        assert_eq!(
            parse_exec_command(b"git-upload-archive 'so1ve.dev/prusik'"),
            Some((
                SshCommand::UploadArchive,
                RepoPathTarget {
                    seg1: "so1ve.dev".into(),
                    seg2: Some("prusik".into()),
                }
            ))
        );
        assert_eq!(
            parse_exec_command(b"git upload-archive did:plc:repo123"),
            Some((
                SshCommand::UploadArchive,
                RepoPathTarget {
                    seg1: "did:plc:repo123".into(),
                    seg2: None,
                }
            ))
        );
        assert_eq!(
            parse_exec_command(b"git-lfs-transfer 'so1ve.dev/prusik.git' upload"),
            Some((
                SshCommand::LfsTransfer(TransferOp::Upload),
                RepoPathTarget {
                    seg1: "so1ve.dev".into(),
                    seg2: Some("prusik.git".into()),
                }
            ))
        );
        assert_eq!(
            parse_exec_command(b"git-lfs-transfer did:plc:repo123 download"),
            Some((
                SshCommand::LfsTransfer(TransferOp::Download),
                RepoPathTarget {
                    seg1: "did:plc:repo123".into(),
                    seg2: None,
                }
            ))
        );
    }

    #[test]
    fn rejects_unsupported_commands_and_preserves_dot_git_on_bare_did() {
        // Bare RepoDid must NOT strip `.git` (so `did:plc:repo123.git` never
        // resolves to `did:plc:repo123`).
        assert_eq!(
            parse_exec_command(b"git-upload-pack 'did:plc:repo123.git'"),
            Some((
                SshCommand::UploadPack,
                RepoPathTarget {
                    seg1: "did:plc:repo123.git".into(),
                    seg2: None,
                }
            ))
        );

        for bad in [
            &b"git-lfs-authenticate 'so1ve.dev/prusik.git' download"[..],
            b"git-upload-pack 'so1ve.dev'",
            b"git-upload-pack 'so1ve.dev/a/b'",
            b"git-lfs-transfer 'so1ve.dev/prusik' sync",
            b"sh -c id",
            b"",
        ] {
            assert_eq!(parse_exec_command(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn http_path_preserves_did_colons_and_encodes_special_chars() {
        let did_target = RepoPathTarget {
            seg1: "did:plc:repo123".into(),
            seg2: None,
        };
        assert_eq!(
            did_target.http_path("info/refs?service=git-upload-pack"),
            "/did:plc:repo123/info/refs?service=git-upload-pack"
        );
        let owner_target = RepoPathTarget {
            seg1: "so1ve.dev".into(),
            seg2: Some("prusik.git".into()),
        };
        assert_eq!(
            owner_target.http_path("git-receive-pack"),
            "/so1ve.dev/prusik.git/git-receive-pack"
        );
    }
}
