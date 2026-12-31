//! Strict ingress `git fsck` validation for incoming Git objects.
//!
//! Enforces Git `receive.fsckObjects` safety checks on trees, commits, and
//! annotated tags: canonical modes, valid/sorted/unique tree entries, `.git`
//! and symlink special-file path-traversal defenses (HFS+/NTFS, CVE-2018-11235,
//! CVE-2024-32002), and strict commit/tag header & ident formatting.

use std::cmp::Ordering;
use std::collections::HashSet;

use prusik_types::{ObjectFormat, ObjectKind, Oid, RefName};

use crate::error::GitError;

/// Runs strict ingress `git fsck` checks on a decoded Git object.
pub fn fsck_object(
    oid: Oid,
    kind: ObjectKind,
    data: &[u8],
    format: ObjectFormat,
) -> Result<(), GitError> {
    match kind {
        ObjectKind::Blob => Ok(()),
        ObjectKind::Tree => fsck_tree(oid, data, format),
        ObjectKind::Commit => fsck_commit(oid, data, format),
        ObjectKind::Tag => fsck_tag(oid, data, format),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TreeEntryMode {
    Tree,
    Blob,
    Symlink,
    Gitlink,
}

fn parse_canonical_tree_mode(mode: &[u8]) -> Option<TreeEntryMode> {
    match mode {
        b"40000" => Some(TreeEntryMode::Tree),
        b"100644" | b"100755" => Some(TreeEntryMode::Blob),
        b"120000" => Some(TreeEntryMode::Symlink),
        b"160000" => Some(TreeEntryMode::Gitlink),
        _ => None,
    }
}

/// Git's exact `base_name_compare` tree sorting order (trees sort as if
/// suffixed with `'/'`).
fn cmp_tree_entries(a_name: &[u8], a_is_tree: bool, b_name: &[u8], b_is_tree: bool) -> Ordering {
    let min_len = a_name.len().min(b_name.len());
    match a_name[..min_len].cmp(&b_name[..min_len]) {
        Ordering::Equal => {
            let a_next = if a_name.len() > min_len {
                a_name[min_len]
            } else if a_is_tree {
                b'/'
            } else {
                0
            };
            let b_next = if b_name.len() > min_len {
                b_name[min_len]
            } else if b_is_tree {
                b'/'
            } else {
                0
            };
            a_next.cmp(&b_next)
        }
        other => other,
    }
}

const fn is_hfs_ignorable(ch: char) -> bool {
    matches!(
        ch,
        '\u{200C}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{206A}'..='\u{206F}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
    )
}

/// Normalizes a single tree entry filename for HFS+/NTFS safety checks by
/// stripping HFS+ ignorable code points, NTFS alternate data stream suffixes
/// (`:...`), and NTFS trailing dots/spaces, then ASCII-lowercasing.
fn normalize_fs_name(raw: &[u8]) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    if let Ok(text) = std::str::from_utf8(raw) {
        for ch in text.chars() {
            if !is_hfs_ignorable(ch) {
                cleaned.push(ch.to_ascii_lowercase());
            }
        }
    } else {
        for &b in raw {
            cleaned.push(char::from(b.to_ascii_lowercase()));
        }
    }

    let before_stream = cleaned.split(':').next().unwrap_or(&cleaned);
    let trimmed = before_stream.trim_end_matches(['.', ' ']);
    trimmed.to_owned()
}

/// Returns `true` when `name` matches an NTFS 8.3 shortname of `prefix`
/// (e.g. `git~1`, `gi7eba~1`, `gitmod~1`).
fn is_ntfs_shortname(name: &str, short_prefix: &str, min_prefix_len: usize) -> bool {
    let Some((left, right)) = name.split_once('~') else {
        return false;
    };
    if right.is_empty() || !right.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if left == short_prefix {
        return true;
    }
    // Windows NTFS 8.3 shortnames can embed a 4-hex-digit hash after the
    // leading characters (e.g. `gi7eba~1` for `.git`).
    if left.len() >= min_prefix_len + 4 && left.starts_with(&short_prefix[..min_prefix_len]) {
        let suffix = &left[min_prefix_len..];
        let hex_tail = &suffix[suffix.len().saturating_sub(4)..];
        if hex_tail.bytes().all(|b| b.is_ascii_hexdigit()) {
            let prefix_rest = &suffix[..suffix.len() - hex_tail.len()];
            return short_prefix[min_prefix_len..].starts_with(prefix_rest);
        }
    }
    false
}

fn is_forbidden_dotgit_name(raw: &[u8]) -> bool {
    let norm = normalize_fs_name(raw);
    norm == ".git" || is_ntfs_shortname(&norm, "git", 2)
}

fn is_forbidden_git_symlink_name(raw: &[u8]) -> bool {
    let norm = normalize_fs_name(raw);
    matches!(
        norm.as_str(),
        ".gitmodules" | ".gitignore" | ".gitattributes" | ".mailmap"
    ) || is_ntfs_shortname(&norm, "gitmod", 2)
        || is_ntfs_shortname(&norm, "gitign", 2)
        || is_ntfs_shortname(&norm, "gitatt", 2)
        || is_ntfs_shortname(&norm, "mailma", 2)
}

fn fsck_tree(oid: Oid, data: &[u8], format: ObjectFormat) -> Result<(), GitError> {
    let hash_len = format.hash_len();
    let mut pos = 0usize;
    let mut prev: Option<(&[u8], bool)> = None;
    let mut seen_names: HashSet<&[u8]> = HashSet::new();

    while pos < data.len() {
        let rest = &data[pos..];
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            return Err(GitError::Fsck {
                oid,
                message: "malformed tree entry: missing space after mode".into(),
            });
        };
        let mode_bytes = &rest[..sp];
        let Some(mode) = parse_canonical_tree_mode(mode_bytes) else {
            return Err(GitError::Fsck {
                oid,
                message: format!(
                    "invalid or non-canonical tree entry mode {:?}",
                    String::from_utf8_lossy(mode_bytes)
                ),
            });
        };

        let after_mode = &rest[sp + 1..];
        let Some(nul) = after_mode.iter().position(|&b| b == 0) else {
            return Err(GitError::Fsck {
                oid,
                message: "malformed tree entry: missing NUL after filename".into(),
            });
        };
        let name = &after_mode[..nul];
        let oid_start = pos + sp + 1 + nul + 1;
        let oid_end = oid_start + hash_len;
        let Some(oid_bytes) = data.get(oid_start..oid_end) else {
            return Err(GitError::Fsck {
                oid,
                message: "truncated tree entry OID".into(),
            });
        };
        let entry_oid = Oid::from_bytes(oid_bytes).map_err(|e| GitError::Fsck {
            oid,
            message: format!("invalid tree entry OID: {e}"),
        })?;
        if entry_oid.is_null() {
            return Err(GitError::Fsck {
                oid,
                message: "tree entry contains null OID".into(),
            });
        }

        if name.is_empty() {
            return Err(GitError::Fsck {
                oid,
                message: "tree entry has empty filename".into(),
            });
        }
        if name == b"." || name == b".." || name.contains(&b'/') {
            return Err(GitError::Fsck {
                oid,
                message: format!(
                    "unsafe tree entry filename {:?}",
                    String::from_utf8_lossy(name)
                ),
            });
        }
        if is_forbidden_dotgit_name(name) {
            return Err(GitError::Fsck {
                oid,
                message: format!(
                    "forbidden .git tree entry {:?}",
                    String::from_utf8_lossy(name)
                ),
            });
        }
        if mode == TreeEntryMode::Symlink && is_forbidden_git_symlink_name(name) {
            return Err(GitError::Fsck {
                oid,
                message: format!(
                    "forbidden git special symlink {:?}",
                    String::from_utf8_lossy(name)
                ),
            });
        }

        let is_tree = mode == TreeEntryMode::Tree;
        if !seen_names.insert(name) {
            return Err(GitError::Fsck {
                oid,
                message: format!("duplicate tree entry {:?}", String::from_utf8_lossy(name)),
            });
        }
        if let Some((prev_name, prev_is_tree)) = prev
            && cmp_tree_entries(prev_name, prev_is_tree, name, is_tree) != Ordering::Less
        {
            return Err(GitError::Fsck {
                oid,
                message: "tree entries are not sorted in canonical Git order".into(),
            });
        }
        prev = Some((name, is_tree));
        pos = oid_end;
    }

    Ok(())
}

fn split_headers(data: &[u8]) -> &[u8] {
    if let Some(idx) = data.windows(2).position(|w| w == b"\n\n") {
        &data[..idx]
    } else {
        data.strip_suffix(b"\n").unwrap_or(data)
    }
}

fn parse_strict_hex_oid(
    owner: Oid,
    field: &str,
    raw: &[u8],
    format: ObjectFormat,
) -> Result<Oid, GitError> {
    let expected_hex_len = format.hash_len() * 2;
    if raw.len() != expected_hex_len
        || !raw
            .iter()
            .all(|&b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("invalid {field} OID in header"),
        });
    }
    let hex = std::str::from_utf8(raw).expect("validated ASCII lowercase hex");
    let parsed = Oid::from_hex(hex).map_err(|e| GitError::Fsck {
        oid: owner,
        message: format!("invalid {field} OID in header: {e}"),
    })?;
    if parsed.format() != format || parsed.is_null() {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("invalid or null {field} OID in header"),
        });
    }
    Ok(parsed)
}

fn validate_ident(owner: Oid, field: &str, ident: &[u8]) -> Result<(), GitError> {
    let Some(lt) = ident.iter().position(|&b| b == b'<') else {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("missing '<' in {field} identity"),
        });
    };
    let Some(gt_rel) = ident[lt + 1..].iter().position(|&b| b == b'>') else {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("missing '>' in {field} identity"),
        });
    };
    let gt = lt + 1 + gt_rel;

    let name = &ident[..lt];
    let email = &ident[lt + 1..gt];
    if name.iter().any(|&b| b == b'>' || b == b'\n' || b == 0)
        || email.iter().any(|&b| b == b'<' || b == b'\n' || b == 0)
    {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("malformed name or email in {field} identity"),
        });
    }

    let rest = ident.get(gt + 1..).unwrap_or_default();
    let Some(after_space) = rest.strip_prefix(b" ") else {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("missing space after email in {field} identity"),
        });
    };
    let Some(tz_sp) = after_space.iter().position(|&b| b == b' ') else {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("missing timezone in {field} identity"),
        });
    };
    let ts = &after_space[..tz_sp];
    let tz = &after_space[tz_sp + 1..];

    if ts.is_empty() || !ts.iter().all(u8::is_ascii_digit) || (ts.len() > 1 && ts[0] == b'0') {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("invalid timestamp in {field} identity"),
        });
    }
    if tz.len() != 5 || !matches!(tz[0], b'+' | b'-') || !tz[1..].iter().all(u8::is_ascii_digit) {
        return Err(GitError::Fsck {
            oid: owner,
            message: format!("invalid timezone in {field} identity"),
        });
    }
    Ok(())
}

fn fsck_commit(oid: Oid, data: &[u8], format: ObjectFormat) -> Result<(), GitError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Stage {
        Tree,
        Parents,
        Committer,
        Extra,
    }

    let headers = split_headers(data);
    if headers.contains(&0) {
        return Err(GitError::Fsck {
            oid,
            message: "NUL byte in commit header".into(),
        });
    }

    let mut stage = Stage::Tree;
    let mut in_extra_header = false;

    for line in headers.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            if !in_extra_header {
                return Err(GitError::Fsck {
                    oid,
                    message: "unexpected header continuation line in commit".into(),
                });
            }
            continue;
        }
        in_extra_header = false;

        match stage {
            Stage::Tree => {
                let Some(val) = line.strip_prefix(b"tree ") else {
                    return Err(GitError::Fsck {
                        oid,
                        message: "commit must start with tree header".into(),
                    });
                };
                parse_strict_hex_oid(oid, "tree", val, format)?;
                stage = Stage::Parents;
            }
            Stage::Parents => {
                if let Some(val) = line.strip_prefix(b"parent ") {
                    parse_strict_hex_oid(oid, "parent", val, format)?;
                } else if let Some(val) = line.strip_prefix(b"author ") {
                    validate_ident(oid, "author", val)?;
                    stage = Stage::Committer;
                } else {
                    return Err(GitError::Fsck {
                        oid,
                        message: "expected parent or author header in commit".into(),
                    });
                }
            }
            Stage::Committer => {
                let Some(val) = line.strip_prefix(b"committer ") else {
                    return Err(GitError::Fsck {
                        oid,
                        message: "expected committer header immediately after author".into(),
                    });
                };
                validate_ident(oid, "committer", val)?;
                stage = Stage::Extra;
            }
            Stage::Extra => {
                if line.starts_with(b"tree ")
                    || line.starts_with(b"parent ")
                    || line.starts_with(b"author ")
                    || line.starts_with(b"committer ")
                {
                    return Err(GitError::Fsck {
                        oid,
                        message: "duplicate or out-of-order core header in commit".into(),
                    });
                }
                if !line.contains(&b' ') {
                    return Err(GitError::Fsck {
                        oid,
                        message: "malformed extra commit header".into(),
                    });
                }
                in_extra_header = true;
            }
        }
    }

    if stage != Stage::Extra {
        return Err(GitError::Fsck {
            oid,
            message: "incomplete commit header (missing tree, author, or committer)".into(),
        });
    }

    Ok(())
}

fn fsck_tag(oid: Oid, data: &[u8], format: ObjectFormat) -> Result<(), GitError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Stage {
        Object,
        Type,
        Tag,
        TaggerOrExtra,
        Extra,
    }

    let headers = split_headers(data);
    if headers.contains(&0) {
        return Err(GitError::Fsck {
            oid,
            message: "NUL byte in tag header".into(),
        });
    }

    let mut stage = Stage::Object;
    let mut in_extra_header = false;

    for line in headers.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            if !in_extra_header {
                return Err(GitError::Fsck {
                    oid,
                    message: "unexpected header continuation line in tag".into(),
                });
            }
            continue;
        }
        in_extra_header = false;

        match stage {
            Stage::Object => {
                let Some(val) = line.strip_prefix(b"object ") else {
                    return Err(GitError::Fsck {
                        oid,
                        message: "tag must start with object header".into(),
                    });
                };
                parse_strict_hex_oid(oid, "object", val, format)?;
                stage = Stage::Type;
            }
            Stage::Type => {
                let Some(val) = line.strip_prefix(b"type ") else {
                    return Err(GitError::Fsck {
                        oid,
                        message: "expected type header in tag".into(),
                    });
                };
                if !matches!(val, b"commit" | b"tree" | b"blob" | b"tag") {
                    return Err(GitError::Fsck {
                        oid,
                        message: "invalid target type in tag header".into(),
                    });
                }
                stage = Stage::Tag;
            }
            Stage::Tag => {
                let Some(val) = line.strip_prefix(b"tag ") else {
                    return Err(GitError::Fsck {
                        oid,
                        message: "expected tag name header in tag".into(),
                    });
                };
                let tag_name = std::str::from_utf8(val).map_err(|_| GitError::Fsck {
                    oid,
                    message: "non-UTF-8 tag name in tag header".into(),
                })?;
                if tag_name.is_empty() || RefName::new(format!("refs/tags/{tag_name}")).is_err() {
                    return Err(GitError::Fsck {
                        oid,
                        message: format!("invalid tag name {tag_name:?} in tag header"),
                    });
                }
                stage = Stage::TaggerOrExtra;
            }
            Stage::TaggerOrExtra => {
                if let Some(val) = line.strip_prefix(b"tagger ") {
                    validate_ident(oid, "tagger", val)?;
                    stage = Stage::Extra;
                } else {
                    if line.starts_with(b"object ")
                        || line.starts_with(b"type ")
                        || line.starts_with(b"tag ")
                    {
                        return Err(GitError::Fsck {
                            oid,
                            message: "duplicate core header in tag".into(),
                        });
                    }
                    if !line.contains(&b' ') {
                        return Err(GitError::Fsck {
                            oid,
                            message: "malformed extra tag header".into(),
                        });
                    }
                    stage = Stage::Extra;
                    in_extra_header = true;
                }
            }
            Stage::Extra => {
                if line.starts_with(b"object ")
                    || line.starts_with(b"type ")
                    || line.starts_with(b"tag ")
                    || line.starts_with(b"tagger ")
                {
                    return Err(GitError::Fsck {
                        oid,
                        message: "duplicate core header in tag".into(),
                    });
                }
                if !line.contains(&b' ') {
                    return Err(GitError::Fsck {
                        oid,
                        message: "malformed extra tag header".into(),
                    });
                }
                in_extra_header = true;
            }
        }
    }

    if matches!(stage, Stage::Object | Stage::Type | Stage::Tag) {
        return Err(GitError::Fsck {
            oid,
            message: "incomplete tag header".into(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha1_oid(byte: u8) -> Oid {
        Oid::from_bytes(&[byte; 20]).unwrap()
    }

    fn tree_entry(mode: &[u8], name: &[u8], oid: Oid) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(mode);
        out.push(b' ');
        out.extend_from_slice(name);
        out.push(0);
        out.extend_from_slice(oid.as_bytes());
        out
    }

    #[test]
    fn tree_accepts_canonical_sorted_entries_including_tree_slash_ordering() {
        let oid = sha1_oid(0x11);
        let mut raw = Vec::new();
        // Git order: "foo-bar" (45) < "foo.txt" (46) < "foo/" (47) < "foo_bar"
        // (95)
        raw.extend(tree_entry(b"100644", b"foo-bar", sha1_oid(1)));
        raw.extend(tree_entry(b"100644", b"foo.txt", sha1_oid(2)));
        raw.extend(tree_entry(b"40000", b"foo", sha1_oid(3)));
        raw.extend(tree_entry(b"100755", b"foo_bar", sha1_oid(4)));
        raw.extend(tree_entry(b"120000", b"link", sha1_oid(5)));
        raw.extend(tree_entry(b"160000", b"submod", sha1_oid(6)));

        assert!(fsck_object(oid, ObjectKind::Tree, &raw, ObjectFormat::Sha1).is_ok());
    }

    #[test]
    fn tree_rejects_zero_padded_mode_unsorted_and_non_adjacent_duplicate() {
        let oid = sha1_oid(0x22);

        let zero_padded = tree_entry(b"040000", b"dir", sha1_oid(1));
        assert!(matches!(
            fsck_object(oid, ObjectKind::Tree, &zero_padded, ObjectFormat::Sha1),
            Err(GitError::Fsck { .. })
        ));

        let mut unsorted = Vec::new();
        unsorted.extend(tree_entry(b"100644", b"b.txt", sha1_oid(1)));
        unsorted.extend(tree_entry(b"100644", b"a.txt", sha1_oid(2)));
        assert!(matches!(
            fsck_object(oid, ObjectKind::Tree, &unsorted, ObjectFormat::Sha1),
            Err(GitError::Fsck { .. })
        ));

        // Non-adjacent duplicate: "foo" (blob) < "foo-bar" (blob) < "foo/"
        // (tree)
        let mut non_adj_dup = Vec::new();
        non_adj_dup.extend(tree_entry(b"100644", b"foo", sha1_oid(1)));
        non_adj_dup.extend(tree_entry(b"100644", b"foo-bar", sha1_oid(2)));
        non_adj_dup.extend(tree_entry(b"40000", b"foo", sha1_oid(3)));
        assert!(matches!(
            fsck_object(oid, ObjectKind::Tree, &non_adj_dup, ObjectFormat::Sha1),
            Err(GitError::Fsck { .. })
        ));
    }

    #[test]
    fn tree_rejects_dotgit_and_gitmodules_symlink_variants() {
        let oid = sha1_oid(0x33);

        for forbidden in [
            b".git".as_slice(),
            b".GIT",
            b".git.",
            b".git ",
            b"git~1",
            b"GI7EBA~1",
            ".g\u{200C}it".as_bytes(),
            b".git::$DATA",
            b"..",
            b".",
            b"a/b",
        ] {
            let entry = tree_entry(b"40000", forbidden, sha1_oid(1));
            assert!(
                matches!(
                    fsck_object(oid, ObjectKind::Tree, &entry, ObjectFormat::Sha1),
                    Err(GitError::Fsck { .. })
                ),
                "expected rejection for {:?}",
                String::from_utf8_lossy(forbidden)
            );
        }

        // Regular .gitmodules file is fine, symlink is rejected.
        let ok_gitmodules = tree_entry(b"100644", b".gitmodules", sha1_oid(1));
        assert!(fsck_object(oid, ObjectKind::Tree, &ok_gitmodules, ObjectFormat::Sha1).is_ok());

        for sym in [
            b".gitmodules".as_slice(),
            b".GitModules.",
            ".git\u{FEFF}modules".as_bytes(),
            b"gitmod~1",
            b".gitignore",
            b".gitattributes",
            b".mailmap",
        ] {
            let bad = tree_entry(b"120000", sym, sha1_oid(1));
            assert!(
                matches!(
                    fsck_object(oid, ObjectKind::Tree, &bad, ObjectFormat::Sha1),
                    Err(GitError::Fsck { .. })
                ),
                "expected symlink rejection for {:?}",
                String::from_utf8_lossy(sym)
            );
        }
    }

    #[test]
    fn commit_and_tag_fsck_enforce_headers_and_idents() {
        let oid = sha1_oid(0x44);
        let tree_hex = sha1_oid(1).to_hex();
        let valid_commit = format!(
            "tree {tree_hex}\nauthor Alice <alice@example.com> 1700000000 +0000\ncommitter Alice <alice@example.com> 1700000000 +0800\ngpgsig -----BEGIN SSH SIGNATURE-----\n abc\n -----END SSH SIGNATURE-----\n\nhello\n"
        );
        assert!(
            fsck_object(
                oid,
                ObjectKind::Commit,
                valid_commit.as_bytes(),
                ObjectFormat::Sha1
            )
            .is_ok()
        );

        let bad_tz = format!(
            "tree {tree_hex}\nauthor Alice <alice@example.com> 1700000000 +00\ncommitter Alice <alice@example.com> 1700000000 +0000\n\nhi\n"
        );
        assert!(matches!(
            fsck_object(
                oid,
                ObjectKind::Commit,
                bad_tz.as_bytes(),
                ObjectFormat::Sha1
            ),
            Err(GitError::Fsck { .. })
        ));

        let valid_tag = format!(
            "object {tree_hex}\ntype commit\ntag v1.0.0\ntagger Alice <alice@example.com> 1700000000 +0000\n\nrelease\n"
        );
        assert!(
            fsck_object(
                oid,
                ObjectKind::Tag,
                valid_tag.as_bytes(),
                ObjectFormat::Sha1
            )
            .is_ok()
        );

        let bad_tag_name = format!("object {tree_hex}\ntype commit\ntag ../evil\n\nmsg\n");
        assert!(matches!(
            fsck_object(
                oid,
                ObjectKind::Tag,
                bad_tag_name.as_bytes(),
                ObjectFormat::Sha1
            ),
            Err(GitError::Fsck { .. })
        ));
    }
}
