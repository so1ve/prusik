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

fn fsck_err(oid: Oid, message: impl Into<String>) -> GitError {
    GitError::Fsck {
        oid,
        message: message.into(),
    }
}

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
        let sp = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| fsck_err(oid, "malformed tree entry: missing space after mode"))?;
        let mode_bytes = &rest[..sp];
        let mode = parse_canonical_tree_mode(mode_bytes).ok_or_else(|| {
            fsck_err(
                oid,
                format!(
                    "invalid or non-canonical tree entry mode {:?}",
                    String::from_utf8_lossy(mode_bytes)
                ),
            )
        })?;

        let after_mode = &rest[sp + 1..];
        let nul = after_mode
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| fsck_err(oid, "malformed tree entry: missing NUL after filename"))?;
        let name = &after_mode[..nul];
        let oid_start = pos + sp + 1 + nul + 1;
        let oid_end = oid_start + hash_len;
        let oid_bytes = data
            .get(oid_start..oid_end)
            .ok_or_else(|| fsck_err(oid, "truncated tree entry OID"))?;
        let entry_oid = Oid::from_bytes(oid_bytes)
            .map_err(|e| fsck_err(oid, format!("invalid tree entry OID: {e}")))?;

        if entry_oid.is_null() {
            return Err(fsck_err(oid, "tree entry contains null OID"));
        }
        if name.is_empty() {
            return Err(fsck_err(oid, "tree entry has empty filename"));
        }

        if name == b"." || name == b".." || name.contains(&b'/') {
            return Err(fsck_err(
                oid,
                format!(
                    "unsafe tree entry filename {:?}",
                    String::from_utf8_lossy(name)
                ),
            ));
        }

        if is_forbidden_dotgit_name(name) {
            return Err(fsck_err(
                oid,
                format!(
                    "forbidden .git tree entry {:?}",
                    String::from_utf8_lossy(name)
                ),
            ));
        }

        if mode == TreeEntryMode::Symlink && is_forbidden_git_symlink_name(name) {
            return Err(fsck_err(
                oid,
                format!(
                    "forbidden git special symlink {:?}",
                    String::from_utf8_lossy(name)
                ),
            ));
        }

        let is_tree = mode == TreeEntryMode::Tree;
        if !seen_names.insert(name) {
            return Err(fsck_err(
                oid,
                format!("duplicate tree entry {:?}", String::from_utf8_lossy(name)),
            ));
        }

        if let Some((prev_name, prev_is_tree)) = prev
            && gix_object::tree::name_order(prev_name, prev_is_tree, name, is_tree)
                != Ordering::Less
        {
            return Err(fsck_err(
                oid,
                "tree entries are not sorted in canonical Git order",
            ));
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
    if raw.len() != format.hash_len() * 2
        || !raw
            .iter()
            .all(|&b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(fsck_err(owner, format!("invalid {field} OID in header")));
    }

    let hex = std::str::from_utf8(raw).expect("validated ASCII lowercase hex");
    let parsed = Oid::from_hex(hex)
        .map_err(|e| fsck_err(owner, format!("invalid {field} OID in header: {e}")))?;
    if parsed.format() != format || parsed.is_null() {
        return Err(fsck_err(
            owner,
            format!("invalid or null {field} OID in header"),
        ));
    }

    Ok(parsed)
}

fn validate_ident(owner: Oid, field: &str, ident: &[u8]) -> Result<(), GitError> {
    let lt = ident
        .iter()
        .position(|&b| b == b'<')
        .ok_or_else(|| fsck_err(owner, format!("missing '<' in {field} identity")))?;
    let gt_rel = ident[lt + 1..]
        .iter()
        .position(|&b| b == b'>')
        .ok_or_else(|| fsck_err(owner, format!("missing '>' in {field} identity")))?;
    let gt = lt + 1 + gt_rel;

    let (name, email) = (&ident[..lt], &ident[lt + 1..gt]);
    if name.iter().any(|&b| matches!(b, b'>' | b'\n' | 0))
        || email.iter().any(|&b| matches!(b, b'<' | b'\n' | 0))
    {
        return Err(fsck_err(
            owner,
            format!("malformed name or email in {field} identity"),
        ));
    }

    let after_space = ident
        .get(gt + 1..)
        .unwrap_or_default()
        .strip_prefix(b" ")
        .ok_or_else(|| {
            fsck_err(
                owner,
                format!("missing space after email in {field} identity"),
            )
        })?;
    let tz_sp = after_space
        .iter()
        .position(|&b| b == b' ')
        .ok_or_else(|| fsck_err(owner, format!("missing timezone in {field} identity")))?;
    let (ts, tz) = (&after_space[..tz_sp], &after_space[tz_sp + 1..]);

    if ts.is_empty() || !ts.iter().all(u8::is_ascii_digit) || (ts.len() > 1 && ts[0] == b'0') {
        return Err(fsck_err(
            owner,
            format!("invalid timestamp in {field} identity"),
        ));
    }

    if tz.len() != 5 || !matches!(tz[0], b'+' | b'-') || !tz[1..].iter().all(u8::is_ascii_digit) {
        return Err(fsck_err(
            owner,
            format!("invalid timezone in {field} identity"),
        ));
    }

    Ok(())
}

/// Shared NUL/continuation header scanner for commit and tag objects.
/// `on_line` returns `Ok(true)` when the line started an extra header that
/// permits leading-space continuation lines.
fn walk_headers(
    oid: Oid,
    data: &[u8],
    kind_label: &str,
    mut on_line: impl FnMut(&[u8]) -> Result<bool, GitError>,
) -> Result<(), GitError> {
    let headers = split_headers(data);
    if headers.contains(&0) {
        return Err(fsck_err(oid, format!("NUL byte in {kind_label} header")));
    }

    let mut in_extra = false;
    for line in headers.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            if !in_extra {
                return Err(fsck_err(
                    oid,
                    format!("unexpected header continuation line in {kind_label}"),
                ));
            }
            continue;
        }
        in_extra = on_line(line)?;
    }

    Ok(())
}

fn validate_extra_header(
    oid: Oid,
    line: &[u8],
    forbidden_prefixes: &[&[u8]],
    dup_msg: &str,
    malformed_msg: &str,
) -> Result<bool, GitError> {
    if forbidden_prefixes.iter().any(|p| line.starts_with(p)) {
        return Err(fsck_err(oid, dup_msg));
    }

    if !line.contains(&b' ') {
        return Err(fsck_err(oid, malformed_msg));
    }

    Ok(true)
}

fn fsck_commit(oid: Oid, data: &[u8], format: ObjectFormat) -> Result<(), GitError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Stage {
        Tree,
        Parents,
        Committer,
        Extra,
    }

    let mut stage = Stage::Tree;
    walk_headers(oid, data, "commit", |line| match stage {
        Stage::Tree => {
            let val = line
                .strip_prefix(b"tree ")
                .ok_or_else(|| fsck_err(oid, "commit must start with tree header"))?;
            parse_strict_hex_oid(oid, "tree", val, format)?;
            stage = Stage::Parents;

            Ok(false)
        }

        Stage::Parents => {
            if let Some(val) = line.strip_prefix(b"parent ") {
                parse_strict_hex_oid(oid, "parent", val, format)?;
            } else if let Some(val) = line.strip_prefix(b"author ") {
                validate_ident(oid, "author", val)?;
                stage = Stage::Committer;
            } else {
                return Err(fsck_err(oid, "expected parent or author header in commit"));
            }

            Ok(false)
        }

        Stage::Committer => {
            let val = line.strip_prefix(b"committer ").ok_or_else(|| {
                fsck_err(oid, "expected committer header immediately after author")
            })?;
            validate_ident(oid, "committer", val)?;
            stage = Stage::Extra;

            Ok(false)
        }

        Stage::Extra => validate_extra_header(
            oid,
            line,
            &[b"tree ", b"parent ", b"author ", b"committer "],
            "duplicate or out-of-order core header in commit",
            "malformed extra commit header",
        ),
    })?;

    if stage != Stage::Extra {
        return Err(fsck_err(
            oid,
            "incomplete commit header (missing tree, author, or committer)",
        ));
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

    let mut stage = Stage::Object;
    walk_headers(oid, data, "tag", |line| match stage {
        Stage::Object => {
            let val = line
                .strip_prefix(b"object ")
                .ok_or_else(|| fsck_err(oid, "tag must start with object header"))?;
            parse_strict_hex_oid(oid, "object", val, format)?;
            stage = Stage::Type;

            Ok(false)
        }

        Stage::Type => {
            let val = line
                .strip_prefix(b"type ")
                .ok_or_else(|| fsck_err(oid, "expected type header in tag"))?;
            if !matches!(val, b"commit" | b"tree" | b"blob" | b"tag") {
                return Err(fsck_err(oid, "invalid target type in tag header"));
            }

            stage = Stage::Tag;

            Ok(false)
        }

        Stage::Tag => {
            let val = line
                .strip_prefix(b"tag ")
                .ok_or_else(|| fsck_err(oid, "expected tag name header in tag"))?;
            let tag_name = std::str::from_utf8(val)
                .map_err(|_| fsck_err(oid, "non-UTF-8 tag name in tag header"))?;
            if tag_name.is_empty() || RefName::new(format!("refs/tags/{tag_name}")).is_err() {
                return Err(fsck_err(
                    oid,
                    format!("invalid tag name {tag_name:?} in tag header"),
                ));
            }

            stage = Stage::TaggerOrExtra;

            Ok(false)
        }

        Stage::TaggerOrExtra if line.starts_with(b"tagger ") => {
            validate_ident(oid, "tagger", &line[b"tagger ".len()..])?;
            stage = Stage::Extra;
            Ok(false)
        }

        Stage::TaggerOrExtra | Stage::Extra => {
            stage = Stage::Extra;
            validate_extra_header(
                oid,
                line,
                &[b"object ", b"type ", b"tag ", b"tagger "],
                "duplicate core header in tag",
                "malformed extra tag header",
            )
        }
    })?;

    if matches!(stage, Stage::Object | Stage::Type | Stage::Tag) {
        return Err(fsck_err(oid, "incomplete tag header"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha1_oid(byte: u8) -> Oid {
        Oid::from_bytes(&[byte; 20]).unwrap()
    }

    fn tree_bytes(entries: &[(&[u8], &[u8], u8)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(mode, name, id) in entries {
            out.extend_from_slice(mode);
            out.push(b' ');
            out.extend_from_slice(name);
            out.push(0);
            out.extend_from_slice(sha1_oid(id).as_bytes());
        }

        out
    }

    #[test]
    fn tree_accepts_canonical_sorted_and_rejects_bad_mode_order_and_dups() {
        type RawTreeEntry<'a> = (&'a [u8], &'a [u8], u8);

        let oid = sha1_oid(0x11);

        // Git order: "foo-bar" (45) < "foo.txt" (46) < "foo/" (47) < "foo_bar"
        // (95)
        let ok = tree_bytes(&[
            (b"100644", b"foo-bar", 1),
            (b"100644", b"foo.txt", 2),
            (b"40000", b"foo", 3),
            (b"100755", b"foo_bar", 4),
            (b"120000", b"link", 5),
            (b"160000", b"submod", 6),
        ]);
        assert!(fsck_object(oid, ObjectKind::Tree, &ok, ObjectFormat::Sha1).is_ok());

        let bad_cases: &[&[RawTreeEntry<'_>]] = &[
            &[(b"040000", b"dir", 1)],
            &[(b"100644", b"b.txt", 1), (b"100644", b"a.txt", 2)],
            // Non-adjacent duplicate: "foo" (blob) < "foo-bar" (blob) < "foo/"
            // (tree)
            &[
                (b"100644", b"foo", 1),
                (b"100644", b"foo-bar", 2),
                (b"40000", b"foo", 3),
            ],
        ];

        for entries in bad_cases {
            let raw = tree_bytes(entries);
            assert!(matches!(
                fsck_object(oid, ObjectKind::Tree, &raw, ObjectFormat::Sha1),
                Err(GitError::Fsck { .. })
            ));
        }
    }

    #[test]
    fn tree_rejects_dotgit_and_gitmodules_symlink_variants() {
        let oid = sha1_oid(0x33);

        let ok = tree_bytes(&[(b"100644", b".gitmodules", 1)]);
        assert!(fsck_object(oid, ObjectKind::Tree, &ok, ObjectFormat::Sha1).is_ok());

        let forbidden_dirs: &[&[u8]] = &[
            b".git",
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
        ];

        let forbidden_syms: &[&[u8]] = &[
            b".gitmodules",
            b".GitModules.",
            ".git\u{FEFF}modules".as_bytes(),
            b"gitmod~1",
            b".gitignore",
            b".gitattributes",
            b".mailmap",
        ];

        for (mode, names) in [
            (b"40000".as_slice(), forbidden_dirs),
            (b"120000".as_slice(), forbidden_syms),
        ] {
            for &name in names {
                let raw = tree_bytes(&[(mode, name, 1)]);
                assert!(
                    matches!(
                        fsck_object(oid, ObjectKind::Tree, &raw, ObjectFormat::Sha1),
                        Err(GitError::Fsck { .. })
                    ),
                    "expected rejection for {:?}",
                    String::from_utf8_lossy(name)
                );
            }
        }
    }

    #[test]
    fn commit_and_tag_fsck_enforce_headers_and_idents() {
        let oid = sha1_oid(0x44);
        let hex = sha1_oid(1).to_hex();

        let cases = [
            (
                ObjectKind::Commit,
                format!(
                    "tree {hex}\nauthor Alice <alice@example.com> 1700000000 +0000\ncommitter Alice <alice@example.com> 1700000000 +0800\ngpgsig -----BEGIN SSH SIGNATURE-----\n abc\n -----END SSH SIGNATURE-----\n\nhello\n"
                ),
                true,
            ),
            (
                ObjectKind::Commit,
                format!(
                    "tree {hex}\nauthor Alice <alice@example.com> 1700000000 +00\ncommitter Alice <alice@example.com> 1700000000 +0000\n\nhi\n"
                ),
                false,
            ),
            (
                ObjectKind::Tag,
                format!(
                    "object {hex}\ntype commit\ntag v1.0.0\ntagger Alice <alice@example.com> 1700000000 +0000\n\nrelease\n"
                ),
                true,
            ),
            (
                ObjectKind::Tag,
                format!("object {hex}\ntype commit\ntag ../evil\n\nmsg\n"),
                false,
            ),
        ];

        for (kind, payload, expect_ok) in cases {
            let res = fsck_object(oid, kind, payload.as_bytes(), ObjectFormat::Sha1);
            assert_eq!(res.is_ok(), expect_ok, "{payload:?} -> {res:?}");
        }
    }
}
