use std::io::{BufWriter, Write};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use prusik_ports::{CommitRow, PackLocation, PortError, RepoGitSnapshot};
use prusik_types::{ObjectKind, Oid};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(try_from = "u8")]
struct WireObjectKind(ObjectKind);

impl TryFrom<u8> for WireObjectKind {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        ObjectKind::from_u8(value)
            .map(Self)
            .ok_or_else(|| format!("invalid git object kind: {value}"))
    }
}

#[derive(Deserialize)]
enum ObjectRowTag {
    #[serde(rename = "o")]
    Tag,
}

#[derive(Deserialize)]
enum CommitRowTag {
    #[serde(rename = "c")]
    Tag,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StagedIndexRow {
    Object(
        ObjectRowTag,
        Oid,
        WireObjectKind,
        u64,
        u64,
        u64,
        Option<Oid>,
    ),
    Commit(CommitRowTag, Oid, Oid, Vec<Oid>, i64, i64, String, String),
}

/// Decodes NDJSON-encoded pack object locations and commit-graph rows staged
/// for `pack_id`.
pub fn decode_staged_pack_index_ndjson(
    pack_id: &str,
    bytes: &[u8],
) -> Result<(Vec<PackLocation>, Vec<CommitRow>), PortError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        PortError::Corrupt(format!("staged pack index is not valid UTF-8: {err}"))
    })?;
    let mut objects = Vec::new();
    let mut commits = Vec::new();

    for (idx, raw_line) in text.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let row: StagedIndexRow = serde_json::from_str(line).map_err(|err| {
            PortError::Corrupt(format!(
                "malformed staged pack index line {}: {err}",
                idx + 1
            ))
        })?;
        match row {
            StagedIndexRow::Object(
                _,
                oid,
                WireObjectKind(kind),
                pack_offset,
                compressed_len,
                uncompressed_len,
                delta_base,
            ) => objects.push(PackLocation {
                oid,
                kind,
                pack_id: pack_id.to_owned(),
                pack_offset,
                compressed_len,
                uncompressed_len,
                delta_base,
            }),
            StagedIndexRow::Commit(
                _,
                oid,
                tree_oid,
                parents,
                author_time,
                committer_time,
                author_line,
                summary,
            ) => commits.push(CommitRow {
                oid,
                tree_oid,
                parents,
                author_time,
                committer_time,
                author_line,
                summary,
            }),
        }
    }

    Ok((objects, commits))
}

/// Encodes a [`RepoGitSnapshot`] as gzip-compressed compact NDJSON suitable
/// for out-of-band staging in shared object storage.
///
/// Uncompressed NDJSON line format (every line terminated by `\n`):
/// - Line 1 (header):
///   `["h","<object_format>","<default_branch>"|null,{<refs_map>},
///   [<packs_array>]]\n`
/// - Object rows (8 elements):
///   `["o","<oid_hex>",<kind_u8>,"<pack_id>",<pack_offset>,<compressed_len>,
///   <uncompressed_len>,"<delta_base_hex>"|null]\n`
/// - Commit rows (8 elements):
///   `["c","<oid_hex>","<tree_oid_hex>",["<parent_hex>",...],<author_time>,
///   <committer_time>,"<author_line>","<summary>"]\n`
pub fn encode_git_snapshot_ndjson_gz(snapshot: &RepoGitSnapshot) -> Result<Bytes, PortError> {
    let mut writer = BufWriter::new(GzEncoder::new(Vec::new(), Compression::fast()));

    serde_json::to_writer(
        &mut writer,
        &(
            "h",
            snapshot.object_format,
            &snapshot.default_branch,
            &snapshot.refs,
            &snapshot.packs,
        ),
    )
    .map_err(|err| PortError::Internal(format!("failed to encode git snapshot header: {err}")))?;
    writer.write_all(b"\n").map_err(|err| {
        PortError::Internal(format!(
            "failed to write git snapshot header newline: {err}"
        ))
    })?;

    for loc in &snapshot.objects {
        serde_json::to_writer(
            &mut writer,
            &(
                "o",
                loc.oid,
                loc.kind.as_u8(),
                loc.pack_id.as_str(),
                loc.pack_offset,
                loc.compressed_len,
                loc.uncompressed_len,
                loc.delta_base,
            ),
        )
        .map_err(|err| {
            PortError::Internal(format!("failed to encode git snapshot object row: {err}"))
        })?;
        writer.write_all(b"\n").map_err(|err| {
            PortError::Internal(format!(
                "failed to write git snapshot object newline: {err}"
            ))
        })?;
    }

    for row in &snapshot.commits {
        serde_json::to_writer(
            &mut writer,
            &(
                "c",
                row.oid,
                row.tree_oid,
                &row.parents,
                row.author_time,
                row.committer_time,
                row.author_line.as_str(),
                row.summary.as_str(),
            ),
        )
        .map_err(|err| {
            PortError::Internal(format!("failed to encode git snapshot commit row: {err}"))
        })?;
        writer.write_all(b"\n").map_err(|err| {
            PortError::Internal(format!(
                "failed to write git snapshot commit newline: {err}"
            ))
        })?;
    }

    let encoder = writer.into_inner().map_err(|err| {
        PortError::Internal(format!("failed to flush git snapshot gzip buffer: {err}"))
    })?;
    let compressed = encoder.finish().map_err(|err| {
        PortError::Internal(format!("failed to finish git snapshot gzip stream: {err}"))
    })?;
    Ok(Bytes::from(compressed))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read;

    use flate2::read::GzDecoder;
    use prusik_ports::{
        PackMeta, PackState, decode_git_snapshot_ndjson_gz, encode_staged_pack_index_ndjson,
    };
    use prusik_types::{BranchName, ObjectFormat, RefName, UnixSeconds};

    use super::*;

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn git_snapshot_ndjson_gz_round_trips_empty_and_rich_multi_pack_snapshots() {
        let empty = RepoGitSnapshot::default();
        let empty_gz = encode_git_snapshot_ndjson_gz(&empty).unwrap();
        assert!(empty_gz.starts_with(&[0x1f, 0x8b]));
        let mut empty_text = String::new();
        GzDecoder::new(empty_gz.as_ref())
            .read_to_string(&mut empty_text)
            .unwrap();
        assert_eq!(empty_text, "[\"h\",\"sha1\",null,{},[]]\n");
        assert_eq!(decode_git_snapshot_ndjson_gz(&empty_gz).unwrap(), empty);

        let sha1_a = Oid::from_hex(&"a".repeat(40)).unwrap();
        let sha1_b = Oid::from_hex(&"b".repeat(40)).unwrap();
        let sha1_c = Oid::from_hex(&"c".repeat(40)).unwrap();
        let sha1_d = Oid::from_hex(&"d".repeat(40)).unwrap();
        let sha256_x = Oid::from_hex(&"1".repeat(64)).unwrap();
        let sha256_y = Oid::from_hex(&"2".repeat(64)).unwrap();

        let mut refs = BTreeMap::new();
        refs.insert(RefName::new("refs/heads/main").unwrap(), sha1_d);
        refs.insert(RefName::new("refs/tags/v1.0").unwrap(), sha256_x);

        let packs = vec![
            PackMeta {
                pack_id: "l0-inline".into(),
                level: 0,
                byte_size: 4,
                object_count: 2,
                inline_bytes: Some(Bytes::from_static(b"PACK")),
                state: PackState::Active,
                created_at_secs: UnixSeconds::new(1_700_000_000),
                clean: false,
            },
            PackMeta {
                pack_id: "l1-retiring".into(),
                level: 1,
                byte_size: 1024,
                object_count: 3,
                inline_bytes: None,
                state: PackState::Retiring {
                    retiring_at_secs: UnixSeconds::new(1_700_000_900),
                },
                created_at_secs: UnixSeconds::new(1_700_000_100),
                clean: false,
            },
        ];

        let objects = vec![
            PackLocation {
                oid: sha1_a,
                kind: ObjectKind::Commit,
                pack_id: "l0-inline".into(),
                pack_offset: 12,
                compressed_len: 120,
                uncompressed_len: 210,
                delta_base: None,
            },
            PackLocation {
                oid: sha1_b,
                kind: ObjectKind::Tree,
                pack_id: "l0-inline".into(),
                pack_offset: 132,
                compressed_len: 44,
                uncompressed_len: 88,
                delta_base: Some(sha1_a),
            },
            PackLocation {
                oid: sha1_c,
                kind: ObjectKind::Blob,
                pack_id: "l1-retiring".into(),
                pack_offset: 176,
                compressed_len: 10,
                uncompressed_len: 15,
                delta_base: None,
            },
            PackLocation {
                oid: sha256_x,
                kind: ObjectKind::Tag,
                pack_id: "l1-retiring".into(),
                pack_offset: 186,
                compressed_len: 60,
                uncompressed_len: 95,
                delta_base: Some(sha256_y),
            },
        ];

        let commits = vec![
            CommitRow {
                oid: sha1_a,
                tree_oid: sha1_b,
                parents: Vec::new(),
                author_time: -3_600,
                committer_time: 0,
                author_line: "Alice \"A\" \\ <alice@example.com>".into(),
                summary: "init\tline1\nline2 \u{0007} 🦀".into(),
            },
            CommitRow {
                oid: sha1_d,
                tree_oid: sha1_b,
                parents: vec![sha1_a, sha1_c],
                author_time: 1_700_000_000,
                committer_time: 1_700_000_042,
                author_line: "Bob <bob@example.com>".into(),
                summary: "merge branch".into(),
            },
        ];

        let snapshot = RepoGitSnapshot {
            object_format: ObjectFormat::Sha256,
            default_branch: Some(BranchName::new("main").unwrap()),
            refs,
            packs,
            objects,
            commits,
        };

        let encoded = encode_git_snapshot_ndjson_gz(&snapshot).unwrap();
        assert!(encoded.starts_with(&[0x1f, 0x8b]));

        let mut decompressed = String::new();
        GzDecoder::new(encoded.as_ref())
            .read_to_string(&mut decompressed)
            .unwrap();
        assert!(decompressed.ends_with('\n'));
        let lines: Vec<&str> = decompressed.lines().collect();
        assert_eq!(lines.len(), 7);
        assert!(lines[0].starts_with("[\"h\",\"sha256\",\"main\",{"));
        assert_eq!(
            lines[1],
            format!(
                r#"["o","{}",1,"l0-inline",12,120,210,null]"#,
                sha1_a.to_hex()
            )
        );
        assert_eq!(
            lines[2],
            format!(
                r#"["o","{}",2,"l0-inline",132,44,88,"{}"]"#,
                sha1_b.to_hex(),
                sha1_a.to_hex()
            )
        );
        assert_eq!(
            lines[5],
            format!(
                r#"["c","{}","{}",[],-3600,0,"Alice \"A\" \\ <alice@example.com>","init\tline1\nline2 \u0007 🦀"]"#,
                sha1_a.to_hex(),
                sha1_b.to_hex()
            )
        );

        let decoded = decode_git_snapshot_ndjson_gz(&encoded).unwrap();
        assert_eq!(decoded, snapshot);

        let crlf_payload = gzip_bytes(
            format!("{}\r\n\r\n{}\r\n\r\n{}\r\n", lines[0], lines[1], lines[5]).as_bytes(),
        );
        let crlf_decoded = decode_git_snapshot_ndjson_gz(&crlf_payload).unwrap();
        assert_eq!(crlf_decoded.object_format, ObjectFormat::Sha256);
        assert_eq!(crlf_decoded.objects.len(), 1);
        assert_eq!(crlf_decoded.objects[0].pack_id, "l0-inline");
        assert_eq!(crlf_decoded.commits.len(), 1);
    }

    #[test]
    fn staged_pack_index_ndjson_round_trips_exact_wire_format() {
        let sha1_a = Oid::from_hex(&"a".repeat(40)).unwrap();
        let sha1_b = Oid::from_hex(&"b".repeat(40)).unwrap();
        let sha1_c = Oid::from_hex(&"c".repeat(40)).unwrap();
        let sha1_d = Oid::from_hex(&"d".repeat(40)).unwrap();
        let sha256_x = Oid::from_hex(&"1".repeat(64)).unwrap();
        let sha256_y = Oid::from_hex(&"2".repeat(64)).unwrap();

        let objects = vec![
            PackLocation {
                oid: sha1_a,
                kind: ObjectKind::Commit,
                pack_id: "ignored-on-encode".into(),
                pack_offset: 12,
                compressed_len: 120,
                uncompressed_len: 210,
                delta_base: None,
            },
            PackLocation {
                oid: sha1_b,
                kind: ObjectKind::Tree,
                pack_id: "ignored-on-encode".into(),
                pack_offset: 132,
                compressed_len: 44,
                uncompressed_len: 88,
                delta_base: Some(sha1_a),
            },
            PackLocation {
                oid: sha1_c,
                kind: ObjectKind::Blob,
                pack_id: "ignored-on-encode".into(),
                pack_offset: 176,
                compressed_len: 10,
                uncompressed_len: 15,
                delta_base: None,
            },
            PackLocation {
                oid: sha256_x,
                kind: ObjectKind::Tag,
                pack_id: "ignored-on-encode".into(),
                pack_offset: 186,
                compressed_len: 60,
                uncompressed_len: 95,
                delta_base: Some(sha256_y),
            },
        ];

        let commits = vec![
            CommitRow {
                oid: sha1_a,
                tree_oid: sha1_b,
                parents: vec![],
                author_time: -3_600,
                committer_time: 0,
                author_line: "Alice \"A\" \\ <alice@example.com>".into(),
                summary: "init\tline1\nline2 🦀".into(),
            },
            CommitRow {
                oid: sha1_d,
                tree_oid: sha1_b,
                parents: vec![sha1_a, sha1_c],
                author_time: 1_700_000_000,
                committer_time: 1_700_000_042,
                author_line: "Bob <bob@example.com>".into(),
                summary: "merge branch".into(),
            },
        ];

        let encoded = encode_staged_pack_index_ndjson(&objects, &commits).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.ends_with('\n'));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6);
        assert_eq!(
            lines[0],
            format!(r#"["o","{}",1,12,120,210,null]"#, sha1_a.to_hex())
        );
        assert_eq!(
            lines[1],
            format!(
                r#"["o","{}",2,132,44,88,"{}"]"#,
                sha1_b.to_hex(),
                sha1_a.to_hex()
            )
        );
        assert_eq!(
            lines[4],
            format!(
                r#"["c","{}","{}",[],-3600,0,"Alice \"A\" \\ <alice@example.com>","init\tline1\nline2 🦀"]"#,
                sha1_a.to_hex(),
                sha1_b.to_hex()
            )
        );

        let (decoded_objects, decoded_commits) =
            decode_staged_pack_index_ndjson("p-target", &encoded).unwrap();
        let expected_objects: Vec<PackLocation> = objects
            .into_iter()
            .map(|mut loc| {
                loc.pack_id = "p-target".into();
                loc
            })
            .collect();
        assert_eq!(decoded_objects, expected_objects);
        assert_eq!(decoded_commits, commits);

        let empty = encode_staged_pack_index_ndjson(&[], &[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            decode_staged_pack_index_ndjson("p-empty", &empty).unwrap(),
            (Vec::new(), Vec::new())
        );

        let crlf = format!("{}\r\n\r\n{}\r\n", lines[0], lines[4]);
        let (crlf_objs, crlf_commits) =
            decode_staged_pack_index_ndjson("p-crlf", crlf.as_bytes()).unwrap();
        assert_eq!(crlf_objs.len(), 1);
        assert_eq!(crlf_objs[0].pack_id, "p-crlf");
        assert_eq!(crlf_commits.len(), 1);
    }

    #[test]
    fn staged_pack_index_ndjson_rejects_malformed_lines() {
        let valid_oid = "a".repeat(40);
        let invalid_cases: Vec<(&str, Vec<u8>)> = vec![
            ("invalid utf-8", vec![0xff, 0xfe, b'\n']),
            ("broken json", b"[\"o\"\n".to_vec()),
            ("json object instead of array", b"{}\n".to_vec()),
            ("empty array", b"[]\n".to_vec()),
            (
                "unknown tag",
                format!(r#"["x","{valid_oid}",1,12,1,2,null]"#).into_bytes(),
            ),
            (
                "invalid object kind 0",
                format!(r#"["o","{valid_oid}",0,12,1,2,null]"#).into_bytes(),
            ),
            (
                "invalid object kind 5",
                format!(r#"["o","{valid_oid}",5,12,1,2,null]"#).into_bytes(),
            ),
            (
                "missing delta_base field",
                format!(r#"["o","{valid_oid}",3,12,1,2]"#).into_bytes(),
            ),
            (
                "extra trailing element in object row",
                format!(r#"["o","{valid_oid}",3,12,1,2,null,"extra"]"#).into_bytes(),
            ),
            (
                "invalid oid hex",
                b"[\"o\",\"not-a-valid-oid\",3,12,1,2,null]\n".to_vec(),
            ),
            (
                "invalid delta_base hex",
                format!(r#"["o","{valid_oid}",3,12,1,2,"bad-hex"]"#).into_bytes(),
            ),
            (
                "missing summary in commit row",
                format!(r#"["c","{valid_oid}","{valid_oid}",[],1,2,"author"]"#).into_bytes(),
            ),
            (
                "extra trailing element in commit row",
                format!(r#"["c","{valid_oid}","{valid_oid}",[],1,2,"author","msg","extra"]"#)
                    .into_bytes(),
            ),
            (
                "invalid parent oid in commit row",
                format!(r#"["c","{valid_oid}","{valid_oid}",["bad"],1,2,"author","msg"]"#)
                    .into_bytes(),
            ),
            (
                "trailing garbage after json array",
                format!(r#"["o","{valid_oid}",3,12,1,2,null] trailing"#).into_bytes(),
            ),
        ];

        for (label, payload) in invalid_cases {
            let err = decode_staged_pack_index_ndjson("p-bad", &payload).unwrap_err();
            assert!(
                matches!(err, PortError::Corrupt(_)),
                "case {label:?} expected PortError::Corrupt, got {err:?}"
            );
        }
    }
}
