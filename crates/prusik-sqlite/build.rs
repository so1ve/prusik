#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

const MIGRATION_SETS: &[(&str, &str, &str)] = &[
    (
        "REPO_MIGRATIONS",
        "Per-repository SQLite schema migrations (`sql/repo/`).",
        "repo",
    ),
    (
        "REGISTRY_MIGRATIONS",
        "Global knot registry SQLite schema migrations (`sql/registry/`).",
        "registry",
    ),
    (
        "FIREHOSE_MIGRATIONS",
        "Public ATProto firehose SQLite schema migrations (`sql/firehose/`).",
        "firehose",
    ),
];

fn parse_migration_filename(subdir: &str, file_name: &str) -> i64 {
    let Some(stem) = file_name.strip_suffix(".sql") else {
        panic!("unexpected non-.sql file in sql/{subdir}/: {file_name}");
    };
    let Some((prefix, rest)) = stem.split_once('_') else {
        panic!("migration file in sql/{subdir}/ must match NNNN_name.sql, found: {file_name}");
    };
    if prefix.is_empty() || rest.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        panic!("migration file in sql/{subdir}/ must match NNNN_name.sql, found: {file_name}");
    }
    let version: i64 = prefix.parse().unwrap_or_else(|err| {
        panic!("invalid migration version in sql/{subdir}/{file_name}: {err}")
    });
    if version < 1 {
        panic!("migration version in sql/{subdir}/{file_name} must be >= 1");
    }
    version
}

fn collect_migrations(sql_root: &Path, subdir: &str) -> Vec<(i64, String)> {
    let dir = sql_root.join(subdir);
    println!("cargo::rerun-if-changed=../../sql/{subdir}");

    let read_dir =
        fs::read_dir(&dir).unwrap_or_else(|err| panic!("failed to read {}: {err}", dir.display()));

    let mut migrations = Vec::new();
    for entry in read_dir {
        let entry =
            entry.unwrap_or_else(|err| panic!("failed to read entry in {}: {err}", dir.display()));
        let file_type = entry
            .file_type()
            .unwrap_or_else(|err| panic!("failed to stat {}: {err}", entry.path().display()));
        let file_name = entry.file_name().into_string().unwrap_or_else(|raw| {
            panic!(
                "non-UTF-8 filename in sql/{subdir}/: {}",
                raw.to_string_lossy()
            )
        });
        if !file_type.is_file() {
            panic!("unexpected non-file entry in sql/{subdir}/: {file_name}");
        }
        let version = parse_migration_filename(subdir, &file_name);
        println!("cargo::rerun-if-changed=../../sql/{subdir}/{file_name}");
        migrations.push((version, file_name));
    }

    migrations.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    if migrations.is_empty() {
        panic!("sql/{subdir}/ must contain at least one migration");
    }

    for (idx, (version, file_name)) in migrations.iter().enumerate() {
        let expected = (idx + 1) as i64;
        if *version != expected {
            panic!(
                "sql/{subdir}/ migration versions must be strictly sequential starting at 1; \
                 expected {expected}, found {version} ({file_name})"
            );
        }
    }

    migrations
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=../../sql");

    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set by Cargo"),
    );
    let sql_root = manifest_dir.join("../../sql");

    let mut out = String::new();
    for &(const_name, doc, subdir) in MIGRATION_SETS {
        let migrations = collect_migrations(&sql_root, subdir);
        writeln!(&mut out, "/// {doc}").expect("write to String");
        writeln!(&mut out, "pub const {const_name}: &[(i64, &str)] = &[").expect("write to String");
        for (version, file_name) in migrations {
            writeln!(
                &mut out,
                "    ({version}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../sql/{subdir}/{file_name}\"))),"
            )
            .expect("write to String");
        }
        writeln!(&mut out, "];\n").expect("write to String");
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let dest = out_dir.join("migrations.rs");
    fs::write(&dest, out).unwrap_or_else(|err| panic!("failed to write {}: {err}", dest.display()));
}
