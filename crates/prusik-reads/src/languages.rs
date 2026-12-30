use std::collections::HashMap;

use bytes::Bytes;
use gengo_language::{Category, Language};
use prusik_types::{ObjectKind, Oid};

use crate::error::ReadsError;
use crate::history::BudgetTracker;
use crate::objects::{EntryKind, MAX_TREE_DEPTH};
use crate::wire::{LanguageOut, LanguagesOut, ListLanguagesParams};
use crate::{GitReadEngine, dedup_oids};

const SAMPLE_READ_LIMIT: usize = 16 * 1024;
const CONTENT_SIZE_LIMIT: u64 = 1024 * 1024;
const LANG_TREE_BATCH: usize = 64;
const LANG_FILE_BATCH: usize = 64;
const LANG_READ_BATCH_BYTES: u64 = 4 * 1024 * 1024;

const GENERATED_FILENAMES: &[&str] = &[
    "gopkg.lock",
    "glide.lock",
    "poetry.lock",
    "pdm.lock",
    "uv.lock",
    "deno.lock",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "composer.lock",
    "cargo.lock",
    "cargo.toml.orig",
    "pipfile.lock",
    "bun.lock",
    "flake.lock",
    "module.bazel.lock",
    ".terraform.lock.hcl",
];

const VENDOR_DIRS: &[&str] = &[
    "node_modules",
    "vendor",
    "vendors",
    "bower_components",
    "third_party",
    "third-party",
    "3rd_party",
    "3rd-party",
    "extern",
    "external",
    "externals",
    "dist",
    "carthage",
    "pods",
    "testdata",
    "godeps",
    "__generated__",
    "htmlcov",
    ".github",
    ".vscode",
    ".idea",
    ".yarn",
];

const TOP_LEVEL_VENDOR_DIRS: &[&str] = &["deps", "dependencies", "debian"];

const DOC_TOP_DIRS: &[&str] = &[
    "doc", "docs", "man", "examples", "demo", "demos", "sample", "samples",
];

const DOC_ANY_DIRS: &[&str] = &["documentation", "javadoc", "groovydoc"];

const DOC_BASENAME_PREFIXES: &[&str] = &[
    "readme",
    "license",
    "licence",
    "copying",
    "contributing",
    "changelog",
    "changes",
    "change",
    "install",
    "citation",
];

fn is_dotfile(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|base| base.starts_with('.') && base != ".")
}

fn is_vendor_dir(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    if let Some(&first) = segments.first()
        && TOP_LEVEL_VENDOR_DIRS.contains(&first)
    {
        return true;
    }
    if segments.iter().any(|seg| VENDOR_DIRS.contains(seg)) {
        return true;
    }
    for pair in segments.windows(2) {
        if matches!(
            (pair[0], pair[1]),
            ("gradle", "wrapper")
                | (".mvn", "wrapper")
                | ("spec" | "specs" | "test" | "tests", "fixtures")
                | (
                    "doc" | "docs",
                    "_build"
                        | "build"
                        | "_static"
                        | "static"
                        | "_templates"
                        | "templates"
                        | "_themes"
                        | "themes"
                )
        ) {
            return true;
        }
    }
    false
}

fn is_documentation_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut segments = lower.split('/');
    let Some(first) = segments.next() else {
        return false;
    };
    let has_slash = lower.contains('/');
    if has_slash && DOC_TOP_DIRS.contains(&first) {
        return true;
    }
    if lower
        .split('/')
        .rev()
        .skip(1)
        .any(|seg| DOC_ANY_DIRS.contains(&seg))
    {
        return true;
    }
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    DOC_BASENAME_PREFIXES.iter().any(|prefix| {
        base == *prefix
            || base
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

fn is_generated_or_vendor_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if GENERATED_FILENAMES.contains(&base) {
        return true;
    }
    if lower.ends_with(".d.ts")
        || lower.ends_with(".min.js")
        || lower.ends_with("-min.js")
        || lower.ends_with(".min.css")
        || lower.ends_with("-min.css")
        || lower.ends_with(".designer.cs")
        || lower.ends_with(".designer.vb")
        || lower.ends_with(".feature.cs")
        || lower.ends_with(".nib")
        || lower.ends_with(".xcworkspacedata")
        || lower.ends_with(".xcuserstate")
        || lower.ends_with(".esy.lock")
    {
        return true;
    }
    if is_vendor_dir(path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")) {
        return true;
    }
    false
}

fn is_skipped_path(path: &str) -> bool {
    is_dotfile(path) || is_documentation_path(path) || is_generated_or_vendor_file(path)
}

fn fallback_language(path: &str) -> Option<(&'static str, Category)> {
    if path.ends_with(".janet") {
        Some(("Janet", Category::Programming))
    } else if path.ends_with(".zena") {
        Some(("Zena", Category::Programming))
    } else if path.ends_with(".typ") {
        Some(("Typst", Category::Markup))
    } else if path.ends_with(".jam") {
        Some(("Jam", Category::Programming))
    } else if path.ends_with(".blood") {
        Some(("Blood", Category::Programming))
    } else if path.ends_with(".hln") {
        Some(("H", Category::Programming))
    } else {
        None
    }
}

fn group_language(name: &'static str) -> &'static str {
    match name {
        "Alpine Abuild" | "Gentoo Ebuild" | "Gentoo Eclass" | "OpenRC runscript" | "Tcsh"
        | "fish" => "Shell",
        "Apollo Guidance Computer" | "Motorola 68K Assembly" | "Unix Assembly" => "Assembly",
        "BibTeX" => "TeX",
        "Bison" | "Jison" => "Yacc",
        "Bluespec BH" => "Bluespec",
        "C2hs Haskell" | "Literate Haskell" => "Haskell",
        "Cairo" | "Cairo Zero" => "Cairo",
        "CameLIGO" | "LigoLANG" | "ReasonLIGO" => "LigoLANG",
        "ColdFusion CFC" => "ColdFusion",
        "Coq" => "Rocq Prover",
        "Cylc" | "EditorConfig" | "Git Config" | "NPM Config" | "Readline Config"
        | "SSH Config" | "Wget Config" | "cURL Config" | "nanorc" => "INI",
        "ECLiPSe" => "Prolog",
        "Easybuild" | "NumPy" | "Python console" | "Python traceback" | "Snakemake" => "Python",
        "Ecere Projects" | "Glimmer JS" | "JavaScript+ERB" => "JavaScript",
        "Ecmarkup" | "HTML+ECR" | "HTML+EEX" | "HTML+ERB" | "HTML+PHP" | "HTML+Razor" => "HTML",
        "Elvish Transcript" => "Elvish",
        "Filterscript" => "RenderScript",
        "Fortran" | "Fortran Free Form" => "Fortran",
        "Glimmer TS" | "TSX" => "TypeScript",
        "Gradle Kotlin DSL" => "Gradle",
        "Groovy Server Pages" => "Groovy",
        "Isabelle ROOT" => "Isabelle",
        "JFlex" | "Jison Lex" => "Lex",
        "JSON with Comments" => "JSON",
        "Java Server Pages" | "Java Template Engine" => "Java",
        "Julia REPL" => "Julia",
        "Lean 4" => "Lean",
        "Literate Agda" => "Agda",
        "Literate CoffeeScript" => "CoffeeScript",
        "M4Sugar" => "M4",
        "MUF" => "Forth",
        "Maven POM" | "XML Property List" => "XML",
        "OASv2-json" | "OASv2-yaml" => "OpenAPI Specification v2",
        "OASv3-json" | "OASv3-yaml" => "OpenAPI Specification v3",
        "OpenCL" | "Unified Parallel C" | "X BitMap" | "X PixMap" => "C",
        "Parrot Assembly" | "Parrot Internal Representation" => "Parrot",
        "Pic" | "Roff Manpage" => "Roff",
        "PostCSS" => "CSS",
        "RBS" => "Ruby",
        "STON" => "Smalltalk",
        "Simple File Verification" => "Checksums",
        "Terraform Template" => "HCL",
        other => other,
    }
}

fn category_of(name: &'static str, fallback: Category) -> Category {
    name.parse::<Language>()
        .map(|language| language.category())
        .unwrap_or(fallback)
}

fn tally_language(
    path: &str,
    size: u64,
    sample: &[u8],
    sizes: &mut HashMap<&'static str, u64>,
    total_files: &mut usize,
) {
    let head = &sample[..sample.len().min(SAMPLE_READ_LIMIT)];
    if head.contains(&0) {
        return;
    }
    let Some((detected_name, detected_cat)) = Language::pick(path, head, SAMPLE_READ_LIMIT)
        .map(|lang| (lang.name(), lang.category()))
        .or_else(|| fallback_language(path))
    else {
        return;
    };
    let grouped = group_language(detected_name);
    if !matches!(
        category_of(grouped, detected_cat),
        Category::Programming | Category::Markup
    ) {
        return;
    }
    let slot = sizes.entry(grouped).or_insert(0);
    *slot = slot.saturating_add(size);
    *total_files += 1;
}

impl GitReadEngine {
    /// Computes repository language byte and file counts at `ref` using
    /// `gengo-language` (`org.tangled.git.listLanguages`).
    ///
    /// Bounded by `max_language_files` and `language_timeout_micros`; if the
    /// budget is exhausted, returns the partial tally gathered so far rather
    /// than failing.
    pub async fn list_languages(
        &self,
        params: ListLanguagesParams,
    ) -> Result<LanguagesOut, ReadsError> {
        self.objects.prefer_whole_pack_cache();

        let commit_oid = self.resolve_commit(params.refspec.as_deref()).await?;
        let root_tree = self.commit_tree(commit_oid).await?;
        let format = root_tree.format();

        let mut budget = BudgetTracker::new(
            self.clock.clone(),
            self.budgets.language_timeout_micros,
            self.budgets.max_language_files,
        );

        let mut sizes: HashMap<&'static str, u64> = HashMap::new();
        let mut total_files: usize = 0;

        let mut level: Vec<(String, Oid)> = vec![(String::new(), root_tree)];
        let mut depth = 0usize;
        let mut pending_files: Vec<(String, Oid)> = Vec::new();

        while !level.is_empty() && depth <= MAX_TREE_DEPTH && !budget.is_exhausted() {
            let mut next_level: Vec<(String, Oid)> = Vec::new();

            for tree_chunk in level.chunks(LANG_TREE_BATCH) {
                if budget.is_exhausted() {
                    break;
                }
                let tree_oids: Vec<Oid> = dedup_oids(
                    &tree_chunk
                        .iter()
                        .map(|(_, oid)| *oid)
                        .filter(|&oid| oid != format.empty_tree())
                        .collect::<Vec<_>>(),
                );
                let loaded_trees = self.load_trees_batch(&tree_oids).await?;

                for (dir, tree_oid) in tree_chunk {
                    if budget.is_exhausted() {
                        break;
                    }
                    if *tree_oid == format.empty_tree() {
                        continue;
                    }
                    let tree = loaded_trees
                        .get(tree_oid)
                        .expect("validated in load_trees_batch");
                    for entry in &tree.entries {
                        if budget.is_exhausted() {
                            break;
                        }
                        let path = if dir.is_empty() {
                            entry.name.clone()
                        } else {
                            format!("{dir}/{}", entry.name)
                        };
                        match entry.kind {
                            EntryKind::Tree => {
                                if !is_vendor_dir(&path) && !is_dotfile(&path) {
                                    next_level.push((path, entry.oid));
                                }
                            }
                            EntryKind::Blob | EntryKind::BlobExecutable => {
                                if is_skipped_path(&path) {
                                    continue;
                                }
                                if !budget.tick() {
                                    break;
                                }
                                pending_files.push((path, entry.oid));
                                if pending_files.len() >= LANG_FILE_BATCH {
                                    let batch = std::mem::take(&mut pending_files);
                                    self.flush_language_batch(
                                        &batch,
                                        &budget,
                                        &mut sizes,
                                        &mut total_files,
                                    )
                                    .await?;
                                }
                            }
                            EntryKind::Link | EntryKind::Commit => {}
                        }
                    }
                }
            }

            level = next_level;
            depth += 1;
        }

        if !pending_files.is_empty() && !budget.is_timed_out() {
            self.flush_language_batch(&pending_files, &budget, &mut sizes, &mut total_files)
                .await?;
        }

        let total_size: u64 = sizes.values().copied().sum();
        let mut languages: Vec<LanguageOut> = sizes
            .into_iter()
            .filter(|&(_, size)| size > 0)
            .map(|(name, size)| LanguageOut {
                name: name.to_string(),
                size,
                percentage: ((size as f64) / (total_size as f64) * 100.0).round() as i64,
            })
            .collect();
        languages.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));

        Ok(LanguagesOut {
            refspec: params.refspec.unwrap_or_default(),
            languages,
            total_size: (total_size > 0).then_some(total_size),
            total_files: (total_size > 0).then_some(total_files as i64),
        })
    }

    async fn flush_language_batch(
        &self,
        batch: &[(String, Oid)],
        budget: &BudgetTracker,
        sizes: &mut HashMap<&'static str, u64>,
        total_files: &mut usize,
    ) -> Result<(), ReadsError> {
        if batch.is_empty() || budget.is_timed_out() {
            return Ok(());
        }

        let unique_oids = dedup_oids(&batch.iter().map(|(_, oid)| *oid).collect::<Vec<_>>());
        let headers = self.objects.headers(&unique_oids).await?;

        let mut to_read: Vec<(Oid, u64)> = Vec::new();
        for oid in unique_oids {
            if let Some(&(ObjectKind::Blob, size)) = headers.get(&oid)
                && size > 0
                && size <= CONTENT_SIZE_LIMIT
            {
                to_read.push((oid, size));
            }
        }

        let mut samples: HashMap<Oid, Bytes> = HashMap::with_capacity(to_read.len());
        let mut idx = 0usize;
        while idx < to_read.len() {
            if budget.is_timed_out() {
                break;
            }
            let mut chunk_oids = Vec::new();
            let mut chunk_bytes = 0u64;
            while idx < to_read.len() {
                let (oid, size) = to_read[idx];
                if !chunk_oids.is_empty()
                    && (chunk_oids.len() >= LANG_FILE_BATCH
                        || chunk_bytes.saturating_add(size) > LANG_READ_BATCH_BYTES)
                {
                    break;
                }
                chunk_oids.push(oid);
                chunk_bytes = chunk_bytes.saturating_add(size);
                idx += 1;
            }
            let raw = self
                .objects
                .read_batch(&chunk_oids, CONTENT_SIZE_LIMIT)
                .await?;
            for oid in chunk_oids {
                if let Some((ObjectKind::Blob, bytes)) = raw.get(&oid) {
                    samples.insert(oid, bytes.clone());
                }
            }
        }

        for (path, oid) in batch {
            let Some(&(ObjectKind::Blob, size)) = headers.get(oid) else {
                continue;
            };
            if size == 0 {
                continue;
            }
            if size <= CONTENT_SIZE_LIMIT {
                let Some(bytes) = samples.get(oid) else {
                    continue;
                };
                tally_language(path, size, bytes, sizes, total_files);
            } else {
                tally_language(path, size, &[], sizes, total_files);
            }
        }

        Ok(())
    }
}
