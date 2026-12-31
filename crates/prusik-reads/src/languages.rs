use std::collections::HashMap;

use bytes::Bytes;
use gengo_language::{Category, Language};
use prusik_types::{ObjectKind, Oid};

use crate::GitReadEngine;
use crate::cache::{BudgetTracker, dedup_oids, next_bounded_batch};
use crate::error::ReadsError;
use crate::objects::{EntryKind, MAX_TREE_DEPTH, TreeEntry};
use crate::wire::{LanguageOut, LanguagesOut, ListLanguagesParams};

const SAMPLE_READ_LIMIT: usize = 16 * 1024;
const CONTENT_SIZE_LIMIT: u64 = 256 * 1024;
const LANG_TREE_BATCH: usize = 64;
const LANG_FILE_BATCH: usize = 256;
const LANG_SAMPLE_BATCH: usize = 64;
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

const GENERATED_SUFFIXES: &[&str] = &[
    ".d.ts",
    ".min.js",
    "-min.js",
    ".min.css",
    "-min.css",
    ".designer.cs",
    ".designer.vb",
    ".feature.cs",
    ".nib",
    ".xcworkspacedata",
    ".xcuserstate",
    ".esy.lock",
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

fn contains_ascii_ci(list: &[&str], value: &str) -> bool {
    list.iter().any(|item| item.eq_ignore_ascii_case(value))
}

fn ends_with_ascii_ci(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn has_dot_prefix_ascii_ci(base: &str, prefix: &str) -> bool {
    base.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        && (base.len() == prefix.len() || base.as_bytes().get(prefix.len()) == Some(&b'.'))
}

fn is_dotfile_name(name: &str) -> bool {
    name.starts_with('.') && name != "."
}

fn is_vendor_dir_pair(parent: &str, child: &str) -> bool {
    (parent.eq_ignore_ascii_case("gradle") && child.eq_ignore_ascii_case("wrapper"))
        || (parent.eq_ignore_ascii_case(".mvn") && child.eq_ignore_ascii_case("wrapper"))
        || (contains_ascii_ci(&["spec", "specs", "test", "tests"], parent)
            && child.eq_ignore_ascii_case("fixtures"))
        || (contains_ascii_ci(&["doc", "docs"], parent)
            && contains_ascii_ci(
                &[
                    "_build",
                    "build",
                    "_static",
                    "static",
                    "_templates",
                    "templates",
                    "_themes",
                    "themes",
                ],
                child,
            ))
}

fn is_vendor_dir(path: &str) -> bool {
    let mut prev: Option<&str> = None;
    for (idx, seg) in path.split('/').enumerate() {
        if idx == 0 && contains_ascii_ci(TOP_LEVEL_VENDOR_DIRS, seg) {
            return true;
        }
        if contains_ascii_ci(VENDOR_DIRS, seg) {
            return true;
        }
        if let Some(p) = prev
            && is_vendor_dir_pair(p, seg)
        {
            return true;
        }
        prev = Some(seg);
    }
    false
}

fn is_doc_dir(path: &str) -> bool {
    let mut segments = path.split('/');
    let Some(first) = segments.next() else {
        return false;
    };
    contains_ascii_ci(DOC_TOP_DIRS, first)
        || contains_ascii_ci(DOC_ANY_DIRS, first)
        || segments.any(|seg| contains_ascii_ci(DOC_ANY_DIRS, seg))
}

fn is_skipped_path(path: &str) -> bool {
    let (parent, base) = match path.rsplit_once('/') {
        Some((dir, base)) => (Some(dir), base),
        None => (None, path),
    };
    if is_dotfile_name(base) {
        return true;
    }
    if DOC_BASENAME_PREFIXES
        .iter()
        .any(|prefix| has_dot_prefix_ascii_ci(base, prefix))
    {
        return true;
    }
    if contains_ascii_ci(GENERATED_FILENAMES, base)
        || GENERATED_SUFFIXES
            .iter()
            .any(|suffix| ends_with_ascii_ci(base, suffix))
    {
        return true;
    }
    parent.is_some_and(|dir| is_doc_dir(dir) || is_vendor_dir(dir))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CountedLanguage {
    name: &'static str,
    color: Option<&'static str>,
}

fn fallback_language(path: &str) -> Option<CountedLanguage> {
    let name = if path.ends_with(".zena") {
        "Zena"
    } else if path.ends_with(".jam") {
        "Jam"
    } else if path.ends_with(".blood") {
        "Blood"
    } else if path.ends_with(".hln") {
        "H"
    } else {
        return None;
    };
    Some(CountedLanguage { name, color: None })
}

fn counted_language(lang: Language) -> Option<CountedLanguage> {
    match lang {
        Language::Fish => Some(CountedLanguage {
            name: "Shell",
            color: Some(Language::Shell.hex()),
        }),
        Language::Coq => Some(CountedLanguage {
            name: "Rocq Prover",
            color: Some(Language::Coq.hex()),
        }),
        other => matches!(other.category(), Category::Programming | Category::Markup).then(|| {
            CountedLanguage {
                name: other.name(),
                color: Some(other.hex()),
            }
        }),
    }
}

fn strip_suffix_extensions(mut path: &str) -> &str {
    loop {
        if let Some(stripped) = path.strip_suffix(".bak") {
            path = stripped;
        } else if let Some(stripped) = path.strip_suffix(".example") {
            path = stripped;
        } else {
            return path;
        }
    }
}

enum PathClassification {
    Unambiguous(CountedLanguage),
    NeedsSample,
    Ignore,
}

fn classify_candidates(candidates: &[Language]) -> PathClassification {
    let mut groups = candidates.iter().copied().map(counted_language);
    let Some(first) = groups.next() else {
        return PathClassification::Ignore;
    };
    if !groups.all(|group| group == first) {
        return PathClassification::NeedsSample;
    }
    match first {
        Some(counted) => PathClassification::Unambiguous(counted),
        None => PathClassification::Ignore,
    }
}

fn classify_path(path: &str) -> PathClassification {
    let stripped = strip_suffix_extensions(path);
    let file_name = stripped.rsplit('/').next().unwrap_or(stripped);

    let by_filename = Language::from_filename(file_name);
    if !by_filename.is_empty() {
        return classify_candidates(&by_filename);
    }

    let by_glob = Language::from_glob(stripped);
    if !by_glob.is_empty() {
        return classify_candidates(&by_glob);
    }

    let ext = file_name
        .rsplit_once('.')
        .filter(|(stem, ext)| !stem.is_empty() && !ext.is_empty())
        .map(|(_, ext)| ext);

    if let Some(ext) = ext {
        let by_ext = Language::from_extension(ext);
        if !by_ext.is_empty() {
            return classify_candidates(&by_ext);
        }
        if let Some(counted) = fallback_language(stripped) {
            return PathClassification::Unambiguous(counted);
        }
        return PathClassification::Ignore;
    }

    PathClassification::NeedsSample
}

struct LanguageStat {
    size: u64,
    file_count: usize,
    color: Option<&'static str>,
}

fn record_language_stat(
    counted: CountedLanguage,
    size: u64,
    stats: &mut HashMap<&'static str, LanguageStat>,
) {
    let slot = stats.entry(counted.name).or_insert(LanguageStat {
        size: 0,
        file_count: 0,
        color: counted.color,
    });
    slot.size = slot.size.saturating_add(size);
    slot.file_count += 1;
    if slot.color.is_none() {
        slot.color = counted.color;
    }
}

fn tally_language(
    path: &str,
    size: u64,
    sample: &[u8],
    stats: &mut HashMap<&'static str, LanguageStat>,
) {
    let head = &sample[..sample.len().min(SAMPLE_READ_LIMIT)];
    if head.contains(&0) {
        return;
    }
    let counted = match Language::pick(path, head, SAMPLE_READ_LIMIT) {
        Some(lang) => counted_language(lang),
        None => fallback_language(strip_suffix_extensions(path)),
    };
    let Some(counted) = counted else {
        return;
    };
    record_language_stat(counted, size, stats);
}

struct PendingLanguageFile {
    path: String,
    oid: Oid,
    known_language: Option<CountedLanguage>,
}

struct LanguageScan {
    budget: BudgetTracker,
    stats: HashMap<&'static str, LanguageStat>,
    pending_files: Vec<PendingLanguageFile>,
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

        let mut scan = LanguageScan {
            budget: BudgetTracker::new(
                self.clock.clone(),
                self.budgets.language_timeout_micros,
                self.budgets.max_language_files,
            ),
            stats: HashMap::new(),
            pending_files: Vec::new(),
        };

        let mut level: Vec<(String, Oid)> = vec![(String::new(), root_tree)];
        let mut depth = 0usize;

        while !level.is_empty() && depth <= MAX_TREE_DEPTH && !scan.budget.is_exhausted() {
            let mut next_level: Vec<(String, Oid)> = Vec::new();
            for tree_chunk in level.chunks(LANG_TREE_BATCH) {
                if scan.budget.is_exhausted() {
                    break;
                }
                self.scan_language_tree_chunk(tree_chunk, &mut next_level, &mut scan)
                    .await?;
            }
            level = next_level;
            depth += 1;
        }

        if !scan.pending_files.is_empty() && !scan.budget.is_timed_out() {
            let remaining = std::mem::take(&mut scan.pending_files);
            self.flush_language_batch(&remaining, &mut scan).await?;
        }

        let total_size: u64 = scan.stats.values().map(|stat| stat.size).sum();
        let total_files: usize = scan
            .stats
            .values()
            .filter(|stat| stat.size > 0)
            .map(|stat| stat.file_count)
            .sum();
        let mut languages: Vec<LanguageOut> = scan
            .stats
            .into_iter()
            .filter(|(_, stat)| stat.size > 0)
            .map(|(name, stat)| LanguageOut {
                name: name.to_string(),
                size: stat.size,
                percentage: ((stat.size as f64) / (total_size as f64) * 100.0).round() as i64,
                file_count: Some(stat.file_count as i64),
                color: stat.color.map(str::to_owned),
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

    async fn scan_language_tree_chunk(
        &self,
        tree_chunk: &[(String, Oid)],
        next_level: &mut Vec<(String, Oid)>,
        scan: &mut LanguageScan,
    ) -> Result<(), ReadsError> {
        let chunk_oids: Vec<Oid> = tree_chunk.iter().map(|(_, oid)| *oid).collect();
        let loaded_trees = self.load_trees_batch(&chunk_oids).await?;

        for ((dir, _), (_, tree)) in tree_chunk.iter().zip(loaded_trees) {
            if scan.budget.is_exhausted() {
                break;
            }
            self.scan_language_tree_entries(dir, &tree.entries, next_level, scan)
                .await?;
        }

        Ok(())
    }

    async fn scan_language_tree_entries(
        &self,
        dir: &str,
        entries: &[TreeEntry],
        next_level: &mut Vec<(String, Oid)>,
        scan: &mut LanguageScan,
    ) -> Result<(), ReadsError> {
        for entry in entries {
            if scan.budget.is_exhausted() {
                break;
            }
            let path = if dir.is_empty() {
                entry.name.clone()
            } else {
                format!("{dir}/{}", entry.name)
            };

            match entry.kind {
                EntryKind::Tree => {
                    if !is_dotfile_name(&entry.name) && !is_vendor_dir(&path) && !is_doc_dir(&path)
                    {
                        next_level.push((path, entry.oid));
                    }
                }
                EntryKind::Blob | EntryKind::BlobExecutable => {
                    if is_skipped_path(&path) {
                        continue;
                    }
                    let known_language = match classify_path(&path) {
                        PathClassification::Unambiguous(counted) => Some(counted),
                        PathClassification::NeedsSample => None,
                        PathClassification::Ignore => continue,
                    };
                    if !scan.budget.tick() {
                        break;
                    }
                    scan.pending_files.push(PendingLanguageFile {
                        path,
                        oid: entry.oid,
                        known_language,
                    });
                    if scan.pending_files.len() >= LANG_FILE_BATCH {
                        let batch = std::mem::take(&mut scan.pending_files);
                        self.flush_language_batch(&batch, scan).await?;
                    }
                }
                EntryKind::Link | EntryKind::Commit => {}
            }
        }

        Ok(())
    }

    async fn flush_language_batch(
        &self,
        batch: &[PendingLanguageFile],
        scan: &mut LanguageScan,
    ) -> Result<(), ReadsError> {
        if batch.is_empty() || scan.budget.is_timed_out() {
            return Ok(());
        }

        let unique_oids = dedup_oids(&batch.iter().map(|item| item.oid).collect::<Vec<_>>());
        let headers = self.objects.headers(&unique_oids).await?;

        let sample_oids = dedup_oids(
            &batch
                .iter()
                .filter(|item| item.known_language.is_none())
                .map(|item| item.oid)
                .collect::<Vec<_>>(),
        );
        let mut to_read: Vec<(Oid, u64)> = Vec::new();
        for oid in sample_oids {
            if let Some(&(ObjectKind::Blob, size)) = headers.get(&oid)
                && size > 0
                && size <= CONTENT_SIZE_LIMIT
            {
                to_read.push((oid, size));
            }
        }

        let samples = if to_read.is_empty() {
            HashMap::new()
        } else {
            self.read_language_samples(&to_read, &scan.budget).await?
        };

        for item in batch {
            let Some(&(ObjectKind::Blob, size)) = headers.get(&item.oid) else {
                continue;
            };
            if size == 0 {
                continue;
            }
            if let Some(counted) = item.known_language {
                record_language_stat(counted, size, &mut scan.stats);
            } else if size <= CONTENT_SIZE_LIMIT {
                let Some(bytes) = samples.get(&item.oid) else {
                    continue;
                };
                tally_language(&item.path, size, bytes, &mut scan.stats);
            } else {
                tally_language(&item.path, size, &[], &mut scan.stats);
            }
        }

        Ok(())
    }

    async fn read_language_samples(
        &self,
        to_read: &[(Oid, u64)],
        budget: &BudgetTracker,
    ) -> Result<HashMap<Oid, Bytes>, ReadsError> {
        let mut samples = HashMap::with_capacity(to_read.len());
        let mut rest = to_read;

        while !rest.is_empty() && !budget.is_timed_out() {
            let batch = next_bounded_batch(
                rest,
                LANG_SAMPLE_BATCH,
                LANG_READ_BATCH_BYTES,
                |&(_, size)| Some(size),
            );
            rest = &rest[batch.len()..];
            let chunk_oids: Vec<Oid> = batch.iter().map(|&(oid, _)| oid).collect();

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

        Ok(samples)
    }
}
