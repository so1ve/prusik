use std::collections::{HashSet, VecDeque};

use prusik_ports::{RefSnapshot, RepoMetaStore};
use prusik_types::{BranchName, ObjectKind, Oid, RefName, RepoPath, TagName, UnixSeconds};

use crate::error::ReadsError;
use crate::objects::{Commit, MAX_TAG_DEPTH, Peeled, parse_commit, parse_tag};
use crate::wire::{
    AnnotationOut, BranchInfoOut, BranchOut, DefaultBranchOut, GetBranchParams, GetTagParams,
    ListBranchesOut, ListBranchesParams, ListRefsOut, ListRefsParams, ListTagsOut, ListTagsParams,
    RefWireOut, SignatureOut, TagInfoOut, clamp_limit, next_offset_cursor, parse_offset_cursor,
};
use crate::{
    DEFAULT_PAGE, GitObjectReader, GitReadEngine, LIST_REFS_DEFAULT, LIST_REFS_MAX, MAX_PAGE,
};

const MAX_SUFFIX_OPS: usize = 64;
const MAX_ANCESTOR_STEPS: usize = 4096;

/// Returns `true` if `name` is a publicly visible Git reference (`refs/heads/*`
/// or `refs/tags/*`).
///
/// Hidden/internal namespaces (`refs/tngl/*`, `refs/cobs/*`,
/// `refs/cob-checkpoints/*`, `refs/atproto/*`, `refs/hidden/*`, `refs/knot/*`)
/// are never public.
pub fn is_public_ref(name: &RefName) -> bool {
    name.is_head() || name.is_tag()
}

/// Returns `true` if a raw ref or revspec explicitly targets a reserved/hidden
/// namespace.
pub fn is_reserved_ref(raw: &str) -> bool {
    let trimmed = raw.trim_start_matches('/');
    let rest = trimmed
        .strip_prefix("refs/")
        .unwrap_or(trimmed)
        .trim_start_matches('/');
    matches!(
        rest.split(['/', '^', '~', ':', '@']).next(),
        Some("tngl" | "cobs" | "cob-checkpoints" | "hidden" | "atproto" | "knot")
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedOrigin {
    PublicRef,
    RawOid,
}

fn parse_count(raw: &str) -> Option<usize> {
    match raw {
        "" => Some(1),
        s if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
}

fn is_valid_revspec_chars(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains("..")
        && !raw.contains("@{")
        && raw
            .chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && c != '\0')
}

impl<R, M> GitReadEngine<R, M>
where
    R: GitObjectReader,
    M: RepoMetaStore,
{
    /// Lists public Git references (`refs/heads/*`, `refs/tags/*`) sorted
    /// lexicographically with offset cursor pagination and `defaultBranch`
    /// metadata.
    pub async fn list_refs(&self, params: ListRefsParams) -> Result<ListRefsOut, ReadsError> {
        let limit = clamp_limit(params.limit, LIST_REFS_DEFAULT, LIST_REFS_MAX);
        let offset = parse_offset_cursor(params.cursor.as_deref())?;
        let snapshot = self.load_refs().await?;

        let public_refs: Vec<(&RefName, Oid)> = snapshot
            .refs
            .iter()
            .filter(|(name, _)| is_public_ref(name))
            .map(|(name, &oid)| (name, oid))
            .collect();

        let total = public_refs.len();
        let refs = public_refs
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(name, sha)| RefWireOut {
                name: name.clone(),
                sha,
            })
            .collect();

        let default_head_ref = snapshot.default_branch.head_ref();
        let default_branch =
            snapshot
                .refs
                .get(&default_head_ref)
                .copied()
                .map(|head| DefaultBranchOut {
                    name: default_head_ref,
                    head: Some(head),
                });

        Ok(ListRefsOut {
            refs,
            cursor: next_offset_cursor(offset, limit, total),
            default_branch,
        })
    }

    /// Lists all branches (`refs/heads/*`) sorted by commit time descending,
    /// then branch name ascending, with pagination and `defaultBranch`.
    pub async fn list_branches(
        &self,
        params: ListBranchesParams,
    ) -> Result<ListBranchesOut, ReadsError> {
        let limit = clamp_limit(params.limit, DEFAULT_PAGE, MAX_PAGE);
        let offset = parse_offset_cursor(params.cursor.as_deref())?;
        let snapshot = self.load_refs().await?;

        let mut branches: Vec<(UnixSeconds, BranchInfoOut)> = Vec::new();
        for (ref_name, &target) in &snapshot.refs {
            let Some(branch_name) = ref_name.branch_name() else {
                continue;
            };
            let (created_at, info) = self.read_branch_tip(branch_name, target).await?;
            branches.push((created_at, info));
        }

        branches.sort_by(|(t_a, a), (t_b, b)| t_b.cmp(t_a).then_with(|| a.name.cmp(&b.name)));
        let total = branches.len();
        let page = branches
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, info)| info)
            .collect();

        Ok(ListBranchesOut {
            branches: page,
            cursor: next_offset_cursor(offset, limit, total),
            total,
            default_branch: Some(snapshot.default_branch),
        })
    }

    /// Returns metadata and total reachable commit count for a single branch.
    pub async fn get_branch(&self, params: GetBranchParams) -> Result<BranchOut, ReadsError> {
        if params.name.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing name parameter".to_string(),
            ));
        }
        let branch = BranchName::new(&params.name)
            .map_err(|err| ReadsError::InvalidRequest(err.to_string()))?;
        let snapshot = self.load_refs().await?;
        let target = snapshot
            .refs
            .get(&branch.head_ref())
            .copied()
            .ok_or(ReadsError::BranchNotFound)?;
        let tip = self
            .peel_to_commit(target)
            .await
            .map_err(|_| ReadsError::BranchNotFound)?;
        let commit = self
            .load_commit(tip)
            .await
            .map_err(|_| ReadsError::BranchNotFound)?;
        let total_commits = self.count_reachable_commits(tip).await?;
        Ok(BranchOut {
            name: branch,
            hash: target,
            message: commit.message,
            author: SignatureOut::of(&commit.author),
            total_commits,
        })
    }

    /// Lists all tags (`refs/tags/*`) sorted by creation time descending, then
    /// tag name ascending.
    pub async fn list_tags(&self, params: ListTagsParams) -> Result<ListTagsOut, ReadsError> {
        let limit = clamp_limit(params.limit, DEFAULT_PAGE, MAX_PAGE);
        let offset = parse_offset_cursor(params.cursor.as_deref())?;
        let snapshot = self.load_refs().await?;

        let mut tags: Vec<(UnixSeconds, TagInfoOut)> = Vec::new();
        for (ref_name, &target) in &snapshot.refs {
            let Some(tag_name) = ref_name.tag_name() else {
                continue;
            };
            let (created_at, info) = self.read_tag_info(tag_name, target).await?;
            tags.push((created_at, info));
        }

        tags.sort_by(|(t_a, a), (t_b, b)| t_b.cmp(t_a).then_with(|| a.name.cmp(&b.name)));
        let total = tags.len();
        let page = tags
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, info)| info)
            .collect();

        Ok(ListTagsOut {
            tags: page,
            cursor: next_offset_cursor(offset, limit, total),
            total,
        })
    }

    /// Returns metadata for a single tag (accepting either `v1.0.0` or
    /// `refs/tags/v1.0.0`).
    pub async fn get_tag(&self, params: GetTagParams) -> Result<TagInfoOut, ReadsError> {
        if params.tag.is_empty() {
            return Err(ReadsError::InvalidRequest(
                "missing tag parameter".to_string(),
            ));
        }
        let short = params.tag.strip_prefix("refs/tags/").unwrap_or(&params.tag);
        let tag_name =
            TagName::new(short).map_err(|err| ReadsError::InvalidRequest(err.to_string()))?;
        let snapshot = self.load_refs().await?;
        let target = snapshot
            .refs
            .get(&tag_name.tag_ref())
            .copied()
            .ok_or(ReadsError::RefNotFound)?;
        let (_, info) = self.read_tag_info(tag_name, target).await?;
        Ok(info)
    }

    /// Resolves an optional Tangled revision spec to a publicly reachable
    /// commit OID.
    ///
    /// When `refspec` is `None` or `Some("")`, resolves `HEAD` (the
    /// repository's default branch). Hidden/reserved ref namespaces
    /// (`refs/tngl/*`, `refs/cobs/*`, `refs/atproto/*`, etc.) and
    /// raw OIDs unreachable from public refs are rejected with
    /// [`ReadsError::RefNotFound`].
    pub async fn resolve_commit(&self, refspec: Option<&str>) -> Result<Oid, ReadsError> {
        let snapshot = self.load_refs().await?;
        self.resolve_commit_with_refs(refspec, &snapshot).await
    }

    /// Resolves a revision spec (including optional `rev:path`) to an object
    /// OID.
    ///
    /// Rejects hidden/reserved ref namespaces and verifies commit reachability
    /// for raw OIDs.
    pub async fn resolve_rev(&self, refspec: &str) -> Result<Oid, ReadsError> {
        if !is_valid_revspec_chars(refspec) {
            return Err(ReadsError::RefNotFound);
        }
        let snapshot = self.load_refs().await?;
        if let Some((rev, path)) = refspec.split_once(':') {
            let (base_oid, origin) = self.resolve_chain(&snapshot, rev).await?;
            if origin == ResolvedOrigin::RawOid
                && let Ok(commit) = self.peel_to_commit(base_oid).await
                && !self.is_reachable_from_public(commit, &snapshot).await?
            {
                return Err(ReadsError::RefNotFound);
            }
            let tree = self
                .peel_to_tree(base_oid)
                .await
                .map_err(|_| ReadsError::RefNotFound)?;
            if path.is_empty() {
                return Ok(tree);
            }
            let repo_path = RepoPath::new(path).map_err(|_| ReadsError::PathNotFound)?;
            let entry = self
                .entry_at_root(tree, &repo_path)
                .await?
                .ok_or(ReadsError::PathNotFound)?;
            return Ok(entry.oid);
        }
        let (oid, origin) = self.resolve_chain(&snapshot, refspec).await?;
        if origin == ResolvedOrigin::RawOid
            && let Ok(commit) = self.peel_to_commit(oid).await
            && !self.is_reachable_from_public(commit, &snapshot).await?
        {
            return Err(ReadsError::RefNotFound);
        }
        Ok(oid)
    }

    pub(crate) async fn resolve_commit_with_refs(
        &self,
        refspec: Option<&str>,
        snapshot: &RefSnapshot,
    ) -> Result<Oid, ReadsError> {
        let spec = match refspec {
            None | Some("") => "HEAD",
            Some(s) => s,
        };
        if !is_valid_revspec_chars(spec) || spec.contains(':') {
            return Err(ReadsError::RefNotFound);
        }
        let (oid, origin) = self.resolve_chain(snapshot, spec).await?;
        let commit = self
            .peel_to_commit(oid)
            .await
            .map_err(|_| ReadsError::RefNotFound)?;
        if origin == ResolvedOrigin::RawOid
            && !self.is_reachable_from_public(commit, snapshot).await?
        {
            return Err(ReadsError::RefNotFound);
        }
        Ok(commit)
    }

    async fn resolve_chain(
        &self,
        snapshot: &RefSnapshot,
        raw: &str,
    ) -> Result<(Oid, ResolvedOrigin), ReadsError> {
        let mut rest = raw;
        let mut ops: Vec<&str> = Vec::new();
        while let Some(at) = rest.rfind(['~', '^']) {
            ops.push(&rest[at..]);
            rest = &rest[..at];
            if ops.len() > MAX_SUFFIX_OPS {
                return Err(ReadsError::RefNotFound);
            }
        }

        let (mut current, origin) = self.resolve_atom(snapshot, rest).await?;
        let mut remaining_steps = MAX_ANCESTOR_STEPS;
        for op in ops.into_iter().rev() {
            let (next, rem) = self.apply_suffix(current, remaining_steps, op).await?;
            current = next;
            remaining_steps = rem;
        }
        Ok((current, origin))
    }

    async fn resolve_atom(
        &self,
        snapshot: &RefSnapshot,
        atom: &str,
    ) -> Result<(Oid, ResolvedOrigin), ReadsError> {
        if atom.is_empty() || atom.starts_with('/') {
            return Err(ReadsError::RefNotFound);
        }

        if atom == "HEAD" {
            let head_ref = snapshot.default_branch.head_ref();
            let oid = snapshot
                .refs
                .get(&head_ref)
                .copied()
                .ok_or(ReadsError::RefNotFound)?;
            return Ok((oid, ResolvedOrigin::PublicRef));
        }

        if atom.starts_with("refs/") {
            if is_reserved_ref(atom) {
                return Err(ReadsError::RefNotFound);
            }
            let ref_name = RefName::new(atom).map_err(|_| ReadsError::RefNotFound)?;
            if !is_public_ref(&ref_name) {
                return Err(ReadsError::RefNotFound);
            }
            let oid = snapshot
                .refs
                .get(&ref_name)
                .copied()
                .ok_or(ReadsError::RefNotFound)?;
            return Ok((oid, ResolvedOrigin::PublicRef));
        }

        // Check full hex OID (40 chars SHA-1 or 64 chars SHA-256).
        if let Ok(oid) = Oid::from_hex(atom)
            && self.objects.header(&oid).await?.is_some()
        {
            return Ok((oid, ResolvedOrigin::RawOid));
        }

        // Public short refs: tags before branches (matches Git & knot2).
        for prefix in ["refs/tags/", "refs/heads/"] {
            if let Ok(ref_name) = RefName::new(format!("{prefix}{atom}"))
                && let Some(&oid) = snapshot.refs.get(&ref_name)
            {
                return Ok((oid, ResolvedOrigin::PublicRef));
            }
        }

        Err(ReadsError::RefNotFound)
    }

    async fn apply_suffix(
        &self,
        base: Oid,
        budget: usize,
        suffix: &str,
    ) -> Result<(Oid, usize), ReadsError> {
        if let Some(rest) = suffix.strip_prefix('~') {
            let steps = parse_count(rest).ok_or(ReadsError::RefNotFound)?;
            let rem = budget.checked_sub(steps).ok_or(ReadsError::RefNotFound)?;
            let mut commit = self
                .peel_to_commit(base)
                .await
                .map_err(|_| ReadsError::RefNotFound)?;
            for _ in 0..steps {
                commit = self
                    .commit_parent(commit, 0)
                    .await?
                    .ok_or(ReadsError::RefNotFound)?;
            }
            return Ok((commit, rem));
        }

        let rest = suffix.strip_prefix('^').ok_or(ReadsError::RefNotFound)?;
        if let Some(kind) = rest.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let target = match kind {
                "" => self
                    .peeled_target(base)
                    .await
                    .map_err(|_| ReadsError::RefNotFound)?
                    .unwrap_or(base),
                "object" => {
                    if self.objects.header(&base).await?.is_some() {
                        base
                    } else {
                        return Err(ReadsError::RefNotFound);
                    }
                }
                "commit" => self
                    .peel_to_commit(base)
                    .await
                    .map_err(|_| ReadsError::RefNotFound)?,
                "tree" => self
                    .peel_to_tree(base)
                    .await
                    .map_err(|_| ReadsError::RefNotFound)?,
                "blob" => match self.peel(base).await.map_err(|_| ReadsError::RefNotFound)? {
                    Peeled::Blob(blob) => blob,
                    _ => return Err(ReadsError::RefNotFound),
                },
                "tag" => match self.objects.header(&base).await? {
                    Some((ObjectKind::Tag, _)) => base,
                    _ => return Err(ReadsError::RefNotFound),
                },
                _ => return Err(ReadsError::RefNotFound),
            };
            return Ok((target, budget));
        }

        let commit = self
            .peel_to_commit(base)
            .await
            .map_err(|_| ReadsError::RefNotFound)?;
        match parse_count(rest).ok_or(ReadsError::RefNotFound)? {
            0 => Ok((commit, budget)),
            n => {
                let rem = budget.checked_sub(1).ok_or(ReadsError::RefNotFound)?;
                let parent = self
                    .commit_parent(commit, n - 1)
                    .await?
                    .ok_or(ReadsError::RefNotFound)?;
                Ok((parent, rem))
            }
        }
    }

    async fn commit_parent(&self, commit: Oid, index: usize) -> Result<Option<Oid>, ReadsError> {
        if let Some(row) = self.meta.get_commit(&self.repo, commit).await? {
            let Some(&parent) = row.parents.get(index) else {
                return Ok(None);
            };
            return Ok(matches!(
                self.objects.header(&parent).await?,
                Some((ObjectKind::Commit, _))
            )
            .then_some(parent));
        }
        let parsed = self.load_commit(commit).await?;
        let Some(&parent) = parsed.parents.get(index) else {
            return Ok(None);
        };
        Ok(matches!(
            self.objects.header(&parent).await?,
            Some((ObjectKind::Commit, _))
        )
        .then_some(parent))
    }

    pub(crate) async fn peeled_target(&self, oid: Oid) -> Result<Option<Oid>, ReadsError> {
        match self.objects.header(&oid).await? {
            Some((ObjectKind::Tag, _)) => {
                let peeled = self.peel(oid).await?;
                Ok(Some(peeled.oid()))
            }
            Some(_) => Ok(None),
            None => Err(ReadsError::ObjectNotFound(oid)),
        }
    }

    pub(crate) async fn peel(&self, mut oid: Oid) -> Result<Peeled, ReadsError> {
        let mut expected: Option<ObjectKind> = None;
        for _ in 0..MAX_TAG_DEPTH {
            let Some((kind, bytes)) = self
                .objects
                .read(&oid, crate::MAX_METADATA_OBJECT_BYTES)
                .await?
            else {
                return Err(ReadsError::ObjectNotFound(oid));
            };
            if let Some(want) = expected
                && kind != want
            {
                return Err(ReadsError::ObjectType {
                    oid,
                    expected: want,
                    actual: kind,
                });
            }
            match kind {
                ObjectKind::Commit => return Ok(Peeled::Commit(oid)),
                ObjectKind::Tree => return Ok(Peeled::Tree(oid)),
                ObjectKind::Blob => return Ok(Peeled::Blob(oid)),
                ObjectKind::Tag => {
                    let tag = parse_tag(oid, &bytes)?;
                    oid = tag.target;
                    expected = Some(tag.target_kind);
                }
            }
        }
        Err(ReadsError::DepthExceeded("annotated tag chain"))
    }

    pub(crate) async fn peel_to_commit(&self, oid: Oid) -> Result<Oid, ReadsError> {
        // Fast check via header if already a commit (avoids reading tag chain).
        if matches!(
            self.objects.header(&oid).await?,
            Some((ObjectKind::Commit, _))
        ) {
            return Ok(oid);
        }
        match self.peel(oid).await? {
            Peeled::Commit(commit) => Ok(commit),
            other => Err(ReadsError::ObjectType {
                oid,
                expected: ObjectKind::Commit,
                actual: other.kind(),
            }),
        }
    }

    pub(crate) async fn peel_to_tree(&self, oid: Oid) -> Result<Oid, ReadsError> {
        match self.peel(oid).await? {
            Peeled::Tree(tree) => Ok(tree),
            Peeled::Commit(commit) => self.commit_tree(commit).await,
            Peeled::Blob(_) => Err(ReadsError::ObjectType {
                oid,
                expected: ObjectKind::Tree,
                actual: ObjectKind::Blob,
            }),
        }
    }

    pub(crate) async fn is_reachable_from_public(
        &self,
        target: Oid,
        snapshot: &RefSnapshot,
    ) -> Result<bool, ReadsError> {
        let mut queue: VecDeque<Oid> = VecDeque::new();
        let mut seen: HashSet<Oid> = HashSet::new();

        for (ref_name, &tip_oid) in &snapshot.refs {
            if !is_public_ref(ref_name) {
                continue;
            }
            let Ok(commit) = self.peel_to_commit(tip_oid).await else {
                continue;
            };
            if commit == target {
                return Ok(true);
            }
            if seen.insert(commit) {
                queue.push_back(commit);
            }
        }

        while let Some(current) = queue.pop_front() {
            let parents = self.commit_parents(current).await?;
            for parent in parents {
                if parent == target {
                    return Ok(true);
                }
                if seen.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }

        Ok(false)
    }

    async fn count_reachable_commits(&self, tip: Oid) -> Result<usize, ReadsError> {
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut stack: Vec<Oid> = vec![tip];
        while let Some(current) = stack.pop() {
            if !seen.insert(current) {
                continue;
            }
            let parents = self.commit_parents(current).await?;
            stack.extend(parents);
        }
        Ok(seen.len())
    }

    async fn read_branch_tip(
        &self,
        name: BranchName,
        target: Oid,
    ) -> Result<(UnixSeconds, BranchInfoOut), ReadsError> {
        let Some((kind, bytes)) = self
            .objects
            .read(&target, crate::MAX_METADATA_OBJECT_BYTES)
            .await?
        else {
            return Err(ReadsError::ObjectNotFound(target));
        };
        match kind {
            ObjectKind::Commit => {
                let commit: Commit = parse_commit(target, &bytes)?;
                let created_at = commit.committer.time;
                Ok((
                    created_at,
                    BranchInfoOut {
                        name,
                        oid: commit.id,
                        message: commit.message,
                        author: SignatureOut::of(&commit.author),
                        committer: SignatureOut::of(&commit.committer),
                    },
                ))
            }
            ObjectKind::Tag => {
                let tag = parse_tag(target, &bytes)?;
                let created_at = tag
                    .tagger
                    .as_ref()
                    .map(|t| t.time)
                    .unwrap_or(UnixSeconds::new(0));
                Ok((
                    created_at,
                    BranchInfoOut {
                        name,
                        oid: target,
                        message: tag.message.trim_end().to_owned(),
                        author: SignatureOut::zero(),
                        committer: SignatureOut::zero(),
                    },
                ))
            }
            _ => Ok((
                UnixSeconds::new(0),
                BranchInfoOut {
                    name,
                    oid: target,
                    message: String::new(),
                    author: SignatureOut::zero(),
                    committer: SignatureOut::zero(),
                },
            )),
        }
    }

    async fn read_tag_info(
        &self,
        name: TagName,
        target: Oid,
    ) -> Result<(UnixSeconds, TagInfoOut), ReadsError> {
        let Some((kind, bytes)) = self
            .objects
            .read(&target, crate::MAX_METADATA_OBJECT_BYTES)
            .await?
        else {
            return Err(ReadsError::ObjectNotFound(target));
        };
        match kind {
            ObjectKind::Tag => {
                let tag = parse_tag(target, &bytes)?;
                let created_at = tag
                    .tagger
                    .as_ref()
                    .map(|t| t.time)
                    .unwrap_or(UnixSeconds::new(0));
                let annotation = Some(AnnotationOut {
                    tagger: tag.tagger.as_ref().map(SignatureOut::of),
                    message: tag.message.trim_end().to_owned(),
                });
                let (oid, message, author) = match self.peel_to_commit(tag.target).await {
                    Ok(commit_oid) => match self.load_commit(commit_oid).await {
                        Ok(commit) => (commit.id, commit.message, SignatureOut::of(&commit.author)),
                        Err(_) => (target, tag.message, SignatureOut::zero()),
                    },
                    Err(_) => (target, tag.message, SignatureOut::zero()),
                };
                Ok((
                    created_at,
                    TagInfoOut {
                        name,
                        oid,
                        message,
                        author,
                        annotation,
                    },
                ))
            }
            ObjectKind::Commit => {
                let commit = parse_commit(target, &bytes)?;
                let created_at = commit.committer.time;
                Ok((
                    created_at,
                    TagInfoOut {
                        name,
                        oid: commit.id,
                        message: commit.message,
                        author: SignatureOut::of(&commit.author),
                        annotation: None,
                    },
                ))
            }
            _ => Ok((
                UnixSeconds::new(0),
                TagInfoOut {
                    name,
                    oid: target,
                    message: String::new(),
                    author: SignatureOut::zero(),
                    annotation: None,
                },
            )),
        }
    }
}
