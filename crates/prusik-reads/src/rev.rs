use std::collections::{HashMap, HashSet, VecDeque};

use prusik_ports::RefSnapshot;
use prusik_types::{BranchName, ObjectKind, Oid, RefName, TagName, UnixSeconds};

use crate::error::ReadsError;
use crate::objects::{Commit, MAX_TAG_DEPTH, Peeled, parse_commit, parse_tag};
use crate::wire::{
    AnnotationOut, BranchInfoOut, BranchOut, DefaultBranchOut, GetBranchParams, GetTagParams,
    ListBranchesOut, ListBranchesParams, ListRefsOut, ListRefsParams, ListTagsOut, ListTagsParams,
    RefWireOut, SignatureOut, TagInfoOut, clamp_limit, next_offset_cursor, parse_offset_cursor,
};
use crate::{DEFAULT_PAGE, GitReadEngine, LIST_REFS_DEFAULT, LIST_REFS_MAX, MAX_PAGE, dedup_oids};

const MAX_SUFFIX_OPS: usize = 64;
const MAX_ANCESTOR_STEPS: usize = 4096;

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

fn decode_branch_tip(
    name: BranchName,
    target: Oid,
    kind: ObjectKind,
    bytes: &[u8],
) -> Result<(UnixSeconds, BranchInfoOut), ReadsError> {
    match kind {
        ObjectKind::Commit => {
            let commit: Commit = parse_commit(target, bytes)?;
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
            let tag = parse_tag(target.format(), bytes)?;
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

impl GitReadEngine {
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
            .filter(|(name, _)| name.is_public())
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

        let branch_refs: Vec<(BranchName, Oid)> = snapshot
            .refs
            .iter()
            .filter_map(|(ref_name, &target)| ref_name.branch_name().map(|branch| (branch, target)))
            .collect();

        let targets: Vec<Oid> =
            dedup_oids(&branch_refs.iter().map(|(_, oid)| *oid).collect::<Vec<_>>());
        let loaded = if targets.is_empty() {
            HashMap::new()
        } else {
            self.objects
                .read_batch(&targets, crate::MAX_METADATA_OBJECT_BYTES)
                .await?
        };

        let mut branches: Vec<(UnixSeconds, BranchInfoOut)> = Vec::with_capacity(branch_refs.len());
        for (branch_name, target) in branch_refs {
            let Some((kind, bytes)) = loaded.get(&target) else {
                return Err(ReadsError::ObjectNotFound(target));
            };
            branches.push(decode_branch_tip(branch_name, target, *kind, bytes)?);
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
            .map_err(|err| err.map_domain_miss(|| ReadsError::BranchNotFound))?;
        let commit = self
            .load_commit(tip)
            .await
            .map_err(|err| err.map_domain_miss(|| ReadsError::BranchNotFound))?;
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

        let tag_refs: Vec<(TagName, Oid)> = snapshot
            .refs
            .iter()
            .filter_map(|(ref_name, &target)| ref_name.tag_name().map(|tag| (tag, target)))
            .collect();

        let mut tags = self.read_tags_batch(tag_refs).await?;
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
        let (_, info) = self
            .read_tags_batch(vec![(tag_name, target)])
            .await?
            .into_iter()
            .next()
            .ok_or(ReadsError::RefNotFound)?;

        Ok(info)
    }

    /// Resolves an optional Tangled revision spec to a publicly reachable
    /// commit OID.
    ///
    /// When `refspec` is `None` or `Some("")`, resolves `HEAD` (the
    /// repository's default branch). Hidden/reserved ref namespaces
    /// (`refs/tngl/*`, `refs/cobs/*`, `refs/atproto/*`, etc.) and raw OIDs
    /// unreachable from public refs are rejected with
    /// [`ReadsError::RefNotFound`].
    pub(crate) async fn resolve_commit(&self, refspec: Option<&str>) -> Result<Oid, ReadsError> {
        let snapshot = self.load_refs().await?;
        self.resolve_commit_with_refs(refspec, &snapshot).await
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
            .map_err(|err| err.map_domain_miss(|| ReadsError::RefNotFound))?;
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
            let ref_name = RefName::new(atom).map_err(|_| ReadsError::RefNotFound)?;
            if !ref_name.is_public() {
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
                .map_err(|err| err.map_domain_miss(|| ReadsError::RefNotFound))?;
            if steps > 1 {
                let prefetched: HashMap<Oid, Vec<Oid>> = self
                    .meta
                    .prefetch_commit_graph(&self.repo, &[commit], &[], steps.saturating_add(1))
                    .await?
                    .into_iter()
                    .map(|row| (row.oid, row.parents))
                    .collect();
                for _ in 0..steps {
                    if let Some(parents) = prefetched.get(&commit) {
                        commit = *parents.first().ok_or(ReadsError::RefNotFound)?;
                    } else {
                        commit = self
                            .commit_parent(commit, 0)
                            .await?
                            .ok_or(ReadsError::RefNotFound)?;
                    }
                }
                if !matches!(
                    self.objects.header(&commit).await?,
                    Some((ObjectKind::Commit, _))
                ) {
                    return Err(ReadsError::RefNotFound);
                }
            } else if steps == 1 {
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
                    .map_err(|err| err.map_domain_miss(|| ReadsError::RefNotFound))?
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
                    .map_err(|err| err.map_domain_miss(|| ReadsError::RefNotFound))?,
                "tree" => self
                    .peel_to_tree(base)
                    .await
                    .map_err(|err| err.map_domain_miss(|| ReadsError::RefNotFound))?,
                "blob" => match self
                    .peel(base)
                    .await
                    .map_err(|err| err.map_domain_miss(|| ReadsError::RefNotFound))?
                {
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
            .map_err(|err| err.map_domain_miss(|| ReadsError::RefNotFound))?;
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
        let parents = self.commit_parents(commit).await?;
        let Some(&parent) = parents.get(index) else {
            return Ok(None);
        };

        Ok(matches!(
            self.objects.header(&parent).await?,
            Some((ObjectKind::Commit, _))
        )
        .then_some(parent))
    }

    async fn peeled_target(&self, oid: Oid) -> Result<Option<Oid>, ReadsError> {
        match self.objects.header(&oid).await? {
            Some((ObjectKind::Tag, _)) => {
                let peeled = self.peel(oid).await?;
                Ok(Some(peeled.oid()))
            }
            Some(_) => Ok(None),
            None => Err(ReadsError::ObjectNotFound(oid)),
        }
    }

    async fn peel(&self, mut oid: Oid) -> Result<Peeled, ReadsError> {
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
                    let tag = parse_tag(oid.format(), &bytes)?;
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

    async fn peel_to_tree(&self, oid: Oid) -> Result<Oid, ReadsError> {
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

    async fn is_reachable_from_public(
        &self,
        target: Oid,
        snapshot: &RefSnapshot,
    ) -> Result<bool, ReadsError> {
        let public_oids: Vec<Oid> = dedup_oids(
            &snapshot
                .refs
                .iter()
                .filter(|(name, _)| name.is_public())
                .map(|(_, &oid)| oid)
                .collect::<Vec<_>>(),
        );
        if public_oids.is_empty() {
            return Ok(false);
        }
        if public_oids.contains(&target) {
            return Ok(true);
        }

        let headers = self.objects.headers(&public_oids).await?;
        let mut starts = Vec::new();
        let mut pending_tags: Vec<(Oid, Option<ObjectKind>)> = Vec::new();
        for oid in public_oids {
            match headers.get(&oid) {
                Some(&(ObjectKind::Commit, _)) => starts.push(oid),
                Some(&(ObjectKind::Tag, _)) => pending_tags.push((oid, Some(ObjectKind::Tag))),
                _ => {}
            }
        }

        if !pending_tags.is_empty()
            && self
                .peel_public_tag_starts(pending_tags, target, &mut starts)
                .await?
        {
            return Ok(true);
        }

        self.is_reachable_from(&starts, target).await
    }

    async fn peel_public_tag_starts(
        &self,
        mut pending_tags: Vec<(Oid, Option<ObjectKind>)>,
        target: Oid,
        starts: &mut Vec<Oid>,
    ) -> Result<bool, ReadsError> {
        let mut loaded = HashMap::new();
        for _ in 0..MAX_TAG_DEPTH {
            if pending_tags.is_empty() {
                break;
            }
            let needed: Vec<Oid> = dedup_oids(
                &pending_tags
                    .iter()
                    .map(|(oid, _)| *oid)
                    .filter(|oid| !loaded.contains_key(oid))
                    .collect::<Vec<_>>(),
            );
            if !needed.is_empty() {
                let more = self
                    .objects
                    .read_batch(&needed, crate::MAX_METADATA_OBJECT_BYTES)
                    .await?;
                loaded.extend(more);
            }

            let mut next_tags = Vec::new();
            for (oid, expected) in pending_tags {
                let Some((kind, bytes)) = loaded.get(&oid) else {
                    continue;
                };
                if let Some(want) = expected
                    && *kind != want
                {
                    continue;
                }
                match *kind {
                    ObjectKind::Commit => {
                        if oid == target {
                            return Ok(true);
                        }
                        starts.push(oid);
                    }
                    ObjectKind::Tag => {
                        let tag = parse_tag(oid.format(), bytes)?;
                        if matches!(tag.target_kind, ObjectKind::Commit | ObjectKind::Tag) {
                            next_tags.push((tag.target, Some(tag.target_kind)));
                        }
                    }
                    ObjectKind::Tree | ObjectKind::Blob => {}
                }
            }
            pending_tags = next_tags;
        }

        Ok(false)
    }

    pub(crate) async fn is_reachable_from(
        &self,
        starts: &[Oid],
        target: Oid,
    ) -> Result<bool, ReadsError> {
        let mut seen: HashSet<Oid> = HashSet::new();
        let mut frontier: Vec<Oid> = Vec::new();
        for &oid in starts {
            if oid == target {
                return Ok(true);
            }
            if seen.insert(oid) {
                frontier.push(oid);
            }
        }

        let batch_limit = self.budgets.max_object_cache_entries.max(256);
        let stop_at = [target];

        while !frontier.is_empty() {
            let mut parents_map: HashMap<Oid, Vec<Oid>> = HashMap::new();
            let rows = self
                .meta
                .prefetch_commit_graph(&self.repo, &frontier, &stop_at, batch_limit)
                .await?;
            for row in rows {
                if row.oid == target || row.parents.contains(&target) {
                    return Ok(true);
                }
                parents_map.entry(row.oid).or_insert(row.parents);
            }

            let still_missing: Vec<Oid> = frontier
                .iter()
                .copied()
                .filter(|oid| !parents_map.contains_key(oid))
                .collect();
            if !still_missing.is_empty() {
                let commits = self.load_commits_batch(&still_missing).await?;
                for commit in commits {
                    if commit.parents.contains(&target) {
                        return Ok(true);
                    }
                    parents_map.insert(commit.id, commit.parents);
                }
            }

            let mut in_mem: VecDeque<Oid> = frontier.into();
            let mut next_frontier: Vec<Oid> = Vec::new();
            while let Some(cur) = in_mem.pop_front() {
                if let Some(parents) = parents_map.remove(&cur) {
                    for parent in parents {
                        if parent == target {
                            return Ok(true);
                        }
                        if seen.insert(parent) {
                            in_mem.push_back(parent);
                        }
                    }
                } else {
                    next_frontier.push(cur);
                }
            }
            frontier = next_frontier;
        }

        Ok(false)
    }

    async fn count_reachable_commits(&self, tip: Oid) -> Result<usize, ReadsError> {
        let batch_limit = self.budgets.max_object_cache_entries.max(256);
        let mut seen: HashSet<Oid> = HashSet::from([tip]);
        let mut frontier: Vec<Oid> = vec![tip];

        while !frontier.is_empty() {
            let mut parents_map: HashMap<Oid, Vec<Oid>> = HashMap::new();
            let rows = self
                .meta
                .prefetch_commit_graph(&self.repo, &frontier, &[], batch_limit)
                .await?;
            for row in rows {
                parents_map.entry(row.oid).or_insert(row.parents);
            }

            let still_missing: Vec<Oid> = frontier
                .iter()
                .copied()
                .filter(|oid| !parents_map.contains_key(oid))
                .collect();
            if !still_missing.is_empty() {
                let commits = self.load_commits_batch(&still_missing).await?;
                for commit in commits {
                    parents_map.insert(commit.id, commit.parents);
                }
            }

            let mut in_mem: VecDeque<Oid> = frontier.into();
            let mut next_frontier: Vec<Oid> = Vec::new();
            while let Some(cur) = in_mem.pop_front() {
                if let Some(parents) = parents_map.remove(&cur) {
                    for parent in parents {
                        if seen.insert(parent) {
                            in_mem.push_back(parent);
                        }
                    }
                } else {
                    next_frontier.push(cur);
                }
            }
            frontier = next_frontier;
        }

        Ok(seen.len())
    }

    async fn read_tags_batch(
        &self,
        items: Vec<(TagName, Oid)>,
    ) -> Result<Vec<(UnixSeconds, TagInfoOut)>, ReadsError> {
        enum TagSlot {
            Resolved(UnixSeconds, TagInfoOut),
            Annotated {
                name: TagName,
                target: Oid,
                created_at: UnixSeconds,
                raw_message: String,
                annotation: AnnotationOut,
                cur_oid: Oid,
                expected_kind: Option<ObjectKind>,
                peeled: Option<(Oid, String, SignatureOut)>,
            },
        }

        if items.is_empty() {
            return Ok(Vec::new());
        }

        let targets = dedup_oids(&items.iter().map(|(_, oid)| *oid).collect::<Vec<_>>());
        let mut loaded = self
            .objects
            .read_batch(&targets, crate::MAX_METADATA_OBJECT_BYTES)
            .await?;

        let mut slots = Vec::with_capacity(items.len());
        for (name, target) in items {
            let Some((kind, bytes)) = loaded.get(&target) else {
                return Err(ReadsError::ObjectNotFound(target));
            };
            match *kind {
                ObjectKind::Tag => {
                    let tag = parse_tag(target.format(), bytes)?;
                    let created_at = tag
                        .tagger
                        .as_ref()
                        .map(|t| t.time)
                        .unwrap_or(UnixSeconds::new(0));
                    let annotation = AnnotationOut {
                        tagger: tag.tagger.as_ref().map(SignatureOut::of),
                        message: tag.message.trim_end().to_owned(),
                    };
                    let peeled = if matches!(tag.target_kind, ObjectKind::Commit | ObjectKind::Tag)
                    {
                        None
                    } else {
                        Some((target, tag.message.clone(), SignatureOut::zero()))
                    };

                    slots.push(TagSlot::Annotated {
                        name,
                        target,
                        created_at,
                        raw_message: tag.message,
                        annotation,
                        cur_oid: tag.target,
                        expected_kind: Some(tag.target_kind),
                        peeled,
                    });
                }

                ObjectKind::Commit => {
                    let commit = parse_commit(target, bytes)?;
                    let created_at = commit.committer.time;
                    slots.push(TagSlot::Resolved(
                        created_at,
                        TagInfoOut {
                            name,
                            oid: commit.id,
                            message: commit.message,
                            author: SignatureOut::of(&commit.author),
                            annotation: None,
                        },
                    ));
                }

                _ => {
                    slots.push(TagSlot::Resolved(
                        UnixSeconds::new(0),
                        TagInfoOut {
                            name,
                            oid: target,
                            message: String::new(),
                            author: SignatureOut::zero(),
                            annotation: None,
                        },
                    ));
                }
            }
        }

        for _ in 0..MAX_TAG_DEPTH {
            let mut pending_oids = Vec::new();
            let mut any_pending = false;
            for slot in &slots {
                if let TagSlot::Annotated {
                    cur_oid,
                    peeled: None,
                    ..
                } = slot
                {
                    any_pending = true;
                    if !loaded.contains_key(cur_oid) {
                        pending_oids.push(*cur_oid);
                    }
                }
            }
            if !any_pending {
                break;
            }
            if !pending_oids.is_empty() {
                let needed = dedup_oids(&pending_oids);
                let more = self
                    .objects
                    .read_batch(&needed, crate::MAX_METADATA_OBJECT_BYTES)
                    .await?;
                loaded.extend(more);
            }

            for slot in &mut slots {
                let TagSlot::Annotated {
                    target,
                    raw_message,
                    cur_oid,
                    expected_kind,
                    peeled,
                    ..
                } = slot
                else {
                    continue;
                };
                if peeled.is_some() {
                    continue;
                }
                let Some((kind, bytes)) = loaded.get(cur_oid) else {
                    *peeled = Some((*target, raw_message.clone(), SignatureOut::zero()));
                    continue;
                };
                if let Some(want) = *expected_kind
                    && *kind != want
                {
                    *peeled = Some((*target, raw_message.clone(), SignatureOut::zero()));
                    continue;
                }
                match *kind {
                    ObjectKind::Commit => {
                        let commit = parse_commit(*cur_oid, bytes)?;
                        *peeled =
                            Some((commit.id, commit.message, SignatureOut::of(&commit.author)));
                    }
                    ObjectKind::Tag => {
                        let inner = parse_tag(cur_oid.format(), bytes)?;
                        if matches!(inner.target_kind, ObjectKind::Commit | ObjectKind::Tag) {
                            *cur_oid = inner.target;
                            *expected_kind = Some(inner.target_kind);
                        } else {
                            *peeled = Some((*target, raw_message.clone(), SignatureOut::zero()));
                        }
                    }
                    ObjectKind::Tree | ObjectKind::Blob => {
                        *peeled = Some((*target, raw_message.clone(), SignatureOut::zero()));
                    }
                }
            }
        }

        let out = slots
            .into_iter()
            .map(|slot| match slot {
                TagSlot::Resolved(created_at, info) => (created_at, info),
                TagSlot::Annotated {
                    name,
                    target,
                    created_at,
                    raw_message,
                    annotation,
                    peeled,
                    ..
                } => {
                    let (oid, message, author) =
                        peeled.unwrap_or_else(|| (target, raw_message, SignatureOut::zero()));
                    (
                        created_at,
                        TagInfoOut {
                            name,
                            oid,
                            message,
                            author,
                            annotation: Some(annotation),
                        },
                    )
                }
            })
            .collect();

        Ok(out)
    }
}
