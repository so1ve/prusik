use std::collections::{HashMap, HashSet, VecDeque};

use prusik_ports::RefSnapshot;
use prusik_types::{ObjectKind, Oid, RefName};

use crate::GitReadEngine;
use crate::cache::{MAX_METADATA_OBJECT_BYTES, dedup_oids};
use crate::error::ReadsError;
use crate::objects::{MAX_TAG_DEPTH, Peeled, parse_tag};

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

fn or_ref_not_found(err: ReadsError) -> ReadsError {
    err.map_domain_miss(|| ReadsError::RefNotFound)
}

impl GitReadEngine {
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
        let commit = self.peel_to_commit(oid).await.map_err(or_ref_not_found)?;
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
        // If a public ref points directly at this OID, treat it as a public
        // ref origin so we skip redundant header lookups and reachability walks
        // for branch/tag tips and their `~N`/`^N` ancestors.
        if let Ok(oid) = Oid::from_hex(atom) {
            if snapshot
                .refs
                .iter()
                .any(|(name, &target)| name.is_public() && target == oid)
            {
                return Ok((oid, ResolvedOrigin::PublicRef));
            }
            if self.objects.header(&oid).await?.is_some() {
                return Ok((oid, ResolvedOrigin::RawOid));
            }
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

    async fn walk_first_parents(&self, mut commit: Oid, steps: usize) -> Result<Oid, ReadsError> {
        if steps == 0 {
            return Ok(commit);
        }
        let prefetched: HashMap<Oid, Vec<Oid>> = if steps > 1 {
            self.meta
                .prefetch_commit_graph(&self.repo, &[commit], &[], steps.saturating_add(1))
                .await?
                .into_iter()
                .map(|row| (row.oid, row.parents))
                .collect()
        } else {
            HashMap::new()
        };
        let mut verified = false;
        for _ in 0..steps {
            if let Some(parents) = prefetched.get(&commit) {
                commit = *parents.first().ok_or(ReadsError::RefNotFound)?;
                verified = false;
            } else {
                commit = self
                    .commit_parent(commit, 0)
                    .await?
                    .ok_or(ReadsError::RefNotFound)?;
                verified = true;
            }
        }
        if !verified
            && !matches!(
                self.objects.header(&commit).await?,
                Some((ObjectKind::Commit, _))
            )
        {
            return Err(ReadsError::RefNotFound);
        }

        Ok(commit)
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
            let commit = self.peel_to_commit(base).await.map_err(or_ref_not_found)?;
            let ancestor = self.walk_first_parents(commit, steps).await?;
            return Ok((ancestor, rem));
        }

        let rest = suffix.strip_prefix('^').ok_or(ReadsError::RefNotFound)?;
        if let Some(kind) = rest.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let target = match kind {
                "" => self
                    .peeled_target(base)
                    .await
                    .map_err(or_ref_not_found)?
                    .unwrap_or(base),
                "object" => {
                    if self.objects.header(&base).await?.is_some() {
                        base
                    } else {
                        return Err(ReadsError::RefNotFound);
                    }
                }
                "commit" => self.peel_to_commit(base).await.map_err(or_ref_not_found)?,
                "tree" => self.peel_to_tree(base).await.map_err(or_ref_not_found)?,
                "blob" => match self.peel(base).await.map_err(or_ref_not_found)? {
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

        let commit = self.peel_to_commit(base).await.map_err(or_ref_not_found)?;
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
            let Some((kind, _)) = self.objects.header(&oid).await? else {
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
                    let tag = self.load_tag(oid).await?;
                    oid = tag.target;
                    expected = Some(tag.target_kind);
                }
            }
        }

        Err(ReadsError::DepthExceeded("annotated tag chain"))
    }

    pub(crate) async fn peel_to_commit(&self, oid: Oid) -> Result<Oid, ReadsError> {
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
        let public_oids = dedup_oids(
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
        let mut pending_tags: Vec<Oid> = Vec::new();
        for oid in public_oids {
            match headers.get(&oid) {
                Some(&(ObjectKind::Commit, _)) => starts.push(oid),
                Some(&(ObjectKind::Tag, _)) => pending_tags.push(oid),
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
        mut pending_tags: Vec<Oid>,
        target: Oid,
        starts: &mut Vec<Oid>,
    ) -> Result<bool, ReadsError> {
        let mut seen_tags: HashSet<Oid> = HashSet::new();
        for _ in 0..MAX_TAG_DEPTH {
            let tag_oids: Vec<Oid> = dedup_oids(&pending_tags)
                .into_iter()
                .filter(|oid| seen_tags.insert(*oid))
                .collect();
            if tag_oids.is_empty() {
                break;
            }
            let raw_tags = self
                .objects
                .read_batch(&tag_oids, MAX_METADATA_OBJECT_BYTES)
                .await?;

            let mut stepped: Vec<(Oid, ObjectKind)> = Vec::new();
            for oid in tag_oids {
                let Some((ObjectKind::Tag, bytes)) = raw_tags.get(&oid) else {
                    continue;
                };
                let tag = parse_tag(oid.format(), bytes)?;
                if matches!(tag.target_kind, ObjectKind::Commit | ObjectKind::Tag) {
                    stepped.push((tag.target, tag.target_kind));
                }
            }
            if stepped.is_empty() {
                break;
            }

            let target_oids = dedup_oids(&stepped.iter().map(|&(oid, _)| oid).collect::<Vec<_>>());
            let target_headers = self.objects.headers(&target_oids).await?;

            let mut next_tags = Vec::new();
            for (oid, expected_kind) in stepped {
                let Some(&(actual_kind, _)) = target_headers.get(&oid) else {
                    continue;
                };
                if actual_kind != expected_kind {
                    continue;
                }
                match actual_kind {
                    ObjectKind::Commit => {
                        if oid == target {
                            return Ok(true);
                        }
                        starts.push(oid);
                    }
                    ObjectKind::Tag => next_tags.push(oid),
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

    pub(crate) async fn count_reachable_commits(
        &self,
        tip: Oid,
        tip_parents: &[Oid],
    ) -> Result<usize, ReadsError> {
        let indexed = self.meta.count_reachable_commits(&self.repo, tip).await?;
        if indexed > 0 {
            return Ok(usize::try_from(indexed).unwrap_or(usize::MAX));
        }

        // Fallback when `tip` is absent from the commit-graph index: walk
        // commit objects level-by-level in batches.
        let mut seen: HashSet<Oid> = HashSet::from([tip]);
        let mut frontier: Vec<Oid> = Vec::new();
        for &parent in tip_parents {
            if seen.insert(parent) {
                frontier.push(parent);
            }
        }
        while !frontier.is_empty() {
            let commits = self.load_commits_batch(&frontier).await?;
            let mut next_frontier = Vec::new();
            for commit in commits {
                for parent in commit.parents {
                    if seen.insert(parent) {
                        next_frontier.push(parent);
                    }
                }
            }
            frontier = next_frontier;
        }

        Ok(seen.len())
    }
}
