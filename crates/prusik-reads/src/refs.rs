use std::collections::HashMap;

use prusik_ports::ObjectData;
use prusik_types::{BranchName, ObjectKind, Oid, RefName, TagName, UnixSeconds};

use crate::cache::{MAX_METADATA_OBJECT_BYTES, dedup_oids};
use crate::error::ReadsError;
use crate::http_util::{clamp_limit, next_offset_cursor, parse_offset_cursor};
use crate::objects::{Commit, MAX_TAG_DEPTH, ParsedTag, parse_commit, parse_tag};
use crate::wire::{
    AnnotationOut, BranchInfoOut, BranchOut, DefaultBranchOut, GetBranchParams, GetTagParams,
    ListBranchesOut, ListBranchesParams, ListRefsOut, ListRefsParams, ListTagsOut, ListTagsParams,
    RefWireOut, SignatureOut, TagInfoOut,
};
use crate::{DEFAULT_PAGE, GitReadEngine, MAX_PAGE};

const LIST_REFS_DEFAULT: usize = 100;
const LIST_REFS_MAX: usize = 1000;

fn is_peelable_tag_target(kind: ObjectKind) -> bool {
    matches!(kind, ObjectKind::Commit | ObjectKind::Tag)
}

enum ParsedRefTarget {
    Commit(Commit),
    Tag(ParsedTag),
    Other,
}

impl ParsedRefTarget {
    fn parse(oid: Oid, kind: ObjectKind, bytes: &[u8]) -> Result<Self, ReadsError> {
        match kind {
            ObjectKind::Commit => Ok(Self::Commit(parse_commit(oid, bytes)?)),
            ObjectKind::Tag => Ok(Self::Tag(parse_tag(oid.format(), bytes)?)),
            ObjectKind::Tree | ObjectKind::Blob => Ok(Self::Other),
        }
    }

    fn created_at(&self) -> UnixSeconds {
        match self {
            Self::Commit(commit) => commit.committer.time,
            Self::Tag(tag) => tag
                .tagger
                .as_ref()
                .map(|t| t.time)
                .unwrap_or(UnixSeconds::new(0)),
            Self::Other => UnixSeconds::new(0),
        }
    }

    fn to_branch_info(&self, name: BranchName, target: Oid) -> BranchInfoOut {
        match self {
            Self::Commit(commit) => BranchInfoOut {
                name,
                oid: commit.id,
                message: commit.message.clone(),
                author: SignatureOut::of(&commit.author),
                committer: SignatureOut::of(&commit.committer),
            },
            Self::Tag(tag) => BranchInfoOut {
                name,
                oid: target,
                message: tag.message.trim_end().to_owned(),
                author: SignatureOut::zero(),
                committer: SignatureOut::zero(),
            },
            Self::Other => BranchInfoOut {
                name,
                oid: target,
                message: String::new(),
                author: SignatureOut::zero(),
                committer: SignatureOut::zero(),
            },
        }
    }
}

struct RankedRefsPage<N> {
    entries: Vec<(N, Oid)>,
    total: usize,
    cursor: Option<String>,
    /// Targets absent from `git_commits` that were already read and parsed
    /// while ranking timestamps.
    parsed_targets: HashMap<Oid, ParsedRefTarget>,
}

struct AnnotatedTagSlot {
    name: TagName,
    target: Oid,
    raw_message: String,
    annotation: AnnotationOut,
    cur_oid: Oid,
    expected_kind: ObjectKind,
    peeled: Option<(Oid, String, SignatureOut)>,
}

impl AnnotatedTagSlot {
    fn from_tag(name: TagName, target: Oid, tag: &ParsedTag) -> Self {
        let annotation = AnnotationOut {
            tagger: tag.tagger.as_ref().map(SignatureOut::of),
            message: tag.message.trim_end().to_owned(),
            signature: None,
        };
        let peeled = (!is_peelable_tag_target(tag.target_kind))
            .then(|| (target, tag.message.clone(), SignatureOut::zero()));
        Self {
            name,
            target,
            raw_message: tag.message.clone(),
            annotation,
            cur_oid: tag.target,
            expected_kind: tag.target_kind,
            peeled,
        }
    }

    fn fallback_unpeelable(&mut self) {
        self.peeled = Some((self.target, self.raw_message.clone(), SignatureOut::zero()));
    }

    fn into_wire(self) -> TagInfoOut {
        let (oid, message, author) = self
            .peeled
            .unwrap_or_else(|| (self.target, self.raw_message, SignatureOut::zero()));
        TagInfoOut {
            name: self.name,
            oid,
            message,
            author,
            annotation: Some(self.annotation),
        }
    }
}

enum TagSlot {
    Resolved(TagInfoOut),
    Annotated(AnnotatedTagSlot),
}

struct TagBatchPeeler {
    parsed: HashMap<Oid, ParsedRefTarget>,
    raw: HashMap<Oid, ObjectData>,
}

impl TagBatchPeeler {
    async fn resolve(
        engine: &GitReadEngine,
        items: Vec<(TagName, Oid)>,
        parsed: HashMap<Oid, ParsedRefTarget>,
    ) -> Result<Vec<TagInfoOut>, ReadsError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let mut peeler = Self {
            parsed,
            raw: HashMap::new(),
        };
        peeler.prefetch_initial(engine, &items).await?;
        let mut slots = peeler.build_slots(items)?;
        peeler.peel_annotated_slots(engine, &mut slots).await?;

        // Batch-verify signatures on any annotated tags in this page.
        let mut ann_indices = Vec::new();
        let mut ann_tags = Vec::new();
        for (idx, slot) in slots.iter().enumerate() {
            if let TagSlot::Annotated(ann) = slot
                && let Some(ParsedRefTarget::Tag(tag)) = peeler.parsed.get(&ann.target)
                && tag.raw_signature.is_some()
            {
                ann_indices.push(idx);
                ann_tags.push(tag);
            }
        }
        if !ann_tags.is_empty() {
            let verified = engine.verify_tag_signatures(&ann_tags).await;
            for (idx, sig) in ann_indices.into_iter().zip(verified) {
                if let Some(TagSlot::Annotated(ann)) = slots.get_mut(idx) {
                    ann.annotation.signature = sig;
                }
            }
        }

        Ok(slots
            .into_iter()
            .map(|slot| match slot {
                TagSlot::Resolved(info) => info,
                TagSlot::Annotated(ann) => ann.into_wire(),
            })
            .collect())
    }

    /// Batch-fetches unfetched direct targets (indexed lightweight commits on
    /// the page) together with the first peel target of any already-parsed
    /// annotated tag in a single RPC.
    async fn prefetch_initial(
        &mut self,
        engine: &GitReadEngine,
        items: &[(TagName, Oid)],
    ) -> Result<(), ReadsError> {
        let mut needed = Vec::new();
        for &(_, target) in items {
            match self.parsed.get(&target) {
                Some(ParsedRefTarget::Tag(tag)) => {
                    if is_peelable_tag_target(tag.target_kind)
                        && !self.parsed.contains_key(&tag.target)
                    {
                        needed.push(tag.target);
                    }
                }
                Some(_) => {}
                None => needed.push(target),
            }
        }
        if !needed.is_empty() {
            let unique = dedup_oids(&needed);
            self.raw = engine
                .objects
                .read_batch(&unique, MAX_METADATA_OBJECT_BYTES)
                .await?;
        }

        Ok(())
    }

    fn ensure_parsed_target(&mut self, target: Oid) -> Result<&ParsedRefTarget, ReadsError> {
        if !self.parsed.contains_key(&target) {
            let Some((kind, bytes)) = self.raw.remove(&target) else {
                return Err(ReadsError::ObjectNotFound(target));
            };
            let parsed = ParsedRefTarget::parse(target, kind, &bytes)?;
            self.parsed.insert(target, parsed);
        }

        self.parsed
            .get(&target)
            .ok_or(ReadsError::ObjectNotFound(target))
    }

    fn build_slots(&mut self, items: Vec<(TagName, Oid)>) -> Result<Vec<TagSlot>, ReadsError> {
        let mut slots = Vec::with_capacity(items.len());
        for (name, target) in items {
            let slot = match self.ensure_parsed_target(target)? {
                ParsedRefTarget::Tag(tag) => {
                    TagSlot::Annotated(AnnotatedTagSlot::from_tag(name, target, tag))
                }
                ParsedRefTarget::Commit(commit) => TagSlot::Resolved(TagInfoOut {
                    name,
                    oid: commit.id,
                    message: commit.message.clone(),
                    author: SignatureOut::of(&commit.author),
                    annotation: None,
                }),
                ParsedRefTarget::Other => TagSlot::Resolved(TagInfoOut {
                    name,
                    oid: target,
                    message: String::new(),
                    author: SignatureOut::zero(),
                    annotation: None,
                }),
            };
            slots.push(slot);
        }

        Ok(slots)
    }

    async fn peel_annotated_slots(
        &mut self,
        engine: &GitReadEngine,
        slots: &mut [TagSlot],
    ) -> Result<(), ReadsError> {
        for _ in 0..MAX_TAG_DEPTH {
            let mut missing_oids = Vec::new();
            let mut any_pending = false;
            for slot in slots.iter() {
                if let TagSlot::Annotated(ann) = slot
                    && ann.peeled.is_none()
                {
                    any_pending = true;
                    if !self.parsed.contains_key(&ann.cur_oid)
                        && !self.raw.contains_key(&ann.cur_oid)
                    {
                        missing_oids.push(ann.cur_oid);
                    }
                }
            }
            if !any_pending {
                break;
            }
            if !missing_oids.is_empty() {
                let needed = dedup_oids(&missing_oids);
                let more = engine
                    .objects
                    .read_batch(&needed, MAX_METADATA_OBJECT_BYTES)
                    .await?;
                self.raw.extend(more);
            }

            for slot in slots.iter_mut() {
                if let TagSlot::Annotated(ann) = slot
                    && ann.peeled.is_none()
                {
                    self.advance_annotated(ann)?;
                }
            }
        }

        Ok(())
    }

    fn advance_annotated(&mut self, ann: &mut AnnotatedTagSlot) -> Result<(), ReadsError> {
        let oid = ann.cur_oid;
        if !self.parsed.contains_key(&oid) {
            let Some((kind, bytes)) = self.raw.get(&oid) else {
                ann.fallback_unpeelable();
                return Ok(());
            };
            if *kind != ann.expected_kind {
                ann.fallback_unpeelable();
                return Ok(());
            }
            let parsed = ParsedRefTarget::parse(oid, *kind, bytes)?;
            self.parsed.insert(oid, parsed);
            self.raw.remove(&oid);
        }

        match (self.parsed.get(&oid), ann.expected_kind) {
            (Some(ParsedRefTarget::Commit(commit)), ObjectKind::Commit) => {
                ann.peeled = Some((
                    commit.id,
                    commit.message.clone(),
                    SignatureOut::of(&commit.author),
                ));
            }
            (Some(ParsedRefTarget::Tag(inner)), ObjectKind::Tag)
                if is_peelable_tag_target(inner.target_kind) =>
            {
                ann.cur_oid = inner.target;
                ann.expected_kind = inner.target_kind;
            }
            _ => ann.fallback_unpeelable(),
        }

        Ok(())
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

    async fn rank_and_paginate_refs<N: Ord>(
        &self,
        refs: Vec<(N, Oid)>,
        limit: usize,
        offset: usize,
    ) -> Result<RankedRefsPage<N>, ReadsError> {
        if refs.is_empty() {
            return Ok(RankedRefsPage {
                entries: Vec::new(),
                total: 0,
                cursor: None,
                parsed_targets: HashMap::new(),
            });
        }

        let targets = dedup_oids(&refs.iter().map(|(_, oid)| *oid).collect::<Vec<_>>());
        let mut timestamps: HashMap<Oid, UnixSeconds> = self
            .meta
            .prefetch_commit_graph(&self.repo, &targets, &targets, targets.len())
            .await?
            .into_iter()
            .map(|row| (row.oid, UnixSeconds::new(row.committer_time)))
            .collect();

        let missing_targets: Vec<Oid> = targets
            .into_iter()
            .filter(|oid| !timestamps.contains_key(oid))
            .collect();
        let mut parsed_targets = HashMap::with_capacity(missing_targets.len());
        if !missing_targets.is_empty() {
            let loaded = self
                .objects
                .read_batch(&missing_targets, MAX_METADATA_OBJECT_BYTES)
                .await?;
            for oid in missing_targets {
                let Some((kind, bytes)) = loaded.get(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                let parsed = ParsedRefTarget::parse(oid, *kind, bytes)?;
                timestamps.insert(oid, parsed.created_at());
                parsed_targets.insert(oid, parsed);
            }
        }

        let mut ranked: Vec<(UnixSeconds, N, Oid)> = refs
            .into_iter()
            .map(|(name, target)| {
                let created_at = timestamps
                    .get(&target)
                    .copied()
                    .unwrap_or(UnixSeconds::new(0));
                (created_at, name, target)
            })
            .collect();
        ranked.sort_by(|(t_a, name_a, _), (t_b, name_b, _)| {
            t_b.cmp(t_a).then_with(|| name_a.cmp(name_b))
        });

        let total = ranked.len();
        let entries = ranked
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, name, target)| (name, target))
            .collect();

        Ok(RankedRefsPage {
            entries,
            total,
            cursor: next_offset_cursor(offset, limit, total),
            parsed_targets,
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

        let mut ranked = self
            .rank_and_paginate_refs(branch_refs, limit, offset)
            .await?;

        let page_needed = dedup_oids(
            &ranked
                .entries
                .iter()
                .map(|(_, oid)| *oid)
                .filter(|oid| !ranked.parsed_targets.contains_key(oid))
                .collect::<Vec<_>>(),
        );
        if !page_needed.is_empty() {
            let loaded = self
                .objects
                .read_batch(&page_needed, MAX_METADATA_OBJECT_BYTES)
                .await?;
            for oid in page_needed {
                let Some((kind, bytes)) = loaded.get(&oid) else {
                    return Err(ReadsError::ObjectNotFound(oid));
                };
                ranked
                    .parsed_targets
                    .insert(oid, ParsedRefTarget::parse(oid, *kind, bytes)?);
            }
        }

        let mut branches = Vec::with_capacity(ranked.entries.len());
        for (name, target) in ranked.entries {
            let Some(parsed) = ranked.parsed_targets.get(&target) else {
                return Err(ReadsError::ObjectNotFound(target));
            };
            branches.push(parsed.to_branch_info(name, target));
        }

        Ok(ListBranchesOut {
            branches,
            cursor: ranked.cursor,
            total: ranked.total,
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
        let total_commits = self.count_reachable_commits(tip, &commit.parents).await?;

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

        let ranked = self.rank_and_paginate_refs(tag_refs, limit, offset).await?;
        let tags = TagBatchPeeler::resolve(self, ranked.entries, ranked.parsed_targets).await?;

        Ok(ListTagsOut {
            tags,
            cursor: ranked.cursor,
            total: ranked.total,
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

        TagBatchPeeler::resolve(self, vec![(tag_name, target)], HashMap::new())
            .await?
            .into_iter()
            .next()
            .ok_or(ReadsError::RefNotFound)
    }
}
