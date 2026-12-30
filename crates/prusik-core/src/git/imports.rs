//! Repository fork, external Git smart-HTTP import, retry, and import status
//! (`org.tangled.repo.getImportStatus`).

use std::collections::BTreeMap;

use bytes::Bytes;
use percent_encoding::percent_decode_str;
use prusik_git::{RemoteDiscovery, discover_remote_refs, ingest_pack, pack_object_key};
use prusik_ports::{
    CommitRow, HostedRepo, ImportState, PackLocation, PackMeta, PortError, PushCommitTx,
    PutOptions, RecordWrite, RecordWriteKind, RefSnapshot, RefUpdate, RemoteSyncAuth,
    RemoteSyncKind, RemoteSyncRequest, RepoPatch, SwapCondition,
};
use prusik_social::{ManifestSource, RefsRecord, git_refs_collection};
use prusik_types::{
    AccountDid, BranchName, ImportStatusKind, ObjectFormat, Oid, RecordRkey, RefName,
    RefTransition, RepoDid, Visibility, WireError,
};
use serde_json::json;
use url::Url;

use super::compute::{RemoteFetchOptions, fetch_remote_pack_and_refs};
use crate::KnotService;
use crate::http_types::{
    CoreError, CoreRequest, CoreResponse, CoreResult, url_is_https_or_loopback,
};

pub const GET_IMPORT_STATUS_NSID: &str = "org.tangled.repo.getImportStatus";

const GENERIC_IMPORT_REASON: &str =
    "the import from the source didn't finish; the repo owner can see details";
const PRIVATE_FORK_SOURCE_PREFIX: &str = "private-fork:";

/// Validated source plan prepared before creating a repository.
pub enum PreparedSource {
    LocalFork {
        source_repo: HostedRepo,
        is_private_source: bool,
    },
    RemoteGit {
        clean_url: Url,
        auth: RemoteSyncAuth,
        kind: RemoteSyncKind,
        is_authenticated: bool,
        prefetched: Option<RemoteDiscovery>,
    },
}

fn has_userinfo(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

fn extract_external_credentials(uri: &Url) -> CoreResult<(Url, RemoteSyncAuth, bool)> {
    if !url_is_https_or_loopback(uri) {
        return Err(CoreError::new(WireError::invalid_request(
            "external source must be an https URL",
        )));
    }
    if uri.query().is_some() || uri.fragment().is_some() {
        return Err(CoreError::new(WireError::invalid_request(
            "external source URL cannot contain query parameters or fragments",
        )));
    }

    let mut clean = uri.clone();
    if !has_userinfo(uri) {
        return Ok((clean, RemoteSyncAuth::None, false));
    }

    let username = percent_decode_str(uri.username())
        .decode_utf8()
        .map_err(|_| {
            CoreError::new(WireError::invalid_request(
                "external source username is not valid UTF-8",
            ))
        })?
        .into_owned();
    if username.contains(':') {
        return Err(CoreError::new(WireError::invalid_request(
            "external source Basic auth username cannot contain ':'",
        )));
    }
    let password = match uri.password() {
        Some(raw) => percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| {
                CoreError::new(WireError::invalid_request(
                    "external source password is not valid UTF-8",
                ))
            })?
            .into_owned(),
        None => String::new(),
    };
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    Ok((clean, RemoteSyncAuth::Basic { username, password }, true))
}

impl KnotService {
    /// Validates a `createRepo` `source` before creating the destination repo,
    /// returning both the execution plan and the sanitized [`ManifestSource`]
    /// to persist in `org.tangled.repo.manifest`.
    pub(crate) async fn validate_and_prepare_source(
        &self,
        source: &ManifestSource,
        destination: Visibility,
        actor: &AccountDid,
    ) -> CoreResult<(PreparedSource, Option<ManifestSource>)> {
        match source {
            ManifestSource::Tangled { did } => {
                if let Some(local) = self.registry.get_repo(did).await? {
                    let can_read = self.can_read_repo_as_member(&local, Some(actor)).await?;
                    if !can_read {
                        return Err(CoreError::new(WireError::repo_not_found(
                            "repository not found on this knot",
                        )));
                    }
                    let is_private_source = local.visibility == Visibility::Private;
                    if is_private_source && destination != Visibility::Private {
                        return Err(CoreError::new(WireError::invalid_request(
                            "a fork of a private repository has to be private",
                        )));
                    }
                    let stored_source = (!is_private_source).then(|| source.clone());
                    Ok((
                        PreparedSource::LocalFork {
                            source_repo: local,
                            is_private_source,
                        },
                        stored_source,
                    ))
                } else {
                    let identity = self
                        .identities
                        .resolve(self.http.as_ref(), &AccountDid::from(did))
                        .await?;
                    let base_endpoint = identity
                        .knot_endpoint
                        .as_ref()
                        .or(identity.pds.as_ref())
                        .ok_or_else(|| {
                            CoreError::new(WireError::invalid_request(
                                "resolved remote Tangled repository has neither #tangled_knot nor #atproto_pds endpoint",
                            ))
                        })?
                        .as_str()
                        .trim_end_matches('/');
                    let url =
                        Url::parse(&format!("{base_endpoint}/{}", did.as_str())).map_err(|_| {
                            CoreError::new(WireError::invalid_request(
                                "resolved remote Tangled repository has invalid knot endpoint",
                            ))
                        })?;
                    Ok((
                        PreparedSource::RemoteGit {
                            clean_url: url,
                            auth: RemoteSyncAuth::None,
                            kind: RemoteSyncKind::Fork,
                            is_authenticated: false,
                            prefetched: None,
                        },
                        Some(source.clone()),
                    ))
                }
            }
            ManifestSource::External { uri } => {
                let (clean_url, auth, is_authenticated) = extract_external_credentials(uri)?;
                if is_authenticated && destination != Visibility::Private {
                    return Err(CoreError::new(WireError::invalid_request(
                        "importing from an authenticated source requires a private repository",
                    )));
                }
                let stored_source = (!is_authenticated).then(|| ManifestSource::External {
                    uri: clean_url.clone(),
                });
                Ok((
                    PreparedSource::RemoteGit {
                        clean_url,
                        auth,
                        kind: RemoteSyncKind::Import,
                        is_authenticated,
                        prefetched: None,
                    },
                    stored_source,
                ))
            }
        }
    }

    /// Resolves the destination repository's [`ObjectFormat`] before creating
    /// `HostedRepo`: inherits `source_repo.object_format` for local forks and
    /// best-effort discovers the remote's `object-format` capability (caching
    /// the [`RemoteDiscovery`] so `execute_prepared_source` reuses it).
    pub(crate) async fn resolve_source_object_format(
        &self,
        prepared: &mut PreparedSource,
    ) -> ObjectFormat {
        match prepared {
            PreparedSource::LocalFork { source_repo, .. } => source_repo.object_format,
            PreparedSource::RemoteGit {
                clean_url,
                auth,
                prefetched,
                ..
            } => {
                if let Some(disc) = prefetched.as_ref() {
                    return disc.object_format;
                }
                if self.config.compute_offload.is_none()
                    && let Ok(disc) =
                        discover_remote_refs(self.http.as_ref(), clean_url, auth).await
                {
                    let fmt = disc.object_format;
                    *prefetched = Some(disc);
                    return fmt;
                }
                self.config.default_object_format
            }
        }
    }

    /// Executes a validated fork or remote Git import into `dest_repo` and
    /// updates its [`ImportState`].
    pub(crate) async fn execute_prepared_source(
        &self,
        dest_repo: &HostedRepo,
        prepared: PreparedSource,
    ) -> CoreResult<()> {
        match prepared {
            PreparedSource::LocalFork {
                source_repo,
                is_private_source,
            } => {
                let source_url = if is_private_source {
                    format!("{PRIVATE_FORK_SOURCE_PREFIX}{}", source_repo.did)
                } else {
                    format!(
                        "{}/{}",
                        self.config.service_url.as_str().trim_end_matches('/'),
                        source_repo.did
                    )
                };
                self.set_import_state(
                    &dest_repo.did,
                    &source_url,
                    ImportStatusKind::Fetching,
                    None,
                )
                .await?;

                match self.copy_local_repo_data(&source_repo, dest_repo).await {
                    Ok(()) => {
                        self.set_import_state(
                            &dest_repo.did,
                            &source_url,
                            ImportStatusKind::Present,
                            None,
                        )
                        .await?;
                        self.sync_repo_storage_bytes(&dest_repo.did).await;
                        Ok(())
                    }
                    Err(err) => {
                        let reason = if is_private_source {
                            GENERIC_IMPORT_REASON.to_owned()
                        } else {
                            err.to_string()
                        };
                        if let Err(state_err) = self
                            .set_import_state(
                                &dest_repo.did,
                                &source_url,
                                ImportStatusKind::Failed,
                                Some(reason),
                            )
                            .await
                        {
                            tracing::warn!(
                                repo = %dest_repo.did,
                                error = %state_err,
                                "failed to record local fork failure state"
                            );
                        }
                        if is_private_source {
                            Err(CoreError::new(WireError::repo_not_found(
                                "repository not found on this knot",
                            )))
                        } else {
                            Err(err)
                        }
                    }
                }
            }
            PreparedSource::RemoteGit {
                clean_url,
                auth,
                kind,
                is_authenticated: _,
                prefetched,
            } => {
                let source_url = clean_url.as_str().to_owned();
                self.set_import_state(
                    &dest_repo.did,
                    &source_url,
                    ImportStatusKind::Fetching,
                    None,
                )
                .await?;

                let res = self
                    .fetch_and_apply_remote(dest_repo, &clean_url, &auth, kind, prefetched)
                    .await;
                match res {
                    Ok(()) => {
                        self.set_import_state(
                            &dest_repo.did,
                            &source_url,
                            ImportStatusKind::Present,
                            None,
                        )
                        .await?;
                        self.sync_repo_storage_bytes(&dest_repo.did).await;
                    }
                    Err(err) => {
                        tracing::warn!(
                            repo = %dest_repo.did,
                            source_url = %source_url,
                            error = %err,
                            "remote repository import failed"
                        );
                        self.set_import_state(
                            &dest_repo.did,
                            &source_url,
                            ImportStatusKind::Failed,
                            Some(err.to_string()),
                        )
                        .await?;
                    }
                }
                Ok(())
            }
        }
    }

    async fn set_import_state(
        &self,
        repo: &RepoDid,
        source_url: &str,
        status: ImportStatusKind,
        message: Option<String>,
    ) -> CoreResult<()> {
        match self
            .meta
            .put_import_state(
                repo,
                ImportState {
                    repo: repo.clone(),
                    source_url: source_url.to_owned(),
                    status,
                    message,
                    updated_at: self.now_unix_seconds(),
                },
            )
            .await
        {
            Ok(()) | Err(PortError::Unsupported(_)) => Ok(()),
            Err(err) => Err(CoreError::from(err)),
        }
    }

    async fn copy_local_repo_data(&self, source: &HostedRepo, dest: &HostedRepo) -> CoreResult<()> {
        let src_refs = self.meta.list_refs(&source.did).await?;
        let public_refs: BTreeMap<RefName, Oid> = src_refs
            .refs
            .into_iter()
            .filter(|(name, _)| name.is_head() || name.is_tag())
            .collect();

        if public_refs.is_empty() {
            return Ok(());
        }

        let reader = self.pack_reader(source);
        let wants: Vec<Oid> = public_refs.values().copied().collect();
        let built = prusik_git::build_pack(
            &reader,
            &prusik_git::PackBuildRequest {
                wants: wants.clone(),
                haves: Vec::new(),
                filter: prusik_git::FetchFilter::None,
                shallow: Vec::new(),
                deepen: prusik_git::DeepenSpec::default(),
            },
        )
        .await?;

        self.install_imported_pack_and_refs(
            dest,
            built.pack_bytes,
            source.object_format,
            public_refs,
            Some(src_refs.default_branch),
        )
        .await
    }

    async fn fetch_and_apply_remote(
        &self,
        dest: &HostedRepo,
        clean_url: &Url,
        auth: &RemoteSyncAuth,
        kind: RemoteSyncKind,
        prefetched: Option<RemoteDiscovery>,
    ) -> CoreResult<()> {
        // Delegate to ComputeOffload::run_remote_sync when configured and
        // supported.
        if let Some(offload) = &self.config.compute_offload {
            let req = RemoteSyncRequest {
                repo_did: dest.did.clone(),
                source_url: clean_url.as_str().to_owned(),
                kind,
                object_format: Some(dest.object_format),
                auth: auth.clone(),
                ref_prefixes: vec![
                    "HEAD".to_owned(),
                    "refs/heads/".to_owned(),
                    "refs/tags/".to_owned(),
                ],
                limits: self.config.pack_limits,
            };
            match offload.run_remote_sync(req).await {
                Ok(summary) => {
                    if summary.object_format != dest.object_format {
                        return Err(CoreError::new(WireError::invalid_request(format!(
                            "remote repository object format ({}) does not match destination format ({})",
                            summary.object_format, dest.object_format
                        ))));
                    }
                    let public_refs: BTreeMap<RefName, Oid> = summary
                        .refs
                        .into_iter()
                        .filter(|(name, _)| name.is_head() || name.is_tag())
                        .collect();
                    let (pack_meta, objects, commits) = match summary.pack {
                        Some(p) => (
                            Some(self.make_active_pack_meta(
                                p.pack_id,
                                p.byte_size,
                                p.object_count,
                                None,
                            )),
                            p.objects,
                            p.commits,
                        ),
                        None => (None, Vec::new(), Vec::new()),
                    };
                    return self
                        .commit_imported_state(
                            dest,
                            pack_meta,
                            objects,
                            commits,
                            public_refs,
                            summary.default_branch,
                        )
                        .await;
                }
                Err(PortError::Unsupported(_)) => {}
                Err(err) => return Err(CoreError::from(err)),
            }
        }

        let fetched = fetch_remote_pack_and_refs(
            self.http.as_ref(),
            clean_url,
            auth,
            RemoteFetchOptions {
                expected_format: Some(dest.object_format),
                ref_prefixes: &[],
                public_heads_and_tags_only: true,
                limits: &self.config.pack_limits,
                prefetched,
            },
        )
        .await?;

        let Some(pack_bytes) = fetched.pack_bytes else {
            if let Some(branch) = fetched.default_branch {
                let patch = RepoPatch {
                    default_branch: Some(branch),
                    ..RepoPatch::default()
                };
                self.meta.update_repo(&dest.did, patch.clone()).await?;
                self.registry.update_repo(&dest.did, patch).await?;
            }
            return Ok(());
        };

        self.install_imported_pack_and_refs(
            dest,
            pack_bytes,
            fetched.object_format,
            fetched.refs,
            fetched.default_branch,
        )
        .await
    }

    async fn install_imported_pack_and_refs(
        &self,
        dest: &HostedRepo,
        pack_bytes: Bytes,
        object_format: ObjectFormat,
        public_refs: BTreeMap<RefName, Oid>,
        default_branch: Option<BranchName>,
    ) -> CoreResult<()> {
        if object_format != dest.object_format {
            return Err(CoreError::new(WireError::invalid_request(format!(
                "imported pack object format ({object_format}) does not match destination format ({})",
                dest.object_format
            ))));
        }
        self.enforce_storage_quota(dest, pack_bytes.len() as u64)
            .await?;

        let required_targets: Vec<Oid> = public_refs.values().copied().collect();
        let pack_id = self.next_tid().to_string();
        let ingested = ingest_pack(
            &pack_bytes,
            &pack_id,
            object_format,
            self.config.pack_limits,
            None,
            &required_targets,
        )
        .await?;

        let byte_size = ingested.pack_bytes.len() as u64;
        let inline_bytes = if byte_size <= self.config.inline_pack_threshold_bytes {
            Some(ingested.pack_bytes)
        } else {
            let key = pack_object_key(&dest.did, &pack_id);
            self.objects
                .put(&key, ingested.pack_bytes, PutOptions::default())
                .await?;
            None
        };
        let pack_meta =
            self.make_active_pack_meta(pack_id, byte_size, ingested.object_count, inline_bytes);

        self.commit_imported_state(
            dest,
            Some(pack_meta),
            ingested.objects,
            ingested.commits,
            public_refs,
            default_branch,
        )
        .await
    }

    async fn commit_imported_state(
        &self,
        dest: &HostedRepo,
        pack: Option<PackMeta>,
        objects: Vec<PackLocation>,
        commits: Vec<CommitRow>,
        public_refs: BTreeMap<RefName, Oid>,
        default_branch: Option<BranchName>,
    ) -> CoreResult<()> {
        let current = self.meta.list_refs(&dest.did).await?;
        let mut ref_updates = Vec::with_capacity(public_refs.len());
        let mut next_refs = current.refs.clone();
        for (name, new_oid) in public_refs {
            match current.refs.get(&name).copied() {
                None => {
                    ref_updates.push(RefUpdate {
                        name: name.clone(),
                        transition: RefTransition::Create { new: new_oid },
                    });
                    next_refs.insert(name, new_oid);
                }
                Some(old) if old != new_oid => {
                    ref_updates.push(RefUpdate {
                        name: name.clone(),
                        transition: RefTransition::Advance { old, new: new_oid },
                    });
                    next_refs.insert(name, new_oid);
                }
                Some(_) => {}
            }
        }

        let effective_branch = default_branch
            .clone()
            .unwrap_or_else(|| current.default_branch.clone());
        let snapshot = RefSnapshot {
            default_branch: effective_branch.clone(),
            refs: next_refs,
        };
        let refs_record = RefsRecord::from_snapshot(&snapshot);
        let refs_body = refs_record.to_record_body()?;
        let writes = vec![RecordWrite {
            collection: git_refs_collection(),
            rkey: RecordRkey::self_key(),
            swap: SwapCondition::Any,
            kind: RecordWriteKind::Put {
                cid: refs_body.cid(),
                body: Bytes::from(refs_body.into_bytes()),
            },
            social: None,
            version: None,
        }];
        let prepared = self
            .prepare_at_commit(&dest.did, dest.visibility, &writes)
            .await?;

        self.meta
            .commit_push(
                &dest.did,
                PushCommitTx {
                    ref_updates,
                    new_default_branch: default_branch.clone(),
                    pack,
                    objects,
                    commits,
                    record_writes: writes,
                    at_commit: Some(prepared.signed),
                    outbox: prepared.notify.outbox.clone(),
                },
            )
            .await?;

        if let Some(branch) = default_branch {
            let patch = RepoPatch {
                default_branch: Some(branch),
                ..RepoPatch::default()
            };
            self.registry.update_repo(&dest.did, patch).await?;
        }

        self.deliver_commit_notifications(&dest.did, dest.visibility, &prepared.notify)
            .await;
        Ok(())
    }

    /// `GET /xrpc/org.tangled.repo.getImportStatus?repo=<RepoDid>`
    pub(crate) async fn get_import_status(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let raw = req
            .query_param("repo")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CoreError::new(WireError::invalid_request("missing repo parameter")))?;
        let hosted = self.lookup_repo_xrpc(&raw, false).await?;
        let (actor, verified_link) = self
            .authenticate_reader_for_repo(req, &hosted.did, GET_IMPORT_STATUS_NSID)
            .await?;
        self.require_xrpc_read_for_method(
            &hosted,
            actor.as_ref(),
            Some(GET_IMPORT_STATUS_NSID),
            false,
        )
        .await?;

        let state = match self.meta.get_import_state(&hosted.did).await {
            Ok(s) => s,
            Err(PortError::Unsupported(_)) => None,
            Err(err) => return Err(CoreError::from(err)),
        };

        let trusted = actor
            .as_ref()
            .is_some_and(|a| a == &hosted.owner || self.is_admin(a));

        let mut out = json!({});
        if let Some(job) = state {
            out["status"] = json!(job.status.as_str());
            if let Some(raw_reason) = job.message {
                let is_private_fork = job.source_url.starts_with(PRIVATE_FORK_SOURCE_PREFIX);
                let visible_reason = if trusted && !is_private_fork {
                    raw_reason
                } else {
                    GENERIC_IMPORT_REASON.to_owned()
                };
                out["reason"] = json!(visible_reason);
            }
        }

        let mut resp = CoreResponse::ok_json(&out);
        if let Some(link) = verified_link {
            resp = Self::apply_link_headers(resp, &link);
        }
        Ok(resp)
    }
}
