//! Pure HTTP-free domain logic for repository forks, external Git smart-HTTP
//! imports, retries, and import status (`org.tangled.repo.getImportStatus`).

use std::collections::BTreeMap;

use bytes::Bytes;
use percent_encoding::percent_decode_str;
use prusik_git::{
    DEFAULT_INLINE_PACK_THRESHOLD_BYTES, DeepenSpec, FetchFilter, PackBuildRequest,
    RemoteDiscovery, build_pack, discover_remote_refs, ingest_pack, pack_object_key,
};
use prusik_ports::{
    CommitRow, HostedRepo, ImportState, LocalForkRequest, PackLocation, PackMeta, PackState,
    PutOptions, RefSnapshot, RefUpdate, RemoteSyncAuth, RemoteSyncRequest, RemoteSyncSummary,
    RepoPatch,
};
use prusik_social::ManifestSource;
use prusik_types::{
    AccountDid, BranchName, ImportStatusKind, ObjectFormat, Oid, RefName, RefTransition, RepoDid,
    Visibility, WireError,
};
use serde::Serialize;
use url::Url;

use crate::KnotService;
use crate::access::policy;
use crate::domain::compute::{self, RemoteFetchOptions, fetch_remote_pack_and_refs};
use crate::domain::spaces;
use crate::http_types::{CoreResult, url_is_https_or_loopback};
use crate::store::commit::RefsPushCommit;

const GENERIC_IMPORT_REASON: &str =
    "the import from the source didn't finish; the repo owner can see details";
const PRIVATE_FORK_SOURCE_PREFIX: &str = "private-fork:";

/// Validated source plan prepared before creating a destination repository.
pub enum PreparedSource {
    LocalFork {
        source_repo: HostedRepo,
        is_private_source: bool,
    },
    RemoteGit {
        clean_url: Url,
        auth: RemoteSyncAuth,
        prefetched: Option<RemoteDiscovery>,
    },
}

/// Response payload for `org.tangled.repo.getImportStatus`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ImportStatusOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn has_userinfo(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

fn extract_external_credentials(uri: &Url) -> CoreResult<(Url, RemoteSyncAuth)> {
    if !url_is_https_or_loopback(uri) {
        return Err(WireError::invalid_request(
            "external source must be an https URL",
        ));
    }
    if uri.query().is_some() || uri.fragment().is_some() {
        return Err(WireError::invalid_request(
            "external source URL cannot contain query parameters or fragments",
        ));
    }

    let mut clean = uri.clone();
    if !has_userinfo(uri) {
        return Ok((clean, RemoteSyncAuth::None));
    }

    let username = percent_decode_str(uri.username())
        .decode_utf8()
        .map_err(|_| WireError::invalid_request("external source username is not valid UTF-8"))?
        .into_owned();
    if username.contains(':') {
        return Err(WireError::invalid_request(
            "external source Basic auth username cannot contain ':'",
        ));
    }
    let password = match uri.password() {
        Some(raw) => percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| WireError::invalid_request("external source password is not valid UTF-8"))?
            .into_owned(),
        None => String::new(),
    };
    let _ = clean.set_username("");
    let _ = clean.set_password(None);

    Ok((clean, RemoteSyncAuth::Basic { username, password }))
}

fn active_pack_meta(
    svc: &KnotService,
    pack_id: String,
    byte_size: u64,
    object_count: u64,
    inline_bytes: Option<Bytes>,
) -> PackMeta {
    PackMeta {
        pack_id,
        level: 0,
        byte_size,
        object_count,
        inline_bytes,
        state: PackState::Active,
        created_at_secs: svc.clock.now_unix_seconds(),
    }
}

/// Validates a `createRepo` `source` before creating the destination repo,
/// returning both the execution plan and the sanitized [`ManifestSource`]
/// to persist in `org.tangled.repo.manifest`.
pub async fn validate_and_prepare_source(
    svc: &KnotService,
    source: &ManifestSource,
    destination: Visibility,
    actor: &AccountDid,
) -> CoreResult<(PreparedSource, Option<ManifestSource>)> {
    match source {
        ManifestSource::Tangled { did } => {
            if let Some(local) = svc.registry.get_repo(did).await? {
                let can_read = policy::can_read_repo_as_member(svc, &local, Some(actor)).await?;
                if !can_read {
                    return Err(WireError::repo_not_found(
                        "repository not found on this knot",
                    ));
                }
                let is_private_source = local.visibility == Visibility::Private;
                if is_private_source && destination != Visibility::Private {
                    return Err(WireError::invalid_request(
                        "a fork of a private repository has to be private",
                    ));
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
                let identity = svc
                    .identities
                    .resolve(svc.http.as_ref(), &AccountDid::from(did))
                    .await?;
                let base_endpoint = identity
                    .knot_endpoint
                    .as_ref()
                    .or(identity.pds.as_ref())
                    .ok_or_else(|| {
                        WireError::invalid_request(
                            "resolved remote Tangled repository has neither #tangled_knot nor #atproto_pds endpoint",
                        )
                    })?
                    .as_str()
                    .trim_end_matches('/');
                let url =
                    Url::parse(&format!("{base_endpoint}/{}", did.as_str())).map_err(|_| {
                        WireError::invalid_request(
                            "resolved remote Tangled repository has invalid knot endpoint",
                        )
                    })?;

                Ok((
                    PreparedSource::RemoteGit {
                        clean_url: url,
                        auth: RemoteSyncAuth::None,
                        prefetched: None,
                    },
                    Some(source.clone()),
                ))
            }
        }
        ManifestSource::External { uri } => {
            let (clean_url, auth) = extract_external_credentials(uri)?;
            let is_authenticated = !matches!(auth, RemoteSyncAuth::None);
            if is_authenticated && destination != Visibility::Private {
                return Err(WireError::invalid_request(
                    "importing from an authenticated source requires a private repository",
                ));
            }
            let stored_source = (!is_authenticated).then(|| ManifestSource::External {
                uri: clean_url.clone(),
            });

            Ok((
                PreparedSource::RemoteGit {
                    clean_url,
                    auth,
                    prefetched: None,
                },
                stored_source,
            ))
        }
    }
}

/// Resolves the destination repository's [`ObjectFormat`] before creating
/// [`HostedRepo`]: inherits `source_repo.object_format` for local forks and
/// best-effort discovers the remote's `object-format` capability (caching
/// [`RemoteDiscovery`] so [`execute_prepared_source`] reuses it).
pub async fn resolve_source_object_format(
    svc: &KnotService,
    prepared: &mut PreparedSource,
) -> ObjectFormat {
    match prepared {
        PreparedSource::LocalFork { source_repo, .. } => source_repo.object_format,
        PreparedSource::RemoteGit {
            clean_url,
            auth,
            prefetched,
        } => {
            if let Some(disc) = prefetched.as_ref() {
                return disc.object_format;
            }
            if let Ok(disc) = discover_remote_refs(svc.http.as_ref(), clean_url, auth).await {
                let fmt = disc.object_format;
                *prefetched = Some(disc);
                return fmt;
            }
            svc.config.default_object_format
        }
    }
}

/// Executes a validated fork or remote Git import into `dest_repo` and updates
/// its [`ImportState`].
pub async fn execute_prepared_source(
    svc: &KnotService,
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
                    svc.config.service_url.as_str().trim_end_matches('/'),
                    source_repo.did
                )
            };
            set_import_state(
                svc,
                &dest_repo.did,
                &source_url,
                ImportStatusKind::Fetching,
                None,
            )
            .await?;

            match copy_local_repo_data(svc, &source_repo, dest_repo).await {
                Ok(()) => {
                    set_import_state(
                        svc,
                        &dest_repo.did,
                        &source_url,
                        ImportStatusKind::Present,
                        None,
                    )
                    .await?;
                    svc.sync_repo_storage_bytes(&dest_repo.did).await;
                    Ok(())
                }
                Err(err) => {
                    let reason = if is_private_source {
                        GENERIC_IMPORT_REASON.to_owned()
                    } else {
                        err.to_string()
                    };
                    if let Err(state_err) = set_import_state(
                        svc,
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
                        Err(WireError::repo_not_found(
                            "repository not found on this knot",
                        ))
                    } else {
                        Err(err)
                    }
                }
            }
        }
        PreparedSource::RemoteGit {
            clean_url,
            auth,
            prefetched,
        } => {
            let source_url = clean_url.as_str().to_owned();
            set_import_state(
                svc,
                &dest_repo.did,
                &source_url,
                ImportStatusKind::Fetching,
                None,
            )
            .await?;

            let res = fetch_and_apply_remote(svc, dest_repo, &clean_url, &auth, prefetched).await;
            match res {
                Ok(()) => {
                    set_import_state(
                        svc,
                        &dest_repo.did,
                        &source_url,
                        ImportStatusKind::Present,
                        None,
                    )
                    .await?;
                    svc.sync_repo_storage_bytes(&dest_repo.did).await;
                }
                Err(err) => {
                    tracing::warn!(
                        repo = %dest_repo.did,
                        source_url = %source_url,
                        error = %err,
                        "remote repository import failed"
                    );
                    set_import_state(
                        svc,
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

/// Returns the current import status for `repo`
/// (`org.tangled.repo.getImportStatus`), redacting failure details for callers
/// other than the repository owner or a knot admin (and always redacting
/// private-fork failure reasons).
pub async fn get_import_status(
    svc: &KnotService,
    repo: &HostedRepo,
    actor: Option<&AccountDid>,
) -> CoreResult<ImportStatusOut> {
    let state = svc.meta.get_import_state(&repo.did).await?;
    let trusted = actor.is_some_and(|a| a == &repo.owner || svc.is_admin(a));

    let Some(job) = state else {
        return Ok(ImportStatusOut::default());
    };

    let reason = job.message.map(|raw_reason| {
        let is_private_fork = job.source_url.starts_with(PRIVATE_FORK_SOURCE_PREFIX);
        if trusted && !is_private_fork {
            raw_reason
        } else {
            GENERIC_IMPORT_REASON.to_owned()
        }
    });

    Ok(ImportStatusOut {
        status: Some(job.status.as_str().to_owned()),
        reason,
    })
}

async fn set_import_state(
    svc: &KnotService,
    repo: &RepoDid,
    source_url: &str,
    status: ImportStatusKind,
    message: Option<String>,
) -> CoreResult<()> {
    svc.meta
        .put_import_state(
            repo,
            ImportState {
                repo: repo.clone(),
                source_url: source_url.to_owned(),
                status,
                message,
                updated_at: svc.now_unix_seconds(),
            },
        )
        .await?;
    Ok(())
}

async fn copy_local_repo_data(
    svc: &KnotService,
    source: &HostedRepo,
    dest: &HostedRepo,
) -> CoreResult<()> {
    if let Some(offload) = &svc.config.compute_offload
        && compute::repo_exceeds_local_pack_budget(svc, &source.did).await?
    {
        let snapshot_key = compute::stage_git_snapshot(svc, &source.did).await?;
        let offload_res = offload
            .run_local_fork(LocalForkRequest {
                source_repo_did: source.did.clone(),
                dest_repo_did: dest.did.clone(),
                object_format: source.object_format,
                snapshot_key: snapshot_key.clone(),
            })
            .await;
        compute::delete_staged_objects_best_effort(svc, &source.did, &[snapshot_key]).await;
        let summary = offload_res?;
        return apply_offloaded_sync_summary(svc, dest, summary).await;
    }

    let src_refs = svc.meta.list_refs(&source.did).await?;
    let public_refs: BTreeMap<RefName, Oid> = src_refs
        .refs
        .into_iter()
        .filter(|(name, _)| name.is_head() || name.is_tag())
        .collect();

    if public_refs.is_empty() {
        return Ok(());
    }

    let reader = svc.pack_reader(source);
    let wants: Vec<Oid> = public_refs.values().copied().collect();
    let built = build_pack(
        &reader,
        &PackBuildRequest {
            wants,
            haves: Vec::new(),
            filter: FetchFilter::None,
            shallow: Vec::new(),
            deepen: DeepenSpec::default(),
        },
    )
    .await?;

    install_imported_pack_and_refs(
        svc,
        dest,
        built.pack_bytes,
        source.object_format,
        public_refs,
        Some(src_refs.default_branch),
    )
    .await
}

struct ImportedPack {
    meta: PackMeta,
    objects: Vec<PackLocation>,
    commits: Vec<CommitRow>,
    index_key: Option<String>,
}

async fn apply_offloaded_sync_summary(
    svc: &KnotService,
    dest: &HostedRepo,
    summary: RemoteSyncSummary,
) -> CoreResult<()> {
    let remote_pack_key = summary.pack.as_ref().and_then(|p| {
        let canonical = pack_object_key(&dest.did, &p.pack_id);
        p.pack_key
            .as_deref()
            .filter(|k| *k == canonical)
            .map(|_| canonical)
    });
    let index_key = summary.pack.as_ref().and_then(|p| p.index_key.clone());

    let res = async {
        if summary.object_format != dest.object_format {
            return Err(WireError::invalid_request(format!(
                "remote repository object format ({}) does not match destination format ({})",
                summary.object_format, dest.object_format
            )));
        }
        if let Some(pack) = &summary.pack {
            svc.enforce_storage_quota(dest, pack.byte_size).await?;
        }
        let public_refs: BTreeMap<RefName, Oid> = summary
            .refs
            .into_iter()
            .filter(|(name, _)| name.is_head() || name.is_tag())
            .collect();
        let imported_pack = summary.pack.map(|p| ImportedPack {
            meta: active_pack_meta(svc, p.pack_id, p.byte_size, p.object_count, None),
            objects: p.objects,
            commits: p.commits,
            index_key: p.index_key,
        });
        commit_imported_state(
            svc,
            dest,
            imported_pack,
            public_refs,
            summary.default_branch,
        )
        .await
    }
    .await;

    let mut cleanup_keys = Vec::new();
    if let Some(key) = index_key {
        cleanup_keys.push(key);
    }
    if res.is_err()
        && let Some(key) = remote_pack_key
    {
        cleanup_keys.push(key);
    }
    compute::delete_staged_objects_best_effort(svc, &dest.did, &cleanup_keys).await;

    res
}

async fn fetch_and_apply_remote(
    svc: &KnotService,
    dest: &HostedRepo,
    clean_url: &Url,
    auth: &RemoteSyncAuth,
    prefetched: Option<RemoteDiscovery>,
) -> CoreResult<()> {
    if let Some(offload) = &svc.config.compute_offload {
        let req = RemoteSyncRequest {
            repo_did: dest.did.clone(),
            source_url: clean_url.as_str().to_owned(),
            object_format: Some(dest.object_format),
            auth: auth.clone(),
            ref_prefixes: vec![
                "HEAD".to_owned(),
                "refs/heads/".to_owned(),
                "refs/tags/".to_owned(),
            ],
        };
        let summary = offload.run_remote_sync(req).await?;
        return apply_offloaded_sync_summary(svc, dest, summary).await;
    }

    let fetched = fetch_remote_pack_and_refs(
        svc.http.as_ref(),
        clean_url,
        auth,
        RemoteFetchOptions {
            expected_format: Some(dest.object_format),
            ref_prefixes: &[],
            public_heads_and_tags_only: true,
            limits: &svc.config.pack_limits,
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
            svc.meta.update_repo(&dest.did, patch.clone()).await?;
            svc.registry.update_repo(&dest.did, patch).await?;
        }
        return Ok(());
    };

    install_imported_pack_and_refs(
        svc,
        dest,
        pack_bytes,
        fetched.object_format,
        fetched.refs,
        fetched.default_branch,
    )
    .await
}

async fn install_imported_pack_and_refs(
    svc: &KnotService,
    dest: &HostedRepo,
    pack_bytes: Bytes,
    object_format: ObjectFormat,
    public_refs: BTreeMap<RefName, Oid>,
    default_branch: Option<BranchName>,
) -> CoreResult<()> {
    if object_format != dest.object_format {
        return Err(WireError::invalid_request(format!(
            "imported pack object format ({object_format}) does not match destination format ({})",
            dest.object_format
        )));
    }
    svc.enforce_storage_quota(dest, pack_bytes.len() as u64)
        .await?;

    let required_targets: Vec<Oid> = public_refs.values().copied().collect();
    let pack_id = svc.next_tid().to_string();
    let ingested = ingest_pack(
        &pack_bytes,
        &pack_id,
        object_format,
        svc.config.pack_limits,
        None,
        &required_targets,
    )
    .await?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let (inline_bytes, remote_pack_key) = if byte_size <= DEFAULT_INLINE_PACK_THRESHOLD_BYTES {
        (Some(ingested.pack_bytes), None)
    } else {
        let key = pack_object_key(&dest.did, &pack_id);
        svc.objects
            .put(&key, ingested.pack_bytes, PutOptions::default())
            .await?;
        (None, Some(key))
    };
    let pack_meta = active_pack_meta(svc, pack_id, byte_size, ingested.object_count, inline_bytes);

    let res = commit_imported_state(
        svc,
        dest,
        Some(ImportedPack {
            meta: pack_meta,
            objects: ingested.objects,
            commits: ingested.commits,
            index_key: None,
        }),
        public_refs,
        default_branch,
    )
    .await;
    if res.is_err()
        && let Some(key) = remote_pack_key
    {
        compute::delete_staged_objects_best_effort(svc, &dest.did, &[key]).await;
    }

    res
}

async fn commit_imported_state(
    svc: &KnotService,
    dest: &HostedRepo,
    imported_pack: Option<ImportedPack>,
    public_refs: BTreeMap<RefName, Oid>,
    default_branch: Option<BranchName>,
) -> CoreResult<()> {
    let current = svc.meta.list_refs(&dest.did).await?;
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
        default_branch: effective_branch,
        refs: next_refs,
    };

    let (pack, objects, commits, index_key) = match imported_pack {
        Some(p) => (Some(p.meta), p.objects, p.commits, p.index_key),
        None => (None, Vec::new(), Vec::new(), None),
    };

    spaces::commit_refs_push_and_notify(
        svc,
        &dest.did,
        dest.visibility,
        RefsPushCommit {
            next_refs: snapshot,
            ref_updates,
            new_default_branch: default_branch.clone(),
            pack,
            objects,
            commits,
            index_key,
        },
    )
    .await?;

    if let Some(branch) = default_branch {
        let patch = RepoPatch {
            default_branch: Some(branch),
            ..RepoPatch::default()
        };
        svc.registry.update_repo(&dest.did, patch).await?;
    }
    Ok(())
}
