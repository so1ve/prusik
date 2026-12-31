//! Server-side Git reflog audit queries and administrative ref restoration
//! (`org.tangled.temp.server.listReflog`,
//! `org.tangled.temp.server.restoreReflog`).

use prusik_ports::{ListReflogQuery, RefUpdate, ReflogContext, ReflogSource};
use prusik_protocol::xrpc::types::{
    ListReflogOut, ListReflogParams, ReflogEntryWire, RestoreReflogInput, RestoreReflogOut,
};
use prusik_types::{AccountDid, Oid, RefTransition, WireError};

use crate::KnotService;
use crate::domain::{compute, mirror, spindle};
use crate::http_types::CoreResult;
use crate::store::commit::{self, RefsPushCommit};
use crate::store::publish;

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;

/// Lists server-side Git reflog entries for a repository, newest first.
pub async fn list_reflog(svc: &KnotService, params: ListReflogParams) -> CoreResult<ListReflogOut> {
    let hosted = svc
        .registry
        .get_repo(&params.repo)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;

    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let entries = svc
        .meta
        .list_reflog(
            &hosted.did,
            ListReflogQuery {
                ref_name: params.ref_name,
                limit,
                before_id: params.before_id,
            },
        )
        .await?;

    Ok(ListReflogOut {
        repo: hosted.did,
        entries: entries
            .into_iter()
            .map(|e| ReflogEntryWire {
                id: e.id,
                ref_name: e.ref_name.into_string(),
                old_oid: e.old_oid.map(|o| o.to_hex()),
                new_oid: e.new_oid.map(|o| o.to_hex()),
                actor: e.actor.map(|a| a.into_string()),
                source: e.source.as_str().to_owned(),
                created_at: e.created_at_secs.to_rfc3339_utc(),
            })
            .collect(),
    })
}

/// Administratively restores a public Git ref to a target OID that is still
/// present in the repository's object store, atomically recording a
/// `reflog-restore` audit entry.
pub async fn restore_reflog(
    svc: &KnotService,
    admin: &AccountDid,
    input: RestoreReflogInput,
) -> CoreResult<RestoreReflogOut> {
    let hosted = svc
        .registry
        .get_repo(&input.repo)
        .await?
        .ok_or_else(|| WireError::repo_not_found("repository not found on this knot"))?;
    mirror::ensure_not_pull_mirror(svc, &hosted.did).await?;

    if !input.ref_name.is_public() {
        return Err(WireError::invalid_request(
            "only public Git refs may be restored via reflog",
        ));
    }

    let target_oid = Oid::from_hex(input.target_oid.trim())
        .map_err(|e| WireError::invalid_request(format!("invalid target OID: {e}")))?;
    if target_oid.format() != hosted.object_format || target_oid.is_null() {
        return Err(WireError::invalid_request(format!(
            "target OID must be a non-null {} object id",
            hosted.object_format
        )));
    }

    let found = svc
        .meta
        .lookup_objects(&hosted.did, &[target_oid], 0)
        .await?;
    if !found.iter().any(|loc| loc.oid == target_oid) {
        return Err(WireError::not_found(
            "target object is no longer present in active repository packs",
        ));
    }

    let current_refs = svc.meta.list_refs(&hosted.did).await?;
    let current_oid = current_refs.refs.get(&input.ref_name).copied();
    if current_oid == Some(target_oid) {
        return Ok(RestoreReflogOut {
            repo: hosted.did,
            ref_name: input.ref_name.into_string(),
            old_oid: current_oid.map(|o| o.to_hex()),
            new_oid: target_oid.to_hex(),
            changed: false,
        });
    }

    let transition = match current_oid {
        Some(old) => RefTransition::Advance {
            old,
            new: target_oid,
        },
        None => RefTransition::Create { new: target_oid },
    };
    let ref_update = RefUpdate {
        name: input.ref_name.clone(),
        transition,
    };
    let updates = [ref_update];
    let next_refs = compute::apply_ref_updates_preview(&current_refs, &updates);

    publish::commit_refs_push_and_notify(
        svc,
        &hosted.did,
        hosted.visibility,
        RefsPushCommit {
            next_refs,
            ref_updates: updates.to_vec(),
            new_default_branch: None,
            pack: None,
            reflog: Some(ReflogContext {
                actor: Some(admin.clone()),
                source: ReflogSource::ReflogRestore,
            }),
        },
    )
    .await?;

    commit::emit_push_event_best_effort(svc, &hosted.did, hosted.visibility, admin, &updates, &[])
        .await;
    let _ = spindle::notify_spindle_push_best_effort(svc, &hosted, admin, &updates, &[]).await;

    Ok(RestoreReflogOut {
        repo: hosted.did,
        ref_name: input.ref_name.into_string(),
        old_oid: current_oid.map(|o| o.to_hex()),
        new_oid: target_oid.to_hex(),
        changed: true,
    })
}
