//! Outbound Spindle CI push notification delivery
//! (`org.tangled.event.notifyEvent`) decoupled from private-space leases.

use prusik_ports::{HostedRepo, RefUpdate};
use prusik_protocol::xrpc::NotifyEvent;
use prusik_protocol::xrpc::types::{NotifyEventInput, NotifyEventOutput, PushEventPayload};
use prusik_types::AccountDid;

use crate::KnotService;
use crate::access::policy;
use crate::store::publish::{NotifyTarget, post_notify_xrpc_best_effort};

/// Maximum serialized JSON payload size (8 KiB) for outbound spindle
/// `org.tangled.event.notifyEvent` push notifications.
pub const MAX_SPINDLE_EVENT_BYTES: usize = 8 * 1024;
/// Maximum UTF-8 scalar values echoed from a spindle `ci.message` onto
/// `git-receive-pack` sideband channel 2.
pub const MAX_SPINDLE_MESSAGE_CHARS: usize = 1_000;

fn cap_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Best-effort outbound `org.tangled.event.notifyEvent` delivery to a
/// repository's configured Spindle for public branch/tag updates, returning
/// optional progress lines from `ci.message` to echo on `git-receive-pack`
/// sideband channel 2.
pub async fn notify_spindle_push_best_effort(
    svc: &KnotService,
    repo: &HostedRepo,
    pusher: &AccountDid,
    updates: &[RefUpdate],
    push_options: &[String],
) -> Vec<String> {
    let spindle = match policy::repo_spindle_did(svc, &repo.did).await {
        Ok(Some(spindle)) => spindle,
        Ok(None) => return Vec::new(),
        Err(err) => {
            tracing::warn!(
                repo = %repo.did,
                error = %err,
                "failed to read repo spindle for notifyEvent"
            );
            return Vec::new();
        }
    };
    let public_updates: Vec<&RefUpdate> = updates
        .iter()
        .filter(|upd| upd.name.is_head() || upd.name.is_tag())
        .collect();
    if public_updates.is_empty() {
        return Vec::new();
    }
    let Some(spindle_endpoint) = policy::resolve_spindle_endpoint(svc, &spindle).await else {
        return Vec::new();
    };
    let endpoint_str = spindle_endpoint.as_str().to_owned();
    let client = match svc.xrpc(spindle_endpoint) {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(
                repo = %repo.did,
                spindle = %spindle,
                endpoint = %endpoint_str,
                error = %err,
                "skipping invalid spindle endpoint URL for notifyEvent"
            );
            return Vec::new();
        }
    };
    let null = repo.object_format.null_oid();
    let mut progress_messages = Vec::new();

    for upd in public_updates {
        let mut payload = NotifyEventInput {
            repo: repo.did.clone(),
            event: PushEventPayload {
                kind: PushEventPayload::TYPE.to_owned(),
                repo: repo.did.clone(),
                ref_name: upd.name.as_str().to_owned(),
                old_sha: upd.transition.old_oid().unwrap_or(null).to_hex(),
                new_sha: upd.transition.new_oid().unwrap_or(null).to_hex(),
                actor: pusher.clone(),
                push_options: push_options.to_vec(),
            },
        };
        let mut body_json = match serde_json::to_string(&payload) {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(
                    repo = %repo.did,
                    spindle = %spindle,
                    ref_name = %upd.name,
                    error = %err,
                    "failed to serialize spindle notifyEvent payload"
                );
                continue;
            }
        };
        if body_json.len() > MAX_SPINDLE_EVENT_BYTES && !payload.event.push_options.is_empty() {
            tracing::warn!(
                repo = %repo.did,
                spindle = %spindle,
                ref_name = %upd.name,
                bytes = body_json.len(),
                "spindle notifyEvent payload exceeds byte limit; dropping pushOptions"
            );
            payload.event.push_options.clear();
            match serde_json::to_string(&payload) {
                Ok(s) => body_json = s,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.did,
                        spindle = %spindle,
                        ref_name = %upd.name,
                        error = %err,
                        "failed to re-serialize spindle notifyEvent payload without pushOptions"
                    );
                    continue;
                }
            }
        }
        if body_json.len() > MAX_SPINDLE_EVENT_BYTES {
            tracing::warn!(
                repo = %repo.did,
                spindle = %spindle,
                ref_name = %upd.name,
                bytes = body_json.len(),
                "skipping oversized spindle notifyEvent payload"
            );
            continue;
        }

        let target = NotifyTarget {
            audience: &spindle,
            endpoint: &endpoint_str,
            repo_did: &repo.did,
            rev: None,
        };
        if let Some(resp) =
            post_notify_xrpc_best_effort::<NotifyEvent>(svc, &client, target, body_json).await
            && !resp.body.iter().all(u8::is_ascii_whitespace)
        {
            match serde_json::from_slice::<NotifyEventOutput>(&resp.body) {
                Ok(out) => {
                    if let Some(msg) = out.ci.and_then(|c| c.message) {
                        let capped = cap_chars(&msg, MAX_SPINDLE_MESSAGE_CHARS);
                        if !capped.trim().is_empty() {
                            for line in capped.lines() {
                                progress_messages.push(line.to_owned());
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        repo = %repo.did,
                        spindle = %spindle,
                        error = %err,
                        "ignoring malformed JSON response from spindle notifyEvent"
                    );
                }
            }
        }
    }

    progress_messages
}
