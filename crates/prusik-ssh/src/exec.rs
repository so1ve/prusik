//! SSH `shell` greeting and `exec` authorization + dispatch into Git Smart HTTP
//! and pure SSH `git-lfs-transfer` sessions.

use std::pin::pin;
use std::sync::Arc;

use futures::StreamExt;
use prusik_protocol::lfs::BatchOperation;
use prusik_types::{AccountDid, PackLimits, Visibility};
use russh::server::Msg;
use russh::{Channel, ChannelWriteHalf};

use crate::backend::SshBackendOps;
use crate::command::{RepoPathTarget, SshCommand, TransferOp, parse_exec_command};
use crate::git_wire::{
    WireBridgeError, map_http_status_error, serve_receive_pack, serve_upload_archive,
    serve_upload_pack,
};
use crate::identity::{Credential, OwnerClaim, key_matches_any};
use crate::lfs_transfer::{post_lfs_batch, serve_lfs_transfer};

const CANDIDATE_KEY_CONCURRENCY: usize = 4;

/// Writes a concise non-shell greeting to stderr and closes the channel with
/// exit status `0`.
pub async fn run_greeting(
    backend: Arc<dyn SshBackendOps>,
    credential: Credential,
    channel: Channel<Msg>,
) {
    let knot = backend.knot_hostname();
    let line = match &credential {
        Credential::Account(did) | Credential::Indexer(did) => {
            let who = match backend.resolve_identity_by_did(did).await {
                Ok(identity) => match identity.primary_handle() {
                    Some(handle) => format!("@{handle}"),
                    None => did.as_str().to_owned(),
                },
                Err(_) => did.as_str().to_owned(),
            };
            format!(
                "Hi {who}! You've successfully authenticated to {knot}, but shell access is not supported.\r\n"
            )
        }
        Credential::Offered(_) => {
            format!("Hi! You've connected to {knot}, but shell access is not supported.\r\n")
        }
    };

    let (_, write_half) = channel.split();
    finish_channel(&write_half, 0, Some(&line)).await;
}

/// Parses, authorizes, and runs an SSH `exec` command (`git-upload-pack`,
/// `git-receive-pack`, `git-upload-archive`, or `git-lfs-transfer`).
pub async fn run_exec(
    backend: Arc<dyn SshBackendOps>,
    credential: Credential,
    channel: Channel<Msg>,
    command: &[u8],
    protocol_v2: bool,
    pack_limits: PackLimits,
) {
    let (mut read_half, write_half) = channel.split();

    let Some((cmd, target)) = parse_exec_command(command) else {
        finish_channel(&write_half, 1, Some("knot: unsupported command\n")).await;
        return;
    };

    let actor = match resolve_exec_actor(&backend, &credential, cmd, &target).await {
        Ok(actor) => actor,
        Err(err) => {
            finish_channel(&write_half, 1, Some(&format!("{}\n", err.client_message()))).await;
            return;
        }
    };

    // For `git-lfs-transfer`, probe authorization against the authoritative
    // batch endpoint before emitting the `version=1` greeting so missing or
    // unauthorized private repositories fail immediately with exit status 1.
    if let SshCommand::LfsTransfer(op) = cmd
        && let Err(err) = probe_lfs_access(&backend, actor.as_ref(), &target, op).await
    {
        finish_channel(&write_half, 1, Some(&format!("{}\n", err.client_message()))).await;
        return;
    }

    let result = {
        let mut reader = read_half.make_reader();
        let mut writer = write_half.make_writer();
        match cmd {
            SshCommand::UploadPack => {
                serve_upload_pack(
                    &backend,
                    actor.as_ref(),
                    &target,
                    protocol_v2,
                    &mut reader,
                    &mut writer,
                )
                .await
            }
            SshCommand::ReceivePack => {
                serve_receive_pack(
                    &backend,
                    actor.as_ref(),
                    &target,
                    pack_limits,
                    &mut reader,
                    &mut writer,
                )
                .await
            }
            SshCommand::UploadArchive => {
                serve_upload_archive(&backend, actor.as_ref(), &target, &mut reader, &mut writer)
                    .await
            }
            SshCommand::LfsTransfer(op) => {
                serve_lfs_transfer(
                    &backend,
                    actor.as_ref(),
                    &target,
                    op,
                    &mut reader,
                    &mut writer,
                )
                .await
            }
        }
    };

    match result {
        Ok(()) => finish_channel(&write_half, 0, None).await,
        Err(err) => {
            tracing::debug!(
                error = %err,
                seg1 = %target.seg1,
                seg2 = ?target.seg2,
                ?cmd,
                "SSH exec transfer ended with error"
            );
            finish_channel(&write_half, 1, Some(&format!("{}\n", err.client_message()))).await;
        }
    }
}

async fn resolve_exec_actor(
    backend: &Arc<dyn SshBackendOps>,
    credential: &Credential,
    cmd: SshCommand,
    target: &RepoPathTarget,
) -> Result<Option<AccountDid>, WireBridgeError> {
    let is_write = cmd.is_write();
    match (credential, is_write) {
        (Credential::Account(did), _) => Ok(Some(did.clone())),
        (Credential::Indexer(_), false) => Ok(None),
        (Credential::Indexer(_), true) => {
            // Indexers may never push; mask private repos as missing.
            match backend
                .repo_access(&target.seg1, target.seg2.as_deref())
                .await?
            {
                Some(access) if access.visibility == Visibility::Public => {
                    Err(WireBridgeError::PushForbidden)
                }
                _ => Err(WireBridgeError::RepoNotFound),
            }
        }
        (Credential::Offered(wire_blob), is_write) => {
            let Some(access) = backend
                .repo_access(&target.seg1, target.seg2.as_deref())
                .await?
            else {
                return Err(WireBridgeError::RepoNotFound);
            };

            // Public reads need zero PDS key lookups for `git@` sessions.
            if !is_write && access.visibility == Visibility::Public {
                return Ok(None);
            }

            let mut candidates = Vec::with_capacity(1 + access.collaborators.len());
            candidates.push(access.owner);
            candidates.extend(access.collaborators);

            if let Some(matched) = match_candidate_key(backend, candidates, wire_blob).await {
                return Ok(Some(matched));
            }

            // Mask unauthorized private repositories identically to missing
            // repositories.
            if access.visibility == Visibility::Private {
                Err(WireBridgeError::RepoNotFound)
            } else {
                Err(WireBridgeError::PushForbidden)
            }
        }
    }
}

async fn match_candidate_key(
    backend: &Arc<dyn SshBackendOps>,
    candidates: Vec<AccountDid>,
    wire_blob: &[u8],
) -> Option<AccountDid> {
    let offered = wire_blob.to_vec();
    let mut stream = pin!(
        futures::stream::iter(candidates)
            .map(|did| {
                let backend = Arc::clone(backend);
                let offered = offered.clone();
                async move {
                    let claim = OwnerClaim::Did(did);
                    match backend.resolve_identity_and_keys(&claim).await {
                        Ok((identity, keys))
                            if identity.indexer_endpoint.is_none()
                                && key_matches_any(&offered, &keys) =>
                        {
                            Some(identity.did)
                        }
                        _ => None,
                    }
                }
            })
            .buffered(CANDIDATE_KEY_CONCURRENCY)
    );

    while let Some(matched) = stream.next().await {
        if let Some(did) = matched {
            return Some(did);
        }
    }

    None
}

async fn probe_lfs_access(
    backend: &Arc<dyn SshBackendOps>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    op: TransferOp,
) -> Result<(), WireBridgeError> {
    let operation = match op {
        TransferOp::Upload => BatchOperation::Upload,
        TransferOp::Download => BatchOperation::Download,
    };
    let resp = post_lfs_batch(backend, actor, target, operation, Vec::new(), None).await?;
    if resp.status.is_success() {
        return Ok(());
    }

    Err(map_http_status_error(resp.status, op == TransferOp::Upload))
}

async fn finish_channel(write_half: &ChannelWriteHalf<Msg>, status: u32, stderr: Option<&str>) {
    if let Some(message) = stderr {
        let _ = write_half
            .extended_data_bytes(1, message.as_bytes().to_vec())
            .await;
    }
    let _ = write_half.exit_status(status).await;
    let _ = write_half.eof().await;
    let _ = write_half.close().await;
}
