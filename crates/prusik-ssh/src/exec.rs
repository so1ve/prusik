//! SSH `shell` greeting and `exec` authorization + dispatch into Git Smart HTTP
//! and pure SSH `git-lfs-transfer` sessions.

use std::sync::Arc;

use bytes::Bytes;
use futures::StreamExt;
use http::{StatusCode, header};
use prusik_protocol::lfs::{
    BATCH_MEDIA_TYPE, BatchOperation, BatchRequest, HashAlgo, TransferAdapter,
};
use prusik_types::{AccountDid, PackLimits, Visibility};
use russh::Channel;
use russh::server::Msg;

use crate::backend::{BackendHttpBody, BackendHttpRequest, SshBackend};
use crate::command::{RepoPathTarget, SshCommand, TransferOp, parse_exec_command};
use crate::git_wire::{
    WireBridgeError, serve_receive_pack, serve_upload_archive, serve_upload_pack,
};
use crate::identity::{Credential, OwnerClaim, key_matches_any};
use crate::lfs_transfer::serve_lfs_transfer;

const CANDIDATE_KEY_CONCURRENCY: usize = 4;

/// Writes a concise non-shell greeting to stderr and closes the channel with
/// exit status `0`.
pub async fn run_greeting(
    backend: Arc<dyn SshBackend>,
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

    let _ = channel.extended_data_bytes(1, line.into_bytes()).await;
    finish_channel(channel, 0).await;
}

/// Parses, authorizes, and runs an SSH `exec` command (`git-upload-pack`,
/// `git-receive-pack`, `git-upload-archive`, or `git-lfs-transfer`).
pub async fn run_exec(
    backend: Arc<dyn SshBackend>,
    credential: Credential,
    channel: Channel<Msg>,
    command: &[u8],
    protocol_v2: bool,
    pack_limits: PackLimits,
) {
    let Some((cmd, target)) = parse_exec_command(command) else {
        fail_channel(channel, "knot: unsupported command").await;
        return;
    };

    let actor = match resolve_exec_actor(&backend, &credential, cmd, &target).await {
        Ok(actor) => actor,
        Err(err) => {
            fail_channel(channel, err.client_message()).await;
            return;
        }
    };

    // For `git-lfs-transfer`, probe authorization against the authoritative
    // batch endpoint before emitting the `version=1` greeting so missing or
    // unauthorized private repositories fail immediately with exit status 1.
    if let SshCommand::LfsTransfer(op) = cmd
        && let Err(err) = probe_lfs_access(&backend, actor.as_ref(), &target, op).await
    {
        fail_channel(channel, err.client_message()).await;
        return;
    }

    let (mut read_half, write_half) = channel.split();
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
        Ok(()) => {
            let _ = write_half.exit_status(0).await;
            let _ = write_half.eof().await;
            let _ = write_half.close().await;
        }
        Err(err) => {
            tracing::debug!(
                error = %err,
                seg1 = %target.seg1,
                seg2 = ?target.seg2,
                ?cmd,
                "SSH exec transfer ended with error"
            );
            let _ = write_half
                .extended_data_bytes(1, format!("{}\n", err.client_message()).into_bytes())
                .await;
            let _ = write_half.exit_status(1).await;
            let _ = write_half.eof().await;
            let _ = write_half.close().await;
        }
    }
}

async fn resolve_exec_actor(
    backend: &Arc<dyn SshBackend>,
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
    backend: &Arc<dyn SshBackend>,
    candidates: Vec<AccountDid>,
    wire_blob: &[u8],
) -> Option<AccountDid> {
    let offered = wire_blob.to_vec();
    let results: Vec<Option<AccountDid>> = futures::stream::iter(candidates)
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
        .collect()
        .await;

    results.into_iter().flatten().next()
}

async fn probe_lfs_access(
    backend: &Arc<dyn SshBackend>,
    actor: Option<&AccountDid>,
    target: &RepoPathTarget,
    op: TransferOp,
) -> Result<(), WireBridgeError> {
    let operation = match op {
        TransferOp::Upload => BatchOperation::Upload,
        TransferOp::Download => BatchOperation::Download,
    };
    let probe_body = serde_json::to_vec(&BatchRequest {
        operation,
        transfers: vec![TransferAdapter::Basic],
        reference: None,
        objects: Vec::new(),
        hash_algo: Some(HashAlgo::Sha256),
    })
    .map_err(|err| WireBridgeError::Protocol(err.to_string()))?;

    let req = BackendHttpRequest::post(
        target.http_path("info/lfs/objects/batch"),
        BackendHttpBody::Bytes(Bytes::from(probe_body)),
    )
    .with_static_header(header::CONTENT_TYPE, BATCH_MEDIA_TYPE)
    .with_static_header(header::ACCEPT, BATCH_MEDIA_TYPE);

    let resp = backend.git_http_request(actor, req).await?;
    if resp.status.is_success() {
        return Ok(());
    }

    match resp.status {
        StatusCode::NOT_FOUND => Err(WireBridgeError::RepoNotFound),
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => {
            if op == TransferOp::Upload {
                Err(WireBridgeError::PushForbidden)
            } else {
                Err(WireBridgeError::RepoNotFound)
            }
        }
        other => Err(WireBridgeError::Backend(
            crate::backend::SshBackendError::UpstreamStatus {
                status: other.as_u16(),
                message: other.canonical_reason().unwrap_or("error").to_owned(),
            },
        )),
    }
}

async fn fail_channel(channel: Channel<Msg>, message: &str) {
    let _ = channel
        .extended_data_bytes(1, format!("{message}\n").into_bytes())
        .await;
    finish_channel(channel, 1).await;
}

async fn finish_channel(channel: Channel<Msg>, status: u32) {
    let _ = channel.exit_status(status).await;
    let _ = channel.eof().await;
    let _ = channel.close().await;
}
