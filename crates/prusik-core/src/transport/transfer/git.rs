//! Thin Git Smart HTTP (`info/refs`, `git-upload-pack`, `git-receive-pack`,
//! `git-upload-archive`), streaming receive-pack offload transport, and Git
//! sideband packfile framing above [`crate::domain::git_transfer`].

use bytes::Bytes;
use futures::StreamExt;
use http::{HeaderMap, Method, StatusCode, header};
use prusik_git::{
    FLUSH_PKT, GIT_PROTOCOL_HEADER, MAX_PKT_DATA, PktLine, RECEIVE_PACK_RESULT_MIME,
    SidebandChannel, UPLOAD_ARCHIVE_RESULT_MIME, UPLOAD_PACK_RESULT_MIME,
    format_receive_pack_report, gunzip_bounded, parse_pkt_lines, push_hex_len, truncate_utf8,
    write_band_chunks, write_flush, write_line_truncated,
};
use prusik_ports::{ByteStream, OffloadedReceivePackResult};
use prusik_reads::ArchiveFormat;
use prusik_types::{AccountDid, ObjectFormat, RepoDid, WireError};
use serde::{Deserialize, Serialize};

use super::{
    ParsedTransferRoute, TransferRouteKind, TransferSurface, authorize_read, authorize_write,
    parse_git_lfs_route, resolve_route_repo_for_surface,
};
use crate::KnotService;
use crate::access::transfer::{ResolvedGitTarget, TransferAuth};
use crate::domain::compute;
use crate::domain::git_transfer::{
    self, GitInfoRefsService, ReceivePackOutcome, ReceivePackReport, UploadArchiveOutcome,
    UploadPackOutcome,
};
use crate::http_types::{
    CoreBody, CoreRequest, CoreResponse, CoreResult, GitPackStreamFraming,
    apply_git_no_cache_headers, finalize_response,
};

/// Maximum incoming `git-upload-pack` request body size (16 MiB).
pub const MAX_UPLOAD_PACK_REQUEST_BYTES: usize = 16 * 1024 * 1024;

/// Plan returned by [`prepare_streaming_receive_pack`] after authenticating
/// the pusher, resolving the target repository, and staging a consistent
/// [`prusik_ports::RepoGitSnapshot`] to [`prusik_ports::ObjectStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingReceivePackPlan {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    pub snapshot_key: String,
}

// Git sideband packfile stream framing.

enum PackFrameState {
    Prefix { stream: ByteStream },
    Data { stream: ByteStream, pending: Bytes },
    Done,
}

fn encode_sideband_data_pkt(slice: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(slice.len() + 5);
    push_hex_len(&mut out, slice.len() + 5);
    out.push(SidebandChannel::Data.as_byte());
    out.extend_from_slice(slice);
    Bytes::from(out)
}

/// Wraps a raw packfile [`ByteStream`] in Git Smart HTTP sideband channel-1
/// (`0x01`) pkt-line framing: emits [`GitPackStreamFraming::prefix_bytes`],
/// slices every non-empty raw chunk into `<= max_chunk_bytes()` sideband
/// packets, and terminates with a `0000` flush packet on clean EOF (propagating
/// stream errors without emitting a trailing flush).
pub fn frame_git_pack_stream(raw_stream: ByteStream, framing: GitPackStreamFraming) -> ByteStream {
    let max_chunk = framing.max_chunk_bytes();
    let framed = futures::stream::unfold(
        PackFrameState::Prefix { stream: raw_stream },
        move |state| async move {
            match state {
                PackFrameState::Prefix { stream } => Some((
                    Ok(Bytes::from_static(framing.prefix_bytes())),
                    PackFrameState::Data {
                        stream,
                        pending: Bytes::new(),
                    },
                )),
                PackFrameState::Data {
                    mut stream,
                    mut pending,
                } => {
                    while pending.is_empty() {
                        match stream.next().await {
                            Some(Ok(chunk)) => {
                                if !chunk.is_empty() {
                                    pending = chunk;
                                }
                            }
                            Some(Err(err)) => return Some((Err(err), PackFrameState::Done)),
                            None => {
                                return Some((
                                    Ok(Bytes::from_static(FLUSH_PKT)),
                                    PackFrameState::Done,
                                ));
                            }
                        }
                    }

                    let take = pending.len().min(max_chunk);
                    let slice = pending.split_to(take);
                    Some((
                        Ok(encode_sideband_data_pkt(&slice)),
                        PackFrameState::Data { stream, pending },
                    ))
                }
                PackFrameState::Done => None,
            }
        },
    );

    Box::pin(framed)
}

// Streaming receive-pack offload entrypoints.

async fn resolve_and_authorize_receive_pack(
    svc: &KnotService,
    req: &CoreRequest,
) -> Result<(ResolvedGitTarget, AccountDid), CoreResponse> {
    let parsed = match parse_git_lfs_route(&req.path) {
        Ok(Some(
            route @ ParsedTransferRoute {
                kind: TransferRouteKind::ReceivePack,
                ..
            },
        )) => route,
        Ok(_) => {
            return Err(CoreResponse::wire_error(&WireError::not_found(
                "route not found",
            )));
        }
        Err(err) => return Err(CoreResponse::wire_error(&err)),
    };
    if req.method != Method::POST {
        return Err(CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED));
    }

    let target = resolve_route_repo_for_surface(
        svc,
        &parsed.seg1,
        parsed.seg2.as_deref(),
        req.has_authorization(),
        TransferSurface::Git,
    )
    .await?;
    let pusher =
        authorize_write(svc, req, &target, TransferSurface::Git, TransferAuth::Http).await?;

    Ok((target, pusher))
}

/// Authenticates a streaming `POST /{repo}/git-receive-pack` request, verifies
/// push permission, exports a consistent [`prusik_ports::RepoGitSnapshot`], and
/// stages it to [`prusik_ports::ObjectStore`] at
/// `staging/snapshots/<repo_did>/<tid>.ndjson.gz`.
///
/// Returns `Err(CoreResponse)` immediately on 401/403/404/405/400 without
/// waking compute or writing anything to object storage.
pub async fn prepare_streaming_receive_pack(
    svc: &KnotService,
    req: CoreRequest,
) -> Result<StreamingReceivePackPlan, CoreResponse> {
    let had_auth = req.has_authorization();
    let (target, _pusher) = match resolve_and_authorize_receive_pack(svc, &req).await {
        Ok(v) => v,
        Err(resp) => return Err(finalize_response(resp, had_auth)),
    };

    let snapshot_key = match compute::stage_git_snapshot(svc, &target.repo.did, false).await {
        Ok(key) => key,
        Err(err) => {
            return Err(finalize_response(CoreResponse::wire_error(&err), had_auth));
        }
    };

    Ok(StreamingReceivePackPlan {
        repo_did: target.repo.did,
        object_format: target.repo.object_format,
        snapshot_key,
    })
}

/// Re-verifies push authorization and storage quota for an offloaded streaming
/// `git-receive-pack` result, commits `PushCommitTx` atomically into
/// authoritative `svc.meta` (plus ATProto `#commit`, `pushEvent`,
/// outbox/Firehose, and storage usage accounting), and returns the standard
/// `application/x-git-receive-pack-result` [`CoreResponse`].
pub async fn commit_streaming_receive_pack(
    svc: &KnotService,
    req: CoreRequest,
    result: OffloadedReceivePackResult,
) -> CoreResponse {
    let had_auth = req.has_authorization();
    let resp = match resolve_and_authorize_receive_pack(svc, &req).await {
        Ok((target, pusher)) => {
            let outcome =
                git_transfer::commit_offloaded_receive_pack(svc, &target.repo, &pusher, result)
                    .await;
            receive_pack_outcome_response(outcome)
        }
        Err(resp) => resp,
    };

    finalize_response(resp, had_auth)
}

/// Formats raw archive bytes into a Git Smart HTTP `git-upload-archive`
/// sideband response (`ACK` + flush + data sideband chunks + flush).
pub fn format_git_upload_archive_response(archive_bytes: &[u8]) -> CoreResponse {
    let mut out = Vec::new();
    write_line_truncated(&mut out, "ACK");
    write_flush(&mut out);
    write_band_chunks(&mut out, SidebandChannel::Data, archive_bytes);
    write_flush(&mut out);

    git_bytes_response(UPLOAD_ARCHIVE_RESULT_MIME, out)
}

// Git Smart HTTP framing & parsing helpers.

fn git_bytes_response(content_type: &'static str, body: impl Into<Bytes>) -> CoreResponse {
    let mut resp = CoreResponse::bytes(StatusCode::OK, content_type, body);
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

fn git_stream_response(content_type: &'static str, body: CoreBody) -> CoreResponse {
    let mut resp = CoreResponse {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body,
    }
    .with_static_header(header::CONTENT_TYPE, content_type);
    apply_git_no_cache_headers(&mut resp.headers);
    resp
}

fn receive_pack_outcome_response(outcome: ReceivePackOutcome) -> CoreResponse {
    match outcome {
        ReceivePackOutcome::Report(ReceivePackReport {
            unpack_error,
            statuses,
            caps,
            progress_messages,
        }) => {
            let unpack_result = match unpack_error.as_deref() {
                Some(msg) => Err(msg),
                None => Ok(()),
            };
            let report =
                format_receive_pack_report(unpack_result, &statuses, &caps, &progress_messages);
            git_bytes_response(RECEIVE_PACK_RESULT_MIME, report)
        }
        ReceivePackOutcome::WireError(err) => CoreResponse::wire_error(&err),
    }
}

fn decode_git_request_body(req: &CoreRequest, limit: usize) -> CoreResult<Bytes> {
    let is_gzip = req
        .header_str(&header::CONTENT_ENCODING)
        .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("gzip"));
    if is_gzip {
        Ok(Bytes::from(gunzip_bounded(&req.body, limit)?))
    } else if req.body.len() > limit {
        Err(WireError::request_too_large(format!(
            "request body exceeds {limit} byte limit"
        )))
    } else {
        Ok(req.body.clone())
    }
}

fn parse_upload_archive_args(
    body: &[u8],
    default_prefix: &str,
) -> Result<(ArchiveFormat, String, String), String> {
    let mut format = ArchiveFormat::Tar;
    let mut prefix = default_prefix.to_owned();
    let mut treeish: Option<String> = None;

    for frame in parse_pkt_lines(body, Some(1)) {
        let Ok((pkt, _)) = frame else {
            return Err("malformed pkt-line".to_owned());
        };
        match pkt {
            PktLine::Data(payload) => {
                let Ok(line) = std::str::from_utf8(payload) else {
                    return Err("non-UTF-8 argument".to_owned());
                };
                let line = line.strip_suffix('\n').unwrap_or(line);
                let Some(arg) = line.strip_prefix("argument ") else {
                    continue;
                };
                if let Some(fmt) = arg.strip_prefix("--format=") {
                    format = ArchiveFormat::parse_git(fmt).map_err(|err| err.to_string())?;
                } else if let Some(pfx) = arg.strip_prefix("--prefix=") {
                    let cleaned = pfx.trim_matches('/');
                    if !cleaned.is_empty() {
                        prefix = cleaned.to_owned();
                    }
                } else if !arg.starts_with('-') && treeish.is_none() {
                    treeish = Some(arg.to_owned());
                }
            }
            PktLine::Flush => break,
            PktLine::Delim | PktLine::ResponseEnd => {}
        }
    }

    let refspec = treeish.ok_or_else(|| "missing tree-ish argument".to_owned())?;
    Ok((format, prefix, refspec))
}

fn archive_nack(reason: &str) -> CoreResponse {
    let mut out = Vec::new();
    let clean =
        truncate_utf8(reason, MAX_PKT_DATA - "NACK \n".len()).replace(['\r', '\n', '\0'], " ");
    write_line_truncated(&mut out, &format!("NACK {clean}"));
    write_flush(&mut out);
    git_bytes_response(UPLOAD_ARCHIVE_RESULT_MIME, out)
}

// Git Smart HTTP handlers.

/// `GET /{did}[/{name}]/info/refs?service=git-upload-pack|git-receive-pack`
pub(super) async fn handle_git_info_refs(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    service: GitInfoRefsService,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    match service {
        GitInfoRefsService::UploadPack => {
            if let Err(resp) = authorize_read(svc, req, &target, TransferSurface::Git, auth).await {
                return resp;
            }
        }
        GitInfoRefsService::ReceivePack => {
            if let Err(resp) = authorize_write(svc, req, &target, TransferSurface::Git, auth).await
            {
                return resp;
            }
        }
    }

    let git_proto = req.header_str(&GIT_PROTOCOL_HEADER);
    match git_transfer::advertise_info_refs(svc, &target.repo, service, git_proto).await {
        Ok((content_type, body)) => git_bytes_response(content_type, body),
        Err(err) => CoreResponse::wire_error(&err),
    }
}

/// `POST /{did}[/{name}]/git-upload-pack`
pub(super) async fn handle_git_upload_pack(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    if let Err(resp) = authorize_read(svc, req, &target, TransferSurface::Git, auth).await {
        return resp;
    }
    let body = match decode_git_request_body(req, MAX_UPLOAD_PACK_REQUEST_BYTES) {
        Ok(b) => b,
        Err(err) => return CoreResponse::wire_error(&err),
    };

    match git_transfer::execute_upload_pack(svc, &target.repo, &body).await {
        Ok(UploadPackOutcome::Passthrough(spec)) => {
            git_stream_response(UPLOAD_PACK_RESULT_MIME, CoreBody::git_pack_stream(spec))
        }
        Ok(UploadPackOutcome::Offload(spec)) => {
            git_stream_response(UPLOAD_PACK_RESULT_MIME, CoreBody::compute_stream(*spec))
        }
        Ok(UploadPackOutcome::Inline(bytes)) => git_bytes_response(UPLOAD_PACK_RESULT_MIME, bytes),
        Err(err) => CoreResponse::wire_error(&err),
    }
}

/// `POST /{did}[/{name}]/git-receive-pack`
pub(super) async fn handle_git_receive_pack(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    let pusher = match authorize_write(svc, req, &target, TransferSurface::Git, auth).await {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    let decode_limit = usize::try_from(svc.config.pack_limits.max_pack_bytes).unwrap_or(usize::MAX);
    let body = match decode_git_request_body(req, decode_limit) {
        Ok(b) => b,
        Err(err) => return CoreResponse::wire_error(&err),
    };

    let outcome = git_transfer::execute_receive_pack(svc, &target.repo, &pusher, body).await;
    receive_pack_outcome_response(outcome)
}

/// `POST /{did}[/{name}]/git-upload-archive`
pub(super) async fn handle_git_upload_archive(
    svc: &KnotService,
    req: &CoreRequest,
    target: ResolvedGitTarget,
    auth: TransferAuth<'_>,
) -> CoreResponse {
    if let Err(resp) = authorize_read(svc, req, &target, TransferSurface::Git, auth).await {
        return resp;
    }

    let default_prefix = format!("{}-archive", target.repo.name);
    let (format, prefix, refspec) = match parse_upload_archive_args(&req.body, &default_prefix) {
        Ok(v) => v,
        Err(reason) => return archive_nack(&reason),
    };

    match git_transfer::execute_upload_archive(svc, &target.repo, refspec, prefix, format).await {
        Ok(UploadArchiveOutcome::Offload(spec)) => {
            git_stream_response(UPLOAD_ARCHIVE_RESULT_MIME, CoreBody::compute_stream(spec))
        }
        Ok(UploadArchiveOutcome::Local(archive)) => {
            format_git_upload_archive_response(&archive.bytes)
        }
        Err(err) => archive_nack(&err.to_string()),
    }
}

#[cfg(test)]
mod archive_nack_tests {
    use super::*;

    #[test]
    fn archive_nack_truncates_oversized_utf8_reason_instead_of_emitting_empty_flush() {
        let huge_reason = "🦀".repeat(25_000);
        let resp = archive_nack(&huge_reason);
        assert_eq!(resp.status, StatusCode::OK);
        let frames: Vec<PktLine<'_>> = parse_pkt_lines(resp.body.as_bytes().unwrap(), None)
            .map(|r| r.unwrap().0)
            .collect();
        assert_eq!(frames.len(), 2);
        let PktLine::Data(payload) = frames[0] else {
            panic!("expected NACK data pkt-line before flush");
        };
        assert!(payload.len() <= MAX_PKT_DATA);
        let text = std::str::from_utf8(payload).unwrap();
        assert!(text.starts_with("NACK 🦀"));
        assert!(text.ends_with('\n'));
        assert_eq!(frames[1], PktLine::Flush);
    }
}
