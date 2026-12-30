//! Pure domain logic for ATProto PDS Sync (`com.atproto.sync.*`) and
//! repository read (`com.atproto.repo.{getRecord, listRecords, describeRepo}`)
//! operations.

use std::collections::BTreeMap;

use bytes::Bytes;
use cid::Cid;
use http::StatusCode;
use prusik_atproto::did_document;
use prusik_atrepo::{
    build as build_mst, car, decode as decode_cbor, export_repo_car as build_repo_car, ipld_to_json,
};
use prusik_ports::{HostedRepo, ListRecordsQuery, PortError};
use prusik_protocol::xrpc::types::GetRecordOut;
use prusik_social::blob_object_key;
use prusik_types::{
    BlobCid, RecordCid, RecordCollection, RecordRkey, RepoDid, Tid, Visibility, WireError,
};
use serde::Serialize;
use serde_json::Value;

use crate::KnotService;
use crate::http_types::CoreResult;

pub const SYNC_LIST_DEFAULT: u32 = 500;
pub const SYNC_LIST_MAX: u32 = 1000;
pub const MAX_GET_BLOCKS_CIDS: usize = 1000;
pub const REPO_LIST_DEFAULT: u32 = 50;
pub const REPO_LIST_MAX: u32 = 100;

/// Single repository summary entry returned by `com.atproto.sync.listRepos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyncRepoEntry {
    pub did: RepoDid,
    pub head: String,
    pub rev: String,
    pub active: bool,
}

/// Paginated response payload for `com.atproto.sync.listRepos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListReposOut {
    pub repos: Vec<SyncRepoEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Response payload for `com.atproto.sync.getLatestCommit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LatestCommitOut {
    pub cid: String,
    pub rev: String,
}

/// Response payload for `com.atproto.sync.getRepoStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepoStatusOut<'a> {
    pub did: &'a str,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
}

/// Paginated response payload for `com.atproto.sync.listBlobs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListBlobsOut {
    pub cids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Resolved object-store download descriptor for `com.atproto.sync.getBlob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobDownload {
    pub key: String,
    pub mime_type: String,
    pub size: u64,
    pub visibility: Visibility,
}

/// Single record item inside `com.atproto.repo.listRecords`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordEntry {
    pub uri: String,
    pub cid: String,
    pub value: Value,
}

/// Paginated response payload for `com.atproto.repo.listRecords`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListRecordsOut {
    pub records: Vec<RecordEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// Response payload for `com.atproto.repo.describeRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DescribeRepoOut<'a> {
    pub did: &'a str,
    pub handle: &'a str,
    pub handle_is_correct: bool,
    pub collections: Vec<String>,
    pub did_doc: Value,
}

/// Returns `true` when `raw` identifies this knot itself (either its `did:web`
/// identifier or its configured hostname, case-insensitively).
pub fn is_knot_subject(svc: &KnotService, raw: &str) -> bool {
    raw == svc.knot_id.as_str() || raw.eq_ignore_ascii_case(&svc.config.hostname)
}

/// Returns the canonical ATProto `400 RepoNotFound` error.
pub fn atproto_repo_not_found() -> WireError {
    WireError::named(
        StatusCode::BAD_REQUEST,
        "RepoNotFound",
        "repository not found on this knot",
    )
}

fn atproto_blob_not_found() -> WireError {
    WireError::named(StatusCode::NOT_FOUND, "BlobNotFound", "blob not found")
}

fn atproto_record_not_found() -> WireError {
    WireError::named(
        StatusCode::BAD_REQUEST,
        "RecordNotFound",
        "record not found",
    )
}

async fn export_car(
    svc: &KnotService,
    repo: &RepoDid,
    path_filter: Option<&str>,
) -> CoreResult<Bytes> {
    if let Some(exported) = svc.meta.export_car(repo, path_filter).await? {
        return Ok(exported);
    }
    let head = svc
        .meta
        .head(repo)
        .await?
        .ok_or_else(atproto_repo_not_found)?;
    let records = svc.meta.all_records(repo).await?;
    let bytes = build_repo_car(
        head.head.cid.cid(),
        head.commit_bytes.as_ref(),
        &records,
        path_filter,
    )?;

    Ok(Bytes::from(bytes))
}

/// Lists active public repositories with their latest ATProto commit head
/// (`com.atproto.sync.listRepos`).
pub async fn list_repos(
    svc: &KnotService,
    limit: u32,
    cursor: Option<String>,
) -> CoreResult<ListReposOut> {
    let mut cursor = cursor.filter(|s| !s.is_empty());
    let mut repos = Vec::new();
    let mut next_cursor: Option<String>;

    loop {
        let remaining = (limit as usize).saturating_sub(repos.len());
        if remaining == 0 {
            next_cursor = cursor;
            break;
        }
        let page = svc
            .registry
            .list_repos(cursor.as_deref(), remaining as u32)
            .await?;
        let page_empty = page.repos.is_empty();
        for repo in page.repos {
            if repo.visibility != Visibility::Public {
                continue;
            }
            let Some(head) = svc.meta.head(&repo.did).await? else {
                continue;
            };
            repos.push(SyncRepoEntry {
                did: repo.did,
                head: head.head.cid.to_string(),
                rev: head.head.rev.as_str().to_owned(),
                active: true,
            });
        }
        next_cursor = page.next_cursor;
        if next_cursor.is_none() || page_empty || next_cursor == cursor {
            break;
        }
        cursor = next_cursor.clone();
    }

    Ok(ListReposOut {
        repos,
        cursor: next_cursor,
    })
}

/// Returns the latest signed ATProto commit CID and revision for `repo`
/// (`com.atproto.sync.getLatestCommit`).
pub async fn get_latest_commit(
    svc: &KnotService,
    repo: &HostedRepo,
) -> CoreResult<LatestCommitOut> {
    let head = svc
        .meta
        .head(&repo.did)
        .await?
        .ok_or_else(atproto_repo_not_found)?;
    Ok(LatestCommitOut {
        cid: head.head.cid.to_string(),
        rev: head.head.rev.as_str().to_owned(),
    })
}

/// Builds the active status response for the knot's own subject DID
/// (`com.atproto.sync.getRepoStatus`).
pub fn repo_status_knot(svc: &KnotService) -> RepoStatusOut<'_> {
    RepoStatusOut {
        did: svc.knot_id.as_str(),
        active: true,
        status: None,
        rev: None,
    }
}

/// Builds the tombstoned deleted status response for a previously deleted
/// repository (`com.atproto.sync.getRepoStatus`).
pub fn repo_status_deleted(repo_did: &RepoDid) -> RepoStatusOut<'_> {
    RepoStatusOut {
        did: repo_did.as_str(),
        active: false,
        status: Some("deleted"),
        rev: None,
    }
}

/// Builds the active status response (with optional current `rev`) for a hosted
/// repository (`com.atproto.sync.getRepoStatus`).
pub async fn repo_status_active<'a>(
    svc: &KnotService,
    repo: &'a HostedRepo,
) -> CoreResult<RepoStatusOut<'a>> {
    let head = svc.meta.head(&repo.did).await?;
    Ok(RepoStatusOut {
        did: repo.did.as_str(),
        active: true,
        status: None,
        rev: head.map(|h| h.head.rev.as_str().to_owned()),
    })
}

/// Exports the full repository CAR v1 archive (`com.atproto.sync.getRepo`),
/// validating `since` as an ATProto TID when present.
pub async fn export_repo_car(
    svc: &KnotService,
    repo: &RepoDid,
    since: Option<&str>,
) -> CoreResult<Bytes> {
    if let Some(since_raw) = since.filter(|s| !s.is_empty()) {
        let _ = Tid::new(since_raw)
            .map_err(|_| WireError::invalid_request("since must be a valid TID"))?;
    }

    export_car(svc, repo, None).await
}

/// Exports a single-record MST proof CAR v1 archive
/// (`com.atproto.sync.getRecord`).
pub async fn get_record_car(
    svc: &KnotService,
    repo: &RepoDid,
    collection: &RecordCollection,
    rkey: &RecordRkey,
) -> CoreResult<Bytes> {
    let key = format!("{}/{}", collection.as_str(), rkey.as_str());

    export_car(svc, repo, Some(&key)).await
}

/// Exports a CAR v1 archive containing requested commit, MST, live record, and
/// historical versioned record blocks (`com.atproto.sync.getBlocks`).
pub async fn get_blocks_car(svc: &KnotService, repo: &RepoDid, cids: &[Cid]) -> CoreResult<Bytes> {
    if cids.is_empty() {
        return Err(WireError::invalid_request("missing cids parameter"));
    }
    if cids.len() > MAX_GET_BLOCKS_CIDS {
        return Err(WireError::invalid_request(format!(
            "requested {} cids exceeds limit {MAX_GET_BLOCKS_CIDS}",
            cids.len()
        )));
    }

    let head = svc
        .meta
        .head(repo)
        .await?
        .ok_or_else(atproto_repo_not_found)?;
    let records = svc.meta.all_records(repo).await?;
    let mut all_blocks: BTreeMap<Cid, Bytes> = BTreeMap::new();
    all_blocks.insert(head.head.cid.cid(), head.commit_bytes);
    let mut mst_map = BTreeMap::new();
    for rec in records {
        mst_map.insert(
            format!("{}/{}", rec.collection.as_str(), rec.rkey.as_str()),
            rec.cid.cid(),
        );
        all_blocks.insert(rec.cid.cid(), rec.body);
    }
    if let Ok(tree) = build_mst(&mst_map) {
        for (c, bytes) in tree.nodes {
            all_blocks.insert(c, Bytes::from(bytes));
        }
    }

    let missing_record_cids: Vec<RecordCid> = cids
        .iter()
        .filter(|cid| !all_blocks.contains_key(cid))
        .filter_map(|cid| RecordCid::new(*cid))
        .collect();
    if !missing_record_cids.is_empty() {
        let historical = svc
            .meta
            .historical_record_blocks(repo, &missing_record_cids)
            .await?;
        for block in historical {
            all_blocks.entry(block.cid.cid()).or_insert(block.body);
        }
    }

    let mut selected: Vec<(Cid, Bytes)> = Vec::new();
    for &cid in cids {
        if let Some(bytes) = all_blocks.get(&cid) {
            selected.push((cid, bytes.clone()));
        }
    }
    let root_cid = head.head.cid.cid();
    let bytes = car(root_cid, selected.iter().map(|(c, b)| (c, b.as_ref())))?;
    Ok(Bytes::from(bytes))
}

/// Lists uploaded blob CIDs for `repo` (`com.atproto.sync.listBlobs`).
pub async fn list_blobs(
    svc: &KnotService,
    repo: &RepoDid,
    since: Option<&str>,
    limit: u32,
    cursor: Option<&str>,
) -> CoreResult<ListBlobsOut> {
    let since = since.filter(|s| !s.is_empty()).map(Tid::new).transpose()?;
    let cursor = cursor.filter(|s| !s.is_empty());
    let page = svc
        .meta
        .list_blobs(repo, since.as_ref(), cursor, limit)
        .await?;
    let cids = page.cids.into_iter().map(|c| c.to_string()).collect();
    Ok(ListBlobsOut {
        cids,
        cursor: page.next_cursor,
    })
}

/// Resolves an ATProto blob's object-store key, sanitized non-HTML MIME type
/// (with magic-byte sniffing fallback), size, and repository visibility
/// (`com.atproto.sync.getBlob`).
pub async fn resolve_blob_download(
    svc: &KnotService,
    repo: &HostedRepo,
    cid: &BlobCid,
) -> CoreResult<BlobDownload> {
    let key = blob_object_key(&repo.did, *cid);
    let obj_meta = svc
        .objects
        .head(&key)
        .await?
        .ok_or_else(atproto_blob_not_found)?;

    let stored_mime = svc
        .meta
        .get_blob_meta(&repo.did, *cid)
        .await?
        .map(|m| m.mime_type)
        .filter(|m| !m.trim().is_empty() && !prusik_social::blobs::is_html_mime(m));

    let mime_type = match stored_mime {
        Some(mime) => mime,
        None => {
            let sniff_len = obj_meta.size.min(prusik_social::blobs::SNIFF_BYTES as u64);
            let prefix = if sniff_len > 0 {
                match svc.objects.get_range(&key, 0..sniff_len).await {
                    Ok(bytes) => bytes,
                    Err(PortError::NotFound(_)) => return Err(atproto_blob_not_found()),
                    Err(err) => return Err(WireError::from(err)),
                }
            } else {
                Bytes::new()
            };
            prusik_social::blobs::sniff_mime(&prefix)
                .unwrap_or(prusik_social::blobs::OCTET_STREAM)
                .to_owned()
        }
    };

    Ok(BlobDownload {
        key,
        mime_type,
        size: obj_meta.size,
        visibility: repo.visibility,
    })
}

/// Reads and decodes a single ATProto record (`com.atproto.repo.getRecord`),
/// optionally verifying its exact CID (`400 RecordNotFound` on absence or CID
/// mismatch).
pub async fn get_record(
    svc: &KnotService,
    repo: &HostedRepo,
    collection: &RecordCollection,
    rkey: &RecordRkey,
    want_cid: Option<&RecordCid>,
) -> CoreResult<GetRecordOut> {
    let stored = svc
        .meta
        .record(&repo.did, collection, rkey)
        .await?
        .ok_or_else(atproto_record_not_found)?;

    if let Some(want_cid) = want_cid
        && stored.cid != *want_cid
    {
        return Err(atproto_record_not_found());
    }

    let ipld = decode_cbor(&stored.body)?;
    let value = ipld_to_json(&ipld);

    Ok(GetRecordOut {
        uri: format!("at://{}/{collection}/{rkey}", repo.did),
        cid: Some(stored.cid.to_string()),
        value,
    })
}

/// Lists decoded ATProto records in `collection`
/// (`com.atproto.repo.listRecords`).
pub async fn list_records(
    svc: &KnotService,
    repo: &HostedRepo,
    collection: &RecordCollection,
    limit: u32,
    cursor: Option<String>,
    reverse: bool,
) -> CoreResult<ListRecordsOut> {
    let mut rows = svc
        .meta
        .list_records(
            &repo.did,
            ListRecordsQuery {
                collection: collection.clone(),
                limit: limit.saturating_add(1),
                cursor,
                reverse,
            },
        )
        .await?;

    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);

    let mut records = Vec::with_capacity(rows.len());
    let mut last_rkey: Option<String> = None;
    for row in rows {
        let ipld = decode_cbor(&row.body)?;
        let value = ipld_to_json(&ipld);
        last_rkey = Some(row.rkey.as_str().to_owned());
        records.push(RecordEntry {
            uri: format!("at://{}/{}/{}", repo.did, row.collection, row.rkey),
            cid: row.cid.to_string(),
            value,
        });
    }

    let next_cursor = if has_more { last_rkey } else { None };

    Ok(ListRecordsOut {
        records,
        cursor: next_cursor,
    })
}

/// Describes the knot itself as an ATProto repository subject
/// (`com.atproto.repo.describeRepo`).
pub fn describe_knot_repo(svc: &KnotService) -> DescribeRepoOut<'_> {
    let did_doc = did_document(
        svc.knot_id.as_str(),
        &svc.signer.public_key_compressed(),
        &svc.config.service_url,
    );
    DescribeRepoOut {
        did: svc.knot_id.as_str(),
        handle: svc.config.hostname.as_str(),
        handle_is_correct: false,
        collections: Vec::new(),
        did_doc,
    }
}

/// Describes a hosted repository and its sorted collections
/// (`com.atproto.repo.describeRepo`).
pub async fn describe_hosted_repo<'a>(
    svc: &KnotService,
    repo: &'a HostedRepo,
) -> CoreResult<DescribeRepoOut<'a>> {
    let mut collections = svc.meta.collections(&repo.did).await?;
    collections.sort();
    let collections = collections
        .into_iter()
        .map(RecordCollection::into_string)
        .collect();
    let did_doc = did_document(
        repo.did.as_str(),
        &svc.signer.public_key_compressed(),
        &svc.config.service_url,
    );
    Ok(DescribeRepoOut {
        did: repo.did.as_str(),
        handle: "handle.invalid",
        handle_is_correct: false,
        collections,
        did_doc,
    })
}
