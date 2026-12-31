//! Durable Object SQLite `wasm-bindgen` entrypoints (`RepoDO`, `RegistryDO`,
//! and `FirehoseDO`).

use prusik_sqlite::firehose::rpc::dispatch_firehose_rpc;
use prusik_sqlite::firehose::{self, MAX_SYNC_REPLAY_BYTES, MAX_SYNC_REPLAY_FRAMES, ReplayPlan};
use prusik_sqlite::registry;
use prusik_sqlite::repo::rpc::{StagedRpcPlan, dispatch_repo_rpc, prepare_staged_repo_rpc};
use prusik_sqlite::repo::schema::load_repo_meta;
use prusik_sqlite::repo::snapshot::{self, SnapshotPage};
use prusik_sqlite::rpc_util::{encode_err, unexpected_rpc_error};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use super::{
    JsObj, f64_from_i64, f64_from_u64, js_i64, js_port_err, js_sql_host, js_u64, js_unix_secs,
};
use crate::do_bridge::{HostSqlSession, migrate_repo_bridge};

fn snapshot_page_to_js(page: SnapshotPage) -> Result<JsValue, JsValue> {
    let last_rowid = f64_from_i64(page.last_rowid, "lastRowid")?;
    let count = f64_from_u64(page.count as u64, "count")?;

    Ok(JsObj::new()
        .set("ndjson", page.ndjson)?
        .set("lastRowid", last_rowid)?
        .set("count", count)?
        .into_js())
}

/// Runs `RepoDO` schema migrations (`sql/repo/`) and initializes/clears
/// transient staged pack index tables.
#[wasm_bindgen(js_name = doMigrateRepo)]
pub fn do_migrate_repo(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    now_secs: f64,
) -> Result<(), JsValue> {
    let host = js_sql_host(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;

    migrate_repo_bridge(&host, now).map_err(|err| js_port_err(&err))
}

/// Runs `RegistryDO` schema migrations (`sql/registry/`).
#[wasm_bindgen(js_name = doMigrateRegistry)]
pub fn do_migrate_registry(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    now_secs: f64,
) -> Result<(), JsValue> {
    let host = js_sql_host(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;

    registry::migrate_registry(&HostSqlSession::new(&host), now).map_err(|err| js_port_err(&err))
}

/// Runs `FirehoseDO` schema migrations (`sql/firehose/`).
#[wasm_bindgen(js_name = doMigrateFirehose)]
pub fn do_migrate_firehose(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    now_secs: f64,
) -> Result<(), JsValue> {
    let host = js_sql_host(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;

    firehose::migrate_firehose(&HostSqlSession::new(&host), now).map_err(|err| js_port_err(&err))
}

/// Dispatches a `RepoDO` JSON RPC method against a Durable Object `SqlHost`.
#[wasm_bindgen(js_name = doRepoRpc, unchecked_return_type = "RepoRpcOutcome")]
pub fn do_repo_rpc(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    method: &str,
    payload_json: &str,
    now_secs: f64,
    now_micros: f64,
    stage_id: Option<String>,
) -> Result<JsValue, JsValue> {
    let host = js_sql_host(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;
    let now_us = js_u64(now_micros, "now_micros")?;
    let outcome = dispatch_repo_rpc(
        &HostSqlSession::new(&host),
        method,
        payload_json,
        now,
        now_us,
        stage_id.as_deref(),
    );

    let next_alarm_at_secs = outcome
        .next_alarm_at_secs
        .map(|ts| f64_from_i64(ts.get(), "nextAlarmAtSecs"))
        .transpose()?;
    let failed_import = outcome
        .failed_import
        .as_ref()
        .map(|fi| {
            JsObj::new()
                .set("repoDid", fi.repo_did.as_str())?
                .set("sourceUrl", fi.source_url.as_str())?
                .set_opt("message", fi.message.as_deref())
                .map(JsObj::into_js)
        })
        .transpose()?;

    Ok(JsObj::new()
        .set("envelopeJson", outcome.envelope_json)?
        .set_opt("nextAlarmAtSecs", next_alarm_at_secs)?
        .set("clearAlarm", outcome.clear_alarm)?
        .set("mutatedGit", outcome.mutated_git)?
        .set_opt("failedImport", failed_import)?
        .set_opt("unexpectedError", outcome.unexpected_error)?
        .into_js())
}

/// Returns the persisted repository DID from `repo_meta` if the `RepoDO` has
/// been initialized, or `undefined` otherwise.
#[wasm_bindgen(js_name = doRepoDid)]
pub fn do_repo_did(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
) -> Result<Option<String>, JsValue> {
    let host = js_sql_host(sql_host)?;
    let meta = load_repo_meta(&HostSqlSession::new(&host)).map_err(|err| js_port_err(&err))?;

    Ok(meta.map(|m| m.did.as_str().to_owned()))
}

/// Inspects a `RepoDO` RPC `(method, payload_json)` for host-streamed R2
/// operations (`stageGitSnapshot`, staged `commitPush`, and staged
/// `applyCompaction`) and runs fast preflight validation before streaming.
#[wasm_bindgen(js_name = doRepoPrepareStagedRpc, unchecked_return_type = "StagedRepoRpcPlan")]
pub fn do_repo_prepare_staged_rpc(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    method: &str,
    payload_json: &str,
) -> Result<JsValue, JsValue> {
    let host = js_sql_host(sql_host)?;
    let session = HostSqlSession::new(&host);
    let obj = match prepare_staged_repo_rpc(&session, method, payload_json) {
        Ok(StagedRpcPlan::Direct) => JsObj::new().set("kind", "direct")?,
        Ok(StagedRpcPlan::Snapshot {
            snapshot_key,
            include_commits,
        }) => JsObj::new()
            .set("kind", "snapshot")?
            .set("snapshotKey", snapshot_key)?
            .set("includeCommits", include_commits)?,
        Ok(StagedRpcPlan::Staged { index_key }) => JsObj::new()
            .set("kind", "staged")?
            .set("indexKey", index_key)?,
        Err(err) => JsObj::new()
            .set("kind", "error")?
            .set("envelopeJson", encode_err(&err))?
            .set_opt("unexpectedError", unexpected_rpc_error(&err))?,
    };

    Ok(obj.into_js())
}

/// Encodes line 1 (`["h", ...]`) of the compact NDJSON repository snapshot.
#[wasm_bindgen(js_name = doRepoSnapshotHeader)]
pub fn do_repo_snapshot_header(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
) -> Result<String, JsValue> {
    let host = js_sql_host(sql_host)?;

    snapshot::encode_snapshot_header_ndjson(&HostSqlSession::new(&host))
        .map_err(|err| js_port_err(&err))
}

/// Encodes up to `limit` object index rows after `after_rowid` as compact
/// `["o", ...]` NDJSON lines.
#[wasm_bindgen(js_name = doRepoSnapshotObjectsPage, unchecked_return_type = "SnapshotPage")]
pub fn do_repo_snapshot_objects_page(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    after_rowid: f64,
    limit: u32,
) -> Result<JsValue, JsValue> {
    let host = js_sql_host(sql_host)?;
    let after = js_i64(after_rowid, "after_rowid")?;
    let page =
        snapshot::encode_snapshot_objects_page_ndjson(&HostSqlSession::new(&host), after, limit)
            .map_err(|err| js_port_err(&err))?;

    snapshot_page_to_js(page)
}

/// Encodes up to `limit` commit-graph rows after `after_rowid` as compact
/// `["c", ...]` NDJSON lines.
#[wasm_bindgen(js_name = doRepoSnapshotCommitsPage, unchecked_return_type = "SnapshotPage")]
pub fn do_repo_snapshot_commits_page(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    after_rowid: f64,
    limit: u32,
) -> Result<JsValue, JsValue> {
    let host = js_sql_host(sql_host)?;
    let after = js_i64(after_rowid, "after_rowid")?;
    let page =
        snapshot::encode_snapshot_commits_page_ndjson(&HostSqlSession::new(&host), after, limit)
            .map_err(|err| js_port_err(&err))?;

    snapshot_page_to_js(page)
}

/// Parses and transactionally inserts a chunk of compact NDJSON staged pack
/// index lines into `_staged_git_objects` and `_staged_git_commits` under
/// `stage_id`, returning the total rows ingested.
#[wasm_bindgen(js_name = doRepoIngestStagedChunk)]
pub fn do_repo_ingest_staged_chunk(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    stage_id: &str,
    ndjson_chunk: &str,
) -> Result<f64, JsValue> {
    let host = js_sql_host(sql_host)?;
    let ingested =
        snapshot::ingest_staged_index_chunk(&HostSqlSession::new(&host), stage_id, ndjson_chunk)
            .map_err(|err| js_port_err(&err))?;

    f64_from_u64(ingested, "ingestedCount")
}

/// Transactionally deletes all staged pack index rows belonging to `stage_id`.
#[wasm_bindgen(js_name = doRepoCleanupStagedIndex)]
pub fn do_repo_cleanup_staged_index(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    stage_id: &str,
) -> Result<(), JsValue> {
    let host = js_sql_host(sql_host)?;

    snapshot::cleanup_staged_index(&HostSqlSession::new(&host), stage_id)
        .map_err(|err| js_port_err(&err))
}

/// Dispatches a `RegistryDO` JSON RPC method.
#[wasm_bindgen(js_name = doRegistryRpc, unchecked_return_type = "RegistryRpcOutcome")]
pub fn do_registry_rpc(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    method: &str,
    payload_json: &str,
    now_secs: f64,
    now_micros: f64,
) -> Result<JsValue, JsValue> {
    let host = js_sql_host(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;
    let now_us = js_u64(now_micros, "now_micros")?;
    let outcome = registry::rpc::dispatch_registry_rpc(
        &HostSqlSession::new(&host),
        method,
        payload_json,
        now,
        now_us,
    );

    Ok(JsObj::new()
        .set("envelopeJson", outcome.envelope_json)?
        .set_opt("unexpectedError", outcome.unexpected_error)?
        .into_js())
}

/// Dispatches a `FirehoseDO` JSON RPC method.
#[wasm_bindgen(js_name = doFirehoseRpc, unchecked_return_type = "FirehoseRpcOutcome")]
pub fn do_firehose_rpc(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    method: &str,
    payload_json: &str,
    now_secs: f64,
) -> Result<JsValue, JsValue> {
    let host = js_sql_host(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;
    let outcome = dispatch_firehose_rpc(&HostSqlSession::new(&host), method, payload_json, now);

    let mut obj = JsObj::new()
        .set("envelopeJson", outcome.envelope_json)?
        .set_opt("unexpectedError", outcome.unexpected_error)?;
    if let Some(delivered) = outcome.broadcast {
        obj = obj
            .set("broadcastSeq", f64_from_i64(delivered.seq, "broadcastSeq")?)?
            .set(
                "broadcastFrame",
                js_sys::Uint8Array::from(delivered.frame_bytes.as_ref()),
            )?;
    }

    Ok(obj.into_js())
}

/// Plans a bounded synchronous replay window for a
/// `com.atproto.sync.subscribeRepos` subscriber.
#[wasm_bindgen(js_name = doFirehosePlanReplay, unchecked_return_type = "FirehoseReplayPlan")]
pub fn do_firehose_plan_replay(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    cursor: Option<i64>,
) -> Result<JsValue, JsValue> {
    let host = js_sql_host(sql_host)?;
    let plan = firehose::plan_sync_replay_window(
        &HostSqlSession::new(&host),
        cursor,
        MAX_SYNC_REPLAY_FRAMES,
        MAX_SYNC_REPLAY_BYTES,
    )
    .map_err(|err| js_port_err(&err))?;

    let obj = match plan {
        ReplayPlan::Live { latest_seq } => JsObj::new()
            .set("kind", "live")?
            .set("latestSeq", f64_from_i64(latest_seq, "latestSeq")?)?,
        ReplayPlan::FutureCursor {
            latest_seq,
            error_frame,
        } => JsObj::new()
            .set("kind", "future_cursor")?
            .set("latestSeq", f64_from_i64(latest_seq, "latestSeq")?)?
            .set("errorFrame", js_sys::Uint8Array::from(error_frame.as_ref()))?,
        ReplayPlan::Replay {
            after_seq,
            info_frame,
            truncated,
        } => JsObj::new()
            .set("kind", "replay")?
            .set("afterSeq", f64_from_i64(after_seq, "afterSeq")?)?
            .set("truncated", truncated)?
            .set("maxFrames", f64::from(MAX_SYNC_REPLAY_FRAMES))?
            .set_opt(
                "infoFrame",
                info_frame.map(|info| js_sys::Uint8Array::from(info.as_ref())),
            )?,
    };

    Ok(obj.into_js())
}

/// Loads up to `limit` retained firehose frames strictly after `after_seq`.
#[wasm_bindgen(js_name = doFirehoseReplayBatch, unchecked_return_type = "FirehoseReplayFrame[]")]
pub fn do_firehose_replay_batch(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    after_seq: f64,
    limit: u32,
) -> Result<JsValue, JsValue> {
    let host = js_sql_host(sql_host)?;
    let after = js_i64(after_seq, "after_seq")?;
    let frames = firehose::replay_frames(&HostSqlSession::new(&host), after, limit)
        .map_err(|err| js_port_err(&err))?;

    let arr = js_sys::Array::new_with_length(frames.len() as u32);
    for (idx, frame) in frames.into_iter().enumerate() {
        let item = JsObj::new()
            .set("seq", f64_from_i64(frame.seq, "seq")?)?
            .set("frameBytes", js_sys::Uint8Array::from(frame.bytes.as_ref()))?
            .into_js();
        arr.set(idx as u32, item);
    }

    Ok(arr.into())
}
