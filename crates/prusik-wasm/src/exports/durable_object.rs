//! Durable Object SQLite `wasm-bindgen` entrypoints (`RepoDO`, `RegistryDO`,
//! and `FirehoseDO`).

use prusik_sqlite::firehose::rpc::dispatch_firehose_rpc;
use prusik_sqlite::firehose::{self, MAX_SYNC_REPLAY_BYTES, MAX_SYNC_REPLAY_FRAMES, ReplayPlan};
use prusik_sqlite::registry;
use prusik_sqlite::repo::rpc::{StagedRpcPlan, dispatch_repo_rpc, prepare_staged_repo_rpc};
use prusik_sqlite::repo::schema::{init_staged_index_tables, load_repo_meta, migrate_repo};
use prusik_sqlite::repo::snapshot::{self, SnapshotPage};
use prusik_sqlite::rpc_util::{encode_err, unexpected_rpc_error};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use super::{
    JsObj, f64_from_i64, f64_from_u64, js_i64, js_port_err, js_u64, js_unix_secs, sql_session,
};

fn snapshot_page_to_js(page: SnapshotPage) -> Result<JsValue, JsValue> {
    Ok(JsObj::new()
        .set("ndjson", page.ndjson)?
        .set("lastRowid", f64_from_i64(page.last_rowid, "lastRowid")?)?
        .set("count", f64_from_u64(page.count as u64, "count")?)?
        .into_js())
}

#[wasm_bindgen(js_name = doMigrateRepo)]
pub fn do_migrate_repo(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    now_secs: f64,
) -> Result<(), JsValue> {
    let session = sql_session(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;
    migrate_repo(&session, now).map_err(|err| js_port_err(&err))?;

    init_staged_index_tables(&session).map_err(|err| js_port_err(&err))
}

#[wasm_bindgen(js_name = doMigrateRegistry)]
pub fn do_migrate_registry(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    now_secs: f64,
) -> Result<(), JsValue> {
    let session = sql_session(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;

    registry::migrate_registry(&session, now).map_err(|err| js_port_err(&err))
}

#[wasm_bindgen(js_name = doMigrateFirehose)]
pub fn do_migrate_firehose(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    now_secs: f64,
) -> Result<(), JsValue> {
    let session = sql_session(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;

    firehose::migrate_firehose(&session, now).map_err(|err| js_port_err(&err))
}

#[wasm_bindgen(js_name = doRepoRpc, unchecked_return_type = "RepoRpcOutcome")]
pub fn do_repo_rpc(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    method: &str,
    payload_json: &str,
    now_secs: f64,
    now_micros: f64,
    stage_id: Option<String>,
) -> Result<JsValue, JsValue> {
    let session = sql_session(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;
    let now_us = js_u64(now_micros, "now_micros")?;
    let outcome = dispatch_repo_rpc(
        &session,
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

#[wasm_bindgen(js_name = doRepoDid)]
pub fn do_repo_did(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
) -> Result<Option<String>, JsValue> {
    let session = sql_session(sql_host)?;
    let meta = load_repo_meta(&session).map_err(|err| js_port_err(&err))?;

    Ok(meta.map(|m| m.did.as_str().to_owned()))
}

#[wasm_bindgen(js_name = doRepoPrepareStagedRpc, unchecked_return_type = "StagedRepoRpcPlan")]
pub fn do_repo_prepare_staged_rpc(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    method: &str,
    payload_json: &str,
) -> Result<JsValue, JsValue> {
    let session = sql_session(sql_host)?;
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

#[wasm_bindgen(js_name = doRepoSnapshotHeader)]
pub fn do_repo_snapshot_header(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
) -> Result<String, JsValue> {
    let session = sql_session(sql_host)?;

    snapshot::encode_snapshot_header_ndjson(&session).map_err(|err| js_port_err(&err))
}

#[wasm_bindgen(js_name = doRepoSnapshotObjectsPage, unchecked_return_type = "SnapshotPage")]
pub fn do_repo_snapshot_objects_page(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    after_rowid: f64,
    limit: u32,
) -> Result<JsValue, JsValue> {
    let session = sql_session(sql_host)?;
    let after = js_i64(after_rowid, "after_rowid")?;
    let page = snapshot::encode_snapshot_objects_page_ndjson(&session, after, limit)
        .map_err(|err| js_port_err(&err))?;

    snapshot_page_to_js(page)
}

#[wasm_bindgen(js_name = doRepoSnapshotCommitsPage, unchecked_return_type = "SnapshotPage")]
pub fn do_repo_snapshot_commits_page(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    after_rowid: f64,
    limit: u32,
) -> Result<JsValue, JsValue> {
    let session = sql_session(sql_host)?;
    let after = js_i64(after_rowid, "after_rowid")?;
    let page = snapshot::encode_snapshot_commits_page_ndjson(&session, after, limit)
        .map_err(|err| js_port_err(&err))?;

    snapshot_page_to_js(page)
}

#[wasm_bindgen(js_name = doRepoIngestStagedChunk)]
pub fn do_repo_ingest_staged_chunk(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    stage_id: &str,
    ndjson_chunk: &str,
) -> Result<f64, JsValue> {
    let session = sql_session(sql_host)?;
    let ingested = snapshot::ingest_staged_index_chunk(&session, stage_id, ndjson_chunk)
        .map_err(|err| js_port_err(&err))?;

    f64_from_u64(ingested, "ingestedCount")
}

#[wasm_bindgen(js_name = doRepoCleanupStagedIndex)]
pub fn do_repo_cleanup_staged_index(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    stage_id: &str,
) -> Result<(), JsValue> {
    let session = sql_session(sql_host)?;

    snapshot::cleanup_staged_index(&session, stage_id).map_err(|err| js_port_err(&err))
}

#[wasm_bindgen(js_name = doRegistryRpc, unchecked_return_type = "RegistryRpcOutcome")]
pub fn do_registry_rpc(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    method: &str,
    payload_json: &str,
    now_secs: f64,
    now_micros: f64,
) -> Result<JsValue, JsValue> {
    let session = sql_session(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;
    let now_us = js_u64(now_micros, "now_micros")?;
    let outcome = registry::rpc::dispatch_registry_rpc(&session, method, payload_json, now, now_us);

    Ok(JsObj::new()
        .set("envelopeJson", outcome.envelope_json)?
        .set_opt("unexpectedError", outcome.unexpected_error)?
        .into_js())
}

#[wasm_bindgen(js_name = doFirehoseRpc, unchecked_return_type = "FirehoseRpcOutcome")]
pub fn do_firehose_rpc(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    method: &str,
    payload_json: &str,
    now_secs: f64,
) -> Result<JsValue, JsValue> {
    let session = sql_session(sql_host)?;
    let now = js_unix_secs(now_secs, "now_secs")?;
    let outcome = dispatch_firehose_rpc(&session, method, payload_json, now);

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

#[wasm_bindgen(js_name = doFirehosePlanReplay, unchecked_return_type = "FirehoseReplayPlan")]
pub fn do_firehose_plan_replay(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    cursor: Option<i64>,
) -> Result<JsValue, JsValue> {
    let session = sql_session(sql_host)?;
    let plan = firehose::plan_sync_replay_window(
        &session,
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

#[wasm_bindgen(js_name = doFirehoseReplayBatch, unchecked_return_type = "FirehoseReplayFrame[]")]
pub fn do_firehose_replay_batch(
    #[wasm_bindgen(unchecked_param_type = "SqlHost")] sql_host: JsValue,
    after_seq: f64,
    limit: u32,
) -> Result<JsValue, JsValue> {
    let session = sql_session(sql_host)?;
    let after = js_i64(after_seq, "after_seq")?;
    let frames =
        firehose::replay_frames(&session, after, limit).map_err(|err| js_port_err(&err))?;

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
