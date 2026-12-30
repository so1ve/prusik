use prusik_macros::FromRow;
use prusik_ports::{HandoverRecord, ImportState, PortError};
use prusik_types::{HandoverPhase, ImportStatusKind, KnotId, RepoDid, StorageUsage, UnixSeconds};
use rusqlite::{Connection, params};

use crate::storage::sqlite_util::{SqliteExt, clamping_u64};

#[derive(FromRow)]
struct ImportStateRow {
    source_url: String,
    #[row(from_str)]
    status: ImportStatusKind,
    message: Option<String>,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    updated_at: UnixSeconds,
}

#[derive(FromRow)]
struct HandoverRow {
    #[row(from_str)]
    target_knot: KnotId,
    target_url: String,
    #[row(from_str)]
    phase: HandoverPhase,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    updated_at: UnixSeconds,
}

pub(super) fn get_import_state(
    conn: &Connection,
    repo_did: RepoDid,
) -> Result<Option<ImportState>, PortError> {
    let row = conn.fetch_opt::<ImportStateRow>(
        "SELECT source_url, status, message, updated_at FROM import_state WHERE id = 1",
        [],
    )?;
    Ok(row.map(|r| ImportState {
        repo: repo_did,
        source_url: r.source_url,
        status: r.status,
        message: r.message,
        updated_at: r.updated_at,
    }))
}

pub(super) fn put_import_state(conn: &Connection, state: &ImportState) -> Result<(), PortError> {
    conn.exec(
        "INSERT OR REPLACE INTO import_state (id, source_url, status, message, updated_at) VALUES (1, ?1, ?2, ?3, ?4)",
        params![
            &state.source_url,
            state.status.as_str(),
            state.message.as_deref(),
            state.updated_at.get(),
        ],
    )?;

    Ok(())
}

pub(super) fn get_handover(
    conn: &Connection,
    repo_did: RepoDid,
) -> Result<Option<HandoverRecord>, PortError> {
    let row = conn.fetch_opt::<HandoverRow>(
        "SELECT target_knot, target_url, phase, updated_at FROM handover_state WHERE id = 1",
        [],
    )?;
    Ok(row.map(|r| HandoverRecord {
        repo: repo_did,
        target_knot: r.target_knot,
        target_url: r.target_url,
        phase: r.phase,
        updated_at: r.updated_at,
    }))
}

pub(super) fn put_handover(conn: &Connection, record: &HandoverRecord) -> Result<(), PortError> {
    conn.exec(
        "INSERT OR REPLACE INTO handover_state (id, target_knot, target_url, phase, token_hash, updated_at) VALUES (1, ?1, ?2, ?3, '', ?4)",
        params![
            record.target_knot.as_str(),
            &record.target_url,
            record.phase.as_str(),
            record.updated_at.get(),
        ],
    )?;

    Ok(())
}

pub(super) fn storage_usage(conn: &Connection) -> Result<StorageUsage, PortError> {
    let pack_bytes = conn.fetch_one::<i64>(
        "SELECT COALESCE(SUM(byte_size), 0) FROM git_packs WHERE state = 'active'",
        [],
    )?;
    let lfs_bytes = conn.fetch_one::<i64>("SELECT COALESCE(SUM(size), 0) FROM lfs_objects", [])?;
    let blob_bytes = conn.fetch_one::<i64>("SELECT COALESCE(SUM(size), 0) FROM blobs", [])?;

    Ok(StorageUsage {
        pack_bytes: clamping_u64(pack_bytes),
        lfs_bytes: clamping_u64(lfs_bytes),
        blob_bytes: clamping_u64(blob_bytes),
    })
}
