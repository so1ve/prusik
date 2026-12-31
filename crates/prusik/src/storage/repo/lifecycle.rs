use prusik_macros::FromRow;
use prusik_ports::{HandoverRecord, ImportState, PortError};
use prusik_types::{HandoverPhase, ImportStatusKind, KnotId, StorageUsage, UnixSeconds};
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

impl From<ImportStateRow> for ImportState {
    fn from(row: ImportStateRow) -> Self {
        Self {
            source_url: row.source_url,
            status: row.status,
            message: row.message,
            updated_at: row.updated_at,
        }
    }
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

impl From<HandoverRow> for HandoverRecord {
    fn from(row: HandoverRow) -> Self {
        Self {
            target_knot: row.target_knot,
            target_url: row.target_url,
            phase: row.phase,
            updated_at: row.updated_at,
        }
    }
}

pub(super) fn get_import_state(conn: &Connection) -> Result<Option<ImportState>, PortError> {
    let row = conn.fetch_opt::<ImportStateRow>(
        "SELECT source_url, status, message, updated_at FROM import_state WHERE id = 1",
        [],
    )?;

    Ok(row.map(ImportState::from))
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

pub(super) fn get_handover(conn: &Connection) -> Result<Option<HandoverRecord>, PortError> {
    let row = conn.fetch_opt::<HandoverRow>(
        "SELECT target_knot, target_url, phase, updated_at FROM handover_state WHERE id = 1",
        [],
    )?;

    Ok(row.map(HandoverRecord::from))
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
