use std::collections::HashMap;

use prusik_ports::{
    HandoverRecord, ImportState, PortError, SocialIndexEntry, SocialStanding, SpaceLease,
    StoredLfsObject,
};
use prusik_types::{
    AccountDid, HandoverPhase, ImportStatusKind, KnotId, RecordCollection, RecordRkey, RepoDid,
    RepoRole, ServiceDid, Sha256Digest, StorageUsage, UnixSeconds,
};
use rusqlite::{Connection, OptionalExtension, params};

use super::schema;
use crate::storage::sqlite_util::map_sql;

pub(super) fn social_standing(
    conn: &Connection,
    repo_did: &RepoDid,
    actor: &AccountDid,
) -> Result<SocialStanding, PortError> {
    let meta = schema::load_repo_meta(conn)?
        .ok_or_else(|| PortError::NotFound(repo_did.as_str().to_owned()))?;
    let role = if meta.owner == *actor {
        RepoRole::Owner
    } else {
        let is_collab: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM at_records WHERE collection = 'org.tangled.graph.collaborator' AND rkey = ?1)",
                params![actor.as_str()],
                |row| row.get(0),
            )
            .map_err(map_sql)?;
        if is_collab {
            RepoRole::Collaborator
        } else {
            RepoRole::Stranger
        }
    };

    Ok(SocialStanding {
        role,
        blocked: false,
        contribution_policy: meta.contribution_policy,
    })
}

pub(super) fn get_social_entry(
    conn: &Connection,
    collection: RecordCollection,
    rkey: RecordRkey,
) -> Result<Option<SocialIndexEntry>, PortError> {
    conn.query_row(
        "SELECT author, parent, erased FROM social_index WHERE collection = ?1 AND rkey = ?2",
        params![collection.as_str(), rkey.as_str()],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )
    .optional()
    .map_err(map_sql)?
    .map(|(author, parent, erased)| {
        Ok(SocialIndexEntry {
            collection,
            rkey,
            author: AccountDid::new(author).map_err(|e| PortError::Corrupt(e.to_string()))?,
            parent,
            erased: erased != 0,
        })
    })
    .transpose()
}

pub(super) fn list_social_entries(
    conn: &Connection,
    collection: &RecordCollection,
) -> Result<Vec<SocialIndexEntry>, PortError> {
    let mut stmt = conn
        .prepare(
            "SELECT rkey, author, parent, erased FROM social_index WHERE collection = ?1 ORDER BY rkey ASC",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map(params![collection.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        let (rkey, author, parent, erased) = item.map_err(map_sql)?;
        out.push(SocialIndexEntry {
            collection: collection.clone(),
            rkey: RecordRkey::new(rkey).map_err(|e| PortError::Corrupt(e.to_string()))?,
            author: AccountDid::new(author).map_err(|e| PortError::Corrupt(e.to_string()))?,
            parent,
            erased: erased != 0,
        });
    }

    Ok(out)
}

pub(super) fn upsert_lease(conn: &Connection, lease: SpaceLease) -> Result<SpaceLease, PortError> {
    conn.execute(
        "INSERT OR REPLACE INTO private_leases (indexer_did, expires_at, lease_seconds, notify_url, lease_version) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            lease.indexer.as_str(),
            lease.expires_at.get(),
            lease.lease_seconds as i64,
            lease.notify_url.as_deref(),
            lease.lease_version as i64,
        ],
    )
    .map_err(map_sql)?;

    Ok(lease)
}

pub(super) fn list_leases(conn: &Connection) -> Result<Vec<SpaceLease>, PortError> {
    let mut stmt = conn
        .prepare(
            "SELECT indexer_did, expires_at, lease_seconds, notify_url, lease_version \
             FROM private_leases ORDER BY indexer_did ASC",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        let (indexer_str, expires_at, lease_seconds, notify_url, lease_version) =
            item.map_err(map_sql)?;
        out.push(SpaceLease {
            indexer: ServiceDid::new(indexer_str).map_err(|e| PortError::Corrupt(e.to_string()))?,
            expires_at: UnixSeconds::new(expires_at),
            lease_seconds: lease_seconds.max(0) as u64,
            notify_url,
            lease_version: lease_version.max(0) as u64,
        });
    }

    Ok(out)
}

pub(super) fn revoke_expired_leases(conn: &Connection, now: UnixSeconds) -> Result<u64, PortError> {
    let deleted = conn
        .execute(
            "DELETE FROM private_leases WHERE expires_at <= ?1",
            params![now.get()],
        )
        .map_err(map_sql)?;

    Ok(deleted as u64)
}

pub(super) fn get_import_state(
    conn: &Connection,
    repo_did: RepoDid,
) -> Result<Option<ImportState>, PortError> {
    let row = conn
        .query_row(
            "SELECT source_url, status, message, updated_at FROM import_state WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(map_sql)?;

    match row {
        None => Ok(None),
        Some((source_url, status_str, message, updated_at)) => Ok(Some(ImportState {
            repo: repo_did,
            source_url,
            status: status_str
                .parse::<ImportStatusKind>()
                .map_err(|e| PortError::Corrupt(e.to_string()))?,
            message,
            updated_at: UnixSeconds::new(updated_at),
        })),
    }
}

pub(super) fn put_import_state(conn: &Connection, state: &ImportState) -> Result<(), PortError> {
    conn.execute(
        "INSERT OR REPLACE INTO import_state (id, source_url, status, message, updated_at) VALUES (1, ?1, ?2, ?3, ?4)",
        params![
            &state.source_url,
            state.status.as_str(),
            state.message.as_deref(),
            state.updated_at.get(),
        ],
    )
    .map_err(map_sql)?;

    Ok(())
}

pub(super) fn get_handover(
    conn: &Connection,
    repo_did: RepoDid,
) -> Result<Option<HandoverRecord>, PortError> {
    let row = conn
        .query_row(
            "SELECT target_knot, target_url, phase, updated_at FROM handover_state WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(map_sql)?;

    match row {
        None => Ok(None),
        Some((target_knot, target_url, phase_str, updated_at)) => Ok(Some(HandoverRecord {
            repo: repo_did,
            target_knot: KnotId::new(target_knot).map_err(|e| PortError::Corrupt(e.to_string()))?,
            target_url,
            phase: phase_str
                .parse::<HandoverPhase>()
                .map_err(|e| PortError::Corrupt(e.to_string()))?,
            updated_at: UnixSeconds::new(updated_at),
        })),
    }
}

pub(super) fn put_handover(conn: &Connection, record: &HandoverRecord) -> Result<(), PortError> {
    conn.execute(
        "INSERT OR REPLACE INTO handover_state (id, target_knot, target_url, phase, token_hash, updated_at) VALUES (1, ?1, ?2, ?3, '', ?4)",
        params![
            record.target_knot.as_str(),
            &record.target_url,
            record.phase.as_str(),
            record.updated_at.get(),
        ],
    )
    .map_err(map_sql)?;

    Ok(())
}

pub(super) fn storage_usage(conn: &Connection) -> Result<StorageUsage, PortError> {
    let pack_bytes: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(byte_size), 0) FROM git_packs WHERE state = 'active'",
            [],
            |row| row.get(0),
        )
        .map_err(map_sql)?;
    let lfs_bytes: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(size), 0) FROM lfs_objects",
            [],
            |row| row.get(0),
        )
        .map_err(map_sql)?;
    let blob_bytes: i64 = conn
        .query_row("SELECT COALESCE(SUM(size), 0) FROM blobs", [], |row| {
            row.get(0)
        })
        .map_err(map_sql)?;

    Ok(StorageUsage {
        pack_bytes: pack_bytes.max(0) as u64,
        lfs_bytes: lfs_bytes.max(0) as u64,
        blob_bytes: blob_bytes.max(0) as u64,
    })
}

pub(super) fn record_lfs_object(
    conn: &Connection,
    oid: Sha256Digest,
    size: u64,
    now_secs: i64,
) -> Result<(), PortError> {
    conn.execute(
        "INSERT OR REPLACE INTO lfs_objects (oid, size, created_at) VALUES (?1, ?2, ?3)",
        params![oid.to_hex(), size as i64, now_secs],
    )
    .map_err(map_sql)?;

    Ok(())
}

pub(super) fn lookup_lfs_objects(
    conn: &Connection,
    oids: &[Sha256Digest],
) -> Result<HashMap<Sha256Digest, u64>, PortError> {
    if oids.is_empty() {
        return Ok(HashMap::new());
    }
    let hex_oids: Vec<String> = oids.iter().copied().map(Sha256Digest::to_hex).collect();
    let hex_json = serde_json::to_string(&hex_oids)
        .map_err(|e| PortError::Internal(format!("serialize lfs oid batch: {e}")))?;
    let mut stmt = conn
        .prepare_cached(
            "SELECT oid, size FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?1))",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map(params![hex_json], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(map_sql)?;
    let mut found = HashMap::with_capacity(oids.len());
    for item in rows {
        let (oid_hex, size) = item.map_err(map_sql)?;
        let oid =
            Sha256Digest::from_hex(&oid_hex).map_err(|e| PortError::Corrupt(e.to_string()))?;
        let size = u64::try_from(size)
            .map_err(|_| PortError::Corrupt(format!("negative lfs object size {size}")))?;
        found.insert(oid, size);
    }

    Ok(found)
}

pub(super) fn list_lfs_objects(conn: &Connection) -> Result<Vec<StoredLfsObject>, PortError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT oid, size, created_at FROM lfs_objects ORDER BY created_at ASC, oid ASC",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        let (oid_hex, size, created_at) = item.map_err(map_sql)?;
        let oid =
            Sha256Digest::from_hex(&oid_hex).map_err(|e| PortError::Corrupt(e.to_string()))?;
        let size = u64::try_from(size)
            .map_err(|_| PortError::Corrupt(format!("negative lfs object size {size}")))?;
        out.push(StoredLfsObject {
            oid,
            size,
            created_at: UnixSeconds::new(created_at),
        });
    }

    Ok(out)
}

pub(super) fn delete_lfs_objects(
    conn: &Connection,
    oids: &[Sha256Digest],
) -> Result<u64, PortError> {
    if oids.is_empty() {
        return Ok(0);
    }
    let hex_oids: Vec<String> = oids.iter().copied().map(Sha256Digest::to_hex).collect();
    let hex_json = serde_json::to_string(&hex_oids)
        .map_err(|e| PortError::Internal(format!("serialize lfs oid batch: {e}")))?;
    let mut stmt = conn
        .prepare_cached("DELETE FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?1))")
        .map_err(map_sql)?;
    let deleted = stmt.execute(params![hex_json]).map_err(map_sql)?;

    Ok(deleted as u64)
}
