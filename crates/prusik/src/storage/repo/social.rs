use prusik_macros::FromRow;
use prusik_ports::{PortError, SocialIndexEntry, SocialStanding};
use prusik_types::{AccountDid, RecordCollection, RecordRkey, RepoDid, RepoRole};
use rusqlite::{Connection, params};

use super::schema;
use crate::storage::sqlite_util::SqliteExt;

#[derive(FromRow)]
struct SocialEntryRow {
    #[row(from_str)]
    author: AccountDid,
    parent: Option<String>,
    #[row(bool_int)]
    erased: bool,
}

#[derive(FromRow)]
struct ListedSocialEntryRow {
    #[row(from_str)]
    rkey: RecordRkey,
    #[row(from_str)]
    author: AccountDid,
    parent: Option<String>,
    #[row(bool_int)]
    erased: bool,
}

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
        let is_collab = conn.fetch_one::<bool>(
            "SELECT EXISTS(SELECT 1 FROM at_records WHERE collection = 'org.tangled.graph.collaborator' AND rkey = ?1)",
            params![actor.as_str()],
        )?;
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
    let row = conn.fetch_opt::<SocialEntryRow>(
        "SELECT author, parent, erased FROM social_index WHERE collection = ?1 AND rkey = ?2",
        params![collection.as_str(), rkey.as_str()],
    )?;
    Ok(row.map(|r| SocialIndexEntry {
        collection,
        rkey,
        author: r.author,
        parent: r.parent,
        erased: r.erased,
    }))
}

pub(super) fn list_social_entries(
    conn: &Connection,
    collection: &RecordCollection,
) -> Result<Vec<SocialIndexEntry>, PortError> {
    let rows = conn.fetch_all::<ListedSocialEntryRow>(
        "SELECT rkey, author, parent, erased FROM social_index WHERE collection = ?1 ORDER BY rkey ASC",
        params![collection.as_str()],
    )?;

    Ok(rows
        .into_iter()
        .map(|row| SocialIndexEntry {
            collection: collection.clone(),
            rkey: row.rkey,
            author: row.author,
            parent: row.parent,
            erased: row.erased,
        })
        .collect())
}
