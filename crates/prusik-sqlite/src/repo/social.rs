//! Repository social authorization standing and `social_index` queries.

use prusik_ports::{PortError, SocialIndexEntry, SocialStanding};
use prusik_types::{AccountDid, RecordCollection, RecordRkey, RepoRole};

use super::schema;
use crate::session::{SqlExt, SqlParam, SqlSession};

pub fn social_standing<S: SqlSession + ?Sized>(
    session: &S,
    actor: &AccountDid,
) -> Result<SocialStanding, PortError> {
    let meta = schema::require_repo_meta(session)?;
    let role = if meta.owner == *actor {
        RepoRole::Owner
    } else {
        let is_collab = session.fetch_one::<bool>(
            "SELECT EXISTS(SELECT 1 FROM at_records WHERE collection = 'org.tangled.graph.collaborator' AND rkey = ?)",
            &[SqlParam::Text(actor.as_str())],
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

pub fn get_social_entry<S: SqlSession + ?Sized>(
    session: &S,
    collection: RecordCollection,
    rkey: RecordRkey,
) -> Result<Option<SocialIndexEntry>, PortError> {
    let row = session.fetch_opt::<(AccountDid, Option<String>, bool)>(
        "SELECT author, parent, erased FROM social_index WHERE collection = ? AND rkey = ?",
        &[
            SqlParam::Text(collection.as_str()),
            SqlParam::Text(rkey.as_str()),
        ],
    )?;
    Ok(row.map(|(author, parent, erased)| SocialIndexEntry {
        collection,
        rkey,
        author,
        parent,
        erased,
    }))
}

pub fn list_social_entries<S: SqlSession + ?Sized>(
    session: &S,
    collection: &RecordCollection,
) -> Result<Vec<SocialIndexEntry>, PortError> {
    let rows = session.fetch_all::<(RecordRkey, AccountDid, Option<String>, bool)>(
        "SELECT rkey, author, parent, erased FROM social_index WHERE collection = ? ORDER BY rkey ASC",
        &[SqlParam::Text(collection.as_str())],
    )?;
    Ok(rows
        .into_iter()
        .map(|(rkey, author, parent, erased)| SocialIndexEntry {
            collection: collection.clone(),
            rkey,
            author,
            parent,
            erased,
        })
        .collect())
}

pub fn max_numeric_social_rkey<S: SqlSession + ?Sized>(
    session: &S,
    collection: &RecordCollection,
) -> Result<u32, PortError> {
    let raw = session.fetch_one::<i64>(
        "SELECT COALESCE(MAX(CAST(rkey AS INTEGER)), 0) \
         FROM social_index \
         WHERE collection = ? \
           AND length(rkey) > 0 \
           AND rkey NOT GLOB '*[^0-9]*' \
           AND CAST(rkey AS INTEGER) BETWEEN 1 AND 4294967295",
        &[SqlParam::Text(collection.as_str())],
    )?;
    Ok(u32::try_from(raw).unwrap_or(0))
}
