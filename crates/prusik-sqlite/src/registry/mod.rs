//! Knot-wide repository directory, deleted DID tombstones, knot-level JTI
//! replay guard, governance (invites, members, blocklist), key reservations,
//! notify webhook targets, owner storage accounting, and knot lease version.

pub mod rpc;

use prusik_ports::PortError;
use prusik_types::UnixSeconds;

use crate::migrations::REGISTRY_MIGRATIONS;
use crate::session::{SqlSession, apply_migrations};

/// Applies canonical registry schema migrations (`sql/registry/`).
pub fn migrate_registry<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
) -> Result<(), PortError> {
    apply_migrations(session, REGISTRY_MIGRATIONS, now)
}

#[cfg(test)]
mod tests;
