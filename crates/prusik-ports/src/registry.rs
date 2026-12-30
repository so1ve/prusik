use prusik_types::{AccountDid, RepoDid, RepoRkey, ServiceDid, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::{BoxFuture, HostedRepo, MaybeSend, PortError, RepoPatch};

/// Paginated directory listing of hosted repositories.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoListPage {
    pub repos: Vec<HostedRepo>,
    pub next_cursor: Option<String>,
}

/// Registered notify webhook endpoint for an authorized indexer or spindle
/// service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyRegistration {
    pub service: ServiceDid,
    pub endpoint: String,
    /// Optional hex-encoded SHA-256 digest of the registration confirmation
    /// token (enables idempotent re-registration without storing raw secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
    pub registered_at: UnixSeconds,
}

/// Knot invite code record used for closed-admission onboarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCodeRecord {
    pub code: String,
    pub created_by: AccountDid,
    pub created_at: UnixSeconds,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<UnixSeconds>,
    pub max_uses: u32,
    pub uses: u32,
    pub revoked: bool,
}

/// Admitted knot member record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    pub did: AccountDid,
    pub invited_by: Option<AccountDid>,
    pub created_at: UnixSeconds,
}

/// Knot-wide blocked account record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRecord {
    pub did: AccountDid,
    pub reason: Option<String>,
    pub created_at: UnixSeconds,
}

/// Temporary key reservation binding a pre-allocated repository DID and signing
/// key prior to `org.tangled.repo.createRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyReservation {
    pub repo_did: RepoDid,
    pub owner: AccountDid,
    pub rkey: RepoRkey,
    pub signing_key_multibase: String,
    pub expires_at: UnixSeconds,
}

/// Knot-wide repository directory, ACL governance rosters, invite codes, key
/// reservations, notify targets, and knot-scoped JWT replay guard.
pub trait RegistryStore: MaybeSend + 'static {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>>;

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>>;

    fn list_repos<'a>(
        &'a self,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>>;

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>>;

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>>;

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>>;

    /// Returns `true` if this repository DID was previously hosted and deleted
    /// on this knot.
    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>>;

    /// Records a knot-level single-use JWT `jti` (e.g., `createRepo`,
    /// `deleteRepo`). Returns `Ok(true)` if newly admitted, or `Ok(false)` on
    /// replay.
    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>>;

    /// Persists a newly created invite code record.
    fn create_invite_code<'a>(
        &'a self,
        _record: InviteCodeRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::create_invite_code not supported".into(),
            ))
        })
    }

    /// Atomically validates an invite code (exists, not revoked, not expired at
    /// `now`, `uses < max_uses`), increments `uses`, admits `redeemed_by` as a
    /// member if not already one, and returns the updated record.
    fn redeem_invite_code<'a>(
        &'a self,
        _code: &'a str,
        _redeemed_by: &'a AccountDid,
        _now: UnixSeconds,
    ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::redeem_invite_code not supported".into(),
            ))
        })
    }

    /// Lists all recorded invite codes.
    fn list_invite_codes<'a>(&'a self) -> BoxFuture<'a, Result<Vec<InviteCodeRecord>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::list_invite_codes not supported".into(),
            ))
        })
    }

    /// Adds (or idempotently retains) an account in the knot member roster.
    fn add_member<'a>(&'a self, _member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::add_member not supported".into(),
            ))
        })
    }

    /// Removes an account from the knot member roster (idempotent if absent).
    fn remove_member<'a>(&'a self, _did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::remove_member not supported".into(),
            ))
        })
    }

    /// Returns `true` if `did` is currently a member of this knot.
    fn is_member<'a>(&'a self, _did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::is_member not supported".into(),
            ))
        })
    }

    /// Lists all current knot members.
    fn list_members<'a>(&'a self) -> BoxFuture<'a, Result<Vec<MemberRecord>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::list_members not supported".into(),
            ))
        })
    }

    /// Adds or updates an account on the knot-wide blocklist.
    fn block_account<'a>(&'a self, _record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::block_account not supported".into(),
            ))
        })
    }

    /// Removes an account from the knot-wide blocklist (idempotent if absent).
    fn unblock_account<'a>(&'a self, _did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::unblock_account not supported".into(),
            ))
        })
    }

    /// Returns `true` if `did` is currently blocked on this knot.
    fn is_blocked<'a>(&'a self, _did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::is_blocked not supported".into(),
            ))
        })
    }

    /// Lists all currently blocked accounts.
    fn list_blocked<'a>(&'a self) -> BoxFuture<'a, Result<Vec<BlockRecord>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::list_blocked not supported".into(),
            ))
        })
    }

    /// Stores or renews a key reservation for `reservation.repo_did` as of
    /// `now`. Rejects with [`PortError::AlreadyExists`] if a non-expired
    /// reservation is held by another owner.
    fn put_reservation<'a>(
        &'a self,
        _reservation: KeyReservation,
        _now: UnixSeconds,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::put_reservation not supported".into(),
            ))
        })
    }

    /// Atomically consumes and returns a non-expired reservation for `repo_did`
    /// held by `owner` as of `now` (`Ok(None)` if missing, expired, or held by
    /// another owner).
    fn take_reservation<'a>(
        &'a self,
        _repo_did: &'a RepoDid,
        _owner: &'a AccountDid,
        _now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::take_reservation not supported".into(),
            ))
        })
    }

    /// Looks up a non-expired key reservation for `repo_did` as of `now`.
    fn get_reservation<'a>(
        &'a self,
        _repo_did: &'a RepoDid,
        _now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::get_reservation not supported".into(),
            ))
        })
    }

    /// Registers or updates a notify webhook endpoint for a service. Returns
    /// `Ok(true)` if created/updated or `Ok(false)` if an identical
    /// registration already existed.
    fn register_notify<'a>(
        &'a self,
        _registration: NotifyRegistration,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::register_notify not supported".into(),
            ))
        })
    }

    /// Lists registered notify endpoints, optionally filtered to a single
    /// `service` DID (`None` returns all registered targets).
    fn list_notify_targets<'a>(
        &'a self,
        _service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::list_notify_targets not supported".into(),
            ))
        })
    }

    /// Returns the total storage bytes attributed to `owner` across all
    /// repositories they own on this knot.
    fn owner_storage_bytes<'a>(
        &'a self,
        _owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::owner_storage_bytes not supported".into(),
            ))
        })
    }

    /// Updates the tracked total storage bytes for `repo` so
    /// [`Self::owner_storage_bytes`] stays accurate without cross-repository
    /// fan-out.
    fn update_repo_storage_bytes<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _total_bytes: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::update_repo_storage_bytes not supported".into(),
            ))
        })
    }

    /// Returns the persisted knot-wide `lease_version`.
    ///
    /// When absent, initializes and persists it to `initial_floor.max(1)`.
    /// When present and lower than `min_floor` (e.g. upgrading a knot whose
    /// repo leases already hold higher versions), raises and persists it to
    /// `min_floor`. Otherwise returns the persisted version unchanged.
    fn current_lease_version<'a>(
        &'a self,
        _min_floor: u64,
        _initial_floor: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::current_lease_version not supported".into(),
            ))
        })
    }

    /// Atomically advances and persists the knot-wide `lease_version` to
    /// `max(current + 1, min_version, 1)` and returns the new version.
    fn advance_lease_version<'a>(
        &'a self,
        _min_version: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RegistryStore::advance_lease_version not supported".into(),
            ))
        })
    }
}
