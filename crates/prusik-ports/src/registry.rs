use prusik_types::{AccountDid, RepoDid, RepoRkey, ServiceDid, UnixSeconds};
use serde::{Deserialize, Serialize};

use crate::{HostedRepo, MaybeSend, PortError, RepoPatch, portable_async_trait};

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
#[portable_async_trait]
pub trait RegistryStore: MaybeSend + 'static {
    async fn get_repo(&self, did: &RepoDid) -> Result<Option<HostedRepo>, PortError>;

    async fn get_repo_by_name(
        &self,
        owner: &AccountDid,
        name_or_rkey: &str,
    ) -> Result<Option<HostedRepo>, PortError>;

    async fn list_repos(&self, cursor: Option<&str>, limit: u32)
    -> Result<RepoListPage, PortError>;

    async fn register_repo(&self, repo: HostedRepo) -> Result<(), PortError>;

    async fn update_repo(&self, did: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError>;

    async fn delete_repo(&self, did: &RepoDid) -> Result<(), PortError>;

    /// Removes an uncommitted repository entry (and its tracked storage usage)
    /// without inserting a permanent tombstone into `deleted_repos` (for
    /// rolling back a failed `createRepo`). Idempotent if absent.
    async fn unregister_repo(&self, did: &RepoDid) -> Result<(), PortError>;

    /// Returns `true` if this repository DID was previously hosted and deleted
    /// on this knot.
    async fn is_deleted(&self, did: &RepoDid) -> Result<bool, PortError>;

    /// Records a knot-level single-use JWT `jti` (e.g., `createRepo`,
    /// `deleteRepo`). Returns `Ok(true)` if newly admitted, or `Ok(false)` on
    /// replay.
    async fn admit_knot_jti(
        &self,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError>;

    /// Persists a newly created invite code record.
    async fn create_invite_code(&self, record: InviteCodeRecord) -> Result<(), PortError>;

    /// Atomically validates an invite code (exists, not revoked, not expired at
    /// `now`, `uses < max_uses`), increments `uses`, admits `redeemed_by` as a
    /// member if not already one, and returns the updated record.
    async fn redeem_invite_code(
        &self,
        code: &str,
        redeemed_by: &AccountDid,
        now: UnixSeconds,
    ) -> Result<InviteCodeRecord, PortError>;

    /// Adds (or idempotently retains) an account in the knot member roster.
    async fn add_member(&self, member: MemberRecord) -> Result<(), PortError>;

    /// Removes an account from the knot member roster (idempotent if absent).
    async fn remove_member(&self, did: &AccountDid) -> Result<(), PortError>;

    /// Returns `true` if `did` is currently a member of this knot.
    async fn is_member(&self, did: &AccountDid) -> Result<bool, PortError>;

    /// Adds or updates an account on the knot-wide blocklist.
    async fn block_account(&self, record: BlockRecord) -> Result<(), PortError>;

    /// Removes an account from the knot-wide blocklist (idempotent if absent).
    async fn unblock_account(&self, did: &AccountDid) -> Result<(), PortError>;

    /// Returns `true` if `did` is currently blocked on this knot.
    async fn is_blocked(&self, did: &AccountDid) -> Result<bool, PortError>;

    /// Stores or renews a key reservation for `reservation.repo_did` as of
    /// `now`. Rejects with [`PortError::AlreadyExists`] if a non-expired
    /// reservation is held by another owner.
    async fn put_reservation(
        &self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> Result<(), PortError>;

    /// Atomically consumes and returns a non-expired reservation for `repo_did`
    /// held by `owner` as of `now` (`Ok(None)` if missing, expired, or held by
    /// another owner).
    async fn take_reservation(
        &self,
        repo_did: &RepoDid,
        owner: &AccountDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError>;

    /// Looks up a non-expired key reservation for `repo_did` as of `now`.
    async fn get_reservation(
        &self,
        repo_did: &RepoDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError>;

    /// Registers or updates a notify webhook endpoint for a service. Returns
    /// `Ok(true)` if created/updated or `Ok(false)` if an identical
    /// registration already existed.
    async fn register_notify(&self, registration: NotifyRegistration) -> Result<bool, PortError>;

    /// Lists registered notify endpoints, optionally filtered to a single
    /// `service` DID (`None` returns all registered targets).
    async fn list_notify_targets(
        &self,
        service: Option<&ServiceDid>,
    ) -> Result<Vec<NotifyRegistration>, PortError>;

    /// Returns the total storage bytes attributed to `owner` across all
    /// repositories they own on this knot.
    async fn owner_storage_bytes(&self, owner: &AccountDid) -> Result<u64, PortError>;

    /// Updates the tracked total storage bytes for `repo` so
    /// [`Self::owner_storage_bytes`] stays accurate without cross-repository
    /// fan-out.
    async fn update_repo_storage_bytes(
        &self,
        repo: &RepoDid,
        total_bytes: u64,
    ) -> Result<(), PortError>;

    /// Returns the persisted knot-wide `lease_version`.
    ///
    /// When absent, initializes and persists it to `initial_floor.max(1)`.
    /// When present and lower than `min_floor` (e.g. upgrading a knot whose
    /// repo leases already hold higher versions), raises and persists it to
    /// `min_floor`. Otherwise returns the persisted version unchanged.
    async fn current_lease_version(
        &self,
        min_floor: u64,
        initial_floor: u64,
    ) -> Result<u64, PortError>;

    /// Atomically advances and persists the knot-wide `lease_version` to
    /// `max(current + 1, min_version, 1)` and returns the new version.
    async fn advance_lease_version(&self, min_version: u64) -> Result<u64, PortError>;
}
