use prusik_types::{AccountDid, RepoDid, ServiceDid, UnixSeconds};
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

/// Temporary key reservation binding a pre-allocated repository DID prior to
/// `org.tangled.repo.createRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyReservation {
    pub repo_did: RepoDid,
    pub owner: AccountDid,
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

    /// Removes an uncommitted repository entry without inserting a permanent
    /// tombstone.
    async fn unregister_repo(&self, did: &RepoDid) -> Result<(), PortError>;

    async fn is_deleted(&self, did: &RepoDid) -> Result<bool, PortError>;

    async fn admit_knot_jti(
        &self,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError>;

    async fn create_invite_code(&self, record: InviteCodeRecord) -> Result<(), PortError>;

    async fn redeem_invite_code(
        &self,
        code: &str,
        redeemed_by: &AccountDid,
        now: UnixSeconds,
    ) -> Result<(), PortError>;

    async fn add_member(&self, member: MemberRecord) -> Result<(), PortError>;
    async fn remove_member(&self, did: &AccountDid) -> Result<(), PortError>;
    async fn is_member(&self, did: &AccountDid) -> Result<bool, PortError>;
    async fn block_account(&self, record: BlockRecord) -> Result<(), PortError>;
    async fn unblock_account(&self, did: &AccountDid) -> Result<(), PortError>;
    async fn is_blocked(&self, did: &AccountDid) -> Result<bool, PortError>;

    async fn put_reservation(
        &self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> Result<(), PortError>;

    async fn take_reservation(
        &self,
        repo_did: &RepoDid,
        owner: &AccountDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError>;

    async fn get_reservation(
        &self,
        repo_did: &RepoDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError>;

    async fn register_notify(&self, registration: NotifyRegistration) -> Result<bool, PortError>;

    async fn list_notify_targets(
        &self,
        service: &str,
    ) -> Result<Vec<NotifyRegistration>, PortError>;

    async fn owner_storage_bytes(&self, owner: &AccountDid) -> Result<u64, PortError>;

    async fn update_repo_storage_bytes(
        &self,
        repo: &RepoDid,
        total_bytes: u64,
    ) -> Result<(), PortError>;

    async fn current_lease_version(
        &self,
        min_floor: u64,
        initial_floor: u64,
    ) -> Result<u64, PortError>;

    async fn advance_lease_version(&self, min_version: u64) -> Result<u64, PortError>;
}
