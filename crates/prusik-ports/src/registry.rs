use std::sync::Arc;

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

    /// Stores or renews a key reservation for `reservation.repo_did`. Rejects
    /// with [`PortError::AlreadyExists`] if a non-expired reservation is held
    /// by another owner.
    fn put_reservation<'a>(
        &'a self,
        _reservation: KeyReservation,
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
}

impl<T: RegistryStore + ?Sized> RegistryStore for Arc<T> {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        (**self).get_repo(did)
    }

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        (**self).get_repo_by_name(owner, name_or_rkey)
    }

    fn list_repos<'a>(
        &'a self,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
        (**self).list_repos(cursor, limit)
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).register_repo(repo)
    }

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        (**self).update_repo(did, patch)
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).delete_repo(did)
    }

    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
        (**self).is_deleted(did)
    }

    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        (**self).admit_knot_jti(issuer, jti, expires_micros)
    }

    fn create_invite_code<'a>(
        &'a self,
        record: InviteCodeRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).create_invite_code(record)
    }

    fn redeem_invite_code<'a>(
        &'a self,
        code: &'a str,
        redeemed_by: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
        (**self).redeem_invite_code(code, redeemed_by, now)
    }

    fn list_invite_codes<'a>(&'a self) -> BoxFuture<'a, Result<Vec<InviteCodeRecord>, PortError>> {
        (**self).list_invite_codes()
    }

    fn add_member<'a>(&'a self, member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).add_member(member)
    }

    fn remove_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).remove_member(did)
    }

    fn is_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        (**self).is_member(did)
    }

    fn list_members<'a>(&'a self) -> BoxFuture<'a, Result<Vec<MemberRecord>, PortError>> {
        (**self).list_members()
    }

    fn block_account<'a>(&'a self, record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).block_account(record)
    }

    fn unblock_account<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).unblock_account(did)
    }

    fn is_blocked<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        (**self).is_blocked(did)
    }

    fn list_blocked<'a>(&'a self) -> BoxFuture<'a, Result<Vec<BlockRecord>, PortError>> {
        (**self).list_blocked()
    }

    fn put_reservation<'a>(
        &'a self,
        reservation: KeyReservation,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).put_reservation(reservation)
    }

    fn take_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        owner: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        (**self).take_reservation(repo_did, owner, now)
    }

    fn get_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        (**self).get_reservation(repo_did, now)
    }

    fn register_notify<'a>(
        &'a self,
        registration: NotifyRegistration,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        (**self).register_notify(registration)
    }

    fn list_notify_targets<'a>(
        &'a self,
        service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        (**self).list_notify_targets(service)
    }

    fn owner_storage_bytes<'a>(
        &'a self,
        owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        (**self).owner_storage_bytes(owner)
    }

    fn update_repo_storage_bytes<'a>(
        &'a self,
        repo: &'a RepoDid,
        total_bytes: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).update_repo_storage_bytes(repo, total_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MinimalRegistry;

    impl RegistryStore for MinimalRegistry {
        fn get_repo<'a>(
            &'a self,
            _did: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn get_repo_by_name<'a>(
            &'a self,
            _owner: &'a AccountDid,
            _name_or_rkey: &'a str,
        ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn list_repos<'a>(
            &'a self,
            _cursor: Option<&'a str>,
            _limit: u32,
        ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
            Box::pin(async { Ok(RepoListPage::default()) })
        }
        fn register_repo<'a>(&'a self, _repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn update_repo<'a>(
            &'a self,
            _did: &'a RepoDid,
            _patch: RepoPatch,
        ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
            Box::pin(async { Err(PortError::NotFound("stub".into())) })
        }
        fn delete_repo<'a>(&'a self, _did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn is_deleted<'a>(&'a self, _did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
            Box::pin(async { Ok(false) })
        }
        fn admit_knot_jti<'a>(
            &'a self,
            _issuer: &'a AccountDid,
            _jti: &'a str,
            _expires_micros: u64,
        ) -> BoxFuture<'a, Result<bool, PortError>> {
            Box::pin(async { Ok(true) })
        }
    }

    struct M3Registry;

    impl RegistryStore for M3Registry {
        fn get_repo<'a>(
            &'a self,
            did: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
            MinimalRegistry.get_repo(did)
        }
        fn get_repo_by_name<'a>(
            &'a self,
            owner: &'a AccountDid,
            name_or_rkey: &'a str,
        ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
            MinimalRegistry.get_repo_by_name(owner, name_or_rkey)
        }
        fn list_repos<'a>(
            &'a self,
            cursor: Option<&'a str>,
            limit: u32,
        ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
            MinimalRegistry.list_repos(cursor, limit)
        }
        fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
            MinimalRegistry.register_repo(repo)
        }
        fn update_repo<'a>(
            &'a self,
            did: &'a RepoDid,
            patch: RepoPatch,
        ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
            MinimalRegistry.update_repo(did, patch)
        }
        fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
            MinimalRegistry.delete_repo(did)
        }
        fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
            MinimalRegistry.is_deleted(did)
        }
        fn admit_knot_jti<'a>(
            &'a self,
            issuer: &'a AccountDid,
            jti: &'a str,
            expires_micros: u64,
        ) -> BoxFuture<'a, Result<bool, PortError>> {
            MinimalRegistry.admit_knot_jti(issuer, jti, expires_micros)
        }

        fn create_invite_code<'a>(
            &'a self,
            _record: InviteCodeRecord,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn redeem_invite_code<'a>(
            &'a self,
            code: &'a str,
            redeemed_by: &'a AccountDid,
            now: UnixSeconds,
        ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
            let code = code.to_owned();
            let created_by = redeemed_by.clone();
            Box::pin(async move {
                Ok(InviteCodeRecord {
                    code,
                    created_by,
                    created_at: now,
                    expires_at: None,
                    max_uses: 1,
                    uses: 1,
                    revoked: false,
                })
            })
        }
        fn list_invite_codes<'a>(
            &'a self,
        ) -> BoxFuture<'a, Result<Vec<InviteCodeRecord>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn add_member<'a>(&'a self, _member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn remove_member<'a>(
            &'a self,
            _did: &'a AccountDid,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn is_member<'a>(&'a self, _did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
            Box::pin(async { Ok(true) })
        }
        fn list_members<'a>(&'a self) -> BoxFuture<'a, Result<Vec<MemberRecord>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn block_account<'a>(
            &'a self,
            _record: BlockRecord,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn unblock_account<'a>(
            &'a self,
            _did: &'a AccountDid,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn is_blocked<'a>(
            &'a self,
            _did: &'a AccountDid,
        ) -> BoxFuture<'a, Result<bool, PortError>> {
            Box::pin(async { Ok(false) })
        }
        fn list_blocked<'a>(&'a self) -> BoxFuture<'a, Result<Vec<BlockRecord>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn put_reservation<'a>(
            &'a self,
            _reservation: KeyReservation,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn take_reservation<'a>(
            &'a self,
            _repo_did: &'a RepoDid,
            _owner: &'a AccountDid,
            _now: UnixSeconds,
        ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn get_reservation<'a>(
            &'a self,
            _repo_did: &'a RepoDid,
            _now: UnixSeconds,
        ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn register_notify<'a>(
            &'a self,
            _registration: NotifyRegistration,
        ) -> BoxFuture<'a, Result<bool, PortError>> {
            Box::pin(async { Ok(true) })
        }
        fn list_notify_targets<'a>(
            &'a self,
            _service: Option<&'a ServiceDid>,
        ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn owner_storage_bytes<'a>(
            &'a self,
            _owner: &'a AccountDid,
        ) -> BoxFuture<'a, Result<u64, PortError>> {
            Box::pin(async { Ok(4096) })
        }
        fn update_repo_storage_bytes<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _total_bytes: u64,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn registry_m3_dtos_round_trip_and_arc_forwards_all_methods() {
        let admin = AccountDid::new("did:plc:admin").unwrap();
        let member_did = AccountDid::new("did:plc:alice").unwrap();
        let service = ServiceDid::new("did:web:indexer.example.com").unwrap();
        let repo = RepoDid::new("did:plc:repo1").unwrap();
        let rkey = RepoRkey::new("prusik").unwrap();
        let now = UnixSeconds::new(1_700_000_000);

        let notify = NotifyRegistration {
            service: service.clone(),
            endpoint: "https://indexer.example.com".into(),
            token_hash: Some("0123abcd".into()),
            registered_at: now,
        };
        assert_eq!(
            serde_json::from_str::<NotifyRegistration>(&serde_json::to_string(&notify).unwrap())
                .unwrap(),
            notify
        );

        let invite = InviteCodeRecord {
            code: "abcdef0123456789abcdef0123456789".into(),
            created_by: admin.clone(),
            created_at: now,
            expires_at: Some(now.saturating_add_secs(172_800)),
            max_uses: 1,
            uses: 0,
            revoked: false,
        };
        assert_eq!(
            serde_json::from_str::<InviteCodeRecord>(&serde_json::to_string(&invite).unwrap())
                .unwrap(),
            invite
        );

        let member = MemberRecord {
            did: member_did.clone(),
            invited_by: Some(admin),
            created_at: now,
        };
        assert_eq!(
            serde_json::from_str::<MemberRecord>(&serde_json::to_string(&member).unwrap()).unwrap(),
            member
        );

        let block = BlockRecord {
            did: member_did.clone(),
            reason: Some("spam".into()),
            created_at: now,
        };
        assert_eq!(
            serde_json::from_str::<BlockRecord>(&serde_json::to_string(&block).unwrap()).unwrap(),
            block
        );

        let reservation = KeyReservation {
            repo_did: repo.clone(),
            owner: member_did.clone(),
            rkey,
            signing_key_multibase: "zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme".into(),
            expires_at: now.saturating_add_secs(3600),
        };
        assert_eq!(
            serde_json::from_str::<KeyReservation>(&serde_json::to_string(&reservation).unwrap())
                .unwrap(),
            reservation
        );

        // Minimal impl defaults to PortError::Unsupported for all 18 new
        // methods
        let minimal = Arc::new(MinimalRegistry);
        assert!(matches!(
            futures::executor::block_on(minimal.create_invite_code(invite.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.redeem_invite_code(&invite.code, &member_did, now)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.list_invite_codes()),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.add_member(member.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.remove_member(&member_did)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.is_member(&member_did)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.list_members()),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.block_account(block.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.unblock_account(&member_did)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.is_blocked(&member_did)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.list_blocked()),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.put_reservation(reservation.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.take_reservation(&repo, &member_did, now)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.get_reservation(&repo, now)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.register_notify(notify.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.list_notify_targets(Some(&service))),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.owner_storage_bytes(&member_did)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.update_repo_storage_bytes(&repo, 4096)),
            Err(PortError::Unsupported(_))
        ));

        // Arc<T> must forward every single new method cleanly
        let m3 = Arc::new(M3Registry);
        futures::executor::block_on(m3.create_invite_code(invite.clone())).unwrap();
        let redeemed =
            futures::executor::block_on(m3.redeem_invite_code(&invite.code, &member_did, now))
                .unwrap();
        assert_eq!(redeemed.uses, 1);
        assert!(
            futures::executor::block_on(m3.list_invite_codes())
                .unwrap()
                .is_empty()
        );
        futures::executor::block_on(m3.add_member(member)).unwrap();
        futures::executor::block_on(m3.remove_member(&member_did)).unwrap();
        assert!(futures::executor::block_on(m3.is_member(&member_did)).unwrap());
        assert!(
            futures::executor::block_on(m3.list_members())
                .unwrap()
                .is_empty()
        );
        futures::executor::block_on(m3.block_account(block)).unwrap();
        futures::executor::block_on(m3.unblock_account(&member_did)).unwrap();
        assert!(!futures::executor::block_on(m3.is_blocked(&member_did)).unwrap());
        assert!(
            futures::executor::block_on(m3.list_blocked())
                .unwrap()
                .is_empty()
        );
        futures::executor::block_on(m3.put_reservation(reservation)).unwrap();
        assert!(
            futures::executor::block_on(m3.take_reservation(&repo, &member_did, now))
                .unwrap()
                .is_none()
        );
        assert!(
            futures::executor::block_on(m3.get_reservation(&repo, now))
                .unwrap()
                .is_none()
        );
        assert!(futures::executor::block_on(m3.register_notify(notify)).unwrap());
        assert!(
            futures::executor::block_on(m3.list_notify_targets(Some(&service)))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            futures::executor::block_on(m3.owner_storage_bytes(&member_did)).unwrap(),
            4096
        );
        futures::executor::block_on(m3.update_repo_storage_bytes(&repo, 4096)).unwrap();
    }
}
