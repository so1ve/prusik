//! [`RegistryStore`] implementation for [`BridgePorts`] over
//! `HostBridge::registry_rpc`.

use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration,
    PortError, RegistryStore, RepoListPage, RepoPatch, portable_async_trait,
};
use prusik_types::{AccountDid, RepoDid, ServiceDid, UnixSeconds};
use serde::Serialize;

use super::BridgePorts;

#[derive(Serialize)]
struct DidReq<'a, T: Serialize> {
    did: &'a T,
}

#[derive(Serialize)]
struct GetRepoByNameReq<'a> {
    owner: &'a AccountDid,
    name_or_rkey: &'a str,
}

#[derive(Serialize)]
struct ListReposReq<'a> {
    cursor: Option<&'a str>,
    limit: u32,
}

#[derive(Serialize)]
struct UpdateRepoReq<'a> {
    did: &'a RepoDid,
    patch: RepoPatch,
}

#[derive(Serialize)]
struct AdmitKnotJtiReq<'a> {
    issuer: &'a AccountDid,
    jti: &'a str,
    expires_micros: u64,
}

#[derive(Serialize)]
struct RedeemInviteCodeReq<'a> {
    code: &'a str,
    redeemed_by: &'a AccountDid,
    now: UnixSeconds,
}

#[derive(Serialize)]
struct PutReservationReq {
    reservation: KeyReservation,
    now: UnixSeconds,
}

#[derive(Serialize)]
struct TakeReservationReq<'a> {
    repo_did: &'a RepoDid,
    owner: &'a AccountDid,
    now: UnixSeconds,
}

#[derive(Serialize)]
struct GetReservationReq<'a> {
    repo_did: &'a RepoDid,
    now: UnixSeconds,
}

#[derive(Serialize)]
struct ListNotifyTargetsReq<'a> {
    service: Option<&'a ServiceDid>,
}

#[derive(Serialize)]
struct OwnerReq<'a> {
    owner: &'a AccountDid,
}

#[derive(Serialize)]
struct UpdateRepoStorageReq<'a> {
    repo_did: &'a RepoDid,
    total_bytes: u64,
}

#[derive(Serialize)]
struct CurrentLeaseVersionReq {
    min_floor: u64,
    initial_floor: u64,
}

#[derive(Serialize)]
struct AdvanceLeaseVersionReq {
    min_version: u64,
}

#[portable_async_trait]
impl RegistryStore for BridgePorts {
    async fn get_repo(&self, did: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        self.call_registry("getRepo", &DidReq { did }).await
    }

    async fn get_repo_by_name(
        &self,
        owner: &AccountDid,
        name_or_rkey: &str,
    ) -> Result<Option<HostedRepo>, PortError> {
        self.call_registry(
            "getRepoByName",
            &GetRepoByNameReq {
                owner,
                name_or_rkey,
            },
        )
        .await
    }

    async fn list_repos(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<RepoListPage, PortError> {
        self.call_registry("listRepos", &ListReposReq { cursor, limit })
            .await
    }

    async fn register_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        self.call_registry("registerRepo", &repo).await
    }

    async fn update_repo(&self, did: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        self.call_registry("updateRepo", &UpdateRepoReq { did, patch })
            .await
    }

    async fn delete_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        self.call_registry("deleteRepo", &DidReq { did }).await
    }

    async fn unregister_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        self.call_registry("unregisterRepo", &DidReq { did }).await
    }

    async fn is_deleted(&self, did: &RepoDid) -> Result<bool, PortError> {
        self.call_registry("isDeleted", &DidReq { did }).await
    }

    async fn admit_knot_jti(
        &self,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
        self.call_registry(
            "admitKnotJti",
            &AdmitKnotJtiReq {
                issuer,
                jti,
                expires_micros,
            },
        )
        .await
    }

    async fn create_invite_code(&self, record: InviteCodeRecord) -> Result<(), PortError> {
        self.call_registry("createInviteCode", &record).await
    }

    async fn redeem_invite_code(
        &self,
        code: &str,
        redeemed_by: &AccountDid,
        now: UnixSeconds,
    ) -> Result<InviteCodeRecord, PortError> {
        self.call_registry(
            "redeemInviteCode",
            &RedeemInviteCodeReq {
                code,
                redeemed_by,
                now,
            },
        )
        .await
    }

    async fn add_member(&self, member: MemberRecord) -> Result<(), PortError> {
        self.call_registry("addMember", &member).await
    }

    async fn remove_member(&self, did: &AccountDid) -> Result<(), PortError> {
        self.call_registry("removeMember", &DidReq { did }).await
    }

    async fn is_member(&self, did: &AccountDid) -> Result<bool, PortError> {
        self.call_registry("isMember", &DidReq { did }).await
    }

    async fn block_account(&self, record: BlockRecord) -> Result<(), PortError> {
        self.call_registry("blockAccount", &record).await
    }

    async fn unblock_account(&self, did: &AccountDid) -> Result<(), PortError> {
        self.call_registry("unblockAccount", &DidReq { did }).await
    }

    async fn is_blocked(&self, did: &AccountDid) -> Result<bool, PortError> {
        self.call_registry("isBlocked", &DidReq { did }).await
    }

    async fn put_reservation(
        &self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> Result<(), PortError> {
        self.call_registry("putReservation", &PutReservationReq { reservation, now })
            .await
    }

    async fn take_reservation(
        &self,
        repo_did: &RepoDid,
        owner: &AccountDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        self.call_registry(
            "takeReservation",
            &TakeReservationReq {
                repo_did,
                owner,
                now,
            },
        )
        .await
    }

    async fn get_reservation(
        &self,
        repo_did: &RepoDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        self.call_registry("getReservation", &GetReservationReq { repo_did, now })
            .await
    }

    async fn register_notify(&self, registration: NotifyRegistration) -> Result<bool, PortError> {
        self.call_registry("registerNotify", &registration).await
    }

    async fn list_notify_targets(
        &self,
        service: Option<&ServiceDid>,
    ) -> Result<Vec<NotifyRegistration>, PortError> {
        self.call_registry("listNotifyTargets", &ListNotifyTargetsReq { service })
            .await
    }

    async fn owner_storage_bytes(&self, owner: &AccountDid) -> Result<u64, PortError> {
        self.call_registry("ownerStorageBytes", &OwnerReq { owner })
            .await
    }

    async fn update_repo_storage_bytes(
        &self,
        repo: &RepoDid,
        total_bytes: u64,
    ) -> Result<(), PortError> {
        self.call_registry(
            "updateRepoStorageBytes",
            &UpdateRepoStorageReq {
                repo_did: repo,
                total_bytes,
            },
        )
        .await
    }

    async fn current_lease_version(
        &self,
        min_floor: u64,
        initial_floor: u64,
    ) -> Result<u64, PortError> {
        self.call_registry(
            "currentLeaseVersion",
            &CurrentLeaseVersionReq {
                min_floor,
                initial_floor,
            },
        )
        .await
    }

    async fn advance_lease_version(&self, min_version: u64) -> Result<u64, PortError> {
        self.call_registry(
            "advanceLeaseVersion",
            &AdvanceLeaseVersionReq { min_version },
        )
        .await
    }
}
