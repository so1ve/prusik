//! Shared [`RegistryStore`] client built over a single typed
//! [`RegistryOpTransport`].

use std::ops::Deref;
use std::sync::Arc;

use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MaybeSend, MemberRecord,
    NotifyRegistration, PortError, RegistryStore, RepoListPage, RepoPatch, portable_async_trait,
};
use prusik_types::{AccountDid, RepoDid, UnixSeconds};

use super::rpc::{
    AdvanceLeaseVersionReq, CurrentLeaseVersionReq, DeleteRepoReq, GetRepoByNameReq, GetRepoReq,
    GetReservationReq, IsBlockedReq, IsDeletedReq, IsMemberReq, KnotAdmitJtiReq,
    ListNotifyTargetsReq, ListReposReq, OwnerReq, PutReservationReq, RedeemInviteCodeReq,
    RegisterRepoReq, RegistryOp, RemoveMemberReq, TakeReservationReq, UnblockAccountReq,
    UnregisterRepoReq, UpdateRepoReq, UpdateRepoStorageReq,
};
use crate::rpc_util::AdmitJtiReq;

/// Single-method execution transport backing [`RegistryStoreClient`].
#[portable_async_trait]
pub trait RegistryOpTransport: MaybeSend + 'static {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError>;
}

#[portable_async_trait]
impl<T: RegistryOpTransport> RegistryOpTransport for Arc<T> {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError> {
        (**self).exec_registry(op).await
    }
}

/// Shared [`RegistryStore`] adapter delegating every port method through a
/// single [`RegistryOpTransport`].
#[derive(Debug, Clone, Default)]
pub struct RegistryStoreClient<T>(pub T);

impl<T> RegistryStoreClient<T> {
    pub const fn new(transport: T) -> Self {
        Self(transport)
    }

    pub const fn transport(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for RegistryStoreClient<T> {
    fn from(transport: T) -> Self {
        Self(transport)
    }
}

impl<T> Deref for RegistryStoreClient<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[portable_async_trait]
impl<T: RegistryOpTransport> RegistryStore for RegistryStoreClient<T> {
    async fn get_repo(&self, did: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        self.0.exec_registry(GetRepoReq { did: did.clone() }).await
    }

    async fn get_repo_by_name(
        &self,
        owner: &AccountDid,
        name_or_rkey: &str,
    ) -> Result<Option<HostedRepo>, PortError> {
        self.0
            .exec_registry(GetRepoByNameReq {
                owner: owner.clone(),
                name_or_rkey: name_or_rkey.to_owned(),
            })
            .await
    }

    async fn list_repos(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<RepoListPage, PortError> {
        self.0
            .exec_registry(ListReposReq {
                cursor: cursor.map(str::to_owned),
                limit,
            })
            .await
    }

    async fn register_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        self.0.exec_registry(RegisterRepoReq(repo)).await
    }

    async fn update_repo(&self, did: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        self.0
            .exec_registry(UpdateRepoReq {
                did: did.clone(),
                patch,
            })
            .await
    }

    async fn delete_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        self.0
            .exec_registry(DeleteRepoReq { did: did.clone() })
            .await
    }

    async fn unregister_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        self.0
            .exec_registry(UnregisterRepoReq { did: did.clone() })
            .await
    }

    async fn is_deleted(&self, did: &RepoDid) -> Result<bool, PortError> {
        self.0
            .exec_registry(IsDeletedReq { did: did.clone() })
            .await
    }

    async fn admit_knot_jti(
        &self,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
        self.0
            .exec_registry(KnotAdmitJtiReq(AdmitJtiReq {
                issuer: issuer.clone(),
                jti: jti.to_owned(),
                expires_micros,
            }))
            .await
    }

    async fn create_invite_code(&self, record: InviteCodeRecord) -> Result<(), PortError> {
        self.0.exec_registry(record).await
    }

    async fn redeem_invite_code(
        &self,
        code: &str,
        redeemed_by: &AccountDid,
        now: UnixSeconds,
    ) -> Result<(), PortError> {
        self.0
            .exec_registry(RedeemInviteCodeReq {
                code: code.to_owned(),
                redeemed_by: redeemed_by.clone(),
                now,
            })
            .await
    }

    async fn add_member(&self, member: MemberRecord) -> Result<(), PortError> {
        self.0.exec_registry(member).await
    }

    async fn remove_member(&self, did: &AccountDid) -> Result<(), PortError> {
        self.0
            .exec_registry(RemoveMemberReq { did: did.clone() })
            .await
    }

    async fn is_member(&self, did: &AccountDid) -> Result<bool, PortError> {
        self.0.exec_registry(IsMemberReq { did: did.clone() }).await
    }

    async fn block_account(&self, record: BlockRecord) -> Result<(), PortError> {
        self.0.exec_registry(record).await
    }

    async fn unblock_account(&self, did: &AccountDid) -> Result<(), PortError> {
        self.0
            .exec_registry(UnblockAccountReq { did: did.clone() })
            .await
    }

    async fn is_blocked(&self, did: &AccountDid) -> Result<bool, PortError> {
        self.0
            .exec_registry(IsBlockedReq { did: did.clone() })
            .await
    }

    async fn put_reservation(
        &self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> Result<(), PortError> {
        self.0
            .exec_registry(PutReservationReq { reservation, now })
            .await
    }

    async fn take_reservation(
        &self,
        repo_did: &RepoDid,
        owner: &AccountDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        self.0
            .exec_registry(TakeReservationReq {
                repo_did: repo_did.clone(),
                owner: owner.clone(),
                now,
            })
            .await
    }

    async fn get_reservation(
        &self,
        repo_did: &RepoDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        self.0
            .exec_registry(GetReservationReq {
                repo_did: repo_did.clone(),
                now,
            })
            .await
    }

    async fn register_notify(&self, registration: NotifyRegistration) -> Result<bool, PortError> {
        self.0.exec_registry(registration).await
    }

    async fn list_notify_targets(
        &self,
        service: &str,
    ) -> Result<Vec<NotifyRegistration>, PortError> {
        self.0
            .exec_registry(ListNotifyTargetsReq {
                service: service.to_owned(),
            })
            .await
    }

    async fn owner_storage_bytes(&self, owner: &AccountDid) -> Result<u64, PortError> {
        self.0
            .exec_registry(OwnerReq {
                owner: owner.clone(),
            })
            .await
    }

    async fn update_repo_storage_bytes(
        &self,
        repo: &RepoDid,
        total_bytes: u64,
    ) -> Result<(), PortError> {
        self.0
            .exec_registry(UpdateRepoStorageReq {
                repo_did: repo.clone(),
                total_bytes,
            })
            .await
    }

    async fn current_lease_version(
        &self,
        min_floor: u64,
        initial_floor: u64,
    ) -> Result<u64, PortError> {
        self.0
            .exec_registry(CurrentLeaseVersionReq {
                min_floor,
                initial_floor,
            })
            .await
    }

    async fn advance_lease_version(&self, min_version: u64) -> Result<u64, PortError> {
        self.0
            .exec_registry(AdvanceLeaseVersionReq { min_version })
            .await
    }
}
