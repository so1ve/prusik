//! [`RegistryStore`] implementation for [`BridgePorts`] over
//! `HostBridge::registry_rpc`.

use prusik_ports::{
    BlockRecord, BoxFuture, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord,
    NotifyRegistration, PortError, RegistryStore, RepoListPage, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, ServiceDid, UnixSeconds};
use serde_json::json;

use super::BridgePorts;

impl RegistryStore for BridgePorts {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async move { self.call_registry("getRepo", &json!({ "did": did })).await })
    }

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async move {
            self.call_registry(
                "getRepoByName",
                &json!({ "owner": owner, "name_or_rkey": name_or_rkey }),
            )
            .await
        })
    }

    fn list_repos<'a>(
        &'a self,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
        Box::pin(async move {
            self.call_registry("listRepos", &json!({ "cursor": cursor, "limit": limit }))
                .await
        })
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_registry("registerRepo", &repo).await?;

            Ok(())
        })
    }

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        Box::pin(async move {
            self.call_registry("updateRepo", &json!({ "did": did, "patch": patch }))
                .await
        })
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call_registry("deleteRepo", &json!({ "did": did }))
                .await?;

            Ok(())
        })
    }

    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            self.call_registry("isDeleted", &json!({ "did": did }))
                .await
        })
    }

    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            self.call_registry(
                "admitKnotJti",
                &json!({ "issuer": issuer, "jti": jti, "expires_micros": expires_micros }),
            )
            .await
        })
    }

    fn create_invite_code<'a>(
        &'a self,
        record: InviteCodeRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_registry("createInviteCode", &record).await?;

            Ok(())
        })
    }

    fn redeem_invite_code<'a>(
        &'a self,
        code: &'a str,
        redeemed_by: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
        Box::pin(async move {
            self.call_registry(
                "redeemInviteCode",
                &json!({ "code": code, "redeemed_by": redeemed_by, "now": now }),
            )
            .await
        })
    }

    fn list_invite_codes<'a>(&'a self) -> BoxFuture<'a, Result<Vec<InviteCodeRecord>, PortError>> {
        Box::pin(async move { self.call_registry_empty("listInviteCodes").await })
    }

    fn add_member<'a>(&'a self, member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_registry("addMember", &member).await?;

            Ok(())
        })
    }

    fn remove_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call_registry("removeMember", &json!({ "did": did }))
                .await?;

            Ok(())
        })
    }

    fn is_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call_registry("isMember", &json!({ "did": did })).await })
    }

    fn list_members<'a>(&'a self) -> BoxFuture<'a, Result<Vec<MemberRecord>, PortError>> {
        Box::pin(async move { self.call_registry_empty("listMembers").await })
    }

    fn block_account<'a>(&'a self, record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_registry("blockAccount", &record).await?;

            Ok(())
        })
    }

    fn unblock_account<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call_registry("unblockAccount", &json!({ "did": did }))
                .await?;

            Ok(())
        })
    }

    fn is_blocked<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            self.call_registry("isBlocked", &json!({ "did": did }))
                .await
        })
    }

    fn list_blocked<'a>(&'a self) -> BoxFuture<'a, Result<Vec<BlockRecord>, PortError>> {
        Box::pin(async move { self.call_registry_empty("listBlocked").await })
    }

    fn put_reservation<'a>(
        &'a self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call_registry(
                    "putReservation",
                    &json!({ "reservation": reservation, "now_secs": now }),
                )
                .await?;

            Ok(())
        })
    }

    fn take_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        owner: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        Box::pin(async move {
            self.call_registry(
                "takeReservation",
                &json!({ "repo_did": repo_did, "owner": owner, "now": now }),
            )
            .await
        })
    }

    fn get_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        Box::pin(async move {
            self.call_registry(
                "getReservation",
                &json!({ "repo_did": repo_did, "now": now }),
            )
            .await
        })
    }

    fn register_notify<'a>(
        &'a self,
        registration: NotifyRegistration,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call_registry("registerNotify", &registration).await })
    }

    fn list_notify_targets<'a>(
        &'a self,
        service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        Box::pin(async move {
            self.call_registry("listNotifyTargets", &json!({ "service": service }))
                .await
        })
    }

    fn owner_storage_bytes<'a>(
        &'a self,
        owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async move {
            self.call_registry("ownerStorageBytes", &json!({ "owner": owner }))
                .await
        })
    }

    fn update_repo_storage_bytes<'a>(
        &'a self,
        repo: &'a RepoDid,
        total_bytes: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call_registry(
                    "updateRepoStorageBytes",
                    &json!({ "repo": repo, "total_bytes": total_bytes }),
                )
                .await?;

            Ok(())
        })
    }

    fn current_lease_version<'a>(
        &'a self,
        min_floor: u64,
        initial_floor: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async move {
            self.call_registry(
                "currentLeaseVersion",
                &json!({ "min_floor": min_floor, "initial_floor": initial_floor }),
            )
            .await
        })
    }

    fn advance_lease_version<'a>(
        &'a self,
        min_version: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async move {
            self.call_registry(
                "advanceLeaseVersion",
                &json!({ "min_version": min_version }),
            )
            .await
        })
    }
}
