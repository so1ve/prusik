//! [`RegistryStore`] adapter dispatching calls over `HostBridge::registry_rpc`.

use std::sync::Arc;

use prusik_ports::{
    BlockRecord, BoxFuture, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord,
    NotifyRegistration, PortError, RegistryStore, RepoListPage, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, ServiceDid, UnixSeconds};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::{decode_envelope, encode_payload};
use crate::bridge::HostBridge;

/// [`RegistryStore`] adapter dispatching calls over `HostBridge::registry_rpc`.
pub struct BridgeRegistryStore<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeRegistryStore<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }

    async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.registry_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }

    async fn call_empty<R: DeserializeOwned>(&self, method: &str) -> Result<R, PortError> {
        let raw = self.bridge.registry_rpc(method, "{}".to_owned()).await?;

        decode_envelope(method, &raw)
    }
}

impl<B: HostBridge> RegistryStore for BridgeRegistryStore<B> {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async move { self.call("getRepo", &json!({ "did": did })).await })
    }

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async move {
            self.call(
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
            self.call("listRepos", &json!({ "cursor": cursor, "limit": limit }))
                .await
        })
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("registerRepo", &repo).await?;

            Ok(())
        })
    }

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        Box::pin(async move {
            self.call("updateRepo", &json!({ "did": did, "patch": patch }))
                .await
        })
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("deleteRepo", &json!({ "did": did })).await?;

            Ok(())
        })
    }

    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call("isDeleted", &json!({ "did": did })).await })
    }

    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            self.call(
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
            let _: () = self.call("createInviteCode", &record).await?;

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
            self.call(
                "redeemInviteCode",
                &json!({ "code": code, "redeemed_by": redeemed_by, "now": now }),
            )
            .await
        })
    }

    fn list_invite_codes<'a>(&'a self) -> BoxFuture<'a, Result<Vec<InviteCodeRecord>, PortError>> {
        Box::pin(async move { self.call_empty("listInviteCodes").await })
    }

    fn add_member<'a>(&'a self, member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("addMember", &member).await?;

            Ok(())
        })
    }

    fn remove_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("removeMember", &json!({ "did": did })).await?;

            Ok(())
        })
    }

    fn is_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call("isMember", &json!({ "did": did })).await })
    }

    fn list_members<'a>(&'a self) -> BoxFuture<'a, Result<Vec<MemberRecord>, PortError>> {
        Box::pin(async move { self.call_empty("listMembers").await })
    }

    fn block_account<'a>(&'a self, record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("blockAccount", &record).await?;

            Ok(())
        })
    }

    fn unblock_account<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("unblockAccount", &json!({ "did": did })).await?;

            Ok(())
        })
    }

    fn is_blocked<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call("isBlocked", &json!({ "did": did })).await })
    }

    fn list_blocked<'a>(&'a self) -> BoxFuture<'a, Result<Vec<BlockRecord>, PortError>> {
        Box::pin(async move { self.call_empty("listBlocked").await })
    }

    fn put_reservation<'a>(
        &'a self,
        reservation: KeyReservation,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("putReservation", &reservation).await?;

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
            self.call(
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
            self.call(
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
        Box::pin(async move { self.call("registerNotify", &registration).await })
    }

    fn list_notify_targets<'a>(
        &'a self,
        service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        Box::pin(async move {
            self.call("listNotifyTargets", &json!({ "service": service }))
                .await
        })
    }

    fn owner_storage_bytes<'a>(
        &'a self,
        owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async move {
            self.call("ownerStorageBytes", &json!({ "owner": owner }))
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
                .call(
                    "updateRepoStorageBytes",
                    &json!({ "repo": repo, "total_bytes": total_bytes }),
                )
                .await?;

            Ok(())
        })
    }
}
