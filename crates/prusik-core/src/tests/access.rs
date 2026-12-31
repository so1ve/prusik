use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_ports::{
    BlockRecord, HostedRepo, MemberRecord, RegistryStore, RepoMetaStore, SpaceLease, SwapCondition,
};
use prusik_protocol::ssh::{SSH_TRANSFER_TOKEN_TTL_SECS, SshGatewayClaims, sign_ssh_gateway_token};
use prusik_protocol::xrpc::{
    CreateInviteCode, CreateRepo, GitGetBlob, GitGetTree, InboundEndpoint, NotFoundStyle,
    SyncGetRepo, UploadPackProbe, XrpcEndpoint,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, BranchName, ContributionPolicy, Nsid, ObjectFormat, RecordRkey,
    RepoDid, RepoName, RepoRkey, RepoRole, ServiceDid, UnixSeconds, Visibility,
};
use serde_json::{Map, Value};
use url::Url;

use super::harness::Harness;
use crate::access::jwt::{authenticate_admin_jwt_or_basic, resolve_readable_xrpc_repo};
use crate::access::transfer::{
    TransferAuth, TransferAuthError, authorize_transfer_read, authorize_transfer_write,
    resolve_git_route_repo,
};
use crate::access::{links, policy};
use crate::social::{
    IndexerAllowRecord, ManifestMeta, ManifestRecord, indexer_allow_collection, manifest_collection,
};
use crate::store::commit::{CommitOptions, commit_records, put_record_write};
use crate::{CoreRequest, CoreResponse};

struct AccessFixture {
    h: Harness,
    spindle: AccountDid,
    indexer: ServiceDid,
}

impl AccessFixture {
    fn new() -> Self {
        let spindle = AccountDid::new("did:plc:spindle1234567890abcdef").unwrap();
        let spindle_signer = K256Signer::from_slice(&[3u8; 32]).unwrap();
        let indexer = ServiceDid::new("did:web:indexer.example.com").unwrap();
        let indexer_signer = K256Signer::from_slice(&[4u8; 32]).unwrap();

        let h = Harness::with_config(|cfg| {
            cfg.admission = AdmissionPolicy::Closed;
            cfg.admin_secret = Some("s3cr3t".to_owned());
            cfg.ssh_gateway_secret = Some("ssh-hmac-secret".to_owned());
        });
        h.register_actor(spindle.as_str(), "spindle.example.com", &spindle_signer);
        h.register_actor(indexer.as_str(), "indexer.example.com", &indexer_signer);

        Self {
            h,
            spindle,
            indexer,
        }
    }

    async fn seed_private_repo(&self, did: &str, name: &str) -> HostedRepo {
        let repo_did = RepoDid::new(did).unwrap();
        let repo_name = RepoName::new(name).unwrap();
        let rkey = RepoRkey::from_repo_name(&repo_name).unwrap();
        let hosted = HostedRepo {
            did: repo_did.clone(),
            owner: self.h.bob.clone(),
            rkey,
            name: repo_name.clone(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Private,
            contribution_policy: ContributionPolicy::Collaborators,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: UnixSeconds::new(self.h.now_secs),
        };
        self.h.registry.register_repo(hosted.clone()).await.unwrap();
        self.h.meta.create_repo(hosted.clone()).await.unwrap();

        let now = UnixSeconds::new(self.h.now_secs);
        let manifest = ManifestRecord::new(
            self.h.bob.clone(),
            repo_name,
            ManifestMeta {
                spindle: Some(self.spindle.clone()),
                contribution_policy: Some(ContributionPolicy::Collaborators),
                visibility: Some(Visibility::Private),
                ..ManifestMeta::default()
            },
            now,
            self.h.bob.clone(),
        )
        .unwrap()
        .body()
        .unwrap();
        let allow_body = IndexerAllowRecord::default_for_seeding(now, self.h.bob.clone())
            .body()
            .unwrap();
        let allow_rkey = IndexerAllowRecord::rkey_for_indexer(&self.indexer).unwrap();

        let writes = vec![
            put_record_write(
                manifest_collection(),
                RecordRkey::self_key(),
                SwapCondition::MustNotExist,
                manifest.cid(),
                Bytes::from(manifest.into_bytes()),
            ),
            put_record_write(
                indexer_allow_collection(),
                allow_rkey,
                SwapCondition::MustNotExist,
                allow_body.cid(),
                Bytes::from(allow_body.into_bytes()),
            ),
        ];
        commit_records(
            &self.h.service,
            &repo_did,
            Visibility::Private,
            writes,
            CommitOptions {
                version_stamp: Some((&self.h.bob, now)),
                ..CommitOptions::default()
            },
        )
        .await
        .unwrap();

        hosted
    }
}

#[test]
fn read_links_roundtrip_canonical_query_download_and_git_transfer() {
    let fx = AccessFixture::new();
    block_on(async {
        let repo = fx
            .seed_private_repo("did:plc:privrepo1234567890abcd", "secret")
            .await;

        // XRPC read link with unsorted params + download filename
        let mut params = Map::new();
        params.insert("path".to_owned(), Value::String("README.md".to_owned()));
        params.insert(
            "repo".to_owned(),
            Value::String(repo.did.as_str().to_owned()),
        );
        let minted = links::mint_read_link(
            &fx.h.service,
            &repo.did,
            &fx.h.bob,
            &Nsid::new(GitGetBlob::NSID).unwrap(),
            params,
            Some("readme.txt"),
        )
        .unwrap();
        let parsed_url = Url::parse(&minted.url).unwrap();
        let token = parsed_url
            .query_pairs()
            .find(|(k, _)| k == "token")
            .map(|(_, v)| v.into_owned())
            .unwrap();

        // Reversed query parameter order still verifies cleanly
        let req = CoreRequest::get("/xrpc/org.tangled.git.getBlob").with_query(format!(
            "repo={}&token={token}&path=README.md",
            repo.did.as_str()
        ));
        let (resolved_repo, actor, verified_link) =
            resolve_readable_xrpc_repo(&fx.h.service, &req, &GitGetBlob::SPEC)
                .await
                .unwrap();
        assert_eq!(resolved_repo.did, repo.did);
        assert_eq!(actor.as_ref(), Some(&fx.h.bob));
        let link = verified_link.expect("expected verified link");
        let resp = CoreResponse::empty(StatusCode::OK).with_verified_link(Some(&link));
        assert_eq!(
            resp.header_str(&header::CONTENT_DISPOSITION),
            Some("attachment; filename=\"readme.txt\"")
        );
        assert_eq!(resp.header_str(&header::CACHE_CONTROL), Some("no-store"));
        assert_eq!(
            resp.header_str(&header::REFERRER_POLICY),
            Some("no-referrer")
        );
        assert_eq!(
            resp.header_str(&header::X_CONTENT_TYPE_OPTIONS),
            Some("nosniff")
        );

        // Non-linkable method rejected at mint time and verify time
        assert!(
            links::mint_read_link(
                &fx.h.service,
                &repo.did,
                &fx.h.bob,
                &Nsid::new(CreateRepo::NSID).unwrap(),
                Map::new(),
                None,
            )
            .is_err()
        );
        assert!(
            links::verify_xrpc_link(&fx.h.service, &req, &repo.did, CreateRepo::NSID).is_none()
        );

        // Git uploadPack link rejects params/download, mints Basic URL,
        // authorizes Git read only (not LFS)
        let mut bad_params = Map::new();
        bad_params.insert("k".to_owned(), Value::String("v".to_owned()));
        assert!(
            links::mint_read_link(
                &fx.h.service,
                &repo.did,
                &fx.h.bob,
                &Nsid::new(UploadPackProbe::NSID).unwrap(),
                bad_params,
                None,
            )
            .is_err()
        );
        let git_link = links::mint_read_link(
            &fx.h.service,
            &repo.did,
            &fx.h.bob,
            &Nsid::new(UploadPackProbe::NSID).unwrap(),
            Map::new(),
            None,
        )
        .unwrap();
        let git_url = Url::parse(&git_link.url).unwrap();
        let git_token = git_url.password().unwrap().to_owned();
        assert_eq!(
            links::verify_git_link(&fx.h.service, &repo.did, &git_token),
            Some(fx.h.bob.clone())
        );

        let target = resolve_git_route_repo(&fx.h.service, repo.did.as_str(), None)
            .await
            .unwrap();
        let basic = format!(
            "Basic {}",
            STANDARD.encode(format!("x-access-token:{git_token}"))
        );
        let git_req = CoreRequest::get("/info/refs").with_header(header::AUTHORIZATION, &basic);
        let git_actor =
            authorize_transfer_read(&fx.h.service, &git_req, &target, TransferAuth::Http, true)
                .await
                .unwrap();
        assert_eq!(git_actor, Some(fx.h.bob.clone()));
        assert!(matches!(
            authorize_transfer_read(&fx.h.service, &git_req, &target, TransferAuth::Http, false)
                .await,
            Err(TransferAuthError::Unauthorized(_))
        ));

        // PrusikSsh transfer token works on both Git and LFS surfaces
        let ssh_hdr = sign_ssh_gateway_token(
            "ssh-hmac-secret",
            &SshGatewayClaims::Transfer {
                sub: fx.h.bob.clone(),
                exp: fx.h.now_secs + SSH_TRANSFER_TOKEN_TTL_SECS,
            },
        );
        let ssh_req =
            CoreRequest::post("/batch", Bytes::new()).with_header(header::AUTHORIZATION, &ssh_hdr);
        let lfs_writer =
            authorize_transfer_write(&fx.h.service, &ssh_req, &target, TransferAuth::Http)
                .await
                .unwrap();
        assert_eq!(lfs_writer, fx.h.bob);
    });
}

#[test]
fn policy_enforces_spindle_leased_indexer_admin_and_standing() {
    let fx = AccessFixture::new();
    block_on(async {
        let repo = fx
            .seed_private_repo("did:plc:privrepo2234567890abcd", "vault")
            .await;

        // Closed admission blocks non-member, allows added member and admin
        assert!(
            policy::require_can_create_repo(&fx.h.service, &fx.h.bob)
                .await
                .is_err()
        );
        fx.h.registry
            .add_member(MemberRecord {
                did: fx.h.bob.clone(),
                invited_by: Some(fx.h.alice.clone()),
                created_at: UnixSeconds::new(fx.h.now_secs),
            })
            .await
            .unwrap();
        assert!(
            policy::require_can_create_repo(&fx.h.service, &fx.h.bob)
                .await
                .is_ok()
        );

        // Named spindle allowed on SPINDLE_READ (GitGetTree), denied on
        // SyncGetRepo
        assert!(
            policy::require_xrpc_read_for_spec(
                &fx.h.service,
                &repo,
                Some(&fx.spindle),
                &GitGetTree::SPEC,
            )
            .await
            .is_ok()
        );
        let err = policy::require_xrpc_read_for_spec(
            &fx.h.service,
            &repo,
            Some(&fx.spindle),
            &SyncGetRepo::SPEC,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
        assert_eq!(err.code(), "RepoNotFound");

        // Indexer without lease denied; with active lease allowed on
        // default SyncGetRepo but denied on non-default GitGetTree
        let indexer_acc = AccountDid::from(&fx.indexer);
        assert!(
            policy::require_xrpc_read_for_spec(
                &fx.h.service,
                &repo,
                Some(&indexer_acc),
                &SyncGetRepo::SPEC,
            )
            .await
            .is_err()
        );
        fx.h.meta
            .upsert_lease(
                &repo.did,
                SpaceLease {
                    indexer: fx.indexer.clone(),
                    expires_at: UnixSeconds::new(fx.h.now_secs + 300),
                    lease_seconds: 300,
                    lease_version: 1,
                },
            )
            .await
            .unwrap();
        assert!(
            policy::require_xrpc_read_for_spec(
                &fx.h.service,
                &repo,
                Some(&indexer_acc),
                &SyncGetRepo::SPEC,
            )
            .await
            .is_ok()
        );
        assert!(
            policy::require_xrpc_read_for_spec(
                &fx.h.service,
                &repo,
                Some(&indexer_acc),
                &GitGetTree::SPEC,
            )
            .await
            .is_err()
        );

        // Advancing clock past lease expiry denies read and prunes lease
        fx.h.clock.advance_secs(400);
        assert!(
            !policy::has_active_lease(&fx.h.service, &repo.did, &fx.indexer)
                .await
                .unwrap()
        );
        assert!(fx.h.meta.list_leases(&repo.did).await.unwrap().is_empty());

        // Admin auth accepts Basic secret and admin JWT, rejects non-admin JWT
        let basic = format!("Basic {}", STANDARD.encode("admin:s3cr3t"));
        let basic_req = CoreRequest::post(
            "/xrpc/org.tangled.temp.server.createInviteCode",
            Bytes::new(),
        )
        .with_header(header::AUTHORIZATION, &basic);
        assert_eq!(
            authenticate_admin_jwt_or_basic(&fx.h.service, &basic_req, &CreateInviteCode::SPEC)
                .await
                .unwrap(),
            fx.h.alice
        );

        let fx2 = AccessFixture::new();
        let admin_jwt = fx2.h.jwt(
            &fx2.h.alice_signer,
            &fx2.h.alice,
            fx2.h.service.knot_id.as_str(),
            CreateInviteCode::NSID,
            "jti-admin-1",
        );
        let member_jwt = fx2.h.jwt(
            &fx2.h.bob_signer,
            &fx2.h.bob,
            fx2.h.service.knot_id.as_str(),
            CreateInviteCode::NSID,
            "jti-member-1",
        );
        let admin_req = CoreRequest::post(
            "/xrpc/org.tangled.temp.server.createInviteCode",
            Bytes::new(),
        )
        .with_header(header::AUTHORIZATION, &format!("Bearer {admin_jwt}"));
        assert_eq!(
            authenticate_admin_jwt_or_basic(&fx2.h.service, &admin_req, &CreateInviteCode::SPEC)
                .await
                .unwrap(),
            fx2.h.alice
        );
        let member_req = CoreRequest::post(
            "/xrpc/org.tangled.temp.server.createInviteCode",
            Bytes::new(),
        )
        .with_header(header::AUTHORIZATION, &format!("Bearer {member_jwt}"));
        let non_admin_err =
            authenticate_admin_jwt_or_basic(&fx2.h.service, &member_req, &CreateInviteCode::SPEC)
                .await
                .unwrap_err();
        assert_eq!(non_admin_err.status(), StatusCode::FORBIDDEN);

        // Admin elevation and knot-wide blocklist standing checks
        let admin_standing = policy::resolve_member_write_standing(
            &fx.h.service,
            &repo,
            &fx.h.alice,
            NotFoundStyle::AtprotoRepo400,
        )
        .await
        .unwrap();
        assert_eq!(admin_standing.role, RepoRole::KnotAdmin);
        assert!(!admin_standing.blocked);

        fx.h.registry
            .block_account(BlockRecord {
                did: AccountDid::from(&fx.indexer),
                reason: Some("spam".to_owned()),
                created_at: UnixSeconds::new(fx.h.now_secs),
            })
            .await
            .unwrap();
        assert!(
            policy::is_account_blocked(&fx.h.service, &AccountDid::from(&fx.indexer))
                .await
                .unwrap()
        );
    });
}
