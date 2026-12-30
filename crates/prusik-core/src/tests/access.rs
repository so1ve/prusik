use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_atproto::{K256Signer, mint_service_jwt};
use prusik_ports::{
    BlockRecord, Clock, FirehoseHub, HostedRepo, HttpClient, MemberRecord, ObjectStore, PortError,
    RegistryStore, RepoMetaStore, Signer, SpaceLease, SwapCondition, portable_async_trait,
};
use prusik_protocol::ssh::{SSH_TRANSFER_TOKEN_TTL_SECS, SshGatewayClaims, sign_ssh_gateway_token};
use prusik_protocol::xrpc::{
    CreateInviteCode, CreateRepo, DescribeKnot, GitGetBlob, GitGetTree, InboundEndpoint,
    NotFoundStyle, SetDefaultBranch, SyncGetRepo, UploadPackProbe, XrpcEndpoint,
};
use prusik_social::{
    IndexerAllowRecord, ManifestMeta, ManifestRecord, indexer_allow_collection, manifest_collection,
};
use prusik_testutil::{
    ManualClock, MemObjectStore, MemRegistry, MemRepoMetaStore, MockHttpClient, SeededEntropy,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, BranchName, ContributionPolicy, Nsid, ObjectFormat, RecordRkey,
    RepoDid, RepoName, RepoRkey, RepoRole, ServiceDid, Tid, UnixSeconds, Visibility,
};
use serde_json::{Map, Value};
use url::Url;

use crate::access::jwt::{
    AudienceScope, audience_for_spec, authenticate_admin_jwt_or_basic, masked_not_found,
    resolve_readable_xrpc_repo,
};
use crate::access::transfer::{
    TransferAuth, TransferAuthError, authorize_transfer_read, authorize_transfer_write,
    resolve_git_route_repo,
};
use crate::access::{links, policy};
use crate::store::commit::{commit_records, put_record_write};
use crate::{CoreRequest, CoreResponse, KnotConfig, KnotPorts, KnotService};

struct NoopFirehose;

#[portable_async_trait]
impl FirehoseHub for NoopFirehose {
    async fn deliver_public_frame(
        &self,
        _repo: &RepoDid,
        _rev: &Tid,
        _frame: Bytes,
    ) -> Result<i64, PortError> {
        Ok(1)
    }
}

struct AccessFixture {
    svc: KnotService,
    clock: Arc<ManualClock>,
    meta: Arc<MemRepoMetaStore>,
    registry: Arc<MemRegistry>,
    admin: AccountDid,
    admin_signer: K256Signer,
    member: AccountDid,
    member_signer: K256Signer,
    spindle: AccountDid,
    indexer: ServiceDid,
    now: i64,
}

impl AccessFixture {
    fn new() -> Self {
        let admin = AccountDid::new("did:plc:adminuser1234567890abcd").unwrap();
        let admin_signer = K256Signer::from_slice(&[1u8; 32]).unwrap();
        let member = AccountDid::new("did:plc:memberuser1234567890abc").unwrap();
        let member_signer = K256Signer::from_slice(&[2u8; 32]).unwrap();
        let spindle = AccountDid::new("did:plc:spindle1234567890abcdef").unwrap();
        let spindle_signer = K256Signer::from_slice(&[3u8; 32]).unwrap();
        let indexer = ServiceDid::new("did:web:indexer.example.com").unwrap();
        let indexer_signer = K256Signer::from_slice(&[4u8; 32]).unwrap();
        let knot_signer = Arc::new(K256Signer::from_slice(&[9u8; 32]).unwrap());

        let http = Arc::new(MockHttpClient::new());
        for (did, handle, signer) in [
            (admin.as_str(), "admin.example.com", &admin_signer),
            (member.as_str(), "member.example.com", &member_signer),
            (spindle.as_str(), "spindle.example.com", &spindle_signer),
            (indexer.as_str(), "indexer.example.com", &indexer_signer),
        ] {
            http.register_did_actor(
                did,
                handle,
                &signer.multikey(),
                Some("https://pds.example.com"),
                None,
            );
        }

        let now = 1_780_400_000i64;
        let clock = Arc::new(ManualClock::new((now as u64) * 1_000_000));
        let entropy = Arc::new(SeededEntropy::new(11));
        let meta = Arc::new(MemRepoMetaStore::with_clock(
            Arc::clone(&clock) as Arc<dyn Clock>
        ));
        let registry = Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
        let objects = Arc::new(MemObjectStore::new());

        let mut cfg = KnotConfig::new(
            "knot.example.com",
            Url::parse("https://knot.example.com").unwrap(),
        );
        cfg.plc_url = "local".to_owned();
        cfg.admission = AdmissionPolicy::Closed;
        cfg.admins = vec![admin.clone()];
        cfg.admin_secret = Some("s3cr3t".to_owned());
        cfg.ssh_gateway_secret = Some("ssh-hmac-secret".to_owned());

        let svc = KnotService::new(
            cfg,
            KnotPorts {
                objects: objects as Arc<dyn ObjectStore>,
                meta: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
                registry: Arc::clone(&registry) as Arc<dyn RegistryStore>,
                firehose: Arc::new(NoopFirehose) as Arc<dyn FirehoseHub>,
                http: http as Arc<dyn HttpClient>,
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
                entropy,
                signer: knot_signer as Arc<dyn Signer>,
            },
        )
        .unwrap();

        Self {
            svc,
            clock,
            meta,
            registry,
            admin,
            admin_signer,
            member,
            member_signer,
            spindle,
            indexer,
            now,
        }
    }

    async fn seed_private_repo(&self, did: &str, name: &str) -> HostedRepo {
        let repo_did = RepoDid::new(did).unwrap();
        let repo_name = RepoName::new(name).unwrap();
        let rkey = RepoRkey::from_repo_name(&repo_name).unwrap();
        let hosted = HostedRepo {
            did: repo_did.clone(),
            owner: self.member.clone(),
            rkey,
            name: repo_name.clone(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Private,
            contribution_policy: ContributionPolicy::Collaborators,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: self.now,
        };
        self.registry.register_repo(hosted.clone()).await.unwrap();
        self.meta.create_repo(hosted.clone()).await.unwrap();

        let now = UnixSeconds::new(self.now);
        let manifest = ManifestRecord::new(
            self.member.clone(),
            repo_name,
            ManifestMeta {
                spindle: Some(self.spindle.clone()),
                contribution_policy: Some(ContributionPolicy::Collaborators),
                visibility: Some(Visibility::Private),
                ..ManifestMeta::default()
            },
            now,
            self.member.clone(),
        )
        .unwrap()
        .body()
        .unwrap();
        let allow_body = IndexerAllowRecord::default_for_seeding(now, self.member.clone())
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
            &self.svc,
            &repo_did,
            Visibility::Private,
            writes,
            Some((&self.member, now)),
            None,
            false,
        )
        .await
        .unwrap();

        hosted
    }

    fn jwt(&self, signer: &K256Signer, iss: &str, aud: &str, lxm: &str, jti: &str) -> String {
        mint_service_jwt(signer, iss, aud, lxm, jti, self.now, self.now + 60)
            .unwrap()
            .as_str()
            .to_owned()
    }
}

#[test]
fn masked_not_found_maps_all_styles() {
    let r404 = masked_not_found(NotFoundStyle::Repo404);
    assert_eq!(r404.status(), StatusCode::NOT_FOUND);
    assert_eq!(r404.code(), "RepoNotFound");

    let r400 = masked_not_found(NotFoundStyle::AtprotoRepo400);
    assert_eq!(r400.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r400.code(), "RepoNotFound");

    let s400 = masked_not_found(NotFoundStyle::Space400);
    assert_eq!(s400.status(), StatusCode::BAD_REQUEST);
    assert_eq!(s400.code(), "SpaceNotFound");

    let none = masked_not_found(NotFoundStyle::None);
    assert_eq!(none.status(), StatusCode::NOT_FOUND);
}

#[test]
fn audience_for_spec_resolves_valid_scopes_and_errors_on_broken_invariants() {
    let repo = RepoDid::new("did:plc:repo1234567890abcdefghij").unwrap();
    assert_eq!(
        audience_for_spec(&CreateRepo::SPEC, None).unwrap(),
        AudienceScope::KnotOnly
    );
    assert_eq!(
        audience_for_spec(&SetDefaultBranch::SPEC, Some(&repo)).unwrap(),
        AudienceScope::RepoOnly(&repo)
    );
    assert_eq!(
        audience_for_spec(&GitGetBlob::SPEC, Some(&repo)).unwrap(),
        AudienceScope::KnotOrRepo(&repo)
    );

    let missing_repo = audience_for_spec(&SetDefaultBranch::SPEC, None).unwrap_err();
    assert_eq!(missing_repo.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let unauthed = audience_for_spec(&DescribeKnot::SPEC, None).unwrap_err();
    assert_eq!(unauthed.status(), StatusCode::INTERNAL_SERVER_ERROR);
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
            &fx.svc,
            &repo.did,
            &fx.member,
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
            resolve_readable_xrpc_repo(&fx.svc, &req, &GitGetBlob::SPEC)
                .await
                .unwrap();
        assert_eq!(resolved_repo.did, repo.did);
        assert_eq!(actor.as_ref(), Some(&fx.member));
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
                &fx.svc,
                &repo.did,
                &fx.member,
                &Nsid::new(CreateRepo::NSID).unwrap(),
                Map::new(),
                None,
            )
            .is_err()
        );
        assert!(links::verify_xrpc_link(&fx.svc, &req, &repo.did, CreateRepo::NSID).is_none());

        // Git uploadPack link rejects params/download, mints Basic URL,
        // authorizes Git read only (not LFS)
        let mut bad_params = Map::new();
        bad_params.insert("k".to_owned(), Value::String("v".to_owned()));
        assert!(
            links::mint_read_link(
                &fx.svc,
                &repo.did,
                &fx.member,
                &Nsid::new(UploadPackProbe::NSID).unwrap(),
                bad_params,
                None,
            )
            .is_err()
        );
        let git_link = links::mint_read_link(
            &fx.svc,
            &repo.did,
            &fx.member,
            &Nsid::new(UploadPackProbe::NSID).unwrap(),
            Map::new(),
            None,
        )
        .unwrap();
        let git_url = Url::parse(&git_link.url).unwrap();
        let git_token = git_url.password().unwrap().to_owned();
        assert_eq!(
            links::verify_git_link(&fx.svc, &repo.did, &git_token),
            Some(fx.member.clone())
        );

        let target = resolve_git_route_repo(&fx.svc, repo.did.as_str(), None)
            .await
            .unwrap();
        let basic = format!(
            "Basic {}",
            STANDARD.encode(format!("x-access-token:{git_token}"))
        );
        let git_req = CoreRequest::get("/info/refs").with_header(header::AUTHORIZATION, &basic);
        let git_actor =
            authorize_transfer_read(&fx.svc, &git_req, &target, TransferAuth::Http, true)
                .await
                .unwrap();
        assert_eq!(git_actor, Some(fx.member.clone()));
        assert!(matches!(
            authorize_transfer_read(&fx.svc, &git_req, &target, TransferAuth::Http, false).await,
            Err(TransferAuthError::Unauthorized(_))
        ));

        // PrusikSsh transfer token works on both Git and LFS surfaces
        let ssh_hdr = sign_ssh_gateway_token(
            "ssh-hmac-secret",
            &SshGatewayClaims::Transfer {
                sub: fx.member.clone(),
                exp: fx.now + SSH_TRANSFER_TOKEN_TTL_SECS,
            },
        );
        let ssh_req =
            CoreRequest::post("/batch", Bytes::new()).with_header(header::AUTHORIZATION, &ssh_hdr);
        let lfs_writer = authorize_transfer_write(&fx.svc, &ssh_req, &target, TransferAuth::Http)
            .await
            .unwrap();
        assert_eq!(lfs_writer, fx.member);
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
            policy::require_can_create_repo(&fx.svc, &fx.member)
                .await
                .is_err()
        );
        fx.registry
            .add_member(MemberRecord {
                did: fx.member.clone(),
                invited_by: Some(fx.admin.clone()),
                created_at: UnixSeconds::new(fx.now),
            })
            .await
            .unwrap();
        assert!(
            policy::require_can_create_repo(&fx.svc, &fx.member)
                .await
                .is_ok()
        );

        // Named spindle allowed on SPINDLE_READ (GitGetTree), denied on
        // SyncGetRepo
        assert!(
            policy::require_xrpc_read_for_spec(
                &fx.svc,
                &repo,
                Some(&fx.spindle),
                &GitGetTree::SPEC,
            )
            .await
            .is_ok()
        );
        let err = policy::require_xrpc_read_for_spec(
            &fx.svc,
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
                &fx.svc,
                &repo,
                Some(&indexer_acc),
                &SyncGetRepo::SPEC,
            )
            .await
            .is_err()
        );
        fx.meta
            .upsert_lease(
                &repo.did,
                SpaceLease {
                    indexer: fx.indexer.clone(),
                    expires_at: UnixSeconds::new(fx.now + 300),
                    lease_seconds: 300,
                    notify_url: None,
                    lease_version: 1,
                },
            )
            .await
            .unwrap();
        assert!(
            policy::require_xrpc_read_for_spec(
                &fx.svc,
                &repo,
                Some(&indexer_acc),
                &SyncGetRepo::SPEC,
            )
            .await
            .is_ok()
        );
        assert!(
            policy::require_xrpc_read_for_spec(
                &fx.svc,
                &repo,
                Some(&indexer_acc),
                &GitGetTree::SPEC,
            )
            .await
            .is_err()
        );

        // Advancing clock past lease expiry denies read and prunes lease
        fx.clock.advance_secs(400);
        assert!(
            !policy::has_active_lease(&fx.svc, &repo.did, &fx.indexer)
                .await
                .unwrap()
        );
        assert!(fx.meta.list_leases(&repo.did).await.unwrap().is_empty());

        // Admin auth accepts Basic secret and admin JWT, rejects non-admin JWT
        let basic = format!("Basic {}", STANDARD.encode("admin:s3cr3t"));
        let basic_req = CoreRequest::post(
            "/xrpc/org.tangled.temp.server.createInviteCode",
            Bytes::new(),
        )
        .with_header(header::AUTHORIZATION, &basic);
        assert_eq!(
            authenticate_admin_jwt_or_basic(&fx.svc, &basic_req, &CreateInviteCode::SPEC)
                .await
                .unwrap(),
            fx.admin
        );

        let admin_jwt = fx.jwt(
            &fx.admin_signer,
            fx.admin.as_str(),
            fx.svc.knot_id.as_str(),
            CreateInviteCode::NSID,
            "jti-admin-1",
        );
        let member_jwt = fx.jwt(
            &fx.member_signer,
            fx.member.as_str(),
            fx.svc.knot_id.as_str(),
            CreateInviteCode::NSID,
            "jti-member-1",
        );
        let fx2 = AccessFixture::new();
        let admin_req = CoreRequest::post(
            "/xrpc/org.tangled.temp.server.createInviteCode",
            Bytes::new(),
        )
        .with_header(header::AUTHORIZATION, &format!("Bearer {admin_jwt}"));
        assert_eq!(
            authenticate_admin_jwt_or_basic(&fx2.svc, &admin_req, &CreateInviteCode::SPEC)
                .await
                .unwrap(),
            fx2.admin
        );
        let member_req = CoreRequest::post(
            "/xrpc/org.tangled.temp.server.createInviteCode",
            Bytes::new(),
        )
        .with_header(header::AUTHORIZATION, &format!("Bearer {member_jwt}"));
        let non_admin_err =
            authenticate_admin_jwt_or_basic(&fx2.svc, &member_req, &CreateInviteCode::SPEC)
                .await
                .unwrap_err();
        assert_eq!(non_admin_err.status(), StatusCode::FORBIDDEN);

        // Social standing blends admin elevation, membership, and blocklist
        let admin_standing = policy::resolve_social_standing(&fx.svc, &repo.did, &fx.admin)
            .await
            .unwrap();
        assert_eq!(admin_standing.role, RepoRole::KnotAdmin { is_member: true });
        assert!(!admin_standing.blocked);

        fx.registry
            .block_account(BlockRecord {
                did: AccountDid::from(&fx.indexer),
                reason: Some("spam".to_owned()),
                created_at: UnixSeconds::new(fx.now),
            })
            .await
            .unwrap();
        let blocked_standing =
            policy::resolve_social_standing(&fx.svc, &repo.did, &AccountDid::from(&fx.indexer))
                .await
                .unwrap();
        assert!(blocked_standing.blocked);
    });
}
