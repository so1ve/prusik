use futures::executor::block_on;
use http::{Method, StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_ports::{BlockRecord, RegistryStore, RepoMetaStore, SpaceLease};
use prusik_protocol::ssh::{
    SSH_REPO_ACCESS_TOKEN_TTL_SECS, SSH_TRANSFER_TOKEN_TTL_SECS, SshGatewayClaims,
    SshRepoAccessResponse, sign_ssh_gateway_token,
};
use prusik_types::{
    AccountDid, ObjectFormat, Oid, RepoDid, ServiceDid, UnixSeconds, Visibility, lowercase_hex,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::harness::*;
use crate::CoreRequest;

const TEST_SSH_SECRET: &str = "prusik-ssh-gateway-shared-hmac-secret";

fn transfer_header(secret: &str, sub: &AccountDid, exp: i64) -> String {
    sign_ssh_gateway_token(
        secret,
        &SshGatewayClaims::Transfer {
            sub: sub.clone(),
            exp,
        },
    )
}

fn repo_access_header(secret: &str, exp: i64) -> String {
    sign_ssh_gateway_token(secret, &SshGatewayClaims::RepoAccess { exp })
}

#[test]
fn prusik_ssh_transfer_auth_enforces_git_lfs_acls_and_never_works_on_xrpc() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.ssh_gateway_secret = Some(TEST_SSH_SECRET.to_owned());
        });

        let carol = AccountDid::new("did:plc:caroluser1234567890abcd").unwrap();
        let carol_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();
        h.register_actor(carol.as_str(), "carol.example.com", &carol_signer);

        let pub_did = h.create_repo("pub-ssh", false, "ssh-create-pub").await;
        let priv_did = h.create_repo("priv-ssh", true, "ssh-create-priv").await;
        h.add_collaborator(&priv_did, &h.bob, "ssh-add-bob").await;

        // Grant a leased indexer active lease on the private repo to prove
        // `PrusikSsh` checks `can_read_repo_as_member` (never indexer/spindle).
        let indexer = AccountDid::new("did:web:indexer.example.com").unwrap();
        let priv_repo_did = RepoDid::new(&priv_did).unwrap();
        h.meta
            .upsert_lease(
                &priv_repo_did,
                SpaceLease {
                    indexer: ServiceDid::from(&indexer),
                    expires_at: UnixSeconds::new(h.now_secs + 3600),
                    lease_seconds: 3600,
                    notify_url: None,
                    lease_version: 1,
                },
            )
            .await
            .unwrap();

        let exp = h.now_secs + SSH_TRANSFER_TOKEN_TTL_SECS;
        let alice_tok = transfer_header(TEST_SSH_SECRET, &h.alice, exp);
        let bob_tok = transfer_header(TEST_SSH_SECRET, &h.bob, exp);
        let carol_tok = transfer_header(TEST_SSH_SECRET, &carol, exp);
        let indexer_tok = transfer_header(TEST_SSH_SECRET, &indexer, exp);
        let access_tok = repo_access_header(TEST_SSH_SECRET, h.now_secs + 60);
        let expired_tok = transfer_header(TEST_SSH_SECRET, &h.alice, h.now_secs - 61);
        let bad_sig_tok = transfer_header("wrong-secret", &h.alice, exp);

        // 1. Private repo Git read: owner & collaborator succeed (200),
        // stranger & leased indexer masked as 404, invalid/expired/wrong-kind
        // PrusikSsh tokens immediately return 401.
        for tok in [&alice_tok, &bob_tok] {
            let resp = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{priv_did}/info/refs"))
                        .with_query("service=git-upload-pack")
                        .with_header(header::AUTHORIZATION, tok),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK);
            assert_eq!(resp.header_str(&header::CACHE_CONTROL), Some("no-store"));
        }

        for tok in [&carol_tok, &indexer_tok] {
            let resp = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{priv_did}/info/refs"))
                        .with_query("service=git-upload-pack")
                        .with_header(header::AUTHORIZATION, tok),
                )
                .await;
            assert_eq!(resp.status, StatusCode::NOT_FOUND);
        }

        for bad_tok in [&access_tok, &expired_tok, &bad_sig_tok] {
            let resp = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{priv_did}/info/refs"))
                        .with_query("service=git-upload-pack")
                        .with_header(header::AUTHORIZATION, bad_tok),
                )
                .await;
            assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        }

        // 2. Git Smart HTTP push via PrusikSsh works for collaborator on
        // private repo, masked 404 for stranger on private, 403 on public.
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let push_body = build_receive_pack_body(
            Oid::null(ObjectFormat::Sha1),
            c2,
            "refs/heads/main",
            "report-status",
            &pack,
        );

        let bob_push = h
            .service
            .handle_http(
                CoreRequest::post(
                    format!("/{}/priv-ssh.git/git-receive-pack", h.alice),
                    push_body.clone(),
                )
                .with_header(header::AUTHORIZATION, &bob_tok),
            )
            .await;
        assert_eq!(bob_push.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(body_bytes(&bob_push)).contains("ok refs/heads/main"));

        let carol_priv_push = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{priv_did}/git-receive-pack"), push_body.clone())
                    .with_header(header::AUTHORIZATION, &carol_tok),
            )
            .await;
        assert_eq!(carol_priv_push.status, StatusCode::NOT_FOUND);

        let carol_pub_push = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{pub_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &carol_tok),
            )
            .await;
        assert_eq!(carol_pub_push.status, StatusCode::FORBIDDEN);

        let access_on_write = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{pub_did}/info/refs"))
                    .with_query("service=git-receive-pack")
                    .with_header(header::AUTHORIZATION, &access_tok),
            )
            .await;
        assert_eq!(access_on_write.status, StatusCode::UNAUTHORIZED);

        // 3. Git LFS batch + object PUT/GET via PrusikSsh on private repo
        let lfs_bytes = b"private ssh lfs payload";
        let lfs_oid = lowercase_hex(&Sha256::digest(lfs_bytes));
        let lfs_batch_up = serde_json::to_vec(&json!({
            "operation": "upload",
            "transfers": ["basic"],
            "objects": [{ "oid": lfs_oid, "size": lfs_bytes.len() }],
        }))
        .unwrap();

        let bob_lfs_up = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{priv_did}/info/lfs/objects/batch"), lfs_batch_up)
                    .with_header(header::AUTHORIZATION, &bob_tok),
            )
            .await;
        assert_eq!(bob_lfs_up.status, StatusCode::OK);

        let bob_lfs_put = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{priv_did}/info/lfs/objects/{lfs_oid}"),
                    lfs_bytes.to_vec(),
                )
                .with_header(header::AUTHORIZATION, &bob_tok)
                .with_header(header::CONTENT_LENGTH, &lfs_bytes.len().to_string()),
            )
            .await;
        assert_eq!(bob_lfs_put.status, StatusCode::OK);

        let carol_lfs_get = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{priv_did}/info/lfs/objects/{lfs_oid}"))
                    .with_header(header::AUTHORIZATION, &carol_tok),
            )
            .await;
        assert_eq!(carol_lfs_get.status, StatusCode::NOT_FOUND);

        let alice_lfs_get = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{priv_did}/info/lfs/objects/{lfs_oid}"))
                    .with_header(header::AUTHORIZATION, &alice_tok),
            )
            .await;
        assert_eq!(alice_lfs_get.status, StatusCode::OK);
        assert_eq!(
            h.resolve_body(&alice_lfs_get.body).await.as_ref(),
            lfs_bytes
        );

        // 4. XRPC endpoints MUST NEVER accept PrusikSsh (always 401).
        for req in [
            CoreRequest::post(
                "/xrpc/org.tangled.repo.createRepo",
                serde_json::to_vec(&json!({ "name": "forbidden-ssh" })).unwrap(),
            ),
            CoreRequest::post(
                "/xrpc/org.tangled.space.refreshLease",
                serde_json::to_vec(&json!({ "repo": priv_did })).unwrap(),
            ),
            CoreRequest::get("/xrpc/com.atproto.repo.getRecord").with_query(format!(
                "repo={priv_did}&collection=org.tangled.repo.manifest&rkey=self"
            )),
            CoreRequest::post(
                "/xrpc/org.tangled.git.receivePack",
                serde_json::to_vec(&json!({ "repo": priv_did })).unwrap(),
            ),
        ] {
            let resp = h
                .service
                .handle_http(req.with_header(header::AUTHORIZATION, &alice_tok))
                .await;
            assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        }
    });
}

#[test]
fn prusik_ssh_rejected_when_secret_is_unconfigured() {
    block_on(async {
        let h = Harness::new();
        let pub_did = h.create_repo("no-ssh-secret", false, "no-ssh-1").await;

        let tok = transfer_header(
            TEST_SSH_SECRET,
            &h.alice,
            h.now_secs + SSH_TRANSFER_TOKEN_TTL_SECS,
        );
        for svc in ["git-upload-pack", "git-receive-pack"] {
            let resp = h
                .service
                .handle_http(
                    CoreRequest::get(format!("/{pub_did}/info/refs"))
                        .with_query(format!("service={svc}"))
                        .with_header(header::AUTHORIZATION, &tok),
                )
                .await;
            assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        }

        let access_tok =
            repo_access_header(TEST_SSH_SECRET, h.now_secs + SSH_REPO_ACCESS_TOKEN_TTL_SECS);
        let access_resp = h
            .service
            .handle_http(
                CoreRequest::get("/_internal/ssh/repo-access")
                    .with_query(format!("seg1={pub_did}"))
                    .with_header(header::AUTHORIZATION, &access_tok),
            )
            .await;
        assert_eq!(access_resp.status, StatusCode::NOT_FOUND);
    });
}

#[test]
fn internal_ssh_repo_access_resolves_did_and_owner_name_and_filters_blocked_collaborators() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.ssh_gateway_secret = Some(TEST_SSH_SECRET.to_owned());
        });

        let carol = AccountDid::new("did:plc:carolcollab1234567890ab").unwrap();
        let carol_signer = K256Signer::from_slice(&[34u8; 32]).unwrap();
        h.register_actor(carol.as_str(), "carol.example.com", &carol_signer);

        let alice_did_str = h.alice.as_str().to_owned();
        h.http.set_handler(move |req| {
            if req.url.host_str() == Some("cloudflare-dns.com")
                && req
                    .url
                    .query()
                    .is_some_and(|q| q.contains("name=_atproto.alice.example.com"))
            {
                return Some(Ok(prusik_testutil::ok_json_response(&json!({
                    "Status": 0,
                    "Answer": [{
                        "type": 16,
                        "data": format!("\"did={alice_did_str}\"")
                    }]
                }))));
            }
            None
        });

        let priv_did = h.create_repo("secret-app", true, "ra-create-1").await;
        h.add_collaborator(&priv_did, &h.bob, "ra-collab-bob").await;
        h.add_collaborator(&priv_did, &carol, "ra-collab-carol")
            .await;

        h.registry
            .block_account(BlockRecord {
                did: carol.clone(),
                reason: Some("abuser".into()),
                created_at: UnixSeconds::new(h.now_secs),
            })
            .await
            .unwrap();

        let access_tok =
            repo_access_header(TEST_SSH_SECRET, h.now_secs + SSH_REPO_ACCESS_TOKEN_TTL_SECS);
        let transfer_tok = transfer_header(
            TEST_SSH_SECRET,
            &h.alice,
            h.now_secs + SSH_TRANSFER_TOKEN_TTL_SECS,
        );

        let unauth = h
            .service
            .handle_http(
                CoreRequest::get("/_internal/ssh/repo-access")
                    .with_query(format!("seg1={priv_did}")),
            )
            .await;
        assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

        let wrong_kind = h
            .service
            .handle_http(
                CoreRequest::get("/_internal/ssh/repo-access")
                    .with_query(format!("seg1={priv_did}"))
                    .with_header(header::AUTHORIZATION, &transfer_tok),
            )
            .await;
        assert_eq!(wrong_kind.status, StatusCode::UNAUTHORIZED);

        let bad_method = h
            .service
            .handle_http(
                CoreRequest::new(Method::POST, "/_internal/ssh/repo-access")
                    .with_query(format!("seg1={priv_did}"))
                    .with_header(header::AUTHORIZATION, &access_tok),
            )
            .await;
        assert_eq!(bad_method.status, StatusCode::METHOD_NOT_ALLOWED);

        let missing_seg1 = h
            .service
            .handle_http(
                CoreRequest::get("/_internal/ssh/repo-access")
                    .with_header(header::AUTHORIZATION, &access_tok),
            )
            .await;
        assert_eq!(missing_seg1.status, StatusCode::BAD_REQUEST);

        let missing_repo = h
            .service
            .handle_http(
                CoreRequest::get("/_internal/ssh/repo-access")
                    .with_query("seg1=did:plc:doesnotexist0000000000000")
                    .with_header(header::AUTHORIZATION, &access_tok),
            )
            .await;
        assert_eq!(missing_repo.status, StatusCode::NOT_FOUND);
        assert_eq!(json_body(&missing_repo)["error"], "RepoNotFound");

        let expected = SshRepoAccessResponse {
            repo_did: RepoDid::new(&priv_did).unwrap(),
            visibility: Visibility::Private,
            owner: h.alice.clone(),
            collaborators: vec![h.bob.clone()],
        };

        for query in [
            format!("seg1={priv_did}"),
            format!("seg1={}&seg2=secret-app.git", h.alice),
            "seg1=alice.example.com&seg2=secret-app.git".to_owned(),
        ] {
            let resp = h
                .service
                .handle_http(
                    CoreRequest::get("/_internal/ssh/repo-access")
                        .with_query(query)
                        .with_header(header::AUTHORIZATION, &access_tok),
                )
                .await;
            assert_eq!(resp.status, StatusCode::OK);
            assert_eq!(resp.header_str(&header::CACHE_CONTROL), Some("no-store"));
            assert_eq!(
                serde_json::from_slice::<SshRepoAccessResponse>(body_bytes(&resp)).unwrap(),
                expected
            );
        }

        let did_with_dot_git = h
            .service
            .handle_http(
                CoreRequest::get("/_internal/ssh/repo-access")
                    .with_query(format!("seg1={priv_did}.git"))
                    .with_header(header::AUTHORIZATION, &access_tok),
            )
            .await;
        assert_eq!(did_with_dot_git.status, StatusCode::NOT_FOUND);
    });
}
