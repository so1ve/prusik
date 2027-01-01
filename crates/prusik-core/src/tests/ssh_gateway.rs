use bytes::Bytes;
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

fn transfer_hdr(secret: &str, sub: &AccountDid, exp: i64) -> String {
    sign_ssh_gateway_token(
        secret,
        &SshGatewayClaims::Transfer {
            sub: sub.clone(),
            exp,
        },
    )
}

fn access_hdr(secret: &str, exp: i64) -> String {
    sign_ssh_gateway_token(secret, &SshGatewayClaims::RepoAccess { exp })
}

#[test]
fn prusik_ssh_transfer_auth_enforces_git_lfs_acls_and_never_works_on_xrpc() {
    block_on(async {
        let h = Harness::with_config(|cfg| cfg.ssh_gateway_secret = Some(TEST_SSH_SECRET.into()));
        let carol = AccountDid::new("did:plc:caroluser1234567890abcd").unwrap();
        h.register_actor(
            carol.as_str(),
            "carol.example.com",
            &K256Signer::from_slice(&[33u8; 32]).unwrap(),
        );

        let pub_did = h.create_repo("pub-ssh", false).await;
        let priv_did = h.create_repo("priv-ssh", true).await;
        h.add_collaborator(&priv_did, &h.bob).await;

        let indexer = AccountDid::new("did:web:indexer.example.com").unwrap();
        let lease = SpaceLease {
            indexer: ServiceDid::from(&indexer),
            expires_at: UnixSeconds::new(h.now_secs + 3600),
            lease_seconds: 3600,
            lease_version: 1,
        };
        h.meta
            .upsert_lease(&RepoDid::new(&priv_did).unwrap(), lease)
            .await
            .unwrap();

        let exp = h.now_secs + SSH_TRANSFER_TOKEN_TTL_SECS;
        let alice_tok = transfer_hdr(TEST_SSH_SECRET, &h.alice, exp);
        let bob_tok = transfer_hdr(TEST_SSH_SECRET, &h.bob, exp);
        let carol_tok = transfer_hdr(TEST_SSH_SECRET, &carol, exp);
        let indexer_tok = transfer_hdr(TEST_SSH_SECRET, &indexer, exp);
        let access_tok = access_hdr(TEST_SSH_SECRET, h.now_secs + 60);
        let expired_tok = transfer_hdr(TEST_SSH_SECRET, &h.alice, h.now_secs - 61);
        let bad_sig_tok = transfer_hdr("wrong-secret", &h.alice, exp);

        // 1. Private Git read: owner/collab 200 no-store, stranger/indexer 404,
        //    invalid/expired/wrong-kind 401.
        let priv_info = format!("/{priv_did}/info/refs");
        for (tok, expected) in [
            (&alice_tok, StatusCode::OK),
            (&bob_tok, StatusCode::OK),
            (&carol_tok, StatusCode::NOT_FOUND),
            (&indexer_tok, StatusCode::NOT_FOUND),
            (&access_tok, StatusCode::UNAUTHORIZED),
            (&expired_tok, StatusCode::UNAUTHORIZED),
            (&bad_sig_tok, StatusCode::UNAUTHORIZED),
        ] {
            let r = h
                .get_hdrs(
                    &priv_info,
                    Some("service=git-upload-pack"),
                    &[(header::AUTHORIZATION, tok)],
                )
                .await;
            assert_status(&r, expected);

            if expected == StatusCode::OK {
                assert_hdr(&r, header::CACHE_CONTROL, Some("no-store"));
            }
        }

        // 2. Git Smart HTTP push: collab on private 200, stranger on private
        //    404 / public 403, access token 401.
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let push_body = build_receive_pack_body(
            Oid::null(ObjectFormat::Sha1),
            c2,
            "refs/heads/main",
            "report-status",
            &pack,
        );
        let bob_push = h
            .post_raw(
                &format!("/{}/priv-ssh.git/git-receive-pack", h.alice),
                push_body.clone(),
                Some(&bob_tok),
            )
            .await;
        assert_ok(&bob_push);
        assert!(String::from_utf8_lossy(body_bytes(&bob_push)).contains("ok refs/heads/main"));

        assert_status(
            &h.post_raw(
                &format!("/{priv_did}/git-receive-pack"),
                push_body.clone(),
                Some(&carol_tok),
            )
            .await,
            StatusCode::NOT_FOUND,
        );
        assert_status(
            &h.post_raw(
                &format!("/{pub_did}/git-receive-pack"),
                push_body,
                Some(&carol_tok),
            )
            .await,
            StatusCode::FORBIDDEN,
        );

        let pub_info = format!("/{pub_did}/info/refs");
        assert_status(
            &h.get_hdrs(
                &pub_info,
                Some("service=git-receive-pack"),
                &[(header::AUTHORIZATION, &access_tok)],
            )
            .await,
            StatusCode::UNAUTHORIZED,
        );

        // 3. Git LFS batch/PUT/GET on private repo via PrusikSsh.
        let lfs_bytes = b"private ssh lfs payload";
        let lfs_oid = lowercase_hex(&Sha256::digest(lfs_bytes));
        let batch = serde_json::to_vec(&json!({ "operation": "upload", "transfers": ["basic"], "objects": [{ "oid": lfs_oid, "size": lfs_bytes.len() }] })).unwrap();
        assert_ok(
            &h.post_raw(
                &format!("/{priv_did}/info/lfs/objects/batch"),
                batch,
                Some(&bob_tok),
            )
            .await,
        );

        let obj_path = format!("/{priv_did}/info/lfs/objects/{lfs_oid}");
        let len_str = lfs_bytes.len().to_string();
        let put_hdrs = [
            (header::AUTHORIZATION, bob_tok.as_str()),
            (header::CONTENT_LENGTH, len_str.as_str()),
        ];
        assert_ok(
            &h.req(Method::PUT, &obj_path, None, &put_hdrs, &lfs_bytes[..])
                .await,
        );
        assert_status(
            &h.get_hdrs(&obj_path, None, &[(header::AUTHORIZATION, &carol_tok)])
                .await,
            StatusCode::NOT_FOUND,
        );

        let got = h
            .get_hdrs(&obj_path, None, &[(header::AUTHORIZATION, &alice_tok)])
            .await;
        assert_ok(&got);
        assert_eq!(
            h.resolve_body(&got.body).await.as_ref(),
            lfs_bytes.as_slice()
        );

        // 4. XRPC NEVER accepts PrusikSsh (always 401).
        for req in [
            CoreRequest::post(
                "/xrpc/org.tangled.repo.createRepo",
                serde_json::to_vec(&json!({ "name": "no" })).unwrap(),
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
            assert_status(
                &h.send(req.with_header(header::AUTHORIZATION, &alice_tok))
                    .await,
                StatusCode::UNAUTHORIZED,
            );
        }
    });
}

#[test]
fn prusik_ssh_rejected_when_unconfigured_and_internal_repo_access_resolves_and_filters_blocked() {
    block_on(async {
        // 1. Unconfigured secret rejects transfer (401) & hides repo-access
        //    (404).
        let h0 = Harness::new();
        let pub_did = h0.create_repo("no-ssh-secret", false).await;
        let tok0 = transfer_hdr(
            TEST_SSH_SECRET,
            &h0.alice,
            h0.now_secs + SSH_TRANSFER_TOKEN_TTL_SECS,
        );
        let info0 = format!("/{pub_did}/info/refs");
        for svc in ["service=git-upload-pack", "service=git-receive-pack"] {
            assert_status(
                &h0.get_hdrs(&info0, Some(svc), &[(header::AUTHORIZATION, &tok0)])
                    .await,
                StatusCode::UNAUTHORIZED,
            );
        }

        let acc0 = access_hdr(
            TEST_SSH_SECRET,
            h0.now_secs + SSH_REPO_ACCESS_TOKEN_TTL_SECS,
        );
        let q0 = format!("seg1={pub_did}");
        assert_status(
            &h0.get_hdrs(
                "/_internal/ssh/repo-access",
                Some(&q0),
                &[(header::AUTHORIZATION, &acc0)],
            )
            .await,
            StatusCode::NOT_FOUND,
        );

        // 2. Configured secret: `/_internal/ssh/repo-access` auth, validation,
        //    resolution, and blocked-collab filtering.
        let h = Harness::with_config(|cfg| cfg.ssh_gateway_secret = Some(TEST_SSH_SECRET.into()));
        let carol = AccountDid::new("did:plc:carolcollab1234567890ab").unwrap();
        h.register_actor(
            carol.as_str(),
            "carol.example.com",
            &K256Signer::from_slice(&[34u8; 32]).unwrap(),
        );

        let alice_str = h.alice.as_str().to_owned();
        h.http.set_handler(move |req| {
            (req.url.host_str() == Some("cloudflare-dns.com") && req.url.query().is_some_and(|q| q.contains("name=_atproto.alice.example.com")))
                .then(|| Ok(prusik_testutil::ok_json_response(&json!({ "Status": 0, "Answer": [{ "type": 16, "data": format!("\"did={alice_str}\"") }] }))))
        });

        let priv_did = h.create_repo("secret-app", true).await;
        h.add_collaborator(&priv_did, &h.bob).await;
        h.add_collaborator(&priv_did, &carol).await;

        let blk = BlockRecord {
            did: carol,
            reason: Some("abuser".into()),
            created_at: UnixSeconds::new(h.now_secs),
        };
        h.registry.block_account(blk).await.unwrap();

        let access_tok = access_hdr(TEST_SSH_SECRET, h.now_secs + SSH_REPO_ACCESS_TOKEN_TTL_SECS);
        let transfer_tok = transfer_hdr(
            TEST_SSH_SECRET,
            &h.alice,
            h.now_secs + SSH_TRANSFER_TOKEN_TTL_SECS,
        );

        let qp = format!("seg1={priv_did}");
        let qp_git = format!("seg1={priv_did}.git");

        let bad_cases = [
            (
                Method::GET,
                Some(qp.as_str()),
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                Some(qp.as_str()),
                Some(transfer_tok.as_str()),
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                Some(qp.as_str()),
                Some(access_tok.as_str()),
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (
                Method::GET,
                None,
                Some(access_tok.as_str()),
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                Some("seg1=did:plc:doesnotexist0000000000000"),
                Some(access_tok.as_str()),
                StatusCode::NOT_FOUND,
            ),
            (
                Method::GET,
                Some(qp_git.as_str()),
                Some(access_tok.as_str()),
                StatusCode::NOT_FOUND,
            ),
        ];

        for (method, q, auth, expected) in bad_cases {
            let hdrs: Vec<_> = auth
                .into_iter()
                .map(|a| (header::AUTHORIZATION, a))
                .collect();
            assert_status(
                &h.req(method, "/_internal/ssh/repo-access", q, &hdrs, Bytes::new())
                    .await,
                expected,
            );
        }

        let expected = SshRepoAccessResponse {
            repo_did: RepoDid::new(&priv_did).unwrap(),
            visibility: Visibility::Private,
            owner: h.alice.clone(),
            collaborators: vec![h.bob.clone()],
        };

        for q in [
            qp,
            format!("seg1={}&seg2=secret-app.git", h.alice),
            "seg1=alice.example.com&seg2=secret-app.git".to_owned(),
        ] {
            let r = h
                .get_hdrs(
                    "/_internal/ssh/repo-access",
                    Some(&q),
                    &[(header::AUTHORIZATION, &access_tok)],
                )
                .await;
            assert_ok(&r);
            assert_hdr(&r, header::CACHE_CONTROL, Some("no-store"));
            assert_eq!(
                serde_json::from_slice::<SshRepoAccessResponse>(body_bytes(&r)).unwrap(),
                expected
            );
        }
    });
}
