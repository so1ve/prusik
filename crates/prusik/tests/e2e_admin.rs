#![forbid(unsafe_code)]
//! End-to-end integration tests for `prusik admin` against a live local
//! `prusik` HTTP server.

mod common;

use std::process::Command;
use std::sync::Arc;

use common::{LiveKnot, sign_jwt};
use http::{StatusCode, header};
use prusik::admin::{
    AdminArgs, AdminCommand, MemberCommand, MirrorCommand, ReflogCommand, UserCommand,
    run as run_admin,
};
use prusik::runtime::{HttpLimits, ReqwestHttpClient};
use prusik_atproto::K256Signer;
use prusik_ports::{HttpClient, HttpRequest, HttpResponse, PortError, portable_async_trait};
use prusik_testutil::MockHttpClient;
use prusik_types::{AccountDid, AdmissionPolicy, ObjectFormat, ObjectKind, Oid, RefName, RepoDid};
use serde_json::Value;
use url::Url;

const ADMIN_SECRET: &str = "e2e-admin-secret";
const KNOT_HOST: &str = "knot.example.com";

#[tokio::test]
async fn admin_cli_full_lifecycle_against_live_server() {
    let knot_signer = K256Signer::from_slice(&[0x11; 32]).unwrap();
    let admin_signer = K256Signer::from_slice(&[0x22; 32]).unwrap();
    let bob_signer = K256Signer::from_slice(&[0x33; 32]).unwrap();
    let admin_did = AccountDid::new("did:plc:admin000000000000000001").unwrap();
    let bob_did = AccountDid::new("did:plc:bob00000000000000000002").unwrap();

    let mock_http = Arc::new(MockHttpClient::new());
    mock_http.register_did_actor(
        admin_did.as_str(),
        "admin.example.com",
        &admin_signer.multikey(),
        None,
        None,
    );
    mock_http.register_did_actor(
        bob_did.as_str(),
        "bob.example.com",
        &bob_signer.multikey(),
        None,
        None,
    );

    let admin_did_cfg = admin_did.clone();
    let live = LiveKnot::start(
        KNOT_HOST,
        knot_signer,
        mock_http as Arc<dyn HttpClient>,
        move |cfg| {
            cfg.admins = vec![admin_did_cfg];
            cfg.admission = AdmissionPolicy::Closed;
            cfg.admin_secret = Some(ADMIN_SECRET.to_owned());
        },
        None,
    )
    .await;

    let admin_args = |command: AdminCommand, json: bool| AdminArgs {
        service_url: Some(live.base_url.clone()),
        admin_secret: Some(ADMIN_SECRET.to_owned()),
        token: None,
        json,
        command,
    };

    // 1. create-invite-code (human mode) + verify returned URL path hits GET
    //    /invite/<code> -> 302 Location to tangled.org/invite.
    let human_invite = run_admin(&admin_args(
        AdminCommand::CreateInviteCode { max_uses: Some(3) },
        false,
    ))
    .await
    .unwrap();
    let code_line = human_invite
        .lines()
        .find_map(|line| line.strip_prefix("code: "))
        .expect("human invite output must include code");
    let url_line = human_invite
        .lines()
        .find_map(|line| line.strip_prefix("url: "))
        .expect("human invite output must include url");
    let expires_line = human_invite
        .lines()
        .find_map(|line| line.strip_prefix("expiresAt: "))
        .expect("human invite output must include expiresAt");
    assert_eq!(code_line.len(), 32);
    assert_eq!(url_line, format!("https://{KNOT_HOST}/invite/{code_line}"));
    assert!(expires_line.ends_with('Z'));

    let invite_url = Url::parse(url_line).unwrap();
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let redirect_resp = no_redirect
        .get(format!(
            "{}{}",
            live.base_url.as_str().trim_end_matches('/'),
            invite_url.path()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(redirect_resp.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("https://tangled.org/invite?knot={KNOT_HOST}&code={code_line}").as_str())
    );
    assert_eq!(
        redirect_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 2. create-invite-code via Bearer JWT (--token) and --json output.
    let jwt = sign_jwt(
        &admin_signer,
        admin_did.as_str(),
        &live.knot_did,
        "org.tangled.temp.server.createInviteCode",
        "admin-inv-jwt-1",
    );
    let json_invite = run_admin(&AdminArgs {
        service_url: Some(live.base_url.clone()),
        admin_secret: None,
        token: Some(jwt),
        json: true,
        command: AdminCommand::CreateInviteCode { max_uses: None },
    })
    .await
    .unwrap();
    let invite_json: Value = serde_json::from_str(&json_invite).unwrap();
    assert_eq!(invite_json["code"].as_str().unwrap().len(), 32);
    assert!(
        invite_json["url"]
            .as_str()
            .unwrap()
            .starts_with(&format!("https://{KNOT_HOST}/invite/"))
    );

    // 3. member add + member remove.
    assert!(
        !live
            .knot
            .service
            .registry
            .is_member(&bob_did)
            .await
            .unwrap()
    );
    let add_out = run_admin(&admin_args(
        AdminCommand::Member {
            command: MemberCommand::Add {
                account_did: bob_did.clone(),
            },
        },
        false,
    ))
    .await
    .unwrap();
    assert!(add_out.contains(bob_did.as_str()));
    assert!(add_out.contains("org.tangled.knot.member"));
    assert!(
        live.knot
            .service
            .registry
            .is_member(&bob_did)
            .await
            .unwrap()
    );

    let admin_grant_err = run_admin(&admin_args(
        AdminCommand::Member {
            command: MemberCommand::Add {
                account_did: admin_did.clone(),
            },
        },
        false,
    ))
    .await
    .unwrap_err();
    assert!(
        admin_grant_err.contains("InvalidGrant"),
        "unexpected error: {admin_grant_err}"
    );

    let remove_out = run_admin(&admin_args(
        AdminCommand::Member {
            command: MemberCommand::Remove {
                account_did: bob_did.clone(),
            },
        },
        false,
    ))
    .await
    .unwrap();
    assert!(remove_out.contains(bob_did.as_str()));
    assert!(
        !live
            .knot
            .service
            .registry
            .is_member(&bob_did)
            .await
            .unwrap()
    );

    // 4. user ban + user unban.
    assert!(
        !live
            .knot
            .service
            .registry
            .is_blocked(&bob_did)
            .await
            .unwrap()
    );
    let ban_out = run_admin(&admin_args(
        AdminCommand::User {
            command: UserCommand::Ban {
                account_did: bob_did.clone(),
                reason: Some("spam".to_owned()),
            },
        },
        true,
    ))
    .await
    .unwrap();
    let ban_json: Value = serde_json::from_str(&ban_out).unwrap();
    assert_eq!(
        ban_json["uri"],
        format!("at://did:web:{KNOT_HOST}/org.tangled.knot.block/{bob_did}")
    );
    assert!(
        live.knot
            .service
            .registry
            .is_blocked(&bob_did)
            .await
            .unwrap()
    );

    let ban_admin_err = run_admin(&admin_args(
        AdminCommand::User {
            command: UserCommand::Ban {
                account_did: admin_did.clone(),
                reason: None,
            },
        },
        false,
    ))
    .await
    .unwrap_err();
    assert!(
        ban_admin_err.contains("403") && ban_admin_err.contains("Forbidden"),
        "unexpected error: {ban_admin_err}"
    );

    let unban_out = run_admin(&admin_args(
        AdminCommand::User {
            command: UserCommand::Unban {
                account_did: bob_did.clone(),
            },
        },
        false,
    ))
    .await
    .unwrap();
    assert!(unban_out.contains(bob_did.as_str()));
    assert!(
        !live
            .knot
            .service
            .registry
            .is_blocked(&bob_did)
            .await
            .unwrap()
    );

    // 5. repair-handover: missing repo -> 404 RepoNotFound; existing repo ->
    //    returns repo + records; sweep mode -> sweeping: true.
    let missing_repo = RepoDid::new("did:plc:missingrepo0000000000001").unwrap();
    let missing_err = run_admin(&admin_args(
        AdminCommand::RepairHandover {
            repo_did: Some(missing_repo),
        },
        false,
    ))
    .await
    .unwrap_err();
    assert!(
        missing_err.contains("404") && missing_err.contains("RepoNotFound"),
        "unexpected error: {missing_err}"
    );

    let repo_did_str = live
        .create_repo(
            &admin_did,
            &admin_signer,
            "handover-demo",
            false,
            "admin-create-repo-1",
        )
        .await;
    let repo_did = RepoDid::new(&repo_did_str).unwrap();

    let repair_out = run_admin(&admin_args(
        AdminCommand::RepairHandover {
            repo_did: Some(repo_did.clone()),
        },
        false,
    ))
    .await
    .unwrap();
    assert!(repair_out.contains(&format!("repo: {repo_did}")));
    assert!(repair_out.contains("records: "));

    let sweep_out = run_admin(&admin_args(
        AdminCommand::RepairHandover { repo_did: None },
        false,
    ))
    .await
    .unwrap();
    assert_eq!(sweep_out, "sweeping: true");

    // 6. Wrong secret -> 401 AuthenticationRequired; missing URL or creds ->
    //    local validation error.
    let wrong_secret_err = run_admin(&AdminArgs {
        service_url: Some(live.base_url.clone()),
        admin_secret: Some("wrong-secret".to_owned()),
        token: None,
        json: false,
        command: AdminCommand::CreateInviteCode { max_uses: None },
    })
    .await
    .unwrap_err();
    assert!(
        wrong_secret_err.contains("401") && wrong_secret_err.contains("AuthenticationRequired"),
        "unexpected error: {wrong_secret_err}"
    );

    let missing_url_err = run_admin(&AdminArgs {
        service_url: None,
        admin_secret: Some(ADMIN_SECRET.to_owned()),
        token: None,
        json: false,
        command: AdminCommand::CreateInviteCode { max_uses: None },
    })
    .await
    .unwrap_err();
    assert!(
        missing_url_err.contains("missing knot URL"),
        "unexpected error: {missing_url_err}"
    );

    let missing_creds_err = run_admin(&AdminArgs {
        service_url: Some(live.base_url.clone()),
        admin_secret: None,
        token: None,
        json: false,
        command: AdminCommand::CreateInviteCode { max_uses: None },
    })
    .await
    .unwrap_err();
    assert!(
        missing_creds_err.contains("missing admin credentials"),
        "unexpected error: {missing_creds_err}"
    );

    // 7. Real `prusik` binary CLI smoke check for `--service-url`,
    //    `--admin-secret`, stdout/stderr, and exit status.
    let base_url_str = live.base_url.as_str().to_owned();
    let bin_ok = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_prusik"))
            .args([
                "admin",
                "--service-url",
                &base_url_str,
                "--admin-secret",
                ADMIN_SECRET,
                "--json",
                "create-invite-code",
            ])
            .env_remove("PRUSIK_SERVICE_URL")
            .env_remove("PRUSIK_ADMIN_SECRET")
            .env_remove("PRUSIK_ADMIN_TOKEN")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        bin_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&bin_ok.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&bin_ok.stdout).unwrap();
    assert_eq!(cli_json["code"].as_str().unwrap().len(), 32);

    let base_url_str = live.base_url.as_str().to_owned();
    let bin_err = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_prusik"))
            .args([
                "admin",
                "--service-url",
                &base_url_str,
                "--admin-secret",
                "bad-secret",
                "create-invite-code",
            ])
            .env_remove("PRUSIK_SERVICE_URL")
            .env_remove("PRUSIK_ADMIN_SECRET")
            .env_remove("PRUSIK_ADMIN_TOKEN")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!bin_err.status.success());
    let stderr = String::from_utf8_lossy(&bin_err.stderr);
    assert!(stderr.contains("401") && stderr.contains("AuthenticationRequired"));

    // 7. Server-side reflog records git-receive-pack pushes and supports
    //    `prusik admin reflog list` + `restore`.
    let make_commit_pack = |content: &[u8], msg: &str| {
        let blob_oid = prusik_testutil::git_fixtures::compute_object_oid(
            ObjectFormat::Sha1,
            ObjectKind::Blob,
            content,
        );
        let tree = prusik_testutil::git_fixtures::make_tree(&[("100644", "file.txt", blob_oid)]);
        let tree_oid = prusik_testutil::git_fixtures::compute_object_oid(
            ObjectFormat::Sha1,
            ObjectKind::Tree,
            &tree,
        );
        let commit = prusik_testutil::git_fixtures::make_commit(tree_oid, &[], 1_700_000_010, msg);
        let commit_oid = prusik_testutil::git_fixtures::compute_object_oid(
            ObjectFormat::Sha1,
            ObjectKind::Commit,
            &commit,
        );
        let (pack, _) = prusik_testutil::write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, content),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Commit, commit.as_slice()),
            ],
        );
        (commit_oid, pack)
    };

    let (c1, pack1) = make_commit_pack(b"v1\n", "first\n");
    let (c2, pack2) = make_commit_pack(b"v2\n", "force-push\n");
    let null = Oid::null(ObjectFormat::Sha1);
    let main_ref = RefName::new("refs/heads/main").unwrap();

    for (old, new, pack, jti) in [(null, c1, pack1, "rf-push-1"), (c1, c2, pack2, "rf-push-2")] {
        let body = prusik_testutil::git_fixtures::build_receive_pack_body(
            old,
            new,
            "refs/heads/main",
            "report-status",
            &pack,
        );
        let tok = sign_jwt(
            &admin_signer,
            admin_did.as_str(),
            repo_did.as_str(),
            "org.tangled.git.receivePack",
            jti,
        );
        let resp = live
            .http
            .post(format!("{}/{repo_did}/git-receive-pack", live.base_url))
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.text().await.unwrap().contains("ok refs/heads/main"));
    }

    let list_json_str = run_admin(&admin_args(
        AdminCommand::Reflog {
            command: ReflogCommand::List {
                repo_did: repo_did.clone(),
                ref_name: Some(main_ref.clone()),
                limit: Some(10),
                before_id: None,
            },
        },
        true,
    ))
    .await
    .unwrap();
    let list_json: Value = serde_json::from_str(&list_json_str).unwrap();
    let entries = list_json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["newOid"].as_str(), Some(c2.to_hex().as_str()));
    assert_eq!(entries[0]["oldOid"].as_str(), Some(c1.to_hex().as_str()));
    assert_eq!(entries[0]["actor"].as_str(), Some(admin_did.as_str()));
    assert_eq!(entries[0]["source"].as_str(), Some("git-push"));
    assert_eq!(entries[1]["newOid"].as_str(), Some(c1.to_hex().as_str()));
    assert!(entries[1]["oldOid"].is_null());

    // Restore refs/heads/main back to c1 via `prusik admin reflog restore`.
    let restore_out = run_admin(&admin_args(
        AdminCommand::Reflog {
            command: ReflogCommand::Restore {
                repo_did: repo_did.clone(),
                ref_name: main_ref.clone(),
                target_oid: c1.to_hex(),
            },
        },
        false,
    ))
    .await
    .unwrap();
    assert!(restore_out.contains("restored refs/heads/main"));
    assert_eq!(
        live.knot
            .service
            .meta
            .list_refs(&repo_did)
            .await
            .unwrap()
            .refs
            .get(&main_ref),
        Some(&c1)
    );

    // Reflog now records the reflog-restore entry at the top.
    let list_after = run_admin(&admin_args(
        AdminCommand::Reflog {
            command: ReflogCommand::List {
                repo_did: repo_did.clone(),
                ref_name: Some(main_ref.clone()),
                limit: Some(5),
                before_id: None,
            },
        },
        false,
    ))
    .await
    .unwrap();
    assert!(list_after.contains("(reflog-restore)"));

    // Restoring an unknown OID fails cleanly with 404.
    let missing_oid_err = run_admin(&admin_args(
        AdminCommand::Reflog {
            command: ReflogCommand::Restore {
                repo_did: repo_did.clone(),
                ref_name: main_ref,
                target_oid: "9".repeat(40),
            },
        },
        false,
    ))
    .await
    .unwrap_err();
    assert!(missing_oid_err.contains("404"), "got: {missing_oid_err}");

    drop(live);
}

struct LoopbackOrMockHttp {
    mock: Arc<MockHttpClient>,
    real: ReqwestHttpClient,
}

#[portable_async_trait]
impl HttpClient for LoopbackOrMockHttp {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
        if matches!(req.url.host_str(), Some("127.0.0.1" | "localhost" | "::1")) {
            self.real.execute(req).await
        } else {
            self.mock.execute(req).await
        }
    }
}

#[tokio::test]
async fn admin_pull_mirror_sync_and_read_only_guard_e2e() {
    let knot_signer = K256Signer::from_slice(&[0x41; 32]).unwrap();
    let admin_signer = K256Signer::from_slice(&[0x42; 32]).unwrap();
    let admin_did = AccountDid::new("did:plc:adminmirror00000000001").unwrap();

    let mock_http = Arc::new(MockHttpClient::new());
    mock_http.register_did_actor(
        admin_did.as_str(),
        "admin.example.com",
        &admin_signer.multikey(),
        None,
        None,
    );
    let real_http = ReqwestHttpClient::new(HttpLimits {
        block_private_addresses: false,
        ..HttpLimits::default()
    })
    .unwrap();
    let routing_http: Arc<dyn HttpClient> = Arc::new(LoopbackOrMockHttp {
        mock: mock_http,
        real: real_http,
    });

    let admin_did_cfg = admin_did.clone();
    let live = LiveKnot::start(
        KNOT_HOST,
        knot_signer,
        routing_http,
        move |cfg| {
            cfg.admins = vec![admin_did_cfg];
            cfg.admission = AdmissionPolicy::Open;
            cfg.admin_secret = Some(ADMIN_SECRET.to_owned());
        },
        None,
    )
    .await;

    let base_url = live.base_url.as_str().trim_end_matches('/').to_owned();
    let create_repo = |name: &'static str, jti: &'static str| {
        let http = live.http.clone();
        let base = base_url.clone();
        let tok = sign_jwt(
            &admin_signer,
            admin_did.as_str(),
            live.knot_did.as_str(),
            "org.tangled.repo.createRepo",
            jti,
        );
        async move {
            let resp = http
                .post(format!("{base}/xrpc/org.tangled.repo.createRepo"))
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .json(&serde_json::json!({ "name": name }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let out: Value = resp.json().await.unwrap();
            RepoDid::new(out["did"].as_str().unwrap()).unwrap()
        }
    };

    let upstream_did = create_repo("upstream", "mirror-create-upstream").await;
    let mirror_did = create_repo("downstream", "mirror-create-downstream").await;

    let make_commit_pack = |content: &[u8], msg: &str, parents: &[Oid]| {
        let blob_oid = prusik_testutil::git_fixtures::compute_object_oid(
            ObjectFormat::Sha1,
            ObjectKind::Blob,
            content,
        );
        let tree = prusik_testutil::git_fixtures::make_tree(&[("100644", "file.txt", blob_oid)]);
        let tree_oid = prusik_testutil::git_fixtures::compute_object_oid(
            ObjectFormat::Sha1,
            ObjectKind::Tree,
            &tree,
        );
        let commit =
            prusik_testutil::git_fixtures::make_commit(tree_oid, parents, 1_700_000_010, msg);
        let commit_oid = prusik_testutil::git_fixtures::compute_object_oid(
            ObjectFormat::Sha1,
            ObjectKind::Commit,
            &commit,
        );
        let (pack, _) = prusik_testutil::write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, content),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Commit, commit.as_slice()),
            ],
        );
        (commit_oid, pack)
    };

    let null = Oid::null(ObjectFormat::Sha1);
    let main_ref = RefName::new("refs/heads/main").unwrap();
    let (c1, pack1) = make_commit_pack(b"upstream v1\n", "v1\n", &[]);
    let (c2, pack2) = make_commit_pack(b"upstream v2\n", "v2\n", &[c1]);

    // Seed upstream repo with c1.
    let push_body1 = prusik_testutil::git_fixtures::build_receive_pack_body(
        null,
        c1,
        "refs/heads/main",
        "report-status",
        &pack1,
    );
    let tok = sign_jwt(
        &admin_signer,
        admin_did.as_str(),
        upstream_did.as_str(),
        "org.tangled.git.receivePack",
        "upstream-push-1",
    );
    let push1 = live
        .http
        .post(format!("{base_url}/{upstream_did}/git-receive-pack"))
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(push_body1)
        .send()
        .await
        .unwrap();
    assert_eq!(push1.status(), StatusCode::OK);

    let admin_args = |command: AdminCommand, json: bool| AdminArgs {
        service_url: Some(live.base_url.clone()),
        admin_secret: Some(ADMIN_SECRET.to_owned()),
        token: None,
        json,
        command,
    };

    // Configure pull mirror with `--sync-now` over real Smart HTTP v2.
    let upstream_url = format!("{base_url}/{upstream_did}");
    let set_json_str = run_admin(&admin_args(
        AdminCommand::Mirror {
            command: MirrorCommand::Set {
                repo_did: mirror_did.clone(),
                remote_url: upstream_url.clone(),
                interval: Some(120),
                bearer_token: None,
                username: None,
                password: None,
                emit_push_event: false,
                sync_now: true,
            },
        },
        true,
    ))
    .await
    .unwrap();
    let set_json: Value = serde_json::from_str(&set_json_str).unwrap();
    assert_eq!(set_json["sync"]["refsUpdated"], 1);
    assert_eq!(set_json["sync"]["objectsFetched"], 3);
    assert_eq!(set_json["mirror"]["lastStatus"], "ok");
    assert_eq!(
        live.knot
            .service
            .meta
            .list_refs(&mirror_did)
            .await
            .unwrap()
            .refs
            .get(&main_ref),
        Some(&c1)
    );

    // Direct `git push` advertisement to the mirrored repo is rejected with
    // 403.
    let push_tok = sign_jwt(
        &admin_signer,
        admin_did.as_str(),
        mirror_did.as_str(),
        "org.tangled.git.receivePack",
        "mirror-push-blocked",
    );
    let blocked_advert = live
        .http
        .get(format!(
            "{base_url}/{mirror_did}/info/refs?service=git-receive-pack"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {push_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_advert.status(), StatusCode::FORBIDDEN);
    assert!(
        blocked_advert
            .text()
            .await
            .unwrap()
            .contains("read-only pull mirror")
    );

    // Push c2 to upstream and run `prusik admin mirror sync` for incremental
    // fetch.
    let push_body2 = prusik_testutil::git_fixtures::build_receive_pack_body(
        c1,
        c2,
        "refs/heads/main",
        "report-status",
        &pack2,
    );
    let tok2 = sign_jwt(
        &admin_signer,
        admin_did.as_str(),
        upstream_did.as_str(),
        "org.tangled.git.receivePack",
        "upstream-push-2",
    );
    assert_eq!(
        live.http
            .post(format!("{base_url}/{upstream_did}/git-receive-pack"))
            .header(header::AUTHORIZATION, format!("Bearer {tok2}"))
            .body(push_body2)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let sync_out = run_admin(&admin_args(
        AdminCommand::Mirror {
            command: MirrorCommand::Sync {
                repo_did: mirror_did.clone(),
            },
        },
        false,
    ))
    .await
    .unwrap();
    assert!(sync_out.contains("1 refs updated, 3 objects fetched"));
    assert_eq!(
        live.knot
            .service
            .meta
            .list_refs(&mirror_did)
            .await
            .unwrap()
            .refs
            .get(&main_ref),
        Some(&c2)
    );

    // Check `prusik admin mirror status` and `remove`.
    let status_out = run_admin(&admin_args(
        AdminCommand::Mirror {
            command: MirrorCommand::Status {
                repo_did: mirror_did.clone(),
            },
        },
        false,
    ))
    .await
    .unwrap();
    assert!(status_out.contains(&upstream_url));
    assert!(status_out.contains("lastStatus: ok"));

    let remove_out = run_admin(&admin_args(
        AdminCommand::Mirror {
            command: MirrorCommand::Remove {
                repo_did: mirror_did.clone(),
            },
        },
        false,
    ))
    .await
    .unwrap();
    assert!(remove_out.contains("removed pull mirror"));

    // After removing the mirror, `git-receive-pack` advertisement succeeds
    // again.
    let push_tok2 = sign_jwt(
        &admin_signer,
        admin_did.as_str(),
        mirror_did.as_str(),
        "org.tangled.git.receivePack",
        "mirror-push-unblocked",
    );
    let unblocked = live
        .http
        .get(format!(
            "{base_url}/{mirror_did}/info/refs?service=git-receive-pack"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {push_tok2}"))
        .send()
        .await
        .unwrap();
    assert_eq!(unblocked.status(), StatusCode::OK);

    drop(live);
}
