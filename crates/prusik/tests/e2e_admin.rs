#![forbid(unsafe_code)]
//! End-to-end integration tests for `prusik admin` against a live local
//! `prusik` HTTP server.

mod common;

use std::process::Command;
use std::sync::Arc;

use common::{LiveKnot, sign_jwt};
use http::{StatusCode, header};
use prusik::admin::{AdminArgs, AdminCommand, MemberCommand, UserCommand, run as run_admin};
use prusik_atproto::K256Signer;
use prusik_ports::HttpClient;
use prusik_testutil::MockHttpClient;
use prusik_types::{AccountDid, AdmissionPolicy, RepoDid};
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

    drop(live);
}
