#![forbid(unsafe_code)]
//! End-to-end integration tests for `prusik admin` against a live local
//! `prusik` HTTP server.

mod common;
#[path = "common/http_push.rs"]
mod http_push;

use std::process::Command;
use std::sync::Arc;

use common::{HybridHttpClient, LiveKnot};
use http::StatusCode;
use http_push::{make_single_file_commit, push_pack_http};
use prusik::admin::{
    AdminArgs, AdminCommand, MemberCommand, MirrorCommand, ReflogCommand, UserCommand,
    run as run_admin,
};
use prusik_atproto::K256Signer;
use prusik_ports::HttpClient;
use prusik_types::{AccountDid, AdmissionPolicy, ObjectFormat, Oid, RefName, RepoDid};
use serde_json::Value;
use url::Url;

const ADMIN_SECRET: &str = "e2e-admin-secret";
const KNOT_HOST: &str = "knot.example.com";

fn admin_args(base_url: &Url, command: AdminCommand, json: bool) -> AdminArgs {
    AdminArgs {
        service_url: Some(base_url.clone()),
        admin_secret: Some(ADMIN_SECRET.to_owned()),
        token: None,
        json,
        command,
    }
}

async fn run_ok(base_url: &Url, command: AdminCommand, json: bool) -> String {
    run_admin(&admin_args(base_url, command, json))
        .await
        .unwrap()
}

async fn run_err(base_url: &Url, command: AdminCommand) -> String {
    run_admin(&admin_args(base_url, command, false))
        .await
        .unwrap_err()
}

#[tokio::test]
async fn admin_cli_full_lifecycle_against_live_server() {
    let knot_signer = K256Signer::from_slice(&[0x11; 32]).unwrap();
    let admin_signer = K256Signer::from_slice(&[0x22; 32]).unwrap();
    let bob_signer = K256Signer::from_slice(&[0x33; 32]).unwrap();
    let admin_did = AccountDid::new("did:plc:admin000000000000000001").unwrap();
    let bob_did = AccountDid::new("did:plc:bob00000000000000000002").unwrap();

    let http = Arc::new(HybridHttpClient::new());
    http.mock.register_did_actor(
        admin_did.as_str(),
        "admin.example.com",
        &admin_signer.multikey(),
        None,
        None,
    );
    http.mock.register_did_actor(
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
        http as Arc<dyn HttpClient>,
        move |cfg| {
            cfg.admins = vec![admin_did_cfg];
            cfg.admission = AdmissionPolicy::Closed;
            cfg.admin_secret = Some(ADMIN_SECRET.to_owned());
        },
        None,
    )
    .await;
    let url = &live.base_url;

    // 1. create-invite-code (human mode + Bearer JWT `--token` + `--json`).
    let human_invite = run_ok(
        url,
        AdminCommand::CreateInviteCode { max_uses: Some(3) },
        false,
    )
    .await;

    let code_line = human_invite
        .lines()
        .find_map(|l| l.strip_prefix("code: "))
        .unwrap();
    assert_eq!(code_line.len(), 32);
    assert!(human_invite.contains(&format!("url: https://{KNOT_HOST}/invite/{code_line}")));
    assert!(
        human_invite
            .lines()
            .any(|l| l.starts_with("expiresAt: ") && l.ends_with('Z'))
    );

    let jwt = live.jwt(
        &admin_signer,
        admin_did.as_str(),
        &live.knot_did,
        "org.tangled.temp.server.createInviteCode",
    );
    let json_invite = run_admin(&AdminArgs {
        service_url: Some(url.clone()),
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

    // 2. member add + remove.
    assert!(
        !live
            .knot
            .service
            .registry
            .is_member(&bob_did)
            .await
            .unwrap()
    );

    let add_out = run_ok(
        url,
        AdminCommand::Member {
            command: MemberCommand::Add {
                account_did: bob_did.clone(),
            },
        },
        false,
    )
    .await;
    assert!(add_out.contains(bob_did.as_str()) && add_out.contains("org.tangled.knot.member"));
    assert!(
        live.knot
            .service
            .registry
            .is_member(&bob_did)
            .await
            .unwrap()
    );

    let rm_out = run_ok(
        url,
        AdminCommand::Member {
            command: MemberCommand::Remove {
                account_did: bob_did.clone(),
            },
        },
        false,
    )
    .await;
    assert!(rm_out.contains(bob_did.as_str()));
    assert!(
        !live
            .knot
            .service
            .registry
            .is_member(&bob_did)
            .await
            .unwrap()
    );

    // 3. user ban + unban.
    let ban_out = run_ok(
        url,
        AdminCommand::User {
            command: UserCommand::Ban {
                account_did: bob_did.clone(),
                reason: Some("spam".to_owned()),
            },
        },
        true,
    )
    .await;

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

    let unban_out = run_ok(
        url,
        AdminCommand::User {
            command: UserCommand::Unban {
                account_did: bob_did.clone(),
            },
        },
        false,
    )
    .await;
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

    // 4. repair-handover: missing -> 404; existing -> repo + records; sweep ->
    //    sweeping: true.
    let missing_err = run_err(
        url,
        AdminCommand::RepairHandover {
            repo_did: Some(RepoDid::new("did:plc:missingrepo0000000000001").unwrap()),
        },
    )
    .await;
    assert!(missing_err.contains("404") && missing_err.contains("RepoNotFound"));

    let repo_did_str = live
        .create_repo(&admin_did, &admin_signer, "handover-demo", false)
        .await;
    let repo_did = RepoDid::new(&repo_did_str).unwrap();

    let repair_out = run_ok(
        url,
        AdminCommand::RepairHandover {
            repo_did: Some(repo_did.clone()),
        },
        false,
    )
    .await;
    assert!(repair_out.contains(&format!("repo: {repo_did}")) && repair_out.contains("records: "));
    assert_eq!(
        run_ok(url, AdminCommand::RepairHandover { repo_did: None }, false).await,
        "sweeping: true"
    );

    // 5. Auth + local validation errors.
    for (svc_url, secret, expected) in [
        (
            Some(url.clone()),
            Some("wrong-secret".to_owned()),
            "AuthenticationRequired",
        ),
        (None, Some(ADMIN_SECRET.to_owned()), "missing knot URL"),
        (Some(url.clone()), None, "missing admin credentials"),
    ] {
        let err = run_admin(&AdminArgs {
            service_url: svc_url,
            admin_secret: secret,
            token: None,
            json: false,
            command: AdminCommand::CreateInviteCode { max_uses: None },
        })
        .await
        .unwrap_err();

        assert!(err.contains(expected), "expected {expected}, got {err}");
    }

    // 6. Real `prusik` binary CLI smoke check (success + 401 failure).
    let base_url_str = url.as_str().to_owned();
    let (bin_ok, bin_err) = tokio::task::spawn_blocking(move || {
        let invoke = |extra: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_prusik"))
                .args(["admin", "--service-url", &base_url_str])
                .args(extra)
                .env_remove("PRUSIK_SERVICE_URL")
                .env_remove("PRUSIK_ADMIN_SECRET")
                .env_remove("PRUSIK_ADMIN_TOKEN")
                .output()
                .unwrap()
        };

        (
            invoke(&[
                "--admin-secret",
                ADMIN_SECRET,
                "--json",
                "create-invite-code",
            ]),
            invoke(&["--admin-secret", "bad-secret", "create-invite-code"]),
        )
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

    assert!(!bin_err.status.success());
    let stderr = String::from_utf8_lossy(&bin_err.stderr);
    assert!(stderr.contains("401") && stderr.contains("AuthenticationRequired"));

    // 7. Server-side reflog (`list` + `restore` + unknown OID 404).
    let (_, c1, pack1) = make_single_file_commit(
        ObjectFormat::Sha1,
        "file.txt",
        b"v1\n",
        &[],
        1_700_000_010,
        "first\n",
    );
    let (_, c2, pack2) = make_single_file_commit(
        ObjectFormat::Sha1,
        "file.txt",
        b"v2\n",
        &[],
        1_700_000_010,
        "force-push\n",
    );
    let null = Oid::null(ObjectFormat::Sha1);
    let main_ref = RefName::new("refs/heads/main").unwrap();

    for (old, new, pack) in [(null, c1, &pack1), (c1, c2, &pack2)] {
        push_pack_http(
            &live,
            repo_did.as_str(),
            (admin_did.as_str(), &admin_signer),
            (old, new, "refs/heads/main"),
            pack,
        )
        .await;
    }

    let list_json: Value = serde_json::from_str(
        &run_ok(
            url,
            AdminCommand::Reflog {
                command: ReflogCommand::List {
                    repo_did: repo_did.clone(),
                    ref_name: Some(main_ref.clone()),
                    limit: Some(10),
                    before_id: None,
                },
            },
            true,
        )
        .await,
    )
    .unwrap();

    let entries = list_json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["newOid"].as_str(), Some(c2.to_hex().as_str()));
    assert_eq!(entries[0]["oldOid"].as_str(), Some(c1.to_hex().as_str()));
    assert_eq!(entries[0]["actor"].as_str(), Some(admin_did.as_str()));
    assert_eq!(entries[0]["source"].as_str(), Some("git-push"));
    assert!(entries[1]["oldOid"].is_null());

    let restore_out = run_ok(
        url,
        AdminCommand::Reflog {
            command: ReflogCommand::Restore {
                repo_did: repo_did.clone(),
                ref_name: main_ref.clone(),
                target_oid: c1.to_hex(),
            },
        },
        false,
    )
    .await;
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

    let list_after = run_ok(
        url,
        AdminCommand::Reflog {
            command: ReflogCommand::List {
                repo_did: repo_did.clone(),
                ref_name: Some(main_ref.clone()),
                limit: Some(5),
                before_id: None,
            },
        },
        false,
    )
    .await;
    assert!(list_after.contains("(reflog-restore)"));

    let missing_oid_err = run_err(
        url,
        AdminCommand::Reflog {
            command: ReflogCommand::Restore {
                repo_did,
                ref_name: main_ref,
                target_oid: "9".repeat(40),
            },
        },
    )
    .await;

    assert!(missing_oid_err.contains("404"), "got: {missing_oid_err}");
}

#[tokio::test]
async fn admin_pull_mirror_sync_and_read_only_guard_e2e() {
    let knot_signer = K256Signer::from_slice(&[0x41; 32]).unwrap();
    let admin_signer = K256Signer::from_slice(&[0x42; 32]).unwrap();
    let admin_did = AccountDid::new("did:plc:adminmirror00000000001").unwrap();

    let http = Arc::new(HybridHttpClient::new());
    http.mock.register_did_actor(
        admin_did.as_str(),
        "admin.example.com",
        &admin_signer.multikey(),
        None,
        None,
    );

    let admin_did_cfg = admin_did.clone();
    let live = LiveKnot::start(
        KNOT_HOST,
        knot_signer,
        http as Arc<dyn HttpClient>,
        move |cfg| {
            cfg.admins = vec![admin_did_cfg];
            cfg.admission = AdmissionPolicy::Open;
            cfg.admin_secret = Some(ADMIN_SECRET.to_owned());
        },
        None,
    )
    .await;
    let url = &live.base_url;
    let base_url = url.as_str().trim_end_matches('/');

    let upstream_did = RepoDid::new(
        live.create_repo(&admin_did, &admin_signer, "upstream", false)
            .await,
    )
    .unwrap();
    let mirror_did = RepoDid::new(
        live.create_repo(&admin_did, &admin_signer, "downstream", false)
            .await,
    )
    .unwrap();

    let null = Oid::null(ObjectFormat::Sha1);
    let main_ref = RefName::new("refs/heads/main").unwrap();
    let (_, c1, pack1) = make_single_file_commit(
        ObjectFormat::Sha1,
        "file.txt",
        b"upstream v1\n",
        &[],
        1_700_000_010,
        "v1\n",
    );
    let (_, c2, pack2) = make_single_file_commit(
        ObjectFormat::Sha1,
        "file.txt",
        b"upstream v2\n",
        &[c1],
        1_700_000_010,
        "v2\n",
    );

    push_pack_http(
        &live,
        upstream_did.as_str(),
        (admin_did.as_str(), &admin_signer),
        (null, c1, "refs/heads/main"),
        &pack1,
    )
    .await;

    let upstream_url = format!("{base_url}/{upstream_did}");
    let set_json: Value = serde_json::from_str(
        &run_ok(
            url,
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
        )
        .await,
    )
    .unwrap();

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
    let advert_status = |repo: &RepoDid| {
        let tok = live.jwt(
            &admin_signer,
            admin_did.as_str(),
            repo.as_str(),
            "org.tangled.git.receivePack",
        );

        live.http
            .get(format!(
                "{base_url}/{repo}/info/refs?service=git-receive-pack"
            ))
            .bearer_auth(tok)
            .send()
    };

    let blocked = advert_status(&mirror_did).await.unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    assert!(
        blocked
            .text()
            .await
            .unwrap()
            .contains("read-only pull mirror")
    );

    // Incremental sync after pushing c2 to upstream.
    push_pack_http(
        &live,
        upstream_did.as_str(),
        (admin_did.as_str(), &admin_signer),
        (c1, c2, "refs/heads/main"),
        &pack2,
    )
    .await;

    let sync_out = run_ok(
        url,
        AdminCommand::Mirror {
            command: MirrorCommand::Sync {
                repo_did: mirror_did.clone(),
            },
        },
        false,
    )
    .await;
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

    let status_out = run_ok(
        url,
        AdminCommand::Mirror {
            command: MirrorCommand::Status {
                repo_did: mirror_did.clone(),
            },
        },
        false,
    )
    .await;
    assert!(status_out.contains(&upstream_url) && status_out.contains("lastStatus: ok"));

    let remove_out = run_ok(
        url,
        AdminCommand::Mirror {
            command: MirrorCommand::Remove {
                repo_did: mirror_did.clone(),
            },
        },
        false,
    )
    .await;

    assert!(remove_out.contains("removed pull mirror"));
    assert_eq!(
        advert_status(&mirror_did).await.unwrap().status(),
        StatusCode::OK
    );
}
