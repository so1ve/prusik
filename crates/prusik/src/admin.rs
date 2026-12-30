#![forbid(unsafe_code)]
//! Remote knot administration client (`prusik admin`).

use std::time::Duration;

use clap::{Args, Subcommand};
use prusik_protocol::xrpc::types::{
    CreateInviteCodeInput, CreateRecordInput, DeleteRecordInput, KnotBlockRecord, KnotMemberRecord,
    RepairHandoverInput, RepairHandoverOut,
};
use prusik_protocol::xrpc::{
    CreateInviteCode, CreateRecord, DeleteRecord, DescribeKnot, KNOT_BLOCK_COLLECTION,
    KNOT_MEMBER_COLLECTION, RepairHandover, XrpcAuth, XrpcClient, XrpcEndpoint, XrpcProcedure,
};
use prusik_types::{AccountDid, KnotId, RepoDid};
use url::Url;

use crate::http_util::join_url_path_and_query;
use crate::runtime::{HttpLimits, ReqwestHttpClient};

const ADMIN_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Arguments for `prusik admin`.
#[derive(Debug, Clone, Args)]
pub struct AdminArgs {
    /// Base URL of the running knot (for example `https://knot.example.com`).
    /// Required via `--service-url` or `PRUSIK_SERVICE_URL`.
    #[arg(long, env = "PRUSIK_SERVICE_URL", value_name = "URL", global = true)]
    pub service_url: Option<Url>,

    /// HTTP Basic admin secret (`admin:<secret>`).
    #[arg(
        long,
        env = "PRUSIK_ADMIN_SECRET",
        hide_env_values = true,
        conflicts_with = "token",
        global = true
    )]
    pub admin_secret: Option<String>,

    /// Admin ATProto Service JWT sent as `Authorization: Bearer <jwt>`.
    #[arg(
        long,
        env = "PRUSIK_ADMIN_TOKEN",
        hide_env_values = true,
        conflicts_with = "admin_secret",
        global = true
    )]
    pub token: Option<String>,

    /// Print the raw JSON response from the knot.
    #[arg(long, default_value_t = false, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: AdminCommand,
}

/// Administrative operations exposed under `prusik admin`.
#[derive(Debug, Clone, Subcommand)]
pub enum AdminCommand {
    /// Mint a knot invite code for closed-admission onboarding.
    CreateInviteCode {
        /// Maximum number of accounts that may redeem this invite code.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        max_uses: Option<u32>,
    },

    /// Manage knot membership records (`org.tangled.knot.member`).
    Member {
        #[command(subcommand)]
        command: MemberCommand,
    },

    /// Manage knot account bans (`org.tangled.knot.block`).
    User {
        #[command(subcommand)]
        command: UserCommand,
    },

    /// Repair a repository handover or sweep pending handovers.
    RepairHandover {
        /// Repository DID to repair (omit to sweep all pending handovers).
        #[arg(value_name = "REPO_DID")]
        repo_did: Option<RepoDid>,
    },
}

/// Membership subcommands under `prusik admin member`.
#[derive(Debug, Clone, Subcommand)]
pub enum MemberCommand {
    /// Grant knot membership to an account DID.
    Add {
        #[arg(value_name = "ACCOUNT_DID")]
        account_did: AccountDid,
    },
    /// Revoke knot membership from an account DID.
    Remove {
        #[arg(value_name = "ACCOUNT_DID")]
        account_did: AccountDid,
    },
}

/// Ban subcommands under `prusik admin user`.
#[derive(Debug, Clone, Subcommand)]
pub enum UserCommand {
    /// Ban an account DID from the knot (cascades collaborator removal).
    Ban {
        #[arg(value_name = "ACCOUNT_DID")]
        account_did: AccountDid,

        /// Optional moderation reason stored on the block record.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Lift an existing knot ban on an account DID.
    Unban {
        #[arg(value_name = "ACCOUNT_DID")]
        account_did: AccountDid,
    },
}

fn resolve_auth(args: &AdminArgs) -> Result<XrpcAuth<'_>, String> {
    let secret = args.admin_secret.as_deref().filter(|s| !s.is_empty());
    let token = args
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (secret, token) {
        (Some(_), Some(_)) => Err("pass either --admin-secret or --token, not both".to_owned()),
        (Some(password), None) => Ok(XrpcAuth::Basic {
            username: "admin",
            password,
        }),
        (None, Some(token)) => Ok(XrpcAuth::Bearer(token)),
        (None, None) => Err(
            "missing admin credentials: pass --admin-secret (PRUSIK_ADMIN_SECRET) or --token (PRUSIK_ADMIN_TOKEN)"
                .to_owned(),
        ),
    }
}

fn raw_json_output(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "{}".to_owned()
    } else {
        trimmed.to_owned()
    }
}

async fn resolve_knot_did(client: &XrpcClient<'_>) -> Result<KnotId, String> {
    client
        .query::<DescribeKnot>(&(), XrpcAuth::None)
        .await
        .map(|out| out.did)
        .map_err(|e| format!("{} failed: {e}", DescribeKnot::NSID))
}

async fn call_admin<P: XrpcProcedure>(
    client: &XrpcClient<'_>,
    input: &P::Input,
    auth: XrpcAuth<'_>,
    raw_json: bool,
    format_human: impl FnOnce(P::Output) -> Result<String, String>,
) -> Result<String, String> {
    let resp = client
        .call_raw::<P>(input, auth)
        .await
        .map_err(|e| e.to_string())?;
    if raw_json {
        return Ok(raw_json_output(&resp.body));
    }

    let slice = if resp.body.iter().all(u8::is_ascii_whitespace) {
        b"{}".as_slice()
    } else {
        &resp.body
    };
    let parsed: P::Output =
        serde_json::from_slice(slice).map_err(|e| format!("invalid {} response: {e}", P::NSID))?;

    format_human(parsed)
}

/// Executes a `prusik admin` command against a remote knot and returns the
/// formatted stdout output (raw JSON when `--json` is set, or human-readable
/// text otherwise).
pub async fn run(args: &AdminArgs) -> Result<String, String> {
    let base_url = args.service_url.as_ref().ok_or_else(|| {
        "missing knot URL: pass --service-url <URL> (PRUSIK_SERVICE_URL)".to_owned()
    })?;
    let auth = resolve_auth(args)?;

    let http = ReqwestHttpClient::new(HttpLimits {
        read_timeout: ADMIN_HTTP_TIMEOUT,
        request_timeout: ADMIN_HTTP_TIMEOUT,
        block_private_addresses: false,
        ..HttpLimits::default()
    })
    .map_err(|e| format!("failed to initialize HTTP client: {e}"))?;
    let client = XrpcClient::new(&http, base_url.clone())
        .map_err(|e| e.to_string())?
        .with_user_agent(format!("prusik/{}", env!("CARGO_PKG_VERSION")));

    match &args.command {
        AdminCommand::CreateInviteCode { max_uses } => {
            let input = CreateInviteCodeInput {
                max_uses: *max_uses,
            };
            call_admin::<CreateInviteCode>(&client, &input, auth, args.json, |out| {
                let invite_url = out.url.or(out.uri).unwrap_or_else(|| {
                    join_url_path_and_query(base_url, &format!("invite/{}", out.code)).into()
                });
                let expires_at = out.expires_at.unwrap_or_else(|| "-".to_owned());

                Ok(format!(
                    "code: {}\nurl: {invite_url}\nexpiresAt: {expires_at}",
                    out.code
                ))
            })
            .await
        }

        AdminCommand::Member { command } => {
            let knot_did = resolve_knot_did(&client).await?;
            match command {
                MemberCommand::Add { account_did } => {
                    let record = serde_json::to_value(KnotMemberRecord::new(account_did.clone()))
                        .map_err(|e| format!("failed to serialize member record: {e}"))?;
                    let input = CreateRecordInput {
                        repo: knot_did.as_str().to_owned(),
                        collection: KNOT_MEMBER_COLLECTION.to_owned(),
                        rkey: Some(account_did.as_str().to_owned()),
                        record,
                        swap_commit: None,
                    };
                    call_admin::<CreateRecord>(&client, &input, auth, args.json, |out| {
                        Ok(format!("added member {account_did} ({})", out.uri))
                    })
                    .await
                }
                MemberCommand::Remove { account_did } => {
                    let input = DeleteRecordInput {
                        repo: knot_did.as_str().to_owned(),
                        collection: KNOT_MEMBER_COLLECTION.to_owned(),
                        rkey: account_did.as_str().to_owned(),
                        swap_record: None,
                        swap_commit: None,
                    };
                    call_admin::<DeleteRecord>(&client, &input, auth, args.json, |_| {
                        Ok(format!("removed member {account_did}"))
                    })
                    .await
                }
            }
        }

        AdminCommand::User { command } => {
            let knot_did = resolve_knot_did(&client).await?;
            match command {
                UserCommand::Ban {
                    account_did,
                    reason,
                } => {
                    let record = serde_json::to_value(KnotBlockRecord::new(
                        account_did.clone(),
                        reason.clone(),
                    ))
                    .map_err(|e| format!("failed to serialize block record: {e}"))?;
                    let input = CreateRecordInput {
                        repo: knot_did.as_str().to_owned(),
                        collection: KNOT_BLOCK_COLLECTION.to_owned(),
                        rkey: Some(account_did.as_str().to_owned()),
                        record,
                        swap_commit: None,
                    };
                    call_admin::<CreateRecord>(&client, &input, auth, args.json, |out| {
                        Ok(format!("banned user {account_did} ({})", out.uri))
                    })
                    .await
                }
                UserCommand::Unban { account_did } => {
                    let input = DeleteRecordInput {
                        repo: knot_did.as_str().to_owned(),
                        collection: KNOT_BLOCK_COLLECTION.to_owned(),
                        rkey: account_did.as_str().to_owned(),
                        swap_record: None,
                        swap_commit: None,
                    };
                    call_admin::<DeleteRecord>(&client, &input, auth, args.json, |_| {
                        Ok(format!("unbanned user {account_did}"))
                    })
                    .await
                }
            }
        }

        AdminCommand::RepairHandover { repo_did } => {
            let input = RepairHandoverInput {
                repo: repo_did.clone(),
            };
            call_admin::<RepairHandover>(&client, &input, auth, args.json, |out| {
                match (repo_did, out) {
                    (Some(_), RepairHandoverOut::Repo { repo, records }) => {
                        Ok(format!("repo: {repo}\nrecords: {records}"))
                    }
                    (None, RepairHandoverOut::Sweep { sweeping }) => {
                        Ok(format!("sweeping: {sweeping}"))
                    }
                    _ => Err(format!("invalid {} response", RepairHandover::NSID)),
                }
            })
            .await
        }
    }
}
