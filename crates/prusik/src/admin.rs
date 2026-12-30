#![forbid(unsafe_code)]
//! Remote knot administration client (`prusik admin`).

use std::time::Duration;

use clap::{Args, Subcommand};
use http::StatusCode;
use prusik_types::{AccountDid, KnotId, RepoDid};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

const DESCRIBE_KNOT_NSID: &str = "org.tangled.knot.describeKnot";
const CREATE_INVITE_CODE_NSID: &str = "org.tangled.temp.server.createInviteCode";
const CREATE_RECORD_NSID: &str = "com.atproto.repo.createRecord";
const DELETE_RECORD_NSID: &str = "com.atproto.repo.deleteRecord";
const REPAIR_HANDOVER_NSID: &str = "org.tangled.temp.server.repairHandover";
const KNOT_MEMBER_COLLECTION: &str = "org.tangled.knot.member";
const KNOT_BLOCK_COLLECTION: &str = "org.tangled.knot.block";
const ADMIN_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Arguments for `prusik admin`.
#[derive(Debug, Clone, Args)]
pub struct AdminArgs {
    /// Base URL of the running knot (for example `https://knot.example.com`).
    /// Required via `--service-url` / `--url` or `PRUSIK_SERVICE_URL`.
    #[arg(
        long,
        visible_alias = "url",
        env = "PRUSIK_SERVICE_URL",
        value_name = "URL",
        global = true
    )]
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

enum AdminAuth<'a> {
    Basic(&'a str),
    Bearer(&'a str),
}

#[derive(Deserialize)]
struct XrpcErrorBody {
    error: Option<String>,
    message: Option<String>,
}

#[derive(Deserialize)]
struct DescribeKnotOut {
    did: KnotId,
}

#[derive(Deserialize)]
struct CreateInviteOut {
    code: String,
    url: Option<String>,
    uri: Option<String>,
    #[serde(rename = "expiresAt")]
    expires_at: Option<String>,
}

#[derive(Deserialize)]
struct RecordWriteOut {
    uri: String,
}

#[derive(Deserialize)]
struct RepairHandoverRepoOut {
    repo: String,
    records: usize,
}

#[derive(Deserialize)]
struct RepairHandoverSweepOut {
    sweeping: bool,
}

fn resolve_auth(args: &AdminArgs) -> Result<AdminAuth<'_>, String> {
    let secret = args.admin_secret.as_deref().filter(|s| !s.is_empty());
    let token = args
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (secret, token) {
        (Some(_), Some(_)) => Err("pass either --admin-secret or --token, not both".to_owned()),
        (Some(secret), None) => Ok(AdminAuth::Basic(secret)),
        (None, Some(token)) => Ok(AdminAuth::Bearer(token)),
        (None, None) => Err(
            "missing admin credentials: pass --admin-secret (PRUSIK_ADMIN_SECRET) or --token (PRUSIK_ADMIN_TOKEN)"
                .to_owned(),
        ),
    }
}

fn normalize_base_url(url: &Url) -> Result<String, String> {
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(format!(
            "invalid knot URL {url:?}: expected an http:// or https:// URL"
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "invalid knot URL {url:?}: query strings and fragments are not allowed"
        ));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn format_http_error(status: StatusCode, body: &str) -> String {
    if let Ok(parsed) = serde_json::from_str::<XrpcErrorBody>(body) {
        match (
            parsed.error.as_deref().filter(|s| !s.is_empty()),
            parsed.message.as_deref().filter(|s| !s.is_empty()),
        ) {
            (Some(err), Some(msg)) => return format!("HTTP {status} {err}: {msg}"),
            (Some(err), None) => return format!("HTTP {status} {err}"),
            (None, Some(msg)) => return format!("HTTP {status}: {msg}"),
            (None, None) => {}
        }
    }

    let trimmed = body.trim();
    if trimmed.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {trimmed}")
    }
}

fn raw_json_output(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "{}".to_owned()
    } else {
        trimmed.to_owned()
    }
}

async fn resolve_knot_did(client: &reqwest::Client, base_url: &str) -> Result<KnotId, String> {
    let url = format!("{base_url}/xrpc/{DESCRIBE_KNOT_NSID}");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("GET {url} failed: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read {DESCRIBE_KNOT_NSID} response: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "{DESCRIBE_KNOT_NSID} failed: {}",
            format_http_error(status, &body)
        ));
    }
    let parsed: DescribeKnotOut = serde_json::from_str(&body)
        .map_err(|e| format!("invalid {DESCRIBE_KNOT_NSID} response: {e}"))?;
    Ok(parsed.did)
}

async fn post_xrpc(
    client: &reqwest::Client,
    base_url: &str,
    nsid: &str,
    auth: &AdminAuth<'_>,
    payload: &Value,
) -> Result<String, String> {
    let url = format!("{base_url}/xrpc/{nsid}");
    let req = client.post(&url).json(payload);
    let req = match auth {
        AdminAuth::Basic(secret) => req.basic_auth("admin", Some(secret)),
        AdminAuth::Bearer(token) => req.bearer_auth(token),
    };
    let resp = req
        .send()
        .await
        .map_err(|e| format!("POST {url} failed: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response from POST {url}: {e}"))?;
    if !status.is_success() {
        return Err(format_http_error(status, &body));
    }
    Ok(body)
}

/// Executes a `prusik admin` command against a remote knot and returns the
/// formatted stdout output (raw JSON when `--json` is set, or human-readable
/// text otherwise).
pub async fn run(args: &AdminArgs) -> Result<String, String> {
    let url = args.service_url.as_ref().ok_or_else(|| {
        "missing knot URL: pass --service-url <URL> (PRUSIK_SERVICE_URL)".to_owned()
    })?;
    let base_url = normalize_base_url(url)?;
    let auth = resolve_auth(args)?;

    let client = reqwest::Client::builder()
        .timeout(ADMIN_HTTP_TIMEOUT)
        .user_agent(format!("prusik/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("failed to initialize HTTP client: {e}"))?;

    match &args.command {
        AdminCommand::CreateInviteCode { max_uses } => {
            let payload = match max_uses {
                Some(n) => json!({ "maxUses": n }),
                None => json!({}),
            };
            let body =
                post_xrpc(&client, &base_url, CREATE_INVITE_CODE_NSID, &auth, &payload).await?;
            if args.json {
                return Ok(raw_json_output(&body));
            }
            let parsed: CreateInviteOut = serde_json::from_str(&body)
                .map_err(|e| format!("invalid {CREATE_INVITE_CODE_NSID} response: {e}"))?;
            let invite_url = parsed
                .url
                .or(parsed.uri)
                .unwrap_or_else(|| format!("{base_url}/invite/{}", parsed.code));
            let expires_at = parsed.expires_at.unwrap_or_else(|| "-".to_owned());
            Ok(format!(
                "code: {}\nurl: {invite_url}\nexpiresAt: {expires_at}",
                parsed.code
            ))
        }

        AdminCommand::Member { command } => {
            let knot_did = resolve_knot_did(&client, &base_url).await?;
            match command {
                MemberCommand::Add { account_did } => {
                    let payload = json!({
                        "repo": knot_did.as_str(),
                        "collection": KNOT_MEMBER_COLLECTION,
                        "rkey": account_did.as_str(),
                        "record": {
                            "$type": KNOT_MEMBER_COLLECTION,
                            "subject": account_did.as_str(),
                        },
                    });
                    let body =
                        post_xrpc(&client, &base_url, CREATE_RECORD_NSID, &auth, &payload).await?;
                    if args.json {
                        return Ok(raw_json_output(&body));
                    }
                    let parsed: RecordWriteOut = serde_json::from_str(&body)
                        .map_err(|e| format!("invalid {CREATE_RECORD_NSID} response: {e}"))?;
                    Ok(format!("added member {account_did} ({})", parsed.uri))
                }
                MemberCommand::Remove { account_did } => {
                    let payload = json!({
                        "repo": knot_did.as_str(),
                        "collection": KNOT_MEMBER_COLLECTION,
                        "rkey": account_did.as_str(),
                    });
                    let body =
                        post_xrpc(&client, &base_url, DELETE_RECORD_NSID, &auth, &payload).await?;
                    if args.json {
                        return Ok(raw_json_output(&body));
                    }
                    Ok(format!("removed member {account_did}"))
                }
            }
        }

        AdminCommand::User { command } => {
            let knot_did = resolve_knot_did(&client, &base_url).await?;
            match command {
                UserCommand::Ban {
                    account_did,
                    reason,
                } => {
                    let mut record = json!({
                        "$type": KNOT_BLOCK_COLLECTION,
                        "subject": account_did.as_str(),
                    });
                    if let Some(reason) = reason.as_deref().filter(|s| !s.is_empty())
                        && let Some(map) = record.as_object_mut()
                    {
                        map.insert("reason".to_owned(), Value::String(reason.to_owned()));
                    }
                    let payload = json!({
                        "repo": knot_did.as_str(),
                        "collection": KNOT_BLOCK_COLLECTION,
                        "rkey": account_did.as_str(),
                        "record": record,
                    });
                    let body =
                        post_xrpc(&client, &base_url, CREATE_RECORD_NSID, &auth, &payload).await?;
                    if args.json {
                        return Ok(raw_json_output(&body));
                    }
                    let parsed: RecordWriteOut = serde_json::from_str(&body)
                        .map_err(|e| format!("invalid {CREATE_RECORD_NSID} response: {e}"))?;
                    Ok(format!("banned user {account_did} ({})", parsed.uri))
                }
                UserCommand::Unban { account_did } => {
                    let payload = json!({
                        "repo": knot_did.as_str(),
                        "collection": KNOT_BLOCK_COLLECTION,
                        "rkey": account_did.as_str(),
                    });
                    let body =
                        post_xrpc(&client, &base_url, DELETE_RECORD_NSID, &auth, &payload).await?;
                    if args.json {
                        return Ok(raw_json_output(&body));
                    }
                    Ok(format!("unbanned user {account_did}"))
                }
            }
        }

        AdminCommand::RepairHandover { repo_did } => {
            let payload = match repo_did {
                Some(did) => json!({ "repo": did.as_str() }),
                None => json!({}),
            };
            let body = post_xrpc(&client, &base_url, REPAIR_HANDOVER_NSID, &auth, &payload).await?;
            if args.json {
                return Ok(raw_json_output(&body));
            }
            if repo_did.is_some() {
                let parsed: RepairHandoverRepoOut = serde_json::from_str(&body)
                    .map_err(|e| format!("invalid {REPAIR_HANDOVER_NSID} response: {e}"))?;
                Ok(format!(
                    "repo: {}\nrecords: {}",
                    parsed.repo, parsed.records
                ))
            } else {
                let parsed: RepairHandoverSweepOut = serde_json::from_str(&body)
                    .map_err(|e| format!("invalid {REPAIR_HANDOVER_NSID} response: {e}"))?;
                Ok(format!("sweeping: {}", parsed.sweeping))
            }
        }
    }
}
