#![forbid(unsafe_code)]
//! Remote knot administration client (`prusik admin`).

use std::time::Duration;

use clap::{Args, Subcommand};
use prusik_protocol::xrpc::types::{
    CreateInviteCodeInput, CreateRecordInput, DeletePullMirrorInput, DeleteRecordInput,
    GetPullMirrorParams, KnotBlockRecord, KnotMemberRecord, ListReflogParams, PullMirrorOut,
    RepairHandoverInput, RepairHandoverOut, RestoreReflogInput, SetPullMirrorInput,
    SyncPullMirrorInput,
};
use prusik_protocol::xrpc::{
    CreateInviteCode, CreateRecord, DeletePullMirror, DeleteRecord, DescribeKnot, GetPullMirror,
    KNOT_BLOCK_COLLECTION, KNOT_MEMBER_COLLECTION, ListReflog, RepairHandover, RestoreReflog,
    SetPullMirror, SyncPullMirror, XrpcAuth, XrpcClient, XrpcEndpoint, XrpcProcedure, XrpcQuery,
};
use prusik_types::{AccountDid, KnotId, RefName, RepoDid};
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

    /// Inspect or restore server-side Git reflog entries.
    Reflog {
        #[command(subcommand)]
        command: ReflogCommand,
    },

    /// Configure, inspect, sync, or remove scheduled Git pull mirrors.
    Mirror {
        #[command(subcommand)]
        command: MirrorCommand,
    },
}

/// Pull mirror subcommands under `prusik admin mirror`.
#[derive(Debug, Clone, Subcommand)]
pub enum MirrorCommand {
    /// Configure or update a read-only scheduled pull mirror for a repository.
    Set {
        #[arg(value_name = "REPO_DID")]
        repo_did: RepoDid,

        /// Upstream Git Smart HTTP URL to mirror from.
        #[arg(long = "url", value_name = "URL")]
        remote_url: String,

        /// Sync interval in seconds (default 3600, minimum 60).
        #[arg(long, value_parser = clap::value_parser!(u64).range(60..=2_592_000))]
        interval: Option<u64>,

        /// Optional HTTP Bearer token for authenticating to the upstream
        /// remote.
        #[arg(long, hide_env_values = true, conflicts_with_all = ["username", "password"])]
        bearer_token: Option<String>,

        /// Optional HTTP Basic username for authenticating to the upstream
        /// remote.
        #[arg(long)]
        username: Option<String>,

        /// Optional HTTP Basic password/PAT for authenticating to the upstream
        /// remote.
        #[arg(long, hide_env_values = true, requires = "username")]
        password: Option<String>,

        /// Emit `org.tangled.git.pushEvent` / Spindle notifications on mirror
        /// syncs.
        #[arg(long, default_value_t = false)]
        emit_push_event: bool,

        /// Immediately run a pull mirror sync before returning.
        #[arg(long, default_value_t = false)]
        sync_now: bool,
    },

    /// Show pull mirror configuration and last sync status for a repository.
    Status {
        #[arg(value_name = "REPO_DID")]
        repo_did: RepoDid,
    },

    /// Trigger an immediate pull mirror sync for a repository.
    Sync {
        #[arg(value_name = "REPO_DID")]
        repo_did: RepoDid,
    },

    /// Remove the pull mirror from a repository, restoring normal writability.
    Remove {
        #[arg(value_name = "REPO_DID")]
        repo_did: RepoDid,
    },
}

/// Server-side reflog subcommands under `prusik admin reflog`.
#[derive(Debug, Clone, Subcommand)]
pub enum ReflogCommand {
    /// List recent ref mutations for a repository (newest first).
    List {
        #[arg(value_name = "REPO_DID")]
        repo_did: RepoDid,

        /// Filter entries to a single ref (for example `refs/heads/main`).
        #[arg(long = "ref", value_name = "REF")]
        ref_name: Option<RefName>,

        /// Maximum number of entries to return (1..=200).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=200))]
        limit: Option<u32>,

        /// Return only entries with `id < BEFORE_ID`.
        #[arg(long, value_name = "ID")]
        before_id: Option<i64>,
    },

    /// Restore a public Git ref to a previous OID still present in active
    /// packs.
    Restore {
        #[arg(value_name = "REPO_DID")]
        repo_did: RepoDid,

        #[arg(value_name = "REF")]
        ref_name: RefName,

        #[arg(value_name = "TARGET_OID")]
        target_oid: String,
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

struct AdminSession<'a> {
    client: &'a XrpcClient<'a>,
    auth: XrpcAuth<'a>,
    raw_json: bool,
}

impl<'a> AdminSession<'a> {
    fn decode_or_raw<T: serde::de::DeserializeOwned>(
        raw_json: bool,
        nsid: &str,
        body: &[u8],
        allow_empty: bool,
        format_human: impl FnOnce(T) -> Result<String, String>,
    ) -> Result<String, String> {
        if raw_json {
            return Ok(raw_json_output(body));
        }

        let slice = if allow_empty && body.iter().all(u8::is_ascii_whitespace) {
            b"{}".as_slice()
        } else {
            body
        };
        let parsed: T =
            serde_json::from_slice(slice).map_err(|e| format!("invalid {nsid} response: {e}"))?;

        format_human(parsed)
    }

    async fn query<Q: XrpcQuery>(
        self,
        params: &Q::Params,
        format_human: impl FnOnce(Q::Output) -> Result<String, String>,
    ) -> Result<String, String> {
        let resp = self
            .client
            .query_raw::<Q>(params, self.auth)
            .await
            .map_err(|e| e.to_string())?;

        Self::decode_or_raw(self.raw_json, Q::NSID, &resp.body, false, format_human)
    }

    async fn call<P: XrpcProcedure>(
        self,
        input: &P::Input,
        format_human: impl FnOnce(P::Output) -> Result<String, String>,
    ) -> Result<String, String> {
        let resp = self
            .client
            .call_raw::<P>(input, self.auth)
            .await
            .map_err(|e| e.to_string())?;

        Self::decode_or_raw(self.raw_json, P::NSID, &resp.body, true, format_human)
    }

    async fn create_knot_record<R: serde::Serialize>(
        self,
        collection: &str,
        account_did: &AccountDid,
        record: R,
        record_kind: &str,
        action: &str,
    ) -> Result<String, String> {
        let knot_did = resolve_knot_did(self.client).await?;
        let record = serde_json::to_value(record)
            .map_err(|e| format!("failed to serialize {record_kind} record: {e}"))?;
        let input = CreateRecordInput {
            repo: knot_did.as_str().to_owned(),
            collection: collection.to_owned(),
            rkey: Some(account_did.as_str().to_owned()),
            record,
            swap_commit: None,
        };

        self.call::<CreateRecord>(&input, |out| {
            Ok(format!("{action} {account_did} ({})", out.uri))
        })
        .await
    }

    async fn delete_knot_record(
        self,
        collection: &str,
        account_did: &AccountDid,
        action: &str,
    ) -> Result<String, String> {
        let knot_did = resolve_knot_did(self.client).await?;
        let input = DeleteRecordInput {
            repo: knot_did.as_str().to_owned(),
            collection: collection.to_owned(),
            rkey: account_did.as_str().to_owned(),
            swap_record: None,
            swap_commit: None,
        };

        self.call::<DeleteRecord>(&input, |_| Ok(format!("{action} {account_did}")))
            .await
    }
}

fn format_pull_mirror_summary(mirror: &PullMirrorOut) -> String {
    let mut lines = vec![
        format!("repo: {}", mirror.repo),
        format!("remote: {}", mirror.remote_url),
        format!("auth: {}", mirror.auth_scheme),
        format!("interval: {}s", mirror.interval_secs),
        format!("emitPushEvent: {}", mirror.emit_push_event),
        format!("nextSyncAt: {}", mirror.next_sync_at),
    ];

    if let Some(last) = &mirror.last_sync_at {
        lines.push(format!("lastSyncAt: {last}"));
    }
    if let Some(status) = &mirror.last_status {
        lines.push(format!("lastStatus: {status}"));
    }
    if let Some(err) = &mirror.last_error {
        lines.push(format!("lastError: {err}"));
    }
    if mirror.consecutive_failures > 0 {
        lines.push(format!(
            "consecutiveFailures: {}",
            mirror.consecutive_failures
        ));
    }

    lines.join("\n")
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
    let session = AdminSession {
        client: &client,
        auth,
        raw_json: args.json,
    };

    match &args.command {
        AdminCommand::CreateInviteCode { max_uses } => {
            let input = CreateInviteCodeInput {
                max_uses: *max_uses,
            };

            session
                .call::<CreateInviteCode>(&input, |out| {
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

        AdminCommand::Member { command } => match command {
            MemberCommand::Add { account_did } => {
                session
                    .create_knot_record(
                        KNOT_MEMBER_COLLECTION,
                        account_did,
                        KnotMemberRecord::new(account_did.clone()),
                        "member",
                        "added member",
                    )
                    .await
            }
            MemberCommand::Remove { account_did } => {
                session
                    .delete_knot_record(KNOT_MEMBER_COLLECTION, account_did, "removed member")
                    .await
            }
        },

        AdminCommand::User { command } => match command {
            UserCommand::Ban {
                account_did,
                reason,
            } => {
                session
                    .create_knot_record(
                        KNOT_BLOCK_COLLECTION,
                        account_did,
                        KnotBlockRecord::new(account_did.clone(), reason.clone()),
                        "block",
                        "banned user",
                    )
                    .await
            }
            UserCommand::Unban { account_did } => {
                session
                    .delete_knot_record(KNOT_BLOCK_COLLECTION, account_did, "unbanned user")
                    .await
            }
        },

        AdminCommand::RepairHandover { repo_did } => {
            let input = RepairHandoverInput {
                repo: repo_did.clone(),
            };

            session
                .call::<RepairHandover>(&input, |out| match (repo_did, out) {
                    (Some(_), RepairHandoverOut::Repo { repo, records }) => {
                        Ok(format!("repo: {repo}\nrecords: {records}"))
                    }
                    (None, RepairHandoverOut::Sweep { sweeping }) => {
                        Ok(format!("sweeping: {sweeping}"))
                    }
                    _ => Err(format!("invalid {} response", RepairHandover::NSID)),
                })
                .await
        }

        AdminCommand::Reflog { command } => match command {
            ReflogCommand::List {
                repo_did,
                ref_name,
                limit,
                before_id,
            } => {
                let params = ListReflogParams {
                    repo: repo_did.clone(),
                    ref_name: ref_name.clone(),
                    limit: *limit,
                    before_id: *before_id,
                };

                session
                    .query::<ListReflog>(&params, |out| {
                        if out.entries.is_empty() {
                            return Ok("no reflog entries".to_owned());
                        }

                        let mut lines = Vec::with_capacity(out.entries.len());
                        for e in out.entries {
                            let old = e.old_oid.as_deref().unwrap_or("(none)");
                            let new = e.new_oid.as_deref().unwrap_or("(deleted)");
                            let actor = e.actor.as_deref().unwrap_or("-");
                            lines.push(format!(
                                "#{} {} {} {} -> {} by {} ({})",
                                e.id, e.created_at, e.ref_name, old, new, actor, e.source
                            ));
                        }

                        Ok(lines.join("\n"))
                    })
                    .await
            }
            ReflogCommand::Restore {
                repo_did,
                ref_name,
                target_oid,
            } => {
                let input = RestoreReflogInput {
                    repo: repo_did.clone(),
                    ref_name: ref_name.clone(),
                    target_oid: target_oid.clone(),
                };

                session
                    .call::<RestoreReflog>(&input, |out| {
                        let old = out.old_oid.as_deref().unwrap_or("(none)");
                        let status = if out.changed { "restored" } else { "unchanged" };

                        Ok(format!(
                            "{status} {} on {}: {} -> {}",
                            out.ref_name, out.repo, old, out.new_oid
                        ))
                    })
                    .await
            }
        },

        AdminCommand::Mirror { command } => match command {
            MirrorCommand::Set {
                repo_did,
                remote_url,
                interval,
                bearer_token,
                username,
                password,
                emit_push_event,
                sync_now,
            } => {
                let input = SetPullMirrorInput {
                    repo: repo_did.clone(),
                    remote_url: remote_url.clone(),
                    interval_secs: *interval,
                    bearer_token: bearer_token.clone(),
                    username: username.clone(),
                    password: password.clone(),
                    emit_push_event: Some(*emit_push_event),
                    sync_now: Some(*sync_now),
                };

                session
                    .call::<SetPullMirror>(&input, |out| {
                        let summary = format_pull_mirror_summary(&out.mirror);

                        if let Some(stats) = out.sync {
                            Ok(format!(
                                "{summary}\nsynced: {} refs, {} objects",
                                stats.refs_updated, stats.objects_fetched
                            ))
                        } else {
                            Ok(summary)
                        }
                    })
                    .await
            }
            MirrorCommand::Status { repo_did } => {
                let params = GetPullMirrorParams {
                    repo: repo_did.clone(),
                };

                session
                    .query::<GetPullMirror>(&params, |out| match out.mirror {
                        Some(mirror) => Ok(format_pull_mirror_summary(&mirror)),
                        None => Ok(format!("no pull mirror configured for {}", out.repo)),
                    })
                    .await
            }
            MirrorCommand::Sync { repo_did } => {
                let input = SyncPullMirrorInput {
                    repo: repo_did.clone(),
                };

                session
                    .call::<SyncPullMirror>(&input, |out| {
                        Ok(format!(
                            "synced {}: {} refs updated, {} objects fetched\n{}",
                            out.repo,
                            out.refs_updated,
                            out.objects_fetched,
                            format_pull_mirror_summary(&out.mirror)
                        ))
                    })
                    .await
            }
            MirrorCommand::Remove { repo_did } => {
                let input = DeletePullMirrorInput {
                    repo: repo_did.clone(),
                };

                session
                    .call::<DeletePullMirror>(&input, |out| {
                        if out.removed {
                            Ok(format!("removed pull mirror for {}", out.repo))
                        } else {
                            Ok(format!("no pull mirror configured for {}", out.repo))
                        }
                    })
                    .await
            }
        },
    }
}
